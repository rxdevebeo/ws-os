//! Два диска выпусков: отставший догоняется по источнику — диску с более новым
//! заголовком. Чужая копия стирается, только когда своя прочитана и проверена:
//! испорченный источник иначе лишил бы машину исправной.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ops::Range;
use wsos_manifest::release::{self as rel, Header, Slot};
use wsos_store::{BLOCK, Block, Disk, Error};

/// Блоков за одно чтение.
const STEP: usize = 64;

/// Читает `blocks` по порядку.
pub fn read<D: Disk + ?Sized>(
    disk: &mut D,
    blocks: Range<u64>,
    mut each: impl FnMut(u64, &Block) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut items: Vec<(u64, Box<Block>)> = Vec::new();
    let mut at = blocks.start;
    while at < blocks.end {
        let n = (blocks.end - at).min(STEP as u64) as usize;
        items.truncate(n);
        while items.len() < n {
            items.push((0, Box::new([0; BLOCK])));
        }
        for (item, block) in items.iter_mut().zip(at..) {
            item.0 = block;
        }
        disk.read_many(&mut items)?;
        items.iter().try_for_each(|(b, data)| each(*b, data))?;
        at += n as u64;
    }
    Ok(())
}

/// Блоки слота `index` на диске из `blocks`: подпись с контейнером длиной
/// `app` (0 — слот пуст) и база.
pub fn parts(blocks: u64, header: &Header, index: usize, app: u64) -> Result<[Range<u64>; 2], Error> {
    let slot_blocks = blocks.saturating_sub(1) / 2;
    let room = slot_blocks.checked_sub(1).ok_or(Error::Corrupt("release disk is too small"))?;
    let start = 1 + index as u64 * slot_blocks;
    let base_len = header.bases[index].map_or(0, |b| b.len);
    if !rel::fits(room, app, base_len) {
        return Err(Error::Corrupt("release slot exceeds mirror geometry"));
    }
    let end = if app == 0 { start } else { start + 1 + app.div_ceil(BLOCK as u64) };
    let stop = start + slot_blocks;
    Ok([start..end, stop - rel::base_blocks(base_len)..stop])
}

fn copy<D: Disk + ?Sized>(from: &mut D, to: &mut D, parts: [Range<u64>; 2]) -> Result<(), Error> {
    for part in parts {
        read(from, part, |block, data| to.write(block, data))?;
    }
    Ok(())
}

/// Заголовок `old`, в котором остался один выпуск — действующий в слоте
/// `index`.
fn only(old: &Header, index: usize) -> Header {
    let mut h = Header { active: Some(index as u8), trial: None, trial_boots: 0, trial_hold: false, ..old.clone() };
    for i in (0..h.slots.len()).filter(|&i| i != index) {
        h.slots[i] = Slot::default();
        h.bases[i] = None;
    }
    h
}

/// Приводит `peer` к содержимому `source` с заголовком `header`; `old` —
/// нынешний заголовок `peer`. `whole` читает слот по заголовку и отвечает
/// длиной контейнера, если всё цело. Ошибка до первой записи `peer` не меняет.
/// `true` — слот источника был испорчен и восстановлен с `peer`.
pub fn sync<D: Disk + ?Sized>(
    source: &mut D,
    peer: &mut D,
    header: &Header,
    old: Option<&Header>,
    whole: impl Fn(&mut D, usize) -> Option<u64>,
) -> Result<bool, Error> {
    let blocks = source.blocks();
    let (mut stale, mut mended) = (Vec::new(), false);
    // С чем `peer` загрузится, если остановиться посреди переноса.
    let mut rest = None;
    for index in 0..header.slots.len() {
        let slot = &header.slots[index];
        if slot.len == 0 && header.bases[index].is_none() {
            continue;
        }
        let same = |old: &Header| {
            let there: &Slot = &old.slots[index];
            (there.len, there.sha256) == (slot.len, slot.sha256)
                && (slot.len == 0 || slot.sha256.is_some())
                && old.bases[index] == header.bases[index]
        };
        let mine = whole(source, index);
        let theirs = old.filter(|o| same(o)).and_then(|_| whole(peer, index));
        if let (Some(old), Some(_)) = (old, theirs)
            && header.active == Some(index as u8)
        {
            rest = Some(only(old, index));
        }
        match (mine, theirs) {
            (Some(_), Some(_)) => {}
            // Не вышло — выпуск всё равно прочтётся с `peer`.
            (None, Some(app)) => {
                let parts = parts(blocks, header, index, app)?;
                mended |= copy(peer, source, parts).and_then(|()| source.flush()).is_ok();
            }
            (Some(app), None) => stale.push(parts(blocks, header, index, app)?),
            // Слот, который и так не выбрать: при чтении его забракует подпись.
            (None, None) if ![header.active, header.trial].contains(&Some(index as u8)) => {}
            (None, None) => return Err(Error::Corrupt("the newer release disk is damaged")),
        }
    }
    let copy_at = super::mirror_block(blocks);
    let mut block = Box::new([0; BLOCK]);
    if !stale.is_empty() {
        // Слоты под прежним заголовком сейчас меняются. Выпуск, которому они
        // не нужны, остаётся: у источника он может и не читаться. Номер —
        // прежний, меньше, чем у источника.
        if let Some(rest) = rest {
            block[..512].copy_from_slice(&rest.encode());
        }
        for at in [Some(0), copy_at].into_iter().flatten() {
            peer.write(at, &block)?;
        }
        peer.flush()?;
        for parts in stale {
            copy(source, peer, parts)?;
        }
        peer.flush()?;
    }
    block.fill(0);
    block[..512].copy_from_slice(&header.encode());
    for at in [Some(0), copy_at].into_iter().flatten() {
        peer.write(at, &block)?;
        peer.flush()?;
    }
    Ok(mended)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wsos_manifest::bundle::BaseRef;

    const BLOCKS: u64 = 202;

    #[derive(Clone)]
    struct Test {
        data: Vec<Block>,
        bad: Vec<u64>,
        writes: Vec<u64>,
        /// Столько записей диск ещё примет.
        left: usize,
    }

    impl Disk for Test {
        fn blocks(&self) -> u64 {
            self.data.len() as u64
        }
        fn read(&mut self, block: u64, buf: &mut Block) -> Result<(), Error> {
            if self.bad.contains(&block) {
                return Err(Error::Io);
            }
            *buf = self.data[block as usize];
            Ok(())
        }
        fn write(&mut self, block: u64, buf: &Block) -> Result<(), Error> {
            self.left = self.left.checked_sub(1).ok_or(Error::Io)?;
            self.bad.retain(|b| *b != block);
            self.writes.push(block);
            self.data[block as usize] = *buf;
            Ok(())
        }
        fn flush(&mut self) -> Result<(), Error> {
            Ok(())
        }
    }

    /// Каждый блок выпуска `id` заполнен этим числом.
    fn disk(header: &Header, ids: [u8; 2]) -> Test {
        let mut data = alloc::vec![[0; BLOCK]; BLOCKS as usize];
        for (i, id) in ids.into_iter().enumerate() {
            for part in parts(BLOCKS, header, i, app(header, i)).unwrap() {
                part.for_each(|b| data[b as usize] = [id; BLOCK]);
            }
        }
        for at in [0, BLOCKS as usize - 1] {
            data[at][..512].copy_from_slice(&header.encode());
        }
        Test { data, bad: Vec::new(), writes: Vec::new(), left: usize::MAX }
    }

    fn app(h: &Header, i: usize) -> u64 {
        h.slots[i].len - h.bases[i].map_or(0, |b| b.len)
    }

    /// Выпуск `id` — в слот 1, в слоте 0 — действующий выпуск 7 с базой.
    fn header(seq: u32, id: u8) -> Header {
        let slot = |id: u8, len| Slot { len, sha256: Some([id; 32]), ..Slot::default() };
        Header {
            seq,
            active: Some(0),
            slots: [slot(7, 30 * BLOCK as u64), slot(id, 5 * BLOCK as u64)],
            bases: [Some(BaseRef { sha256: [7; 32], len: 20 * BLOCK as u64 }), None],
            ..Header::default()
        }
    }

    fn whole<'a>(h: &'a Header) -> impl Fn(&mut Test, usize) -> Option<u64> + 'a {
        |d, i| {
            let id = h.slots[i].sha256?[0];
            for part in parts(BLOCKS, h, i, app(h, i)).ok()? {
                let same = |_, b: &Block| if *b == [id; BLOCK] { Ok(()) } else { Err(Error::Io) };
                read(d, part, same).ok()?;
            }
            Some(app(h, i))
        }
    }

    #[test]
    fn a_stale_slot_is_copied_and_the_same_one_is_left_alone() {
        let (new, old) = (header(5, 9), header(4, 8));
        let (mut a, mut b) = (disk(&new, [7, 9]), disk(&old, [7, 8]));
        assert_eq!(sync(&mut a, &mut b, &new, Some(&old), whole(&new)), Ok(false));
        assert!(a.data == b.data);
        assert!(a.writes.is_empty());
        let slot0 = parts(BLOCKS, &new, 0, app(&new, 0)).unwrap();
        assert!(!b.writes.iter().any(|w| slot0.iter().any(|p| p.contains(w))));
        // Заголовок пропадает раньше содержимого.
        assert_eq!(b.writes[..2], [0, BLOCKS - 1]);
    }

    #[test]
    fn a_damaged_source_does_not_touch_the_peer() {
        let (new, old) = (header(5, 9), header(4, 8));
        let new = Header { active: Some(1), ..new };
        for at in parts(BLOCKS, &new, 1, app(&new, 1)).unwrap()[0].clone() {
            let (mut a, mut b) = (disk(&new, [7, 9]), disk(&old, [7, 8]));
            a.bad.push(at);
            sync(&mut a, &mut b, &new, Some(&old), whole(&new)).unwrap_err();
            assert!(b.writes.is_empty());
        }
    }

    #[test]
    fn a_damaged_slot_is_mended_from_the_peer() {
        let (new, old) = (header(5, 9), header(4, 8));
        for unreadable in [true, false] {
            let good = disk(&new, [7, 9]);
            let (mut a, mut b) = (good.clone(), disk(&old, [7, 8]));
            let at = parts(BLOCKS, &new, 0, app(&new, 0)).unwrap()[1].start;
            match unreadable {
                true => a.bad.push(at),
                false => a.data[at as usize][3] ^= 1,
            }
            assert_eq!(sync(&mut a, &mut b, &new, Some(&old), whole(&new)), Ok(true));
            assert!(a.data == good.data && b.data == good.data && a.bad.is_empty());
        }
    }

    /// Действующий выпуск цел только на отставшем диске, и вернуть его на
    /// источник не вышло: на чём бы ни оборвался перенос другого слота,
    /// отставший с ним загрузится.
    #[test]
    fn the_only_good_copy_stays_bootable() {
        let (new, old) = (header(5, 9), header(4, 8));
        let total = {
            let (mut a, mut b) = (disk(&new, [7, 9]), disk(&old, [7, 8]));
            sync(&mut a, &mut b, &new, Some(&old), whole(&new)).unwrap();
            b.writes.len()
        };
        for left in 0..=total {
            let (mut a, mut b) = (disk(&new, [7, 9]), disk(&old, [7, 8]));
            a.bad.push(parts(BLOCKS, &new, 0, app(&new, 0)).unwrap()[1].start);
            a.left = 0;
            b.left = left;
            let r = sync(&mut a, &mut b, &new, Some(&old), whole(&new));
            assert_eq!(r.is_ok(), left == total, "{left}: {r:?}");
            let found = Header::decode(&b.data[0]).expect("a header");
            assert_eq!(found.active, Some(0));
            assert!(whole(&found)(&mut b, 0).is_some(), "{left}");
            // Слот, который меняется, прежним заголовком не назван.
            let other = found.slots[1].len == 0 || whole(&found)(&mut b, 1).is_some();
            assert!(other, "{left}");
            assert!(found.seq < new.seq || left >= total - 1);
        }
    }

    #[test]
    fn a_header_alone_does_not_rewrite_the_slots() {
        let (new, old) = (header(5, 9), header(4, 9));
        let (mut a, mut b) = (disk(&new, [7, 9]), disk(&old, [7, 9]));
        sync(&mut a, &mut b, &new, Some(&old), whole(&new)).unwrap();
        assert_eq!(b.writes, [0, BLOCKS - 1]);
        assert!(a.data == b.data);
    }

    #[test]
    fn a_blank_peer_gets_everything() {
        let new = header(5, 9);
        let (mut a, mut b) = (disk(&new, [7, 9]), disk(&Header::default(), [0, 0]));
        sync(&mut a, &mut b, &new, None, whole(&new)).unwrap();
        assert!(a.data == b.data);
    }
}
