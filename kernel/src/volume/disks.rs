//! Диски тома: один или зеркальная пара NVMe.
//!
//! Пара пишется сразу на оба диска. Отказавший выпадает, и оставшийся
//! отмечает в суперблоке, что он один, до ответа о фиксации: после
//! перезагрузки видно, у кого данные новее. Половина без этой отметки,
//! найденная одна, только читается — вторая могла уйти вперёд. Отставшую
//! догоняет `upkeep.rs`: пока она догоняет, данные фиксаций идут и на неё, а
//! суперблоки — нет.

use super::MOUNT;
use crate::blk::{self, Device, Op};
use crate::nvme::Selection;
use crate::storage::{self, empty_block, guard};
use crate::sync::IrqMutex;
use alloc::{boxed::Box, format, string::String, vec::Vec};
use embassy_futures::join::join;
use wsos_store::{Block, BlockBuf, Disk, Error, Place, Probe, Store, Sum};

pub(super) enum Disks {
    /// Чтения и записи идут через [`blk::run`].
    One(Device),
    Pair(Pair),
}

struct Member {
    disk: Device,
    allow_format: bool,
    /// Последнее состояние диска прочлось целиком: его суперблок не обещает
    /// блоков, которых там нет.
    whole: bool,
    /// Её отметка «одна» — из прошлого, которое есть и у источника
    /// ([`Store::choose`]): своих данных на ней нет.
    ours: bool,
}

pub(super) struct Pair {
    members: [Option<Member>; 2],
    /// На ком последняя фиксация целиком.
    live: [bool; 2],
    /// Кто догоняет.
    joining: Option<usize>,
    /// Догонявшая получила всё, кроме последних метаданных: источник уже
    /// пишет, что пара в сборе.
    closing: bool,
    source: usize,
    /// Единственная половина не отмечала, что осталась одна: писать нельзя.
    held: bool,
    generation: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Status {
    live: [bool; 2],
    joining: Option<usize>,
    source: usize,
    generation: u64,
    held: bool,
}

static STATUS: IrqMutex<Option<Status>> = IrqMutex::new("volume mirror status", None);

pub(super) fn status() -> String {
    let Some(status) = *STATUS.lock() else {
        return String::from("volume mirroring is inactive\n");
    };
    let state = |i: usize| match status.live[i] {
        true => "in sync",
        false if status.joining == Some(i) => "degraded, catching up",
        false => "degraded",
    };
    format!(
        "generation {}\nprimary {}\nmirror {}\nsource {}\n{}",
        status.generation,
        state(0),
        state(1),
        ["primary", "mirror"][status.source],
        if status.held {
            "writes held: the missing member may be newer; reconnect it and reboot, or run volume accept\n"
        } else {
            ""
        }
    )
}

fn member(selection: Selection) -> Option<Member> {
    match selection? {
        Ok((disk, allow_format)) => Some(Member {
            disk: Device::Nvme(disk),
            allow_format,
            whole: false,
            ours: false,
        }),
        Err(error) => {
            log!("volume", "mirror member unavailable: {error}");
            None
        }
    }
}

/// Суперблоки диска — том `/data`?
pub(super) fn ours(probe: &Probe) -> bool {
    matches!(probe, Probe::Store { role, .. } if *role == storage::DATA)
}

/// Блок, который пишут сразу на два диска.
struct Twin(*mut Block);

// SAFETY: указывает в буфер, который держит [`Pair::write`].
unsafe impl Send for Twin {}

impl BlockBuf for Twin {
    fn bytes(&mut self) -> &mut Block {
        // SAFETY: буфер жив, пока идут обе записи; драйверы его только
        // читают, а ссылку берут на время постановки запроса, без `await`.
        unsafe { &mut *self.0 }
    }
}

impl Disks {
    /// Монтирует пару; без единого тома размечает её, если это разрешено.
    pub fn open_pair(primary: Selection, secondary: Selection) -> Result<(Self, Store), Error> {
        let mut members = [member(primary), member(secondary)];
        let mut probes = [const { None }; 2];
        let mut stores = [const { None }; 2];
        for (i, m) in members.iter_mut().enumerate() {
            let Some(m) = m else { continue };
            let probe = Store::probe(&mut m.disk);
            if matches!(&probe, Ok(p) if ours(p)) {
                match Store::mount_as(&mut m.disk, storage::DATA, guard(storage::DATA)) {
                    Ok(store) => {
                        m.whole = store.as_ref().is_some_and(|s| !s.rolled_back());
                        stores[i] = store;
                    }
                    Err(e) => log!("volume", "mirror member {i}: damaged store ({})", storage::unread(e)),
                }
            }
            probes[i] = probe.ok();
        }
        let paired = |s: &Store| s.mirror().is_some();
        let mut live = [false; 2];
        let mut both = true;
        let (source, mut store) = match stores {
            [Some(a), Some(b)] if paired(&a) && paired(&b) => {
                let (source, behind) = Store::choose(&a, &b)?;
                live[1 - source] = behind.is_none();
                let alone = [&a, &b].map(|s| s.mirror().is_some_and(|m| m.alone != 0));
                if let Some(m) = &mut members[1 - source] {
                    m.ours = alone[1 - source] && !alone[source];
                }
                (source, if source == 0 { a } else { b })
            }
            [Some(a), _] => {
                both = false;
                (0, a)
            }
            [None, Some(b)] if paired(&b) => {
                both = false;
                (1, b)
            }
            _ => {
                let blank = |i: usize| {
                    let allowed = members[i].as_ref().is_some_and(|m| m.allow_format);
                    allowed && probes[i] == Some(Probe::Blank)
                };
                let (true, Some(m)) = (blank(0) && blank(1), &mut members[0]) else {
                    return Err(Error::Invalid(
                        "no eligible mirror member with a WS-OS volume",
                    ));
                };
                let store = Store::format_as(&mut m.disk, Box::new(Sum), storage::DATA)?;
                m.whole = true;
                log!("volume", "NVMe /data: blank disk formatted");
                both = false;
                (0, store)
            }
        };
        live[source] = true;
        let mut held = false;
        if let Some(m) = store.mirror() {
            // Недописанная копия новее быть не может.
            let copy =
                matches!(probes[1 - source], Some(Probe::Unfinished { id, .. }) if id == m.id);
            held = !both && m.alone == 0 && !copy;
        } else if let Some(m) = &mut members[source] {
            let mut id = [0; 16];
            crate::rng::fill(&mut id).map_err(|()| Error::Io)?;
            store.set_mirror(id)?;
            store.commit(&mut m.disk, false)?;
        }
        if held {
            log!(
                "volume",
                "WARNING: one mirror member is missing and may be newer: {MOUNT} is readable, but writes fail until it returns or `volume accept`"
            );
        }
        let pair = Pair {
            members,
            live,
            joining: None,
            closing: false,
            source,
            held,
            generation: store.generation(),
        };
        pair.report();
        Ok((Self::Pair(pair), store))
    }

    /// Диск, с которого том читается.
    pub fn device(&self) -> Device {
        match self {
            Self::One(disk) => disk.clone(),
            Self::Pair(p) => p.disk(p.source).clone(),
        }
    }

    pub fn pair(&self) -> Option<&Pair> {
        match self {
            Self::One(_) => None,
            Self::Pair(p) => Some(p),
        }
    }

    pub fn pair_mut(&mut self) -> Option<&mut Pair> {
        match self {
            Self::One(_) => None,
            Self::Pair(p) => Some(p),
        }
    }

    pub fn held(&self) -> bool {
        self.pair().is_some_and(|p| p.held)
    }

    /// Пара не в сборе: суперблок обязан это сказать.
    pub fn lone(&self) -> bool {
        self.pair()
            .is_some_and(|p| p.live != [true; 2] && !p.closing)
    }

    /// На каких дисках том: 1 у пары — не источник.
    pub fn copies(&self) -> usize {
        match self {
            Self::One(_) => 1,
            Self::Pair(p) => p.live.iter().filter(|&&l| l).count(),
        }
    }

    /// Читает блоки с источника или (`peer`) со второй половины.
    pub async fn read<B: BlockBuf>(
        &mut self,
        items: &mut [(u64, B)],
        peer: bool,
    ) -> Result<(), Error> {
        match self {
            Self::One(_) if peer => Err(Error::Io),
            Self::One(_) => blk::run(Op::Read, items).await,
            Self::Pair(p) => {
                let i = if peer { 1 - p.source } else { p.source };
                if !p.live[i] {
                    return Err(Error::Io);
                }
                blk::run_on(p.disk_mut(i), Op::Read, items).await
            }
        }
    }

    /// Блоки `places`, чьи печати сошлись; не читается с источника — со
    /// второй половины. `opened` — в виде для программ, иначе как на диске.
    pub async fn fetch(
        &mut self,
        store: &Store,
        places: &[Place],
        opened: bool,
    ) -> Result<Vec<Option<Box<Block>>>, Error> {
        let mut out: Vec<Option<Box<Block>>> = Vec::new();
        out.try_reserve_exact(places.len())
            .map_err(|_| Error::NoMemory)?;
        out.resize_with(places.len(), || None);
        for peer in [false, true] {
            let missing = |out: &[Option<Box<Block>>]| -> Vec<usize> {
                (0..out.len()).filter(|&i| out[i].is_none()).collect()
            };
            let list = missing(&out);
            if list.is_empty() || (peer && self.copies() < 2) {
                break;
            }
            let item = |&i: &usize| (places[i].block(), empty_block());
            let mut items: Vec<_> = list.iter().map(item).collect();
            if self.read(&mut items, peer).await.is_err() {
                // Один плохой блок не должен прятать остальные.
                for item in &mut items {
                    if self.read(core::slice::from_mut(item), peer).await.is_err() {
                        item.0 = u64::MAX;
                    }
                }
            }
            for (i, (block, data)) in list.into_iter().zip(items) {
                let mut copy = data.clone();
                if block != u64::MAX && store.open(&places[i], &mut copy) {
                    out[i] = Some(if opened { copy } else { data });
                }
            }
        }
        Ok(out)
    }

    /// Блок, чья печать не сошлась, — со второй половины, до исполнителя.
    /// Испорченное исправит проверка (`volume scrub`).
    pub fn reread(&mut self, p: &Place, buf: &mut Block) -> Result<(), Error> {
        let pair = self.pair_mut().ok_or(Error::Corrupt("data checksum"))?;
        let disk = pair.half(true).ok_or(Error::Corrupt("data checksum"))?;
        disk.read(p.block(), buf)
    }

    /// Пишет блоки на все диски, которым идут данные. Ошибка — не осталось ни
    /// одного.
    pub async fn write<B: BlockBuf>(&mut self, items: &mut [(u64, B)]) -> Result<(), Error> {
        if items.is_empty() {
            return Ok(());
        }
        match self {
            Self::One(_) => blk::run(Op::Write, items).await,
            Self::Pair(p) => {
                let done = p.write(items, p.targets()).await;
                p.keep(done)
            }
        }
    }

    /// Сбрасывает кэш всех дисков, которым шли данные.
    pub async fn flush(&mut self) -> Result<(), Error> {
        match self {
            Self::One(_) => blk::flush().await,
            Self::Pair(p) => {
                let done = p.flush(p.targets()).await;
                p.keep(done)
            }
        }
    }

    /// Пишет суперблок и сбрасывает кэш; догоняющая его не получает.
    pub async fn seal(&mut self, head: &mut [(u64, Box<Block>)]) -> Result<(), Error> {
        match self {
            Self::One(_) => {
                blk::run(Op::Write, head).await?;
                blk::flush().await
            }
            Self::Pair(p) => {
                let written = p.write(head, p.live).await;
                let both = core::array::from_fn(|i| p.live[i] && written[i]);
                let flushed = p.flush(both).await;
                let done =
                    core::array::from_fn(|i| p.joining == Some(i) || (written[i] && flushed[i]));
                p.keep(done)
            }
        }
    }

    /// Фиксация удалась.
    pub fn committed(&mut self, generation: u64) {
        if let Self::Pair(p) = self {
            p.generation = generation;
            p.report();
        }
    }

    /// Размер, до которого том может вырасти. У пары — меньший из двух: рост
    /// при одном диске оставил бы второй, вернувшийся, слишком малым.
    pub async fn rescan(&mut self) -> Result<u64, Error> {
        match self {
            Self::One(disk) => {
                *disk = blk::rescan_active().await?;
                Ok(disk.blocks())
            }
            Self::Pair(p) => {
                if p.live != [true; 2] {
                    return Err(Error::Invalid("both mirror members must be in sync"));
                }
                let mut blocks = u64::MAX;
                for m in p.members.iter_mut().flatten() {
                    m.disk.rescan().await?;
                    blocks = blocks.min(m.disk.blocks());
                }
                Ok(blocks)
            }
        }
    }

    pub fn can_discard(&self) -> bool {
        match self {
            Self::One(disk) => disk.can_discard(),
            Self::Pair(p) => {
                let targets = p.targets();
                (0..2).all(|i| !targets[i] || p.disk(i).can_discard())
            }
        }
    }

    /// Сообщает о ненужных блоках каждому диску; возврат — когда команды
    /// завершены на всех.
    pub async fn discard(&mut self, ranges: &[(u64, u64)]) -> Result<(), Error> {
        match self {
            Self::One(disk) => disk.discard(ranges).await,
            Self::Pair(p) => {
                let mut result = Ok(());
                for i in 0..2 {
                    if p.targets()[i] {
                        result = result.and(p.disk_mut(i).discard(ranges).await);
                    }
                }
                result
            }
        }
    }
}

/// Монтирование и загрузка, до исполнителя: источник, а не читается он —
/// вторая половина.
/// [`Store::probe`] без остановки ядра: молчащий диск держал бы всех по
/// полминуты на каждый блок. Проход повторяется, пока не хватает блоков,
/// а недостающие читает задача.
async fn probe(disk: &mut Device) -> Result<Probe, Error> {
    let mut ahead = Ahead { blocks: disk.blocks(), known: Vec::new(), missing: None };
    loop {
        let found = Store::probe(&mut ahead);
        let Some(at) = ahead.missing.take() else {
            return found;
        };
        let mut item = [(at, empty_block())];
        let read = blk::run_on(disk, Op::Read, &mut item).await;
        let [(_, data)] = item;
        ahead.known.push((at, read.map(|()| data)));
    }
}

/// Прочитанные блоки диска и первый, которого не хватило.
struct Ahead {
    blocks: u64,
    known: Vec<(u64, Result<Box<Block>, Error>)>,
    missing: Option<u64>,
}

impl Disk for Ahead {
    fn blocks(&self) -> u64 {
        self.blocks
    }

    fn read(&mut self, block: u64, buf: &mut Block) -> Result<(), Error> {
        match self.known.iter().find(|k| k.0 == block) {
            Some((_, Ok(data))) => {
                buf.copy_from_slice(&data[..]);
                Ok(())
            }
            Some((_, Err(e))) => Err(*e),
            None => {
                self.missing.get_or_insert(block);
                Err(Error::Io)
            }
        }
    }

    fn write(&mut self, _: u64, _: &Block) -> Result<(), Error> {
        Err(Error::Io)
    }

    fn flush(&mut self) -> Result<(), Error> {
        Err(Error::Io)
    }
}

impl Disk for Disks {
    fn blocks(&self) -> u64 {
        self.device().blocks()
    }

    fn read(&mut self, block: u64, buf: &mut Block) -> Result<(), Error> {
        match self {
            Self::One(disk) => disk.read(block, buf),
            Self::Pair(p) => {
                let peer = 1 - p.source;
                let r = p.disk_mut(p.source).read(block, buf);
                if r.is_ok() || !p.live[peer] {
                    return r;
                }
                p.disk_mut(peer).read(block, buf)
            }
        }
    }

    fn read_many(&mut self, items: &mut [(u64, Box<Block>)]) -> Result<(), Error> {
        match self {
            Self::One(disk) => disk.read_many(items),
            Self::Pair(p) => {
                let peer = 1 - p.source;
                let r = p.disk_mut(p.source).read_many(items);
                if r.is_ok() || !p.live[peer] {
                    return r;
                }
                p.disk_mut(peer).read_many(items)
            }
        }
    }

    fn read_other(&mut self, block: u64, buf: &mut Block) -> Result<(), Error> {
        let disk = self.pair_mut().and_then(|p| p.half(true));
        disk.ok_or(Error::Io)?.read(block, buf)
    }

    fn write(&mut self, _: u64, _: &Block) -> Result<(), Error> {
        Err(Error::Invalid("the volume is written by its commits"))
    }

    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

impl Pair {
    /// Живая или догоняющая половина есть всегда: без неё ей не стать.
    fn disk(&self, i: usize) -> &Device {
        &self.members[i].as_ref().expect("mirror member").disk
    }

    fn disk_mut(&mut self, i: usize) -> &mut Device {
        &mut self.members[i].as_mut().expect("mirror member").disk
    }

    fn report(&self) {
        let status = Status {
            live: self.live,
            joining: self.joining,
            source: self.source,
            generation: self.generation,
            held: self.held,
        };
        let before = STATUS.lock().replace(status);
        let healthy = self.live.iter().filter(|&&l| l).count() as u64;
        crate::metrics::VOL_MIRROR_MEMBERS.set(healthy);
        if before.is_none_or(|b| (b.live, b.source) != (status.live, status.source)) {
            log!(
                "volume",
                "mirror generation {}, {healthy} of 2 members in sync",
                self.generation
            );
        }
    }

    pub fn in_sync(&self) -> bool {
        self.live == [true; 2]
    }

    fn targets(&self) -> [bool; 2] {
        core::array::from_fn(|i| self.live[i] || self.joining == Some(i))
    }

    async fn write<B: BlockBuf>(&mut self, items: &mut [(u64, B)], to: [bool; 2]) -> [bool; 2] {
        if to != [true; 2] {
            let mut done = [false; 2];
            if let Some(i) = (0..2).find(|&i| to[i]) {
                done[i] = blk::run_on(self.disk_mut(i), Op::Write, items)
                    .await
                    .is_ok();
            }
            return done;
        }
        let pointers: Vec<(u64, *mut Block)> = items
            .iter_mut()
            .map(|(b, data)| (*b, core::ptr::from_mut(data.bytes())))
            .collect();
        let mut lists = [0, 1]
            .map(|_| -> Vec<(u64, Twin)> { pointers.iter().map(|&(b, p)| (b, Twin(p))).collect() });
        drop(pointers);
        let [first, second] = &mut lists;
        let mut disks = [0, 1].map(|i| self.disk(i).clone());
        let [a, b] = &mut disks;
        let (a, b) = join(
            blk::run_on(a, Op::Write, first),
            blk::run_on(b, Op::Write, second),
        )
        .await;
        [a.is_ok(), b.is_ok()]
    }

    async fn flush(&mut self, to: [bool; 2]) -> [bool; 2] {
        let mut disks = [0, 1].map(|i| to[i].then(|| self.disk(i).clone()));
        let one = async |disk: &mut Option<Device>| match disk {
            Some(disk) => blk::flush_on(disk).await.is_ok(),
            None => false,
        };
        let [a, b] = &mut disks;
        let (a, b) = join(one(a), one(b)).await;
        [a, b]
    }

    /// Выбывают те, у кого не вышло. Не вышло ни у кого — остаются прежние:
    /// отказ общий, и фиксация его узнает.
    fn keep(&mut self, done: [bool; 2]) -> Result<(), Error> {
        if !(0..2).any(|i| self.live[i] && done[i]) {
            return Err(Error::Io);
        }
        let before = self.live;
        for (i, done) in done.into_iter().enumerate() {
            self.live[i] &= done;
            if self.joining == Some(i) && !done {
                (self.joining, self.closing) = (None, false);
            }
        }
        if !self.live[self.source] {
            self.source = 1 - self.source;
            (self.joining, self.closing) = (None, false);
        }
        if self.live != before {
            self.report();
        }
        Ok(())
    }

    /// Продолжать с единственной половиной, по слову оператора.
    pub fn accept(&mut self) -> Result<(), Error> {
        if !self.held {
            return Err(Error::Invalid("mirror writes are not held"));
        }
        self.held = false;
        self.report();
        Ok(())
    }

    /// Решение [`Pair::accept`] не записалось: команду повторят.
    pub fn refuse(&mut self) {
        self.held = true;
        self.report();
    }

    /// Начинает догонять: ставит на отставшую половину отметку недописанной
    /// копии. Возвращает поколение, блоки новее которого ей нужны. `replace` —
    /// по команде оператора: стирает и половину, ушедшую вперёд одна.
    pub async fn join(&mut self, store: &Store, replace: bool) -> Result<u64, Error> {
        let to = 1 - self.source;
        if self.held {
            return Err(Error::Invalid("mirror writes are held"));
        }
        let m = store.mirror().ok_or(Error::Invalid("not a mirror"))?;
        let target = self.members[to].as_mut().ok_or(Error::Io)?;
        if target.disk.blocks() < store.capacity().0 {
            return Err(Error::Invalid("mirror member too small"));
        }
        let floor = match probe(&mut target.disk).await? {
            Probe::Blank if target.allow_format => 0,
            Probe::Unfinished { id, floor } if id == m.id => floor,
            Probe::Store {
                mirror: Some(half),
                generation,
                role,
                ..
            } if half.id == m.id && role == storage::DATA => match half.alone {
                // Суперблок цел, а состояние под ним не прочлось: какие блоки
                // на месте, неизвестно — нужны все.
                0 if !target.whole => 0,
                0 if m.alone == 0 => generation,
                0 => generation.min(m.alone),
                _ if target.ours => 0,
                // Место общих блоков она могла уже занять своими.
                _ if replace => 0,
                _ => return Err(Error::Invalid("mirror target went on alone")),
            },
            _ => {
                return Err(Error::Invalid(
                    "mirror target requires matching identity or blank disk with format enabled",
                ));
            }
        };
        // Новее нас она быть не может: значит, её блоки — не наши.
        let floor = if floor > store.generation() { 0 } else { floor };
        let mark = store.unfinished(floor)?;
        let mut marks = Store::super_places().map(|at| (at, mark.clone()));
        blk::run_on(&mut target.disk, Op::Write, &mut marks).await?;
        blk::flush_on(&mut target.disk).await?;
        (self.joining, self.closing) = (Some(to), false);
        self.report();
        Ok(floor)
    }

    pub fn joining(&self) -> bool {
        self.joining.is_some()
    }

    /// Всё скопировано: с этой фиксации источник не одинок.
    pub fn close(&mut self) {
        self.closing = true;
    }

    /// Бросает начатое.
    pub fn leave(&mut self) {
        (self.joining, self.closing) = (None, false);
        self.report();
    }

    /// Пишет догоняющей половине; `head` — суперблок: с ним она в строю.
    pub async fn copy(&mut self, items: &mut [(u64, Box<Block>)], head: bool) -> Result<(), Error> {
        let to = self.joining.ok_or(Error::Io)?;
        blk::run_on(self.disk_mut(to), Op::Write, items).await?;
        if head {
            blk::flush_on(self.disk_mut(to)).await?;
            self.live[to] = true;
            if let Some(m) = &mut self.members[to] {
                m.whole = true;
            }
            self.leave();
        }
        Ok(())
    }

    pub async fn flush_copy(&mut self) -> Result<(), Error> {
        let to = self.joining.ok_or(Error::Io)?;
        blk::flush_on(self.disk_mut(to)).await
    }

    /// Диск источника или второй половины, если она в строю.
    pub fn half(&mut self, peer: bool) -> Option<&mut Device> {
        let i = if peer { 1 - self.source } else { self.source };
        self.live[i].then(|| self.disk_mut(i))
    }
}
