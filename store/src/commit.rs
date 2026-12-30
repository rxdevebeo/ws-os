//! Фиксация: план, контрольная точка, применение.

use crate::journal::{self, Inner, Op, Orphan, SUPERS, Snapshot};
use crate::rows::ROWS;
use crate::store::{
    COPIES, JOURNAL, MAP, MAX_CHAIN, MAX_OVERLAY, Mirror, NAMES, Store, TABLE, map_block, parts,
};
use crate::tree::{Fold, MAX_HEIGHT, Nodes, Swap};
use crate::{
    At, Block, Disk, Error, GROUP, NewBuf, Ptr, Row, new_buf, pages, push, room,
};
use alloc::boxed::Box;
use alloc::vec::Vec;

/// План фиксации. Порядок:
/// 1. все `writes` и данные, выделенные [`Store::stage`], в любом порядке;
/// 2. сброс кэша диска;
/// 3. `superblock` в оба блока `supers`, можно сразу;
/// 4. сброс; затем [`Store::apply`].
///
/// Ошибка на шагах 1–2 — [`Store::abort`]. На 3–4 — повторять те же шаги 3–4,
/// пока не удадутся: данные плана на носителе, а хранилище до [`Store::apply`]
/// не меняется, и попытки не занимают нового места. Кто повторять не может, —
/// [`Store::hold`].
pub struct Plan<B = Box<Block>> {
    pub writes: Vec<(u64, B)>,
    pub superblock: Box<Block>,
    pub supers: [u64; 2],
    pub next: Pending,
}

impl<B> Plan<B> {
    /// Вторая половина зеркала отказала на шагах 1–2: суперблок, который
    /// запишет оставшаяся, сразу говорит, что она одна. Отказ на суперблоке —
    /// [`Store::set_alone`] и ещё одна фиксация до ответа.
    pub fn go_alone(&mut self, store: &Store) {
        let Some(m) = store.mirror().filter(|m| m.alone == 0) else {
            return;
        };
        let alone = store.generation();
        let mut s = store.describe(self.next.generation, self.next.head);
        s.snapshots.clone_from(&self.next.snapshots);
        s.parent = self.next.parent;
        s.alone = alone;
        self.next.mirror = Some(Mirror { alone, ..m });
        self.superblock = s.stamped(&*store.nodes.guard).encode();
    }
}

/// Новое состояние: применяется после записи суперблока.
pub struct Pending {
    generation: u64,
    slot: usize,
    head: Ptr,
    folded: Option<Folded>,
    /// Новые блоки страниц внутренних файлов (не в контрольной точке: там они
    /// уже в деревьях).
    inner: [Vec<(u32, Ptr)>; 2],
    chain: Vec<Ptr>,
    snapshots: Vec<Snapshot>,
    parent: u64,
    mirror: Option<Mirror>,
    /// Блоки плана, кроме карт групп.
    taken: Vec<u64>,
    /// Блоки, не нужные новому состоянию: номер и поколение.
    released: Vec<(u64, u64)>,
}

struct Folded {
    rows: Vec<(u32, (Ptr, u8))>,
    roots: [(Ptr, u8); 2],
    maps: Vec<(u32, Ptr)>,
    orphans: Vec<Orphan>,
    /// Заканчивает удаление: блоки [`Store::doomed`] свободны.
    sweep: bool,
}

impl Pending {
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn is_checkpoint(&self) -> bool {
        self.folded.is_some()
    }
}

/// Что копит план.
struct Draft<B> {
    writes: Vec<(u64, B)>,
    taken: Vec<u64>,
    released: Vec<(u64, u64)>,
    orphans: Vec<Orphan>,
    swaps: Vec<Swap>,
}

impl<B> Default for Draft<B> {
    fn default() -> Self {
        Self {
            writes: Vec::new(),
            taken: Vec::new(),
            released: Vec::new(),
            orphans: Vec::new(),
            swaps: Vec::new(),
        }
    }
}

/// Запись файла после контрольной точки.
fn settle(r: &mut Row, (root, height): (Ptr, u8)) {
    (r.root, r.height, r.limit) = (root, height, u64::MAX);
}

impl Store {
    /// Следующая фиксация будет контрольной точкой.
    pub fn due(&self) -> bool {
        let journal = self.chain.len() - self.base;
        let waits = self.deleted().saturating_add(self.rewritten());
        self.grown
            || self.doomed.as_ref().is_some_and(|d| d.ready)
            || self.chain.is_empty()
            || journal >= MAX_CHAIN
            || self.overlaid >= MAX_OVERLAY
            || waits.min(self.capacity().1) > self.free() / 4
    }

    /// Сколько блоков примерно вернёт контрольная точка: удалённое и усечённое.
    pub fn deleted(&self) -> u64 {
        let trees = self.orphans.iter().map(|o| self.nodes.span(o.height));
        trees.fold(self.cut, u64::saturating_add)
    }

    /// То же — журнал и переписанные страницы.
    pub fn rewritten(&self) -> u64 {
        (self.chain.len() - self.base + self.overlaid) as u64
    }

    /// План фиксации; `checkpoint` — влить страницы в деревья, даже если ещё
    /// не пора. Пока план не применён, хранилище не меняется.
    pub fn prepare<D: Disk + ?Sized, B: NewBuf>(
        &mut self,
        disk: &mut D,
        checkpoint: bool,
    ) -> Result<Plan<B>, Error> {
        self.idle()?;
        if !self.nameless.is_empty() {
            return Err(Error::Invalid("file without a name"));
        }
        let checkpoint = checkpoint || self.due();
        let mut d = Draft::<B>::default();
        let r = if checkpoint {
            self.plan_checkpoint(disk, &mut d)
        } else {
            self.plan_delta(&mut d)
        };
        match r {
            Ok((superblock, slot, mut next)) => {
                self.pending = true;
                for s in &d.swaps {
                    self.nodes.swap(s, d.writes[s.write].1.bytes());
                }
                next.taken = d.taken;
                next.released = d.released;
                Ok(Plan {
                    writes: d.writes,
                    superblock,
                    supers: SUPERS[slot],
                    next,
                })
            }
            Err(e) => {
                for b in d.taken {
                    self.busy.clear(b);
                }
                Err(e)
            }
        }
    }

    fn plan_delta<B: NewBuf>(&mut self, d: &mut Draft<B>) -> Result<(Box<Block>, usize, Pending), Error> {
        let inner = self.inner_pages(&[], d)?;
        let mut ops = Vec::new();
        let count: usize = self.changes.values().map(|c| c.pages.len() + 1).sum();
        let count = count + inner[0].len() + inner[1].len();
        room(&mut ops, count + self.new_orphans.len())?;
        ops.extend(self.new_orphans.iter().map(|&o| Op::Orphan(o)));
        for (&id, c) in &self.changes {
            ops.extend(c.cut.map(|p| Op::Cut(id, p)));
            if let Some(l) = self.live.get(&id) {
                let page = |p: u32| l.overlay.get(&p).map(|&q| Op::Page(id, p, q));
                ops.extend(c.pages.iter().filter_map(page));
            }
        }
        for (file, v) in [TABLE, NAMES].into_iter().zip(&inner) {
            ops.extend(v.iter().map(|&(p, q)| Op::Page(file, p, q)));
        }
        let chain = self.journal_blocks(ops.len(), d)?;
        let roots = [self.table.root, self.names.root];
        self.finish(Some(self.head), roots, &ops, chain, inner, None, d)
    }

    fn plan_checkpoint<D: Disk + ?Sized, B: NewBuf>(
        &mut self,
        disk: &mut D,
        d: &mut Draft<B>,
    ) -> Result<(Box<Block>, usize, Pending), Error> {
        self.drain(disk, d)?;
        let mut rows = Vec::new();
        let mut ids = Vec::new();
        room(&mut ids, self.live.len())?;
        ids.extend(self.live.keys().copied());
        for id in ids {
            let r = self.row(id)?;
            let over = &self.live[&id].overlay;
            let mut ops = Vec::new();
            room(&mut ops, over.len())?;
            ops.extend(over.iter());
            let old = (r.root, r.height);
            let root = self.fold(disk, id, old, r.limit, pages(r.len), &ops, d)?;
            push(&mut rows, (id, root))?;
        }
        // Корни файлов известны: теперь таблица файлов и имена.
        let inner = self.inner_pages(&rows, d)?;
        let mut roots = [self.table.root, self.names.root];
        for (i, new) in inner.into_iter().enumerate() {
            let t = [&self.table, &self.names][i];
            let (file, old, n) = (t.file, t.root, t.pages.len() as u64);
            let mut over = t.overlay.clone();
            over.extend(new);
            let mut ops = Vec::new();
            room(&mut ops, over.len())?;
            ops.extend(over.iter());
            roots[i] = self.fold(disk, file, old, u64::MAX, n, &ops, d)?;
        }
        room(&mut d.released, self.chain.len())?;
        // Закреплённому состоянию журнал не нужен.
        d.released
            .extend(self.chain.iter().map(|p| (p.block, u64::MAX)));
        // Поддерево, которое держит снимок, не разбирают.
        let floor = self.floor();
        d.orphans.retain(|o| o.ptr.birth > floor);
        // Неразобранное дерево из удаляемого снимка ещё предстоит читать: его
        // узлы пока нельзя отдать.
        let sweep = self
            .doomed
            .as_ref()
            .is_some_and(|x| x.ready && d.orphans.iter().all(|o| o.ptr.birth > x.generation));
        let count = self.maps.len() + d.orphans.len();
        let chain = self.journal_blocks(count, d)?;
        // Все блоки плана выделены: карты групп окончательны.
        let maps = self.group_maps(d, sweep)?;
        let mut ops = Vec::new();
        room(&mut ops, count)?;
        ops.extend((0u32..).zip(&self.maps).map(|(g, &p)| Op::Map(g, p)));
        for &(g, p) in &maps {
            ops[g as usize] = Op::Map(g, p);
        }
        ops.extend(d.orphans.iter().map(|&o| Op::Orphan(o)));
        let folded = Folded {
            rows,
            roots,
            maps,
            orphans: core::mem::take(&mut d.orphans),
            sweep,
        };
        let inner = [Vec::new(), Vec::new()];
        self.finish(None, roots, &ops, chain, inner, Some(folded), d)
    }

    fn journal_blocks<B>(&mut self, ops: usize, d: &mut Draft<B>) -> Result<Vec<u64>, Error> {
        let n = ops.div_ceil(journal::capacity(self.nodes.wide)).max(1);
        let mut chain = Vec::new();
        room(&mut chain, n)?;
        for _ in 0..n {
            chain.push(self.grab(&mut d.taken)?);
        }
        Ok(chain)
    }

    /// Блоки журнала, суперблок и место под всё, что изменит
    /// [`Store::apply`]: он не отказывает.
    #[allow(clippy::too_many_arguments)]
    fn finish<B: NewBuf>(
        &mut self,
        mut prev: Option<Ptr>,
        roots: [(Ptr, u8); 2],
        ops: &[Op],
        chain: Vec<u64>,
        inner: [Vec<(u32, Ptr)>; 2],
        folded: Option<Folded>,
        d: &mut Draft<B>,
    ) -> Result<(Box<Block>, usize, Pending), Error> {
        let birth = self.next_generation();
        let counts = [&self.table, &self.names].map(|t| t.pages.len() as u32);
        let state = [0, 1].map(|i| Inner {
            pages: counts[i],
            height: roots[i].1,
            root: roots[i].0,
        });
        let mut parts = ops.chunks(journal::capacity(self.nodes.wide));
        let mut head = self.head;
        let mut links = Vec::new();
        room(&mut links, chain.len())?;
        for &block in &chain {
            let part = parts.next().unwrap_or(&[]);
            let mut b: B = new_buf()?;
            *b.bytes() = *journal::encode(prev, &state, part, self.nodes.wide);
            let at = At {
                block,
                birth,
                file: JOURNAL,
                page: 0,
                level: 0,
            };
            head = self.nodes.seal(at, b.bytes());
            prev = Some(head);
            links.push(head);
            push(&mut d.writes, (block, b))?;
        }
        let gone = self.released.len() + d.released.len();
        room(&mut self.chain, chain.len())?;
        room(&mut self.held, d.taken.len())?;
        room(&mut self.cooling, gone)?;
        if let Some(p) = &mut self.pin {
            room(&mut p.parked, gone)?;
        }
        let slot = 1 - self.slot;
        let mut state = self.describe(birth, head);
        if let Some(x) = &self.doomed
            && folded.as_ref().is_some_and(|f| f.sweep)
        {
            state.forget(x.generation);
        }
        let superblock = state.stamped(&*self.nodes.guard).encode();
        let next = Pending {
            generation: birth,
            slot,
            head,
            folded,
            inner,
            chain: links,
            snapshots: state.snapshots,
            parent: state.parent,
            mirror: self.mirror,
            taken: Vec::new(),
            released: Vec::new(),
        };
        Ok((superblock, slot, next))
    }

    /// Блок под план.
    fn grab(&mut self, taken: &mut Vec<u64>) -> Result<u64, Error> {
        room(taken, 1)?;
        let b = self.take()?;
        taken.push(b);
        Ok(b)
    }

    #[allow(clippy::too_many_arguments)]
    fn fold<D: Disk + ?Sized, B: NewBuf>(
        &mut self,
        disk: &mut D,
        file: u32,
        old: (Ptr, u8),
        limit: u64,
        pages: u64,
        ops: &[(u32, Ptr)],
        d: &mut Draft<B>,
    ) -> Result<(Ptr, u8), Error> {
        let birth = self.next_generation();
        let blank = Nodes::new(Box::new(crate::Sum), 0);
        let mut nodes = core::mem::replace(&mut self.nodes, blank);
        let r = Fold {
            nodes: &mut nodes,
            disk,
            alloc: &mut || self.grab(&mut d.taken),
            writes: &mut d.writes,
            released: &mut d.released,
            orphans: &mut d.orphans,
            swaps: &mut d.swaps,
            birth,
            file,
            old,
            limit,
        }
        .run(pages, ops);
        self.nodes = nodes;
        r
    }

    /// Новые блоки изменённых страниц внутренних файлов; `rows` — корни,
    /// которые получат файлы, по возрастанию номера.
    fn inner_pages<B: NewBuf>(
        &mut self,
        rows: &[(u32, (Ptr, u8))],
        d: &mut Draft<B>,
    ) -> Result<[Vec<(u32, Ptr)>; 2], Error> {
        let birth = self.next_generation();
        let mut out = [Vec::new(), Vec::new()];
        for (i, out) in out.iter_mut().enumerate() {
            let t = [&self.table, &self.names][i];
            let (file, mut dirty) = (t.file, t.dirty.clone());
            let rows = if i == 0 { rows } else { &[] };
            dirty.extend(rows.iter().map(|&(id, _)| parts(id).0 as u32));
            for page in dirty {
                let t = [&self.table, &self.names][i];
                let mut buf: B = new_buf()?;
                let b = buf.bytes();
                *b = *t.pages[page as usize];
                if let Some(old) = t.overlay.get(&page) {
                    push(&mut d.released, (old.block, old.birth))?;
                }
                let from = rows.partition_point(|&(id, _)| id < page * ROWS);
                for &(id, root) in &rows[from..] {
                    if id / ROWS != page {
                        break;
                    }
                    if let Some(mut r) = Row::get(b, id % ROWS)? {
                        settle(&mut r, root);
                        Row::put(Some(&r), b, id % ROWS);
                    }
                }
                let at = At {
                    block: self.grab(&mut d.taken)?,
                    birth,
                    file,
                    page,
                    level: 0,
                };
                push(out, (page, self.nodes.seal(at, b)))?;
                push(&mut d.writes, (at.block, buf))?;
            }
        }
        Ok(out)
    }

    /// Разбирает узлы удалённых деревьев — только известные до этой
    /// контрольной точки: их вызывающий мог прочитать заранее. Остальное и
    /// узлы под ними ждут следующей, в журнале.
    fn drain<D: Disk + ?Sized, B>(&mut self, disk: &mut D, d: &mut Draft<B>) -> Result<(), Error> {
        let (rest, now) = self.orphans.split_at(self.orphans.len() - self.drained());
        room(&mut d.orphans, rest.len())?;
        d.orphans.extend_from_slice(rest);
        for &o in now {
            if o.height == 0 || o.height > MAX_HEIGHT {
                return Err(Error::Corrupt("tree height"));
            }
            let step = self.nodes.span(o.height - 1);
            let (wide, size) = (self.nodes.wide, Ptr::size(self.nodes.wide));
            let who = (o.file, o.page, o.height);
            let b = self.nodes.node(disk, who, &o.ptr)?;
            for (i, c) in b.chunks_exact(size).enumerate() {
                let ptr = Ptr::get(c, wide);
                if ptr.is_hole() {
                    continue;
                }
                if o.height == 1 {
                    push(&mut d.released, (ptr.block, ptr.birth))?;
                } else {
                    let child = Orphan {
                        file: o.file,
                        page: (u64::from(o.page) + i as u64 * step) as u32,
                        height: o.height - 1,
                        ptr,
                    };
                    push(&mut d.orphans, child)?;
                }
            }
            push(&mut d.released, (o.ptr.block, o.ptr.birth))?;
        }
        Ok(())
    }

    /// Карты групп, какими они станут после плана.
    fn group_maps<B: NewBuf>(
        &mut self,
        d: &mut Draft<B>,
        sweep: bool,
    ) -> Result<Vec<(u32, Ptr)>, Error> {
        let birth = self.next_generation();
        let mut diff: Vec<(u64, bool)> = Vec::new();
        let add = self.staged.iter().chain(&d.taken);
        // Пока снимок на диске, занято и то, что держит только он.
        let doomed = self.doomed.as_ref();
        let last = doomed.filter(|_| !sweep).map_or(0, |x| x.generation);
        let floor = self.floor().max(last);
        let doomed = doomed.filter(|_| sweep).map(|x| &x.bits);
        let gone = self.released.iter().chain(&d.released);
        let gone = gone.filter(|r| r.1 > floor);
        let n = self.staged.len() + d.taken.len() + self.released.len() + d.released.len();
        room(&mut diff, n)?;
        diff.extend(add.map(|&b| (b, true)));
        diff.extend(gone.map(|&(b, _)| (b, false)));
        // Блок, выделенный и освобождённый между фиксациями, в итоге свободен.
        diff.sort_unstable_by_key(|&(b, on)| (b, !on));
        if diff.last().is_some_and(|&(b, _)| b >= self.blocks) {
            return Err(Error::Corrupt("pointer out of range"));
        }
        let mut dirty = self.stale.clone();
        dirty.extend(diff.iter().map(|&(b, _)| (b / GROUP) as u32));
        if let Some(bits) = doomed {
            let words = (0..self.blocks).step_by(64);
            let words = words.filter(|&b| bits.word(b) != 0);
            dirty.extend(words.map(|b| (b / GROUP) as u32));
        }
        let mut out = Vec::new();
        for g in dirty {
            let base = u64::from(g) * GROUP;
            let mut buf: B = new_buf()?;
            let b = buf.bytes();
            for (w, out) in b.as_chunks_mut::<8>().0.iter_mut().enumerate() {
                let at = base + w as u64 * 64;
                if at < self.blocks {
                    let gone = doomed.map_or(0, |bits| bits.word(at));
                    out.copy_from_slice(&(self.used.word(at) & !gone).to_le_bytes());
                }
            }
            let from = diff.partition_point(|&(b, _)| b < base);
            for &(at, on) in diff[from..].iter().take_while(|d| d.0 < base + GROUP) {
                let i = (at - base) as usize;
                if on {
                    b[i / 8] |= 1 << (i % 8);
                } else {
                    b[i / 8] &= !(1 << (i % 8));
                }
            }
            let old = self.maps[g as usize].block;
            let copy = (0..COPIES).find(|&c| map_block(g.into(), c) == old);
            let at = At {
                block: map_block(g.into(), copy.map_or(0, |c| (c + 1) % COPIES)),
                birth,
                file: MAP,
                page: g,
                level: 0,
            };
            push(&mut out, (g, self.nodes.seal(at, b)))?;
            push(&mut d.writes, (at.block, buf))?;
        }
        Ok(out)
    }

    /// Ошибка до суперблока: план отбрасывается.
    pub fn abort(&mut self, next: Pending) {
        for b in next.taken {
            self.busy.clear(b);
        }
        self.pending = false;
    }

    /// Ошибка на суперблоке: он мог дойти до диска. Блоки плана удержаны до
    /// следующей удачной фиксации, поколение израсходовано.
    pub fn hold(&mut self, next: Pending) {
        self.attempted = next.generation;
        self.held.extend(next.taken);
        self.pending = false;
    }

    /// Суперблок на носителе: состояние плана зафиксировано.
    pub fn apply(&mut self, next: Pending) {
        self.fresh = false;
        let cold = self.cooling.drain(..).chain(self.held.drain(..));
        for b in cold.chain(self.late.drain(..)) {
            self.busy.clear(b);
        }
        if let Some(p) = &mut self.pin {
            p.settled = p.parked.len();
        }
        if let Some(t) = self.thaw.take() {
            self.busy.merge(&t, |busy, t| busy & !t);
        }
        let floor = self.floor();
        for b in self.staged.drain(..).chain(next.taken) {
            self.busy.clear(b);
            self.used.set(b);
            if let Some(s) = &mut self.seen {
                s.set(b);
            }
            self.stale.insert((b / GROUP) as u32);
        }
        for (b, birth) in self.released.drain(..).chain(next.released) {
            // Ссылка испорченного дерева на блок, который и так свободен.
            if b >= self.blocks || !self.used.get(b) {
                continue;
            }
            if birth <= floor {
                continue;
            }
            if let Some(x) = self.doomed.as_mut().filter(|x| birth <= x.generation) {
                x.bits.set(b);
                continue;
            }
            self.used.clear(b);
            self.stale.insert((b / GROUP) as u32);
            self.busy.set(b);
            match &mut self.pin {
                Some(p) if birth <= p.birth => p.parked.push(b),
                _ => self.cooling.push(b),
            }
        }
        for (t, new) in [&mut self.table, &mut self.names]
            .into_iter()
            .zip(next.inner)
        {
            t.overlay.extend(new);
            t.dirty.clear();
        }
        (self.snapshots, self.parent) = (next.snapshots, next.parent);
        self.mirror = next.mirror;
        if let Some(f) = next.folded {
            if let Some(mut x) = self.doomed.take_if(|_| f.sweep) {
                x.bits.merge(&self.used, |b, used| b & used);
                self.used.merge(&x.bits, |used, b| used & !b);
                self.busy.merge(&x.bits, |busy, b| busy | b);
                self.thaw = Some(x.bits);
                self.epoch += 1;
            }
            for (id, root) in f.rows {
                let (page, i) = parts(id);
                let b = &mut self.table.pages[page];
                if let Ok(Some(mut r)) = Row::get(b, i) {
                    settle(&mut r, root);
                    Row::put(Some(&r), b, i);
                }
            }
            for (t, root) in [&mut self.table, &mut self.names].into_iter().zip(f.roots) {
                t.root = root;
                t.overlay.clear();
            }
            for (g, p) in f.maps {
                self.maps[g as usize] = p;
            }
            self.stale.clear();
            self.live.clear();
            (self.overlaid, self.leaves, self.folds, self.cut) = (0, 0, 0, 0);
            self.orphans = f.orphans;
            self.chain.clear();
            self.base = next.chain.len();
            self.grown = false;
        }
        self.chain.extend(next.chain);
        self.new_orphans.clear();
        self.changes.clear();
        self.head = next.head;
        self.altered = false;
        (self.generation, self.attempted) = (next.generation, next.generation);
        self.slot = next.slot;
        self.pending = false;
    }

    /// Фиксирует синхронно. При ошибке рабочее состояние не теряется:
    /// следующая фиксация повторит попытку.
    pub fn commit<D: Disk + ?Sized>(
        &mut self,
        disk: &mut D,
        checkpoint: bool,
    ) -> Result<(), Error> {
        let plan: Plan = self.prepare(disk, checkpoint)?;
        let mut writes = plan.writes.iter();
        let data = writes
            .try_for_each(|(b, buf)| disk.write(*b, buf))
            .and_then(|()| disk.flush());
        if let Err(e) = data {
            self.abort(plan.next);
            return Err(e);
        }
        let mut supers = plan.supers.iter();
        let done = supers
            .try_for_each(|&b| disk.write(b, &plan.superblock))
            .and_then(|()| disk.flush());
        if let Err(e) = done {
            self.hold(plan.next);
            return Err(e);
        }
        self.apply(plan.next);
        Ok(())
    }
}
