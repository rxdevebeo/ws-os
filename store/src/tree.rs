//! Дерево блоков файла: узел высоты `h` покрывает `fan^h` страниц, указатели
//! узла высоты 1 ведут на данные. Дерево меняет только контрольная точка
//! ([`Fold`]); страницы новее неё лежат поверх, в памяти и в журнале.

use crate::journal::Orphan;
use crate::{At, BLOCK, Block, Disk, Error, Guard, NewBuf, Ptr, new_buf, push};
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec;
use alloc::vec::Vec;

/// 85⁵ больше 2³².
pub(crate) const MAX_HEIGHT: u8 = 5;
/// Узлов в кэше по умолчанию: 4 МиБ.
const CACHE: usize = 1024;

struct Node {
    ptr: Ptr,
    data: Box<Block>,
    /// Место в очереди: прежние записи о блоке в ней недействительны.
    turn: u64,
    /// К узлу обращались после последнего обхода: вытеснится позже.
    hit: bool,
    /// Над другими узлами, а не над данными.
    upper: bool,
}

/// Печать, ширина указателя и кэш узлов (уже открытых).
pub(crate) struct Nodes {
    pub guard: Box<dyn Guard + Send>,
    pub wide: bool,
    /// Блоков в хранилище: указатель за пределы — порча.
    pub blocks: u64,
    pub limit: usize,
    map: BTreeMap<u64, Node>,
    /// Сколько в `map` верхних.
    uppers: usize,
    /// Блок и [`Node::turn`].
    order: VecDeque<(u64, u64)>,
    turn: u64,
}

/// Узел, который контрольная точка переписала: прежний, новый и его место.
pub(crate) struct Swap {
    pub old: Ptr,
    pub at: At,
    pub new: Ptr,
    /// Номер в списке записей.
    pub write: usize,
}

impl Nodes {
    pub fn new(guard: Box<dyn Guard + Send>, blocks: u64) -> Nodes {
        Nodes {
            wide: guard.wide(),
            guard,
            blocks,
            limit: CACHE,
            map: BTreeMap::new(),
            uppers: 0,
            order: VecDeque::new(),
            turn: 0,
        }
    }

    /// Узлов в памяти.
    pub fn held(&self) -> usize {
        self.map.len()
    }

    pub fn fan(&self) -> u64 {
        (BLOCK / Ptr::size(self.wide)) as u64
    }

    pub fn span(&self, height: u8) -> u64 {
        self.fan().saturating_pow(u32::from(height))
    }

    fn height_for(&self, pages: u64) -> u8 {
        (0..=MAX_HEIGHT)
            .find(|&h| {
                if h == 0 {
                    pages == 0
                } else {
                    self.span(h) >= pages
                }
            })
            .unwrap_or(MAX_HEIGHT)
    }

    pub fn entry(&self, b: &Block, i: u64) -> Ptr {
        let size = Ptr::size(self.wide);
        Ptr::get(&b[i as usize * size..][..size], self.wide)
    }

    /// Печатает блок `data` для места `at`.
    pub fn seal(&mut self, at: At, data: &mut Block) -> Ptr {
        Ptr {
            block: at.block,
            birth: at.birth,
            seal: self.guard.seal(&at, data),
        }
    }

    pub fn open(&self, who: (u32, u32, u8), p: &Ptr, data: &mut Block) -> bool {
        let at = At {
            block: p.block,
            birth: p.birth,
            file: who.0,
            page: who.1,
            level: who.2,
        };
        self.guard.open(&at, &p.seal, data)
    }

    /// Читает и открывает блок мимо кэша.
    pub fn read<D: Disk + ?Sized>(
        &self,
        disk: &mut D,
        who: (u32, u32, u8),
        p: &Ptr,
        buf: &mut Block,
    ) -> Result<(), Error> {
        if p.block >= self.blocks {
            return Err(Error::Corrupt("pointer out of range"));
        }
        disk.read(p.block, buf)?;
        if self.open(who, p, buf) {
            return Ok(());
        }
        match disk.read_other(p.block, buf) {
            Ok(()) if self.open(who, p, buf) => Ok(()),
            _ => Err(Error::Corrupt("block seal")),
        }
    }

    fn cached(&self, p: &Ptr) -> Option<&Block> {
        self.map
            .get(&p.block)
            .filter(|n| n.ptr == *p)
            .map(|n| &*n.data)
    }

    /// Кладёт открытый узел высоты `level`.
    pub fn put(&mut self, p: Ptr, level: u8, data: Box<Block>) {
        while self.map.len() >= self.limit {
            let Some((k, turn)) = self.order.pop_front() else {
                break;
            };
            match self.map.get_mut(&k) {
                Some(n) if n.turn != turn => {}
                // Верхние нужны каждому чтению: до половины кэша — их.
                Some(n) if n.upper && self.uppers <= self.limit / 2 => {
                    self.order.push_back((k, turn));
                }
                Some(n) if n.hit => {
                    n.hit = false;
                    self.order.push_back((k, turn));
                }
                _ => _ = self.remove(k),
            }
        }
        self.insert(p, data, (false, level > 1));
    }

    fn remove(&mut self, block: u64) -> Option<Node> {
        let n = self.map.remove(&block)?;
        self.uppers -= usize::from(n.upper);
        Some(n)
    }

    fn insert(&mut self, ptr: Ptr, data: Box<Block>, (hit, upper): (bool, bool)) {
        if self.order.len() > 2 * self.map.len() + 64 {
            let map = &self.map;
            self.order
                .retain(|(k, turn)| map.get(k).is_some_and(|n| n.turn == *turn));
        }
        // Нет памяти под очередь — узел просто не останется в кэше.
        if self.order.try_reserve(1).is_err() {
            return;
        }
        self.turn += 1;
        let turn = self.turn;
        let node = Node {
            ptr,
            data,
            turn,
            hit,
            upper,
        };
        self.remove(ptr.block);
        self.uppers += usize::from(upper);
        self.map.insert(ptr.block, node);
        self.order.push_back((ptr.block, turn));
    }

    /// Новый узел занимает в кэше место прежнего, `data` — как на диске: иначе
    /// каждая контрольная точка выгоняла бы пути ко всему, что изменилось.
    pub fn swap(&mut self, s: &Swap, data: &Block) {
        if self.cached(&s.old).is_none() {
            return;
        }
        let Some(mut n) = self.remove(s.old.block) else {
            return;
        };
        n.data.copy_from_slice(data);
        if self.guard.open(&s.at, &s.new.seal, &mut n.data) {
            self.insert(s.new, n.data, (n.hit, n.upper));
        }
    }

    pub fn node<D: Disk + ?Sized>(
        &mut self,
        disk: &mut D,
        who: (u32, u32, u8),
        p: &Ptr,
    ) -> Result<&Block, Error> {
        if self.cached(p).is_none() {
            let mut b = Box::new([0u8; BLOCK]);
            self.read(disk, who, p, &mut b)?;
            self.put(*p, who.2, b);
        }
        let n = self.map.get_mut(&p.block).ok_or(Error::NoMemory)?;
        n.hit = true;
        Ok(&n.data)
    }

    /// Указатель страницы `page`.
    pub fn lookup<D: Disk + ?Sized>(
        &mut self,
        disk: &mut D,
        file: u32,
        (root, height): (Ptr, u8),
        page: u32,
    ) -> Result<Ptr, Error> {
        if u64::from(page) >= self.span(height) || height > MAX_HEIGHT {
            return Ok(Ptr::HOLE);
        }
        let (mut p, page) = (root, u64::from(page));
        for h in (1..=height).rev() {
            if p.is_hole() {
                break;
            }
            let start = page - page % self.span(h);
            let i = page % self.span(h) / self.span(h - 1);
            let wide = self.wide;
            let size = Ptr::size(wide);
            let b = self.node(disk, (file, start as u32, h), &p)?;
            p = Ptr::get(&b[i as usize * size..][..size], wide);
        }
        Ok(p)
    }

    /// Верхний узел пути к странице, которого нет в кэше.
    pub fn absent(&self, file: u32, (root, height): (Ptr, u8), page: u64) -> Option<(At, Ptr)> {
        if page >= self.span(height) || height > MAX_HEIGHT {
            return None;
        }
        let mut p = root;
        for h in (1..=height).rev() {
            if p.is_hole() || p.block >= self.blocks {
                return None;
            }
            let Some(b) = self.cached(&p) else {
                let at = At {
                    block: p.block,
                    birth: p.birth,
                    file,
                    page: (page - page % self.span(h)) as u32,
                    level: h,
                };
                return Some((at, p));
            };
            p = self.entry(b, page % self.span(h) / self.span(h - 1));
        }
        None
    }

    /// Узел в кэше; обращение запоминается.
    pub fn peek(&mut self, p: &Ptr) -> Option<&Block> {
        let n = self.map.get_mut(&p.block).filter(|n| n.ptr == *p)?;
        n.hit = true;
        Some(&n.data)
    }

    /// Указатель на блок высоты `level`, который начинается со страницы
    /// `start`; внутренний `Err` — узел по пути, которого нет в кэше.
    #[allow(clippy::type_complexity)]
    pub fn at(
        &mut self,
        file: u32,
        (root, height): (Ptr, u8),
        start: u64,
        level: u8,
    ) -> Result<Result<Ptr, (At, Ptr)>, Error> {
        if start >= self.span(height) || level > height {
            return Ok(Ok(Ptr::HOLE));
        }
        let mut p = root;
        for h in (level + 1..=height).rev() {
            if p.is_hole() {
                break;
            }
            if p.block >= self.blocks {
                return Err(Error::Corrupt("pointer out of range"));
            }
            let (i, wide) = (start % self.span(h) / self.span(h - 1), self.wide);
            let size = Ptr::size(wide);
            let Some(b) = self.peek(&p) else {
                let at = At {
                    block: p.block,
                    birth: p.birth,
                    file,
                    page: (start - start % self.span(h)) as u32,
                    level: h,
                };
                return Ok(Err((at, p)));
            };
            p = Ptr::get(&b[i as usize * size..][..size], wide);
        }
        if p.block >= self.blocks {
            return Err(Error::Corrupt("pointer out of range"));
        }
        Ok(Ok(p))
    }

    /// Все указатели узла, если он в кэше.
    pub fn children(&mut self, p: &Ptr) -> Option<Vec<Ptr>> {
        let (wide, size) = (self.wide, Ptr::size(self.wide));
        let b = self.peek(p)?;
        Some(b.chunks_exact(size).map(|c| Ptr::get(c, wide)).collect())
    }

    pub fn has(&self, p: &Ptr) -> bool {
        self.cached(p).is_some()
    }
}

/// Откуда берётся узел при перестройке: настоящий или достраиваемый сверху
/// при росте высоты.
#[derive(Clone, Copy)]
enum Old {
    Real(Ptr),
    Above,
}

/// Перестройка дерева одного файла на контрольной точке.
pub(crate) struct Fold<'a, D: Disk + ?Sized, B> {
    pub nodes: &'a mut Nodes,
    pub disk: &'a mut D,
    pub alloc: &'a mut dyn FnMut() -> Result<u64, Error>,
    pub writes: &'a mut Vec<(u64, B)>,
    /// Блоки прежнего дерева, которых нет в новом.
    pub released: &'a mut Vec<(u64, u64)>,
    /// Усечённые поддеревья: разбираются потом, порциями.
    pub orphans: &'a mut Vec<Orphan>,
    pub swaps: &'a mut Vec<Swap>,
    pub birth: u64,
    pub file: u32,
    pub old: (Ptr, u8),
    /// Страницы прежнего дерева с этой — усечены.
    pub limit: u64,
}

impl<D: Disk + ?Sized, B: NewBuf> Fold<'_, D, B> {
    /// Новое дерево на `pages` страниц: прежнее ниже `limit` плюс `ops` по
    /// возрастанию. Неизменённые поддеревья остаются на месте.
    pub fn run(&mut self, pages: u64, ops: &[(u32, Ptr)]) -> Result<(Ptr, u8), Error> {
        let want = self.nodes.height_for(pages);
        let (mut root, mut height) = self.old;
        if height > MAX_HEIGHT {
            return Err(Error::Corrupt("tree height"));
        }
        if want == 0 {
            self.dead(0, height, root)?;
            return Ok((Ptr::HOLE, 0));
        }
        while height > want && !root.is_hole() {
            let b = self.entries(0, height, &root)?;
            for (i, e) in b.iter().enumerate().skip(1) {
                self.dead(i as u64 * self.nodes.span(height - 1), height - 1, *e)?;
            }
            self.release(&root)?;
            root = b[0];
            height -= 1;
        }
        self.old = (root, height);
        let old = if root.is_hole() || height >= want {
            Old::Real(root)
        } else {
            Old::Above
        };
        Ok((self.node(want, 0, old, ops)?, want))
    }

    fn entries(&mut self, start: u64, h: u8, p: &Ptr) -> Result<Vec<Ptr>, Error> {
        let (wide, size) = (self.nodes.wide, Ptr::size(self.nodes.wide));
        let b = self
            .nodes
            .node(self.disk, (self.file, start as u32, h), p)?;
        Ok(b.chunks_exact(size).map(|c| Ptr::get(c, wide)).collect())
    }

    fn release(&mut self, p: &Ptr) -> Result<(), Error> {
        push(self.released, (p.block, p.birth))
    }

    /// Поддерево, которого в новом дереве нет.
    fn dead(&mut self, start: u64, height: u8, p: Ptr) -> Result<(), Error> {
        if p.is_hole() {
            return Ok(());
        }
        if height == 0 {
            return self.release(&p);
        }
        let o = Orphan {
            file: self.file,
            page: start as u32,
            height,
            ptr: p,
        };
        push(self.orphans, o)
    }

    fn node(&mut self, h: u8, start: u64, old: Old, ops: &[(u32, Ptr)]) -> Result<Ptr, Error> {
        let old = match old {
            Old::Real(p) if start >= self.limit => {
                self.dead(start, h, p)?;
                Old::Real(Ptr::HOLE)
            }
            o => o,
        };
        if let Old::Real(p) = old
            && ops.is_empty()
            && (p.is_hole() || start.saturating_add(self.nodes.span(h)) <= self.limit)
        {
            return Ok(p);
        }
        let before = match old {
            Old::Real(p) if !p.is_hole() => self.entries(start, h, &p)?,
            _ => vec![Ptr::HOLE; self.nodes.fan() as usize],
        };
        let step = self.nodes.span(h - 1);
        let mut after = Vec::with_capacity(before.len());
        let mut rest = ops;
        for (i, &was) in before.iter().enumerate() {
            let cs = start + i as u64 * step;
            let n = rest.partition_point(|&(p, _)| u64::from(p) < cs + step);
            let (sub, tail) = rest.split_at(n);
            rest = tail;
            let child = match old {
                Old::Above if i == 0 && h - 1 > self.old.1 => Old::Above,
                Old::Above if i == 0 => Old::Real(self.old.0),
                _ => Old::Real(was),
            };
            after.push(if h > 1 {
                self.node(h - 1, cs, child, sub)?
            } else if let Some(&(_, p)) = sub.first() {
                self.dead(cs, 0, was)?;
                p
            } else if cs >= self.limit {
                self.dead(cs, 0, was)?;
                Ptr::HOLE
            } else {
                was
            });
        }
        if let Old::Real(p) = old
            && !p.is_hole()
        {
            if after == before {
                return Ok(p);
            }
            self.release(&p)?;
        }
        if after.iter().all(Ptr::is_hole) {
            return Ok(Ptr::HOLE);
        }
        let (wide, size) = (self.nodes.wide, Ptr::size(self.nodes.wide));
        let mut b: B = new_buf()?;
        for (p, b) in after.iter().zip(b.bytes().chunks_exact_mut(size)) {
            p.put(b, wide);
        }
        let at = At {
            block: (self.alloc)()?,
            birth: self.birth,
            file: self.file,
            page: start as u32,
            level: h,
        };
        let new = self.nodes.seal(at, b.bytes());
        if let Old::Real(old) = old
            && !old.is_hole()
        {
            let write = self.writes.len();
            push(
                self.swaps,
                Swap {
                    old,
                    at,
                    new,
                    write,
                },
            )?;
        }
        push(self.writes, (new.block, b))?;
        Ok(new)
    }
}
