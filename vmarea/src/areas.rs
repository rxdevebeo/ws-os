//! Упорядоченные области памяти процесса.
//!
//! Области лежат кусками до [`CHUNK`] штук, куски — в общем списке. Место в
//! нём ищется двоично, а вставка двигает один кусок и список кусков, а не все
//! области: у программы с тысячами отображений (V8, сборщик мусора с
//! `mprotect`) это десятки элементов вместо тысяч. Кусок помнит свой
//! наибольший просвет, и `mmap` без адреса проходит куски, а не области.

use crate::pages::{PAGE_SIZE, Pages, round_up};
use alloc::vec::Vec;

/// Права области.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prot {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

impl Prot {
    pub const RW: Prot = Prot {
        read: true,
        write: true,
        exec: false,
    };

    /// Из PROT_READ | PROT_WRITE | PROT_EXEC.
    pub fn from_linux(bits: u64) -> Self {
        Prot {
            read: bits & 1 != 0,
            write: bits & 2 != 0,
            exec: bits & 4 != 0,
        }
    }

    /// Есть ли хоть какой-то доступ (не PROT_NONE).
    pub fn accessible(&self) -> bool {
        self.read || self.write || self.exec
    }
}

/// Источник страниц области (файл). Ядро решает, можно ли дать области
/// право записи: MAP_SHARED файла, открытого только на чтение, — нельзя.
pub trait Source: Clone {
    fn may_write(&self) -> bool;
}

/// Область `[start, end)` с правами. `file` — источник страниц и смещение в
/// нём, соответствующее `start`.
#[derive(Debug, Clone)]
pub struct Area<B> {
    pub start: u64,
    pub end: u64,
    pub prot: Prot,
    pub file: Option<(B, u64)>,
}

impl<B: Source> Area<B> {
    /// Можно ли дать области право записи (`mprotect`).
    pub fn may_write(&self) -> bool {
        self.file.as_ref().is_none_or(|(b, _)| b.may_write())
    }

    /// Анонимная память с теми же правами: рядом — одна область.
    pub(crate) fn like(&self, other: &Self) -> bool {
        self.file.is_none() && other.file.is_none() && self.prot == other.prot
    }

    /// Часть области `[start, end)`; смещение в файле сдвигается вместе с началом.
    fn slice(&self, start: u64, end: u64) -> Self {
        Area {
            start,
            end,
            prot: self.prot,
            file: self
                .file
                .as_ref()
                .map(|(b, off)| (b.clone(), off + (start - self.start))),
        }
    }
}

/// Отказ операции; список при этом не изменён.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AreaError {
    /// Областей стало бы больше предела или куча не позволяет расти (ENOMEM).
    NoMemory,
    /// Запись в область, источник которой её не допускает (EACCES).
    Access,
}

/// Наибольшее число областей в куске.
const CHUNK: usize = 32;
/// Соседние куски, в которых вместе столько областей или меньше, сливаются:
/// кусков не больше `4 * областей / CHUNK`, и память списка ограничена.
const MERGE: usize = CHUNK / 2;

/// Соседние области. Пустых кусков в списке нет, ёмкость — всегда [`CHUNK`].
struct Chunk<B> {
    list: Vec<Area<B>>,
    /// Наибольший просвет между соседними областями этого куска.
    gap: u64,
}

impl<B: Source> Chunk<B> {
    fn start(&self) -> u64 {
        self.list[0].start
    }

    fn end(&self) -> u64 {
        self.list[self.list.len() - 1].end
    }

    fn measure(&mut self) {
        let gaps = self.list.windows(2).map(|w| w[1].start - w[0].end);
        self.gap = gaps.max().unwrap_or(0);
    }
}

/// Место области: кусок и номер в нём. Место «после всех» — `(кусков, 0)`.
type Place = (usize, usize);

/// Области процесса: упорядочены по адресу, не пересекаются, не пусты.
/// Соседние области анонимной памяти с одними правами слиты, как в Linux:
/// иначе каждый шаг `brk` добавлял бы область до самого предела.
pub struct Areas<B> {
    chunks: Vec<Chunk<B>>,
    /// Пустые куски про запас: правка берёт память до того, как что-то
    /// изменила, и на середине отказать уже не может.
    spare: [Option<Vec<Area<B>>>; 2],
    len: usize,
    limit: usize,
}

#[cfg(kani)]
impl<B: Source> Areas<B> {
    /// Готовый список из одного куска: доказательства поиска не разбирают
    /// заодно вставку. Области — по порядку и не пересекаются.
    pub(crate) fn of(list: Vec<Area<B>>) -> Self {
        let len = list.len();
        let mut chunk = Chunk { list, gap: 0 };
        chunk.measure();
        let mut areas = Self::new(len);
        areas.chunks.push(chunk);
        areas.len = len;
        areas
    }
}

impl<B: Source> Areas<B> {
    /// Пустой список, не больше `limit` областей.
    pub const fn new(limit: usize) -> Self {
        Self {
            chunks: Vec::new(),
            spare: [None, None],
            len: 0,
            limit,
        }
    }

    /// Все области по возрастанию адреса.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &Area<B>> + Clone {
        self.chunks.iter().flat_map(|c| c.list.iter())
    }

    /// Области, задевающие `[start, end)`, по возрастанию адреса.
    pub fn within(&self, start: u64, end: u64) -> impl Iterator<Item = &Area<B>> {
        let (c, i) = self.after(start);
        let first = self.chunks.get(c).map_or(&[][..], |c| &c.list[i..]);
        let rest = self.chunks.get(c + 1..).unwrap_or(&[]);
        first
            .iter()
            .chain(rest.iter().flat_map(|c| c.list.iter()))
            .take_while(move |a| a.start < end)
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Область, содержащая адрес.
    pub fn at(&self, addr: u64) -> Option<&Area<B>> {
        self.get(self.after(addr)).filter(|a| a.start <= addr)
    }

    /// Ни одна область не задевает диапазон.
    pub fn is_free(&self, p: Pages) -> bool {
        self.within(p.start(), p.end()).next().is_none()
    }

    /// Диапазон покрыт областями без пропусков.
    pub fn is_covered(&self, p: Pages) -> bool {
        self.covered(p) == Some(p)
    }

    /// Начало диапазона до первого пропуска; `None` — пропуск в самом начале.
    pub fn covered(&self, p: Pages) -> Option<Pages> {
        let mut at = p.start();
        for a in self.within(p.start(), p.end()) {
            if a.start > at {
                break;
            }
            at = a.end;
        }
        p.sub(p.start(), at)
    }

    /// Свободный участок длиной `len` (округляется до страниц) внутри
    /// `[min, top)`: самый верхний, прижатый к верху промежутка.
    pub fn find_free(&self, len: u64, min: u64, top: u64) -> Option<Pages> {
        self.find_free_aligned(len, PAGE_SIZE, min, top)
    }

    /// То же, но начало участка кратно `align` (степень двойки от страницы).
    pub fn find_free_aligned(&self, len: u64, align: u64, min: u64, top: u64) -> Option<Pages> {
        let len = round_up(len)?;
        // Участок в просвете `[low, top)`, прижатый к верху.
        let fit = |low: u64, top: u64| {
            let start = top.checked_sub(len)? & !(align - 1);
            (start >= low.max(min)).then(|| Pages::between(start, start + len))
        };
        let mut top = top;
        for c in self.chunks.iter().rev() {
            if c.start() >= top {
                continue;
            }
            // Кусок целиком ниже `top`, и места в нём нет: важен лишь его низ.
            if c.end() <= top && top - c.end() < len && c.gap < len {
                top = c.start();
                continue;
            }
            for a in c.list.iter().rev() {
                if a.start >= top {
                    continue;
                }
                if a.end <= top
                    && let Some(p) = fit(a.end, top)
                {
                    return p;
                }
                top = top.min(a.start);
            }
        }
        fit(min, top).flatten()
    }

    /// Добавляет область; пересекающиеся части прежних удаляются (как
    /// MAP_FIXED). Страницы вырезанных частей освобождает вызывающий.
    /// `heap(байт)` — можно ли списку взять ещё столько.
    pub fn insert(
        &mut self,
        p: Pages,
        prot: Prot,
        file: Option<(B, u64)>,
        heap: &mut dyn FnMut(usize) -> bool,
    ) -> Result<(), AreaError> {
        let new = Area {
            start: p.start(),
            end: p.end(),
            prot,
            file,
        };
        // Соседи, с которыми новая область сольётся (задетые — своими краями).
        let left = self
            .before(self.reaching(p.start()))
            .and_then(|at| self.get(at))
            .is_some_and(|a| a.end >= p.start() && a.like(&new));
        let right = self
            .get(self.after(p.end()))
            .is_some_and(|a| a.start <= p.end() && a.like(&new));
        let joined = usize::from(left) + usize::from(right);
        if self.count_after_cut(p) + 1 > self.limit + joined || !self.reserve(1, heap) {
            return Err(AreaError::NoMemory);
        }
        self.cut(p);
        let at = self.reaching(p.start());
        match (self.before(at).filter(|_| left), right) {
            (Some(l), true) => {
                // Место `l` раньше `at` и после удаления верно.
                let end = self.chunks[at.0].list[at.1].end;
                self.take(at);
                self.chunks[l.0].list[l.1].end = end;
                self.chunks[l.0].measure();
            }
            (Some(l), false) => {
                self.chunks[l.0].list[l.1].end = p.end();
                self.chunks[l.0].measure();
            }
            (None, true) => {
                self.chunks[at.0].list[at.1].start = p.start();
                self.chunks[at.0].measure();
            }
            (None, false) => self.put(at, new),
        }
        Ok(())
    }

    /// Удаляет области в диапазоне, разрезая крайние. `true` — что-то было
    /// удалено (вызывающий освобождает страницы диапазона). Разрез
    /// посередине области добавляет одну: сверх предела — `NoMemory`.
    pub fn remove(
        &mut self,
        p: Pages,
        heap: &mut dyn FnMut(usize) -> bool,
    ) -> Result<bool, AreaError> {
        if self.is_free(p) {
            return Ok(false);
        }
        let split = self
            .at(p.start())
            .is_some_and(|a| a.start < p.start() && a.end > p.end());
        // Кусок понадобится, только если область делится надвое.
        if self.count_after_cut(p) > self.limit || split && !self.reserve(1, heap) {
            return Err(AreaError::NoMemory);
        }
        self.cut(p);
        Ok(true)
    }

    /// Меняет права областей в диапазоне, разрезая крайние. `Ok(false)` —
    /// часть диапазона не покрыта: права изменены до первого пропуска, как в
    /// Linux ([`covered`](Self::covered) — до вызова); вызов отвечает ENOMEM.
    pub fn protect(
        &mut self,
        p: Pages,
        prot: Prot,
        heap: &mut dyn FnMut(usize) -> bool,
    ) -> Result<bool, AreaError> {
        let whole = p;
        let Some(p) = self.covered(whole) else {
            return Ok(false);
        };
        let (start, end) = (p.start(), p.end());
        if prot.write && self.within(start, end).any(|a| !a.may_write()) {
            return Err(AreaError::Access);
        }
        let cuts = [start, end]
            .iter()
            .filter(|&&at| self.at(at).is_some_and(|a| a.start < at))
            .count();
        if self.len + cuts > self.limit || cuts > 0 && !self.reserve(cuts, heap) {
            return Err(AreaError::NoMemory);
        }
        self.split(start);
        self.split(end);
        let mut at = self.after(start);
        while let Some(a) = self.get(at).filter(|a| a.start < end) {
            debug_assert!(a.start >= start && a.end <= end);
            self.chunks[at.0].list[at.1].prot = prot;
            at = self.next(at);
        }
        self.join(start, end);
        Ok(p == whole)
    }

    /// Сливает соседей, которые касаются друг друга внутри `[start, end]`.
    fn join(&mut self, start: u64, end: u64) {
        let mut at = self.reaching(start);
        while let Some(a) = self.get(at).filter(|a| a.start <= end) {
            let l = self.before(at).filter(|&l| {
                let b = &self.chunks[l.0].list[l.1];
                b.end == a.start && b.like(a)
            });
            if let Some(l) = l {
                let to = a.end;
                self.take(at);
                self.chunks[l.0].list[l.1].end = to;
                self.chunks[l.0].measure();
                // Куски могли слиться: место — заново.
                at = self.after(to);
            } else {
                at = self.next(at);
            }
        }
    }

    /// Граница областей на адресе `at`: область вокруг него делится надвое.
    /// Запасной кусок уже есть.
    fn split(&mut self, at: u64) {
        let place = self.after(at);
        let Some(a) = self.get(place).filter(|a| a.start < at) else {
            return;
        };
        let right = a.slice(at, a.end);
        self.chunks[place.0].list[place.1].end = at;
        self.put((place.0, place.1 + 1), right);
    }

    fn get(&self, (c, i): Place) -> Option<&Area<B>> {
        self.chunks.get(c)?.list.get(i)
    }

    /// Первая область с концом после `addr`.
    fn after(&self, addr: u64) -> Place {
        let c = self.chunks.partition_point(|c| c.end() <= addr);
        let i = self
            .chunks
            .get(c)
            .map_or(0, |c| c.list.partition_point(|a| a.end <= addr));
        (c, i)
    }

    /// Первая область с началом от `addr`.
    fn reaching(&self, addr: u64) -> Place {
        let c = self
            .chunks
            .partition_point(|c| c.list[c.list.len() - 1].start < addr);
        let i = self
            .chunks
            .get(c)
            .map_or(0, |c| c.list.partition_point(|a| a.start < addr));
        (c, i)
    }

    fn before(&self, (c, i): Place) -> Option<Place> {
        match (c, i) {
            (0, 0) => None,
            (c, 0) => Some((c - 1, self.chunks[c - 1].list.len() - 1)),
            (c, i) => Some((c, i - 1)),
        }
    }

    fn next(&self, (c, i): Place) -> Place {
        if i + 1 < self.chunks[c].list.len() {
            (c, i + 1)
        } else {
            (c + 1, 0)
        }
    }

    /// Сколько областей останется, если вырезать диапазон.
    fn count_after_cut(&self, p: Pages) -> usize {
        self.within(p.start(), p.end()).fold(self.len, |n, a| {
            n - 1 + usize::from(a.start < p.start()) + usize::from(a.end > p.end())
        })
    }

    /// Вырезает диапазон. Делить область надвое — только с запасным куском.
    fn cut(&mut self, p: Pages) {
        let (start, end) = (p.start(), p.end());
        let mut at = self.after(start);
        let Some(a) = self.get(at) else { return };
        if a.start < start {
            if a.end > end {
                let right = a.slice(end, a.end);
                self.chunks[at.0].list[at.1].end = start;
                self.put((at.0, at.1 + 1), right);
                return;
            }
            self.chunks[at.0].list[at.1].end = start;
            self.chunks[at.0].measure();
            at = self.next(at);
        }
        // Целиком внутри — уходят, по куску за раз.
        while let Some(chunk) = self.chunks.get_mut(at.0) {
            let n = chunk.list[at.1..].partition_point(|a| a.end <= end);
            if n == 0 {
                break;
            }
            let last = at.1 + n == chunk.list.len();
            chunk.list.drain(at.1..at.1 + n);
            self.len -= n;
            if chunk.list.is_empty() {
                self.drop_chunk(at.0);
            } else {
                chunk.measure();
                if last {
                    at = (at.0 + 1, 0);
                }
            }
            if !last {
                break;
            }
        }
        if let Some(a) = self.get(at).filter(|a| a.start < end) {
            let right = a.slice(end, a.end);
            self.chunks[at.0].list[at.1] = right;
            self.chunks[at.0].measure();
        }
        // Соседи убранного могли остаться почти пустыми.
        self.settle(at.0);
        if at.0 > 0 {
            self.settle(at.0 - 1);
        }
    }

    /// Ставит область на место `at`. Кусок полон — делится пополам с запасным.
    fn put(&mut self, (mut c, mut i): Place, area: Area<B>) {
        // На границе кусков — в конец левого: там чаще есть место.
        if i == 0 && c > 0 && (c == self.chunks.len() || self.chunks[c - 1].list.len() < CHUNK) {
            c -= 1;
            i = self.chunks[c].list.len();
        }
        if self.chunks.is_empty() {
            let list = self.fresh();
            self.chunks.push(Chunk { list, gap: 0 });
        } else if self.chunks[c].list.len() == CHUNK {
            let mut list = self.fresh();
            // В конец дописывают подряд: левый кусок остаётся полным.
            let half = if i == CHUNK { CHUNK } else { CHUNK / 2 };
            list.extend(self.chunks[c].list.drain(half..));
            self.chunks[c].measure();
            if i >= half {
                i -= half;
                if list.is_empty() {
                    list.push(area);
                    self.chunks.insert(c + 1, Chunk { list, gap: 0 });
                    self.len += 1;
                    return;
                }
                self.chunks.insert(c + 1, Chunk { list, gap: 0 });
                c += 1;
            } else {
                self.chunks.insert(c + 1, Chunk { list, gap: 0 });
                self.chunks[c + 1].measure();
            }
        }
        self.chunks[c].list.insert(i, area);
        self.chunks[c].measure();
        self.len += 1;
    }

    /// Убирает область с места `at`.
    fn take(&mut self, (c, i): Place) {
        self.chunks[c].list.remove(i);
        self.len -= 1;
        if self.chunks[c].list.is_empty() {
            self.drop_chunk(c);
        } else {
            self.chunks[c].measure();
            self.settle(c);
        }
    }

    /// Сливает кусок `c` со следующим, если в обоих мало областей.
    fn settle(&mut self, c: usize) {
        if c + 1 < self.chunks.len()
            && self.chunks[c].list.len() + self.chunks[c + 1].list.len() <= MERGE
        {
            let mut next = self.chunks.remove(c + 1).list;
            self.chunks[c].list.append(&mut next);
            self.chunks[c].measure();
            self.keep(next);
        }
    }

    fn drop_chunk(&mut self, c: usize) {
        let list = self.chunks.remove(c).list;
        self.keep(list);
    }

    /// Пустой кусок — в запас, если там есть место.
    fn keep(&mut self, list: Vec<Area<B>>) {
        if self.spare[0].is_none() {
            self.spare[0] = Some(list);
        }
    }

    /// Запасной кусок; [`Self::reserve`] его уже взял.
    fn fresh(&mut self) -> Vec<Area<B>> {
        let [a, b] = &mut self.spare;
        a.take().or_else(|| b.take()).expect("a reserved chunk")
    }

    /// Запас на `count` делений кусков, если `heap` разрешает.
    fn reserve(&mut self, count: usize, heap: &mut dyn FnMut(usize) -> bool) -> bool {
        let list = &mut self.chunks;
        if list.capacity() - list.len() < count {
            // Vec удваивает ёмкость: столько и может понадобиться.
            let want = (list.len() + count).max(list.capacity() * 2);
            if !heap(want.saturating_mul(size_of::<Chunk<B>>())) || list.try_reserve(count).is_err()
            {
                return false;
            }
        }
        for slot in &mut self.spare[..count] {
            if slot.is_none() {
                let mut chunk = Vec::new();
                if !heap(CHUNK * size_of::<Area<B>>()) || chunk.try_reserve_exact(CHUNK).is_err() {
                    return false;
                }
                *slot = Some(chunk);
            }
        }
        true
    }

    /// Внутренние правила списка (`check`, тесты).
    #[cfg(any(test, feature = "check"))]
    pub fn assert_sound(&self) {
        assert_eq!(self.len, self.iter().count(), "len");
        for (i, c) in self.chunks.iter().enumerate() {
            assert!(!c.list.is_empty() && c.list.len() <= CHUNK, "chunk size");
            assert_eq!(c.list.capacity(), CHUNK, "chunk capacity");
            let gaps = c.list.windows(2).map(|w| w[1].start - w[0].end);
            assert_eq!(c.gap, gaps.max().unwrap_or(0), "gap of chunk {i}");
        }
    }
}
