//! Свободные кадры блоками по степеням двойки (buddy).
//!
//! Блок порядка `k` — `2^k` кадров с номера, кратного `2^k`. Освобождённый
//! блок сливается со своей половинкой, пока та тоже свободна: непрерывная
//! память собирается обратно, сколько бы её ни дробили. Кадр здесь — номер
//! (физический адрес / 4096).
//!
//! Памяти, кроме [`Frames`], модулю не нужно: ссылки списков лежат в самих
//! свободных кадрах, а о каждом кадре машины помнится один байт: свободен ли он
//! ([`FREE`]) и порядок свободного блока, который с него начинается.
//!
//! По биту [`FREE`] повторный возврат виден сразу, где бы кадр ни лежал: в
//! начале блока, внутри него или у вызывающего в списке недавних (аудит 25
//! декабря 2026, MEM-3). Без него одну память получили бы двое.
//!
//! Что держится всегда (`check_buddy`): кадр выдан не больше одного раза,
//! две свободные половинки одного блока не стоят рядом неслитыми, а счёт
//! свободных кадров точен.

/// Наибольший порядок: 4 МиБ. Куски длиннее собирает [`Buddy::take_run`].
pub const MAX_ORDER: u32 = 10;
const ORDERS: usize = MAX_ORDER as usize + 1;
/// Нет кадра. Нулевой кадр не выдаётся никогда.
const NONE: u64 = 0;

/// Бит байта: кадр свободен. Остальные — порядок блока плюс 1, 0 — блок с
/// кадра не начинается.
pub const FREE: u8 = 0x80;

/// Кадры `[frame, frame + count)` возвращены. Паника — один из них свободен.
/// Кадры без байта пропускаются.
#[inline]
pub fn release(m: &mut impl Frames, frame: u64, count: u64) {
    for at in frame..(frame + count).min(m.known()) {
        let mark = m.mark(at);
        assert!(mark & FREE == 0, "frame {at:#x} is freed twice");
        m.set_mark(at, mark | FREE);
    }
}

/// Кадры `[frame, frame + count)` выданы.
#[inline]
pub fn claim(m: &mut impl Frames, frame: u64, count: u64) {
    for at in frame..(frame + count).min(m.known()) {
        let mark = m.mark(at);
        m.set_mark(at, mark & !FREE);
    }
}

/// Порядок свободного блока, который начинается с кадра.
fn order_at(m: &impl Frames, frame: u64) -> Option<u32> {
    (u32::from(m.mark(frame) & !FREE)).checked_sub(1)
}

/// Память за списками. `frame` — свободный кадр, отданный [`Buddy::free`].
pub trait Frames {
    /// Ссылки (предыдущий, следующий) в начале свободного кадра.
    fn links(&self, frame: u64) -> (u64, u64);
    fn set_links(&mut self, frame: u64, links: (u64, u64));
    /// Байт кадра ([`FREE`]), сначала 0. Кадры от [`Self::known`] и дальше
    /// байта не имеют.
    fn mark(&self, frame: u64) -> u8;
    fn set_mark(&mut self, frame: u64, mark: u8);
    /// Сколько кадров с нулевого имеют байт.
    fn known(&self) -> u64;
}

/// Ответ [`Buddy::take_run_from`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Run {
    /// Начало куска.
    Taken(u64),
    /// Здесь нет, искать дальше с этого кадра.
    More(u64),
    None,
}

/// Кадров за одну часть поиска: десятки микросекунд.
const SCAN: u64 = 1 << 15;

/// Списки свободных блоков.
pub struct Buddy {
    heads: [u64; ORDERS],
    blocks: [u64; ORDERS],
    free: u64,
}

impl Default for Buddy {
    fn default() -> Self {
        Self::new()
    }
}

impl Buddy {
    pub const fn new() -> Self {
        Self {
            heads: [NONE; ORDERS],
            blocks: [0; ORDERS],
            free: 0,
        }
    }

    /// Свободных кадров.
    pub fn len(&self) -> u64 {
        self.free
    }

    pub fn is_empty(&self) -> bool {
        self.free == 0
    }

    /// Свободных блоков порядка `order` и больше, в пересчёте на `order`.
    pub fn blocks_of(&self, order: u32) -> u64 {
        (order..=MAX_ORDER)
            .map(|k| self.blocks[k as usize] << (k - order))
            .sum()
    }

    /// Возвращает блок; кадр без байта не принимается (`false`): слить его
    /// не с чем, и он остаётся вызывающему.
    #[must_use]
    pub fn free(&mut self, m: &mut impl Frames, frame: u64, order: u32) -> bool {
        if frame + (1 << order) > m.known() {
            return false;
        }
        release(m, frame, 1 << order);
        self.insert(m, frame, order)
    }

    /// Как [`Self::free`], но кадры уже возвращены ([`release`]) и ждали у
    /// вызывающего.
    #[must_use]
    pub fn insert(&mut self, m: &mut impl Frames, frame: u64, order: u32) -> bool {
        debug_assert!(frame != NONE && frame.is_multiple_of(1 << order) && order <= MAX_ORDER);
        if frame + (1 << order) > m.known() {
            return false;
        }
        self.free += 1 << order;
        let (mut frame, mut order) = (frame, order);
        while order < MAX_ORDER {
            let half = frame ^ (1 << order);
            if half >= m.known() || order_at(m, half) != Some(order) {
                break;
            }
            self.unlink(m, half, order);
            frame &= !(1 << order);
            order += 1;
        }
        self.link(m, frame, order);
        true
    }

    /// Возвращает кадры `[start, end)` наибольшими блоками. Отвечает, с
    /// какого кадра остаток не принят (`end` — приняты все).
    #[must_use]
    pub fn free_range(&mut self, m: &mut impl Frames, start: u64, end: u64) -> u64 {
        release(m, start, end.saturating_sub(start));
        self.insert_range(m, start, end)
    }

    fn insert_range(&mut self, m: &mut impl Frames, start: u64, end: u64) -> u64 {
        let stop = end.min(m.known());
        let mut at = start;
        while at < stop {
            let fits = (stop - at).ilog2();
            let order = at.trailing_zeros().min(fits).min(MAX_ORDER);
            if !self.insert(m, at, order) {
                break;
            }
            at += 1 << order;
        }
        at.max(start)
    }

    /// Блок порядка `order`: из наименьшего подходящего, но не больше порядка
    /// `most` — чтобы одиночные кадры не дробили большие блоки, пока есть
    /// другая память.
    pub fn take(&mut self, m: &mut impl Frames, order: u32, most: u32) -> Option<u64> {
        let from = (order..=most.min(MAX_ORDER)).find(|&k| self.heads[k as usize] != NONE)?;
        let frame = self.heads[from as usize];
        self.unlink(m, frame, from);
        // Верхние половины — обратно.
        for k in (order..from).rev() {
            self.link(m, frame + (1 << k), k);
        }
        self.free -= 1 << order;
        claim(m, frame, 1 << order);
        Some(frame)
    }

    /// `count` кадров подряд откуда угодно: блоком, а не нашлось — из
    /// соседних блоков (проход по байтам всех кадров).
    pub fn take_run(&mut self, m: &mut impl Frames, count: u64) -> Option<u64> {
        let mut from = 0;
        loop {
            match self.take_run_from(m, count, from) {
                Run::Taken(start) => return Some(start),
                Run::More(next) => from = next,
                Run::None => return None,
            }
        }
    }

    /// [`Self::take_run`] частями: проход с кадра `from` (сначала 0) не дольше
    /// [`SCAN`] кадров сверх `count`. Между частями память могут занимать и
    /// отдавать.
    pub fn take_run_from(&mut self, m: &mut impl Frames, count: u64, from: u64) -> Run {
        if count == 0 || count > self.free {
            return Run::None;
        }
        let order = count.next_power_of_two().trailing_zeros();
        if order <= MAX_ORDER
            && let Some(start) = self.take(m, order, MAX_ORDER)
        {
            let rest = self.free_range(m, start + count, start + (1 << order));
            debug_assert!(rest == start + (1 << order));
            return Run::Taken(start);
        }
        let (start, end) = match self.find_run(m, count, from) {
            Ok(run) => run,
            Err(stop) => return stop,
        };
        let mut at = start;
        while at < end {
            // `find_run` прошёл по этим же блокам.
            let order = order_at(m, at).unwrap_or(0);
            self.unlink(m, at, order);
            self.free -= 1 << order;
            at += 1 << order;
        }
        let rest = self.insert_range(m, start + count, end);
        debug_assert!(rest == end);
        claim(m, start, count);
        Run::Taken(start)
    }

    /// Свободные блоки подряд хотя бы на `count` кадров: начало и конец.
    fn find_run(&self, m: &impl Frames, count: u64, from: u64) -> Result<(u64, u64), Run> {
        // Граница наибольшего блока: внутри чужого блока проход не начнётся,
        // как бы память ни сливалась между частями.
        const EDGE: u64 = (1 << MAX_ORDER) - 1;
        let mut start = from & !EDGE;
        let mut at = start;
        let stop = start.saturating_add(SCAN).saturating_add(count);
        while at < m.known() {
            if at >= stop {
                // Недобранный кусок короче `count`: следующая часть всё равно
                // начнётся дальше этой.
                return Err(Run::More(start));
            }
            match order_at(m, at) {
                None => {
                    at += 1;
                    start = at;
                }
                Some(order) => {
                    at += 1 << order;
                    if at - start >= count {
                        return Ok((start, at));
                    }
                }
            }
        }
        Err(Run::None)
    }

    fn link(&mut self, m: &mut impl Frames, frame: u64, order: u32) {
        let head = &mut self.heads[order as usize];
        m.set_links(frame, (NONE, *head));
        if *head != NONE {
            let (_, next) = m.links(*head);
            m.set_links(*head, (frame, next));
        }
        *head = frame;
        self.blocks[order as usize] += 1;
        m.set_mark(frame, FREE | (order as u8 + 1));
    }

    fn unlink(&mut self, m: &mut impl Frames, frame: u64, order: u32) {
        let (prev, next) = m.links(frame);
        if prev == NONE {
            self.heads[order as usize] = next;
        } else {
            m.set_links(prev, (m.links(prev).0, next));
        }
        if next != NONE {
            m.set_links(next, (prev, m.links(next).1));
        }
        self.blocks[order as usize] -= 1;
        m.set_mark(frame, FREE);
    }
}
