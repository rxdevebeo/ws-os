//! Свободные кадры блоками по степеням двойки (buddy).
//!
//! Блок порядка `k` — `2^k` кадров с номера, кратного `2^k`. Освобождённый
//! блок сливается со своей половинкой, пока та тоже свободна: непрерывная
//! память собирается обратно, сколько бы её ни дробили. Кадр здесь — номер
//! (физический адрес / 4096).
//!
//! Памяти, кроме [`Frames`], модулю не нужно: ссылки списков лежат в самих
//! свободных кадрах, а о каждом кадре машины помнится один байт — порядок
//! свободного блока, который с него начинается.
//!
//! Что держится всегда (`check_buddy`): кадр выдан не больше одного раза,
//! две свободные половинки одного блока не стоят рядом неслитыми, а счёт
//! свободных кадров точен.

/// Наибольший порядок: 4 МиБ. Куски длиннее собирает [`Buddy::take_run`].
pub const MAX_ORDER: u32 = 10;
const ORDERS: usize = MAX_ORDER as usize + 1;
/// Нет кадра. Нулевой кадр не выдаётся никогда.
const NONE: u64 = 0;

/// Память за списками. `frame` — свободный кадр, отданный [`Buddy::free`].
pub trait Frames {
    /// Ссылки (предыдущий, следующий) в начале свободного кадра.
    fn links(&self, frame: u64) -> (u64, u64);
    fn set_links(&mut self, frame: u64, links: (u64, u64));
    /// Байт кадра: 0 — блок с него не начинается. Кадры от
    /// [`Self::known`] и дальше байта не имеют.
    fn mark(&self, frame: u64) -> u8;
    fn set_mark(&mut self, frame: u64, mark: u8);
    /// Сколько кадров с нулевого имеют байт.
    fn known(&self) -> u64;
}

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
        debug_assert!(frame != NONE && frame.is_multiple_of(1 << order) && order <= MAX_ORDER);
        if frame + (1 << order) > m.known() {
            return false;
        }
        assert!(m.mark(frame) == 0, "frame {frame:#x} is freed twice");
        self.free += 1 << order;
        let alone = order;
        let (mut frame, mut order) = (frame, order);
        while order < MAX_ORDER {
            let half = frame ^ (1 << order);
            if half >= m.known() || m.mark(half) != order as u8 + 1 {
                break;
            }
            self.unlink(m, half, order);
            frame &= !(1 << order);
            order += 1;
        }
        // Слился со своей половинкой — значит, лежал отдельно от неё, и в
        // свободном блоке побольше быть не мог.
        assert!(
            order != alone || !self.inside_free(m, frame, order),
            "frame {frame:#x} is freed twice"
        );
        self.link(m, frame, order);
        true
    }

    /// Лежит ли блок в свободном большего порядка. Такой возврат дал бы два
    /// блока на одну память, и её получили бы двое (аудит 25 декабря 2026,
    /// MEM-3).
    fn inside_free(&self, m: &impl Frames, frame: u64, order: u32) -> bool {
        (order + 1..=MAX_ORDER).any(|k| {
            // Порядка без свободных блоков можно не смотреть.
            self.heads[k as usize] != NONE && m.mark(frame >> k << k) == k as u8 + 1
        })
    }

    /// Возвращает кадры `[start, end)` наибольшими блоками. Отвечает, с
    /// какого кадра остаток не принят (`end` — приняты все).
    #[must_use]
    pub fn free_range(&mut self, m: &mut impl Frames, start: u64, end: u64) -> u64 {
        let stop = end.min(m.known());
        let mut at = start;
        while at < stop {
            let fits = (stop - at).ilog2();
            let order = at.trailing_zeros().min(fits).min(MAX_ORDER);
            if !self.free(m, at, order) {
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
        Some(frame)
    }

    /// `count` кадров подряд откуда угодно: блоком, а не нашлось — из
    /// соседних блоков (проход по байтам всех кадров).
    pub fn take_run(&mut self, m: &mut impl Frames, count: u64) -> Option<u64> {
        if count == 0 || count > self.free {
            return None;
        }
        let order = count.next_power_of_two().trailing_zeros();
        if order <= MAX_ORDER
            && let Some(start) = self.take(m, order, MAX_ORDER)
        {
            let rest = self.free_range(m, start + count, start + (1 << order));
            debug_assert!(rest == start + (1 << order));
            return Some(start);
        }
        let (start, end) = self.find_run(m, count)?;
        let mut at = start;
        while at < end {
            let order = u32::from(m.mark(at)) - 1;
            self.unlink(m, at, order);
            self.free -= 1 << order;
            at += 1 << order;
        }
        let rest = self.free_range(m, start + count, end);
        debug_assert!(rest == end);
        Some(start)
    }

    /// Свободные блоки подряд хотя бы на `count` кадров: начало и конец.
    fn find_run(&self, m: &impl Frames, count: u64) -> Option<(u64, u64)> {
        let mut start = 0;
        let mut at = 0;
        while at < m.known() {
            match m.mark(at) {
                0 => {
                    at += 1;
                    start = at;
                }
                mark => {
                    at += 1 << (mark - 1);
                    if at - start >= count {
                        return Some((start, at));
                    }
                }
            }
        }
        None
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
        m.set_mark(frame, order as u8 + 1);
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
        m.set_mark(frame, 0);
    }
}
