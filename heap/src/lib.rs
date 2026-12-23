//! Куча ядра: выделение и возврат за постоянное время при любом числе
//! свободных кусков (TLSF, Masmano и др., 2004).
//!
//! Свободные блоки лежат в списках по размеру: степень двойки и 32 доли в
//! ней; два уровня битовых карт находят непустой список без перебора. При
//! возврате блок сливается со свободными соседями: сосед справа — сразу за
//! блоком, слева — по ссылке в конце свободного блока. Прежняя куча искала
//! место проходом по списку всех дыр, и десятки тысяч имён тома
//! останавливали ядро на минуты.
//!
//! Блок — по адресу `p`, кратному 16; перед ним (`p - 8`) заголовок: размер
//! до следующего блока и флаги. Пользователю достаётся `размер - 8` байт.
//! В свободном блоке — `[p]` следующий и `[p + 8]` предыдущий в списке, в
//! последних восьми байтах — сам `p`. Память замыкает занятый блок размера 0.
//!
//! Кусков памяти бывает несколько ([`Heap::add`]): каждый замкнут сам, блоки
//! через границу не сливаются, а списки общие.

#![cfg_attr(not(test), no_std)]

use core::alloc::Layout;
use core::ptr::null_mut;

const ALIGN: usize = 16;
const HEADER: usize = 8;
/// Две ссылки списка, ссылка для соседа и заголовок.
const MIN: usize = 32;
const FREE: usize = 1;
const PREV_FREE: usize = 2;
const FLAGS: usize = ALIGN - 1;

const SL_BITS: u32 = 5;
const SL: usize = 1 << SL_BITS;
/// Размеры меньше этого — в списках через 16 байт.
const LINEAR: usize = SL * ALIGN;
const LINEAR_BITS: u32 = LINEAR.trailing_zeros();
/// Блоки до 2^40 байт.
const FL: usize = 40 - LINEAR_BITS as usize + 1;
/// Столько блоков смотреть в списке, где подходят не все: столько же времени
/// при любой куче.
const TRIES: usize = 8;

pub struct Heap {
    fl: u64,
    sl: [u32; FL],
    lists: [[*mut u8; SL]; FL],
}

// SAFETY: указатели — на память кучи, которой владеет сам `Heap`.
unsafe impl Send for Heap {}

/// Сколько байт кучи занимает выделение `size` байт (вместе с заголовком).
pub const fn cost(size: usize) -> usize {
    let n = (size + HEADER + ALIGN - 1) & !(ALIGN - 1);
    if n < MIN { MIN } else { n }
}

/// Список блоков размера `n`.
fn bin(n: usize) -> (usize, usize) {
    if n < LINEAR {
        return (0, n / ALIGN);
    }
    let top = n.ilog2();
    ((top - LINEAR_BITS) as usize + 1, (n >> (top - SL_BITS)) - SL)
}

/// Первый список, где подходит любой блок.
fn bin_above(n: usize) -> (usize, usize) {
    if n < LINEAR {
        return bin(n);
    }
    bin(n + (1 << (n.ilog2() - SL_BITS)) - 1)
}

// SAFETY функций ниже: `p` — блок этой кучи; слова выровнены на 8.

unsafe fn word(at: *mut u8) -> *mut usize {
    at.cast()
}

unsafe fn head(p: *mut u8) -> usize {
    unsafe { word(p.sub(HEADER)).read() }
}

unsafe fn set_head(p: *mut u8, v: usize) {
    unsafe { word(p.sub(HEADER)).write(v) }
}

unsafe fn size(p: *mut u8) -> usize {
    unsafe { head(p) & !FLAGS }
}

unsafe fn link(p: *mut u8, i: usize) -> *mut *mut u8 {
    unsafe { p.cast::<*mut u8>().add(i) }
}

/// Место ссылки на свободный блок — перед заголовком следующего `next`.
unsafe fn back(next: *mut u8) -> *mut *mut u8 {
    unsafe { next.sub(HEADER + 8).cast() }
}

impl Default for Heap {
    fn default() -> Self {
        Self::new()
    }
}

impl Heap {
    pub const fn new() -> Self {
        Self {
            fl: 0,
            sl: [0; FL],
            lists: [[null_mut(); SL]; FL],
        }
    }

    /// Первый блок куска `[start, start + len)` и его размер, пока он один.
    fn whole(start: *mut u8, len: usize) -> Option<(*mut u8, usize)> {
        let from = start as usize;
        let first = (from + HEADER).next_multiple_of(ALIGN);
        let end = (from + len) & !(ALIGN - 1);
        (end >= first + MIN).then(|| (start.wrapping_add(first - from), end - first))
    }

    /// Отдаёт куче ещё кусок памяти `[start, start + len)`.
    ///
    /// # Safety
    /// Память доступна на запись, больше никем не используется и живёт, пока
    /// живы выделения или пока её не вернёт [`Heap::remove_empty`].
    pub unsafe fn add(&mut self, start: *mut u8, len: usize) {
        let Some((p, n)) = Self::whole(start, len) else {
            return;
        };
        // SAFETY: блок и замок за ним — внутри отданной памяти.
        unsafe {
            set_head(p.add(n), PREV_FREE);
            set_head(p, n);
            self.insert(p);
        }
    }

    /// Забирает у кучи кусок, если в нём нет ни одного выделения: дальше эта
    /// память куче не нужна. `false` — кусок занят и остаётся.
    ///
    /// # Safety
    /// Кусок с этими `start` и `len` отдан [`Heap::add`] и ещё не забран.
    pub unsafe fn remove_empty(&mut self, start: *mut u8, len: usize) -> bool {
        let Some((p, n)) = Self::whole(start, len) else {
            return true;
        };
        // SAFETY: по контракту `p` — первый блок куска.
        unsafe {
            if head(p) & FREE == 0 || size(p) != n {
                return false;
            }
            self.remove(p);
        }
        true
    }

    /// Блок `p` — в список; его размер в заголовке, соседи уже знают, что он
    /// свободен, или узнают здесь.
    unsafe fn insert(&mut self, p: *mut u8) {
        unsafe {
            let n = size(p);
            let next = p.add(n);
            set_head(p, head(p) | FREE);
            set_head(next, head(next) | PREV_FREE);
            back(next).write(p);
            let (f, s) = bin(n);
            let first = self.lists[f][s];
            link(p, 0).write(first);
            link(p, 1).write(null_mut());
            if !first.is_null() {
                link(first, 1).write(p);
            }
            self.lists[f][s] = p;
            self.fl |= 1 << f;
            self.sl[f] |= 1 << s;
        }
    }

    /// Блок `p` — из списка; дальше он занят.
    unsafe fn remove(&mut self, p: *mut u8) {
        unsafe {
            let n = size(p);
            let (next, prev) = (link(p, 0).read(), link(p, 1).read());
            if !next.is_null() {
                link(next, 1).write(prev);
            }
            if prev.is_null() {
                let (f, s) = bin(n);
                self.lists[f][s] = next;
                if next.is_null() {
                    self.sl[f] &= !(1 << s);
                    if self.sl[f] == 0 {
                        self.fl &= !(1 << f);
                    }
                }
            } else {
                link(prev, 0).write(next);
            }
            let after = p.add(n);
            set_head(p, head(p) & !FREE);
            set_head(after, head(after) & !PREV_FREE);
        }
    }

    fn find(&self, n: usize) -> Option<*mut u8> {
        let (f, s) = bin_above(n);
        if f < FL {
            let here = self.sl[f] & (!0 << s);
            if here != 0 {
                return Some(self.lists[f][here.trailing_zeros() as usize]);
            }
            let above = self.fl & (!0 << (f + 1));
            if above != 0 {
                let f = above.trailing_zeros() as usize;
                return Some(self.lists[f][self.sl[f].trailing_zeros() as usize]);
            }
        }
        // Куча почти полна: подходящий бывает и там, где подходят не все.
        let (f, s) = bin(n);
        let mut p = if f < FL { self.lists[f][s] } else { null_mut() };
        for _ in 0..TRIES {
            if p.is_null() {
                break;
            }
            // SAFETY: в списках — свободные блоки этой кучи.
            unsafe {
                if size(p) >= n {
                    return Some(p);
                }
                p = link(p, 0).read();
            }
        }
        None
    }

    /// Память под `layout` или null.
    pub fn alloc(&mut self, layout: Layout) -> *mut u8 {
        let align = layout.align();
        if layout.size() > 1 << 40 || align > 1 << 30 {
            return null_mut();
        }
        let n = cost(layout.size());
        // Перед выровненным адресом остаётся место на свободный блок.
        let extra = if align > ALIGN { align + MIN } else { 0 };
        let Some(mut p) = self.find(n + extra) else {
            return null_mut();
        };
        // SAFETY: `p` — свободный блок не меньше `n + extra`; части, на
        // которые он режется, не меньше `MIN` и кратны 16.
        unsafe {
            self.remove(p);
            if align > ALIGN {
                let mut gap = p.align_offset(align);
                if gap != 0 && gap < MIN {
                    gap += align;
                }
                if gap != 0 {
                    let whole = size(p);
                    let at = p.add(gap);
                    set_head(at, whole - gap);
                    set_head(p, gap | head(p) & PREV_FREE);
                    self.insert(p);
                    p = at;
                }
            }
            let rest = size(p) - n;
            if rest >= MIN {
                let tail = p.add(n);
                set_head(p, n | head(p) & PREV_FREE);
                set_head(tail, rest);
                self.insert(tail);
            }
        }
        p
    }

    /// Возвращает блок.
    ///
    /// # Safety
    /// `p` выдан [`Heap::alloc`] этой кучи и ещё не возвращён.
    pub unsafe fn dealloc(&mut self, mut p: *mut u8) {
        // SAFETY: соседи `p` — блоки этой кучи: слева по ссылке перед
        // заголовком, справа — через размер; последний занят всегда.
        unsafe {
            debug_assert!(head(p) & FREE == 0, "двойной возврат {p:p}");
            let mut n = size(p);
            let next = p.add(n);
            if head(next) & FREE != 0 {
                n += size(next);
                self.remove(next);
            }
            if head(p) & PREV_FREE != 0 {
                let prev = back(p).read();
                n += size(prev);
                self.remove(prev);
                p = prev;
            }
            set_head(p, n | head(p) & PREV_FREE);
            self.insert(p);
        }
    }
}

#[cfg(test)]
mod check;
