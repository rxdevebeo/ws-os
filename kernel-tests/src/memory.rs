//! Заглушка подсистемы памяти ядра: куча и кадры с управляемым состоянием.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const DEFAULT_SIZE: u64 = 32 * 1024 * 1024;
const DEFAULT_HEADROOM: u64 = 4 * 1024 * 1024;

static HEAP_SIZE: AtomicU64 = AtomicU64::new(DEFAULT_SIZE);
static HEADROOM: AtomicU64 = AtomicU64::new(DEFAULT_HEADROOM);
static ALLOWS: AtomicBool = AtomicBool::new(true);
/// Сколько кадров подряд ещё можно выделить одним куском.
static MAX_FRAMES: AtomicU64 = AtomicU64::new(u64::MAX);
static FREED: AtomicU64 = AtomicU64::new(0);

pub fn set_heap(size: u64, headroom: u64, allows: bool) {
    HEAP_SIZE.store(size, Ordering::Relaxed);
    HEADROOM.store(headroom, Ordering::Relaxed);
    ALLOWS.store(allows, Ordering::Relaxed);
}

pub fn reset() {
    set_heap(DEFAULT_SIZE, DEFAULT_HEADROOM, true);
    MAX_FRAMES.store(u64::MAX, Ordering::Relaxed);
    FREED.store(0, Ordering::Relaxed);
}

pub fn heap_size() -> u64 {
    HEAP_SIZE.load(Ordering::Relaxed)
}

/// Куча заглушки не растёт: с чего начала, тем и ограничена.
pub fn heap_base() -> u64 {
    heap_size()
}

pub fn heap_limit() -> u64 {
    heap_size()
}

pub fn heap_headroom() -> u64 {
    HEADROOM.load(Ordering::Relaxed)
}

pub fn heap_allows(bytes: u64) -> bool {
    ALLOWS.load(Ordering::Relaxed) && bytes <= heap_size().saturating_sub(heap_headroom())
}

pub fn heap_allows_service(bytes: u64) -> bool {
    ALLOWS.load(Ordering::Relaxed) && bytes <= heap_size().saturating_sub(heap_headroom() / 2)
}

/// Как в ядре: до доли начальной кучи — как есть, дальше — пока есть запас.
pub fn heap_share_allows(out: usize, len: usize, share: u64) -> bool {
    let want = (out + len) as u64;
    want <= heap_base() / share
        || want <= heap_limit() / share && heap_allows(len as u64 + heap_base() / 2)
}

/// В ядре ответу доступен и запас; здесь — только отказ в памяти.
pub fn zeroed_answer(len: usize) -> Option<Vec<u8>> {
    try_zeroed(len)
}

pub fn try_zeroed(len: usize) -> Option<Vec<u8>> {
    ALLOWS.load(Ordering::Relaxed).then(|| alloc::vec![0; len])
}

pub fn try_grow<T>(v: &mut Vec<T>, additional: usize) -> bool {
    v.try_reserve(additional).is_ok()
}

pub fn set_max_frames(pages: u64) {
    MAX_FRAMES.store(pages, Ordering::Relaxed);
}

/// Кадров возвращено с последнего `reset`.
pub fn freed_frames() -> u64 {
    FREED.load(Ordering::Relaxed)
}

pub fn alloc_frames(pages: u64) -> Option<u64> {
    if pages > MAX_FRAMES.load(Ordering::Relaxed) {
        return None;
    }
    let len = usize::try_from(pages).ok()?.checked_mul(4096)?;
    let buf = alloc::vec![0u8; len].into_boxed_slice();
    Some(Box::leak(buf).as_mut_ptr() as u64)
}

/// Память не возвращается хосту: тест считает только число кадров.
pub fn free_frames(_start: u64, count: u64) {
    FREED.fetch_add(count, Ordering::Relaxed);
}

pub fn phys_to_virt(phys: u64) -> u64 {
    phys
}

pub fn heap_allows_many(bytes: u64) -> bool {
    heap_allows(bytes)
}
