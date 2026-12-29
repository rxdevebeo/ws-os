//! Память кэшей ядра — программам, когда её больше нет.
//!
//! Кэши `/db`, хранилища файлов и диска сайта сжимаются сами, когда память
//! кончается, но только при своём чтении или фиксации. Программа, которой
//! страница нужна сейчас, получила бы `SIGKILL` при занятых кэшах: перед
//! отказом они отдают всё, что можно прочитать с диска снова.
//!
//! Кэш ответов сюда не входит: это память процесса HTTP со своим пределом.

use crate::metrics;

/// Сжимает кэши и отвечает, сколько байт освободилось. Зовёт задача CPU 0 вне
/// локов хранилищ.
pub fn caches() -> u64 {
    let before = crate::memory::usage().1;
    // Сначала порции файлов: перечитать их дешевле, чем страницы баз.
    crate::filestore::shrink(0, enough);
    crate::dbstore::shrink(0, enough);
    if crate::memory::is_tight() {
        crate::cache::release();
    }
    crate::memory::heap_shrink();
    let freed = crate::memory::usage().1.saturating_sub(before);
    if freed > 0 {
        metrics::CACHE_RECLAIMS.inc();
        metrics::CACHE_RECLAIMED_BYTES.add(freed);
        log!(
            "mem",
            "memory is out: the caches gave back {} KiB",
            freed / 1024
        );
    }
    freed
}

/// Столько записей кэша вытеснение просматривает за раз: прерывания закрыты.
pub const PART: usize = 8192;

/// Повторяет `evict` (было и стало записей), пока не станет `enough` или
/// отдавать будет нечего. Проход без убыли — ещё не конец: в нём могли быть
/// одни недавно прочитанные, и второй круг их уже отдаст.
pub fn in_parts(enough: fn() -> bool, mut evict: impl FnMut() -> (usize, usize)) {
    let mut idle = 0;
    while !enough() {
        let (before, now) = evict();
        idle = if now < before { 0 } else { idle + 1 };
        if idle > 2 * now / PART + 1 {
            break;
        }
    }
}

/// Свободного снова хватает: отдавать кэш целиком незачем, на большой машине
/// он бывает в десятки гигабайт.
fn enough() -> bool {
    !crate::memory::caches_must_give()
}

/// Кэши, выросшие сверх своего предела, возвращают память до того, как
/// программам начнут отказывать: чтения и фиксации, которые сжали бы их сами,
/// может и не быть. Кэш диска сайта, отдавший память, получает её здесь снова.
pub async fn watch() {
    loop {
        let grown = crate::dbstore::grown() || crate::filestore::grown();
        crate::timer::sleep_ms(if grown { 1000 } else { 10_000 }).await;
        if grown && !enough() {
            crate::filestore::shrink(1, enough);
            crate::dbstore::shrink(1, enough);
        }
        crate::cache::restore(crate::memory::cache_may_take);
    }
}
