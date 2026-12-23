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
    crate::dbstore::shrink();
    crate::filestore::shrink();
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
