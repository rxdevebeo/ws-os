//! Проверенные адреса на границе ядра и программы.
//!
//! Аргумент системного вызова — произвольное `u64`. Там, где ядро запоминает
//! адрес или работает с диапазоном страниц, оно сначала строит один из типов
//! ниже:
//!
//! - [`UserAddr`] — адрес в нижней половине (`< USER_END`): его можно положить
//!   в `rip`, `FS_BASE`, `rsp` для `iretq`, не опасаясь #GP в кольце 0;
//! - [`Pages`] — непустой диапазон целых страниц внутри нижней половины,
//!   конец которого посчитан без переполнения.

pub const PAGE_SIZE: u64 = 4096;
/// Конец памяти программы: нижняя половина без последней страницы. Её не
/// отдают, как и Linux (`TASK_SIZE_MAX`): `syscall` в последних байтах
/// страницы под `0x8000_0000_0000` кладёт в `rcx` первый неканонический
/// адрес, и возврат `iretq` дал бы #GP в кольце 0 — перезагрузку ядра
/// (аудит 2026-12-17, проход 3, C2).
pub const USER_END: u64 = 0x0000_7fff_ffff_f000;

/// Адрес в памяти программы (канонический, нижняя половина).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct UserAddr(u64);

impl UserAddr {
    pub fn new(addr: u64) -> Option<Self> {
        (addr < USER_END).then_some(Self(addr))
    }

    pub fn get(self) -> u64 {
        self.0
    }
}

/// Диапазон страниц `[start, end)`: `start` и `end` выровнены,
/// `start < end <= USER_END`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pages {
    start: u64,
    end: u64,
}

impl Pages {
    /// Страницы, покрывающие `[addr, addr + len)`; `addr` должен быть выровнен
    /// (как требуют `mmap`, `munmap`, `mprotect`, `madvise`). `None` — пустой
    /// диапазон, переполнение или выход за нижнюю половину.
    pub fn new(addr: u64, len: u64) -> Option<Self> {
        if !addr.is_multiple_of(PAGE_SIZE) {
            return None;
        }
        Self::covering(addr, len)
    }

    /// Как `new`, но `addr` округляется вниз до страницы.
    pub fn covering(addr: u64, len: u64) -> Option<Self> {
        let end = round_up(addr.checked_add(len)?)?;
        let start = addr & !(PAGE_SIZE - 1);
        (len > 0 && end <= USER_END).then_some(Self { start, end })
    }

    /// Диапазон по уже выровненным границам.
    pub fn between(start: u64, end: u64) -> Option<Self> {
        (start.is_multiple_of(PAGE_SIZE)
            && end.is_multiple_of(PAGE_SIZE)
            && start < end
            && end <= USER_END)
            .then_some(Self { start, end })
    }

    pub fn start(self) -> u64 {
        self.start
    }

    pub fn end(self) -> u64 {
        self.end
    }

    #[allow(clippy::len_without_is_empty)] // диапазон не бывает пустым
    pub fn len(self) -> u64 {
        self.end - self.start
    }

    /// Часть `[start, end)` этого диапазона, если она не пуста.
    pub fn sub(self, start: u64, end: u64) -> Option<Self> {
        Self::between(start.max(self.start), end.min(self.end))
    }
}

/// Длина, округлённая вверх до страницы (`None` при переполнении).
pub fn round_up(len: u64) -> Option<u64> {
    len.checked_next_multiple_of(PAGE_SIZE)
}
