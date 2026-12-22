//! Системные вызовы: весь доступ процесса к ядру.

use wsos_gateway::ring3::{EPOLL_FD, Op, SYSCALL};
use wsos_userland as ul;

const SYS_EPOLL_WAIT: usize = 232;
/// Длина `struct epoll_event` на x86-64: полей без выравнивания.
const EVENT: usize = 12;

/// Анонимные отображения — память кучи.
pub struct Maps;

impl wsos_httpd::heap::Pages for Maps {
    fn map(&self, len: usize) -> *mut u8 {
        let flags = ul::MAP_PRIVATE | ul::MAP_ANONYMOUS;
        let at = ul::mmap(0, len, ul::PROT_READ | ul::PROT_WRITE, flags);
        if at < 0 {
            return core::ptr::null_mut();
        }
        core::ptr::with_exposed_provenance_mut(at as usize)
    }

    unsafe fn unmap(&self, at: *mut u8, len: usize) {
        // SAFETY: договор трейта: отображение целиком, больше ничьё.
        unsafe { ul::syscall3(ul::SYS_MUNMAP, at.expose_provenance(), len, 0) };
    }
}

/// Действие ядра `op` над дескриптором `fd`; `buf` — вопрос и место ответа.
pub fn call(op: Op, fd: u32, a: u64, buf: &mut [u8]) -> i64 {
    // SAFETY: ядро читает и пишет только `buf`: адрес и длина — из живого среза.
    let ret = unsafe {
        ul::syscall6(
            SYSCALL as usize,
            op as usize,
            fd as usize,
            a as usize,
            buf.as_mut_ptr().expose_provenance(),
            buf.len(),
            0,
        )
    };
    ret as i64
}

/// Чтение: ответ [`Op::Read`].
pub fn read(fd: u32, buf: &mut [u8]) -> i64 {
    let at = buf.as_mut_ptr().expose_provenance();
    // SAFETY: ядро пишет только в `buf`.
    unsafe { transfer(Op::Read, fd, at, buf.len(), 0) }
}

/// Запись: ответ [`Op::Write`]. `more` — следующая запись будет сейчас же, без
/// ожидания: короткое начало уйдёт одним кадром с ней.
pub fn write(fd: u32, data: &[u8], more: bool) -> i64 {
    // SAFETY: ядро только читает `data`.
    unsafe { transfer(Op::Write, fd, data.as_ptr().expose_provenance(), data.len(), more.into()) }
}

/// # Safety
/// `at` и `len` — живой срез, который ядру можно читать (`Op::Write`) или
/// писать (`Op::Read`).
unsafe fn transfer(op: Op, fd: u32, at: usize, len: usize, more: usize) -> i64 {
    // SAFETY: договор функции.
    let ret = unsafe { ul::syscall6(SYSCALL as usize, op as usize, fd as usize, at, more, len, 0) };
    ret as i64
}

/// Ждёт событий ядра; `None` — сколько угодно.
pub fn wait(timeout_ms: Option<u32>) {
    let mut events = [0u8; EVENT];
    let timeout = timeout_ms.map_or(usize::MAX, |ms| ms as usize);
    // SAFETY: ядро пишет не больше одного события.
    unsafe {
        ul::syscall6(
            SYS_EPOLL_WAIT,
            EPOLL_FD as usize,
            events.as_mut_ptr().expose_provenance(),
            1,
            timeout,
            0,
            0,
        )
    };
}

pub fn tsc() -> u64 {
    // SAFETY: инструкция только читает счётчик тактов; ядро её разрешает.
    unsafe { core::arch::x86_64::_rdtsc() }
}
