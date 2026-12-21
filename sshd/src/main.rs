//! Точка входа процесса SSH: системные вызовы Linux и цикл [`wsos_sshd::serve`].
//!
//! Ядро запускает его на каждое соединение порта 22 и даёт три дескриптора
//! (`wsos_sshmon`): байты соединения, запросы к ядру, ввод-вывод консоли.
//! Ключа хоста здесь нет, вход решает ядро. Ошибка разбора в sunset отдаёт
//! атакующему этот процесс: шесть системных вызовов и его же соединение.
//!
//! Один поток, один цикл `poll`, память только статическая.
#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
use sunset::Runner;
#[cfg(target_os = "none")]
use wsos_sshd::{Ended, Host, PollFd, serve};
#[cfg(target_os = "none")]
use wsos_userland as ul;

/// Буфер пакета sunset в каждую сторону.
#[cfg(target_os = "none")]
const PACKET: usize = 4 * 1024;

/// Точка входа. Naked: стек выравнивается до первой функции на Rust.
#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
#[unsafe(naked)]
extern "C" fn _start() -> ! {
    core::arch::naked_asm!("and rsp, -16", "call {main}", main = sym main)
}

/// Источник случайных чисел для sunset (эфемерный ключ обмена, cookie).
///
/// # Safety
/// `dest` доступен для записи на `len` байт (договор getrandom).
#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(
    dest: *mut u8,
    len: usize,
) -> Result<(), getrandom::Error> {
    // SAFETY: договор функции.
    let out = unsafe { core::slice::from_raw_parts_mut(dest, len) };
    if ul::random(out) {
        Ok(())
    } else {
        Err(getrandom::Error::UNSUPPORTED)
    }
}

/// Причина выхода — строкой в лог ядра.
#[cfg(target_os = "none")]
fn fail(reason: &str) -> ! {
    ul::write(2, reason.as_bytes());
    ul::write(2, b"\n");
    ul::exit(1)
}

/// Системные вызовы Linux для цикла SSH.
#[cfg(target_os = "none")]
struct System;

#[cfg(target_os = "none")]
impl Host for System {
    fn read(&mut self, fd: usize, out: &mut [u8]) -> isize {
        ul::read(fd, out)
    }

    fn write(&mut self, fd: usize, input: &[u8]) -> isize {
        ul::write(fd, input)
    }

    fn poll(&mut self, fds: &mut [PollFd]) -> isize {
        // Цикл `serve` опрашивает не больше двух дескрипторов.
        let n = fds.len().min(4);
        let mut real: [ul::PollFd; 4] = core::array::from_fn(|i| {
            if i < n {
                ul::PollFd::new(fds[i].fd as usize, fds[i].events)
            } else {
                ul::PollFd::new(0, 0)
            }
        });
        let r = ul::poll(&mut real[..n]);
        for (i, fd) in real[..n].iter().enumerate() {
            fds[i].revents = fd.revents;
        }
        r
    }

    fn shutdown_write(&mut self, fd: usize) {
        ul::shutdown_write(fd);
    }
}

#[cfg(target_os = "none")]
extern "C" fn main() -> ! {
    let mut inbuf = [0u8; PACKET];
    let mut outbuf = [0u8; PACKET];
    let runner = Runner::new_server(&mut inbuf, &mut outbuf);
    match serve(runner, System) {
        Ok(()) | Err(Ended::Quiet) => ul::exit(0),
        Err(Ended::Failed(reason)) => fail(reason),
    }
}

/// На хосте процесс не запускается: бинарник только цель ядра, а lib тестируется.
#[cfg(not(target_os = "none"))]
fn main() {}
