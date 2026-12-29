//! Процесс HTTP входной точки (`wsos:http`).
//!
//! Разбирает чужие байты: заголовки клиентов, тела, ответы программ. Ошибка
//! здесь отдаёт атакующему этот процесс — шесть системных вызовов, соединения
//! той же входной точки и решения, которые ядро принимает само
//! (`wsos_gateway::ring3`), — а не ядро. Автомат соединения — в
//! `wsos_gateway::run`; [`client`] даёт ему сокеты и ответы ядра.
//!
//! Один поток: задача на соединение ([`wsos_httpd::task`]), готовность —
//! события ядра ([`io`]), сроки — в колесе ([`clock`]).
#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
extern crate alloc;

#[cfg(target_os = "none")]
mod assets;

mod auth;
#[cfg(target_os = "none")]
mod cache;
#[cfg(target_os = "none")]
mod client;
#[cfg(target_os = "none")]
mod clock;
#[cfg(target_os = "none")]
mod counts;
#[cfg(target_os = "none")]
mod domains;
#[cfg(target_os = "none")]
mod io;
#[cfg(target_os = "none")]
mod sys;
#[cfg(target_os = "none")]
mod upstream;

/// Точка входа. Naked: стек выравнивается до первой функции на Rust.
#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
#[unsafe(naked)]
extern "C" fn _start() -> ! {
    core::arch::naked_asm!("and rsp, -16", "call {main}", main = sym main)
}

#[cfg(target_os = "none")]
#[global_allocator]
static HEAP: wsos_httpd::heap::Heap<sys::Maps> = wsos_httpd::heap::Heap::new(sys::Maps);

#[cfg(target_os = "none")]
extern "C" fn main() -> ! {
    client::load_settings();
    loop {
        wsos_httpd::task::run(sys::tsc);
        clock::expire();
        cache::sweep();
        cache::publish();
        counts::flush();
        // Под нагрузкой события уже ждут: засыпать незачем.
        if !client::events() && !wsos_httpd::task::pending() {
            sys::wait(clock::pause_ms());
        }
    }
}

/// На компьютере разработчика — пустая программа: сборка всего рабочего
/// пространства.
#[cfg(not(target_os = "none"))]
fn main() {}
