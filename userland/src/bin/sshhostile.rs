//! Захваченный процесс SSH: встраивается в ядро вместо `sshd`
//! (`WSOS_SSHD_ELF`, tools/test-ssh-hostile.sh). Первый байт соединения
//! выбирает, чем он пробует получить больше, чем положено анониму.
#![no_std]
#![no_main]

use wsos_sshmon::{CONTROL_FD, HEADER, MAX_PAYLOAD, NET_FD, Reply, Request, payload_len};
use wsos_userland::*;

#[unsafe(no_mangle)]
#[unsafe(naked)]
extern "C" fn _start() -> ! {
    core::arch::naked_asm!("and rsp, -16", "call {main}", main = sym main)
}

fn send(r: &Request) {
    if let Some(f) = r.encode() {
        write(CONTROL_FD, f.bytes());
    }
}

/// Ответ ядра словом — клиенту (тест читает его из соединения).
fn report() {
    let mut header = [0u8; HEADER];
    let mut payload = [0u8; MAX_PAYLOAD];
    // Ответ короткий и приходит одним куском.
    if read(CONTROL_FD, &mut header) != HEADER as isize {
        exit(1);
    }
    let len = payload_len(&header).unwrap_or(0);
    read(CONTROL_FD, &mut payload[..len]);
    let text: &[u8] = match Reply::decode(header[0], &payload[..len]) {
        Some(Reply::HostKey(_)) => b"hostkey\n",
        Some(Reply::Signature(_)) => b"signed\n",
        Some(Reply::Verdict(true)) => b"yes\n",
        Some(Reply::Verdict(false)) => b"no\n",
        Some(Reply::Exit(_)) => b"exit\n",
        None => b"?\n",
    };
    write(NET_FD, text);
}

fn call(r: &Request) {
    send(r);
    report();
}

extern "C" fn main() -> ! {
    let mut fds = [PollFd::new(NET_FD, POLLIN)];
    poll(&mut fds);
    let mut what = [0u8; 1];
    read(NET_FD, &mut what);
    let console = Request::Start {
        pty: false,
        command: Some("version"),
    };
    match what[0] {
        // Консоль без входа.
        b'c' => send(&console),
        // Вход с выдуманной подписью, затем консоль.
        b'l' => {
            call(&Request::Sign(&[1; 32]));
            call(&Request::Login {
                key: &[2; 32],
                signature: &[3; 64],
                stamp: None,
                user: b"wsos",
            });
            send(&console);
        }
        // Ключ хоста в пользование: вторая подпись.
        b's' => {
            call(&Request::Sign(&[1; 32]));
            call(&Request::Sign(&[2; 32]));
        }
        // Перебор ключей в обход счётчика попыток.
        b'q' => {
            for i in 0..100u8 {
                call(&Request::Query(&[i; 32]));
            }
        }
        // Кадр длиннее предела.
        b'f' => {
            write(CONTROL_FD, &[1, 0xff, 0xff]);
        }
        // Своё соединение: вызов вне профиля.
        b'n' => {
            // SAFETY: socket(AF_INET, SOCK_STREAM, 0) — без указателей.
            unsafe { syscall3(41, 2, 1, 0) };
            write(NET_FD, b"socket\n");
        }
        // Исполняемая память.
        b'm' => {
            mmap(
                0,
                4096,
                PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANONYMOUS,
            );
            write(NET_FD, b"mmap\n");
        }
        // Молчит и считает: место освободит тайм-аут входа.
        _ => loop {
            core::hint::spin_loop();
        },
    }
    // Ответа не ждём: ядро завершит сеанс само.
    let mut rest = [0u8; 1];
    read(CONTROL_FD, &mut rest);
    write(NET_FD, b"alive\n");
    exit(0)
}
