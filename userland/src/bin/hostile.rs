//! Враждебная программа: сценарии,
//! каждый из которых раньше останавливал ядро. Сценарий выбирается по argv[0]
//! (ядро передаёт имя из WSOS_USER_INIT_NAME):
//!   hostile      — вызовы, которые должны вернуть ошибку: clone с
//!                  неканоническим TLS (находка 3), clone3 с переполнением
//!                  stack + stack_size и другие переполнения аргументов (5),
//!                  pwrite в tmpfs по смещению 64 ГиБ (4), запись ядра в
//!                  страницу без права записи (14), close_range с first > last,
//!                  epoll_wait на все готовые eventfd, фронт EPOLLET и
//!                  MSG_PEEK у recvmsg, clone и clone3 со стеком вне
//!                  нижней половины (аудит 9 декабря 2026, А1); аудит 12
//!                  декабря 2026: графы epoll (H-03), чужой отправитель у
//!                  подключённого UDP (M-05), подмена дескриптора под
//!                  ждущим чтением (M-03), усечение отображённого файла (M-04);
//!   hostile-tf   — флаг TF через popfq: #DB в кольце 3 (находка 1);
//!   hostile-rsp  — push с неканоническим rsp: #SS в кольце 3 (находка 1);
//!   hostile-sig  — обработчик сигнала по неканоническому адресу (находка 2);
//!   hostile-dig, hostile-holes, hostile-fill — чужая квота /data
//!                  (tools/test-isolation.sh): владелец создаёт файл из дыр,
//!                  программа с правом только читать заполняет их через
//!                  отображение, владелец проверяет, что его место цело;
//!   hostile-sigret — rt_sigreturn с неканоническим rsp в кадре (А2);
//!   hostile-refault — обработчик SIGSEGV сбрасывает себя и повторяет сигнал
//!                  (так падают Python, Node и Go): в отчёте о завершении
//!                  сигналом — исходное исключение;
//!   hostile-limits — упирается в каждый предел объектов ядра (находка 6):
//!                  узлы tmpfs, сокеты UDP и TCP, потоки, области памяти.
//!                  Каждый раз — ошибка вызова, а не паника кучи ядра.
//!   hostile-maps — открывает `/proc/self/maps` при 16 тысячах областей, пока
//!                  не откажут: текст каждого открытия — на счёте процесса,
//!                  и отображение держит его после `close`;
//!   hostile-epoll — `poll`, `epoll_wait` и `close` с одним epoll, до которого
//!                  ведут тысячи путей: время — по числу подписок, а не путей;
//!   hostile-timers — `timer_create` и его вызовы: неверные аргументы, предел,
//!                  случайные вызовы, выход потока и процесса со взведёнными;
//!   hostile-crash — сразу завершается с кодом 3: ядро перезапускает
//!                  приложение с задержкой (сборка с WSOS_RESTART=1).
//!   hostile-exec — отображает как код файл выпуска и текст /proc.
//! Во всех случаях ядро должно завершить только программу.
//!
//! QEMU без KVM (TCG) воспроизводит исходный отказ не для всех сценариев: TF
//! без вектора 1 даёт double fault, а для hostile-rsp и hostile-sig TCG
//! доставляет ошибку уже в кольце 3 как #PF. На процессорах Intel #SS и #GP
//! на `iretq` приходят в ядро, поэтому эти сценарии всё равно нужны.
#![no_std]
#![no_main]

use core::arch::asm;
use wsos_userland::*;

const EADDRINUSE: isize = 98;
const SYS_READ: usize = 0;
const SYS_CLOSE: usize = 3;
const SYS_CONNECT: usize = 42;
const SYS_MKDIR: usize = 83;
const SYS_RMDIR: usize = 84;
const SOCK_STREAM: usize = 1;
const SOCK_NONBLOCK: usize = 0x800;
const EAGAIN: isize = 11;
const ENOSPC: isize = 28;
const ENOBUFS: isize = 105;
const EINPROGRESS: isize = 115;
const SYS_OPEN: usize = 2;
const SYS_LSEEK: usize = 8;
const SYS_PREAD64: usize = 17;
const SYS_SOCKET: usize = 41;
const SYS_SENDMSG: usize = 46;
const SYS_SIGALTSTACK: usize = 131;
const SYS_MSYNC: usize = 26;
const O_RDONLY: usize = 0;
const O_WRONLY: usize = 1;
const MAP_SHARED: usize = 0x01;
const MAP_SHARED_VALIDATE: usize = 0x03;
const MAP_SYNC: usize = 0x8_0000;
const EOPNOTSUPP: isize = 95;
const SEEK_SET: usize = 0;
const SEEK_CUR: usize = 1;
const AF_INET: usize = 2;
const SOCK_DGRAM: usize = 2;
const EFAULT: isize = 14;
const ENOMEM: isize = 12;
const EACCES: isize = 13;
const SYS_PWRITE64: usize = 18;
const SYS_RT_SIGACTION: usize = 13;
const SYS_TGKILL: usize = 234;
const SYS_CLONE3: usize = 435;
const O_RDWR: usize = 2;
const O_CREAT: usize = 0x40;
const SA_RESTORER: u64 = 0x0400_0000;
const SIGUSR1: usize = 10;
const CLONE_SETTLS: usize = 0x8_0000;
const EINVAL: isize = 22;
const EFBIG: isize = 27;
const NONCANONICAL: u64 = 0x8000_0000_0000_1000;
const SYS_FTRUNCATE: usize = 77;
const EOVERFLOW: isize = 75;

#[unsafe(no_mangle)]
#[unsafe(naked)]
extern "C" fn _start() -> ! {
    core::arch::naked_asm!("mov rdi, rsp", "and rsp, -16", "call {main}", main = sym main)
}

extern "C" fn main(stack: *const usize) -> ! {
    // SAFETY: ядро кладёт argc и argv по соглашению System V.
    let argv0 = unsafe { *(stack.add(1) as *const *const u8) };
    let mut len = 0;
    // SAFETY: argv[0] — строка с нулём в конце.
    while unsafe { *argv0.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: как выше.
    let path = unsafe { core::slice::from_raw_parts(argv0, len) };
    // Имя сценария — имя файла (в rootfs программа лежит как /bin/hostile-…).
    let name = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
    match name {
        b"hostile-tf" => trap_flag(),
        b"hostile-rsp" => bad_rsp(),
        b"hostile-sig" => bad_handler(),
        b"hostile-refault" => refault(),
        b"hostile-limits" => limits(),
        b"hostile-maps" => maps_memory(),
        b"hostile-epoll" => repeated_epoll(),
        b"hostile-timers" => timers::run(),
        b"hostile-crash" => wsos_userland::exit(3),
        b"hostile-umip" => umip(),
        b"hostile-aslr" => aslr(),
        b"hostile-profile" => outside_profile(),
        b"hostile-memory" => memory_budget(),
        b"hostile-fds" => fd_budget(),
        b"hostile-exec" => exec_mapping(),
        b"hostile-offset" => offset_overflow(),
        b"hostile-flags" => user_flags(),
        b"hostile-sigret" => bad_sigreturn_rsp(),
        b"hostile-dig" => dig(),
        b"hostile-holes" => holes(),
        b"hostile-fill" => fill_own(),
        b"hostile-ports" => ports(),
        b"hostile-nomem" => no_memory(),
        _ => errors(),
    }
}

fn errors() -> ! {
    // Находка 3: TLS идёт в FS_BASE; ядро раньше паниковало в VirtAddr::new.
    // SAFETY: вызов должен вернуть ошибку, поток не создаётся.
    let r = unsafe {
        syscall6(
            SYS_CLONE,
            CLONE_THREAD_FLAGS | CLONE_SETTLS,
            0,
            0,
            0,
            0x0000_8000_0000_0000,
            0,
        )
    };
    check(r == -EINVAL, b"clone with non-canonical TLS: EINVAL");

    // Находка 5: stack + stack_size переполняется (в профиле dev — паника).
    let mut args = [0u64; 11];
    args[0] = CLONE_THREAD_FLAGS as u64;
    args[5] = u64::MAX - 0xfff;
    args[6] = 0x10_000;
    // SAFETY: struct clone_args на стеке.
    let r = unsafe {
        syscall3(
            SYS_CLONE3,
            args.as_ptr() as usize,
            core::mem::size_of_val(&args),
            0,
        )
    };
    check(r == -EINVAL, b"clone3 with overflowing stack: EINVAL");

    // Аудит 9 декабря 2026, А1: стек нового потока вне нижней половины —
    // отказ, а не `iretq` с неканоническим RSP.
    for sp in [0x0000_8000_0000_0000u64, NONCANONICAL, u64::MAX] {
        // SAFETY: вызов должен вернуть ошибку, поток не создаётся.
        let r = unsafe { syscall6(SYS_CLONE, CLONE_THREAD_FLAGS, sp as usize, 0, 0, 0, 0) };
        check(r == -EINVAL, b"clone with non-canonical stack: EINVAL");
    }
    args[5] = 0x0000_7fff_ffff_f000;
    args[6] = 0x10_000;
    // SAFETY: struct clone_args на стеке.
    let r = unsafe {
        syscall3(
            SYS_CLONE3,
            args.as_ptr() as usize,
            core::mem::size_of_val(&args),
            0,
        )
    };
    check(
        r == -EINVAL,
        b"clone3 with stack top past the lower half: EINVAL",
    );

    // Находка 4: таблица страниц файла не должна расти до смещения записи.
    // SAFETY: путь — строка с нулём в конце.
    let fd = unsafe {
        syscall3(
            SYS_OPEN,
            c"/tmp/big".as_ptr() as usize,
            O_RDWR | O_CREAT,
            0o600,
        )
    };
    check(fd >= 0, b"open /tmp/big");
    // SAFETY: буфер из одного байта.
    let r = unsafe {
        syscall6(
            SYS_PWRITE64,
            fd as usize,
            b"x".as_ptr() as usize,
            1,
            64 << 30,
            0,
            0,
        )
    };
    check(r == -EFBIG, b"pwrite at 64 GiB: EFBIG");
    // SAFETY: как выше.
    let r = unsafe {
        syscall6(
            SYS_PWRITE64,
            fd as usize,
            b"x".as_ptr() as usize,
            1,
            1 << 20,
            0,
            0,
        )
    };
    check(r == 1, b"pwrite at 1 MiB");
    // Обзор: файл в 60 ГиБ из одних дыр — карта страниц при фиксации тома
    // больше кучи ядра; предел тот же, что у записи.
    // SAFETY: только номер файла и длина.
    let r = unsafe { syscall3(SYS_FTRUNCATE, fd as usize, 60 << 30, 0) };
    check(r == -EFBIG, b"ftruncate to 60 GiB: EFBIG");
    // Обзор: смещение отображения у 2^64 — переполнение `off + (va - start)`.
    // SAFETY: отображение файла; ядро должно отказать.
    let r = unsafe {
        syscall6(
            SYS_MMAP,
            0,
            0x3000,
            1,
            2,
            fd as usize,
            0xFFFF_FFFF_FFFF_F000,
        )
    };
    check(r == -EOVERFLOW, b"mmap at file offset 2^64-4096: EOVERFLOW");
    nested_task();
    cloexec_and_requeue();
    overflows(fd as usize);
    page_rights();
    epoll_loops();
    close_range_and_epoll(fd);
    peek_and_edge();
    connected_udp();
    read_keeps_its_file();
    truncated_map();
    exit(0)
}

/// Находка 5: длины и смещения у края адресного пространства. В профиле dev
/// ядро раньше паниковало на переполнении, в release — заворачивало адрес.
fn overflows(fd: usize) {
    const HUGE: usize = usize::MAX - 0xfff;
    // SAFETY: во всех вызовах ниже память программы не меняется: ядро
    // отказывает до того, как что-то отобразить или снять.
    unsafe {
        let r = syscall6(
            SYS_MMAP,
            0,
            HUGE,
            PROT_READ,
            MAP_PRIVATE | MAP_ANONYMOUS,
            usize::MAX,
            0,
        );
        check(r == -ENOMEM, b"mmap of 2^64-4096 bytes: ENOMEM");
        let r = syscall6(
            SYS_MMAP,
            0x7fff_ffff_f000,
            0x2000,
            PROT_READ,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
            usize::MAX,
            0,
        );
        check(r == -EINVAL, b"MAP_FIXED across the user half: EINVAL");
        // Рост отображения, которое стоит у последнего допустимого смещения.
        let edge = (i64::MAX as usize & !0xfff) - 0x1000;
        let at = syscall6(SYS_MMAP, 0, 0x1000, PROT_READ, MAP_PRIVATE, fd, edge);
        check(at > 0, b"mmap at the last file offset");
        let r = syscall6(SYS_MREMAP, at as usize, 0x1000, 0x10_0000, 1, 0, 0);
        check(r == -EINVAL, b"mremap past the last file offset: EINVAL");
        syscall3(SYS_MUNMAP, at as usize, 0x1000, 0);
        let r = syscall3(SYS_MPROTECT, 0x1000, HUGE, PROT_READ);
        check(r == -ENOMEM, b"mprotect with wrapping length: ENOMEM");
        let r = syscall3(SYS_MADVISE, 0x1000, HUGE, MADV_DONTNEED);
        check(r == -EINVAL, b"madvise with wrapping length: EINVAL");
        let r = syscall3(SYS_MUNMAP, 0x1000, usize::MAX, 0);
        check(r == -EINVAL, b"munmap with wrapping length: EINVAL");
        let r = syscall3(SYS_MSYNC, 0x1000, usize::MAX, 0);
        check(r == -ENOMEM, b"msync with wrapping length: ENOMEM");
        let cur = syscall3(SYS_BRK, 0, 0, 0);
        let r = syscall3(SYS_BRK, usize::MAX - 10, 0, 0);
        check(r == cur, b"brk near 2^64: unchanged");

        let r = syscall3(SYS_LSEEK, fd, i64::MAX as usize, SEEK_SET);
        check(r == i64::MAX as isize, b"lseek to i64::MAX");
        let r = syscall3(SYS_LSEEK, fd, 10, SEEK_CUR);
        check(r == -EINVAL, b"lseek past i64::MAX: EINVAL");

        // Срок ожидания в ~2^63 секунд: слово не совпадает, ответ EAGAIN, но
        // срок считается раньше.
        let word = 1u32;
        let ts = [i64::MAX as u64, 0];
        let r = syscall6(
            SYS_FUTEX,
            &word as *const u32 as usize,
            FUTEX_WAIT,
            0,
            ts.as_ptr() as usize,
            0,
            0,
        );
        check(r == -11, b"futex wait with i64::MAX seconds: EAGAIN");

        let ss = [usize::MAX as u64 - 0x1000, 0, 0x10_000];
        let r = syscall3(SYS_SIGALTSTACK, ss.as_ptr() as usize, 0, 0);
        check(r == -EINVAL, b"sigaltstack wrapping past 2^64: EINVAL");

        let sock = syscall3(SYS_SOCKET, AF_INET, SOCK_DGRAM, 0);
        check(sock >= 0, b"socket");
        let iov = [0x1000u64, u64::MAX, 0x1000, u64::MAX];
        let msg = [0u64, 0, iov.as_ptr() as u64, 2, 0, 0, 0];
        let r = syscall3(SYS_SENDMSG, sock as usize, msg.as_ptr() as usize, 0);
        check(
            r == -EFAULT,
            b"sendmsg with iov lengths summing past 2^64: EFAULT",
        );
    }
}

/// DF и AC программы не доходят до ядра (аудит 8 декабря 2026, находка 1):
/// с обоими флагами программа крутится под таймером и берёт новые страницы
/// (прерывание и #PF из кольца 3). Ядро проверяет флаги после каждого входа
/// (`trap::enter`) и перезагружается, если они просочились; выход с кодом 0 —
/// ядро выжило.
fn user_flags() -> ! {
    const PAGES: usize = 64;
    write(1, b"DF and AC set across interrupts and page faults\n");
    let base = mmap(
        0,
        PAGES * 4096,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
    );
    check(base > 0, b"mmap");
    // SAFETY: только флаги и запись в свои страницы; перед вызовом ядра флаги
    // снимаются (их снял бы и SFMASK, но проверяется путь прерываний).
    unsafe {
        asm!("pushfq", "or qword ptr [rsp], {f}", "popfq", f = const (1 << 10) | (1 << 18));
        for i in 0..PAGES {
            // Запись выровнена: AC без CR0.AM всё равно ни на что не влияет.
            core::ptr::write_volatile((base as usize + i * 4096) as *mut u64, i as u64);
            for _ in 0..(1u32 << 18) {
                asm!("pause", options(nomem, nostack, preserves_flags));
            }
        }
        let flags: u64;
        asm!("pushfq", "pop {f}", f = out(reg) flags);
        asm!("pushfq", "and qword ptr [rsp], {f}", "popfq", f = const !((1i32 << 10) | (1i32 << 18)));
        check(
            flags & ((1 << 10) | (1 << 18)) == (1 << 10) | (1 << 18),
            b"flags kept in ring 3",
        );
    }
    write(1, b"ok   flags\n");
    wsos_userland::exit(0)
}

/// `preadv`/`pwritev` со смещением у 2^64. Устройство не смотрит на смещение
/// и отвечает успехом (`/dev/zero`, `/dev/null`), после чего ядро складывает
/// смещение и длину. В сборке dev это паника (`attempt to add with overflow`)
/// и перезагрузка; вызов должен вернуть `EINVAL`, и `getpid` после него жив.
/// `rt_sigreturn` с годным `rip` и неканоническим `rsp` в кадре (аудит 9
/// декабря 2026, А2): ядро отвергает кадр и снимает программу («bad signal
/// frame»), а не уходит в `iretq` с таким стеком.
fn bad_sigreturn_rsp() -> ! {
    const SYS_RT_SIGRETURN: usize = 15;
    const MC_OFF: usize = 40;
    write(1, b"rt_sigreturn with non-canonical rsp in the frame\n");
    let mut uc = [0u64; 304 / 8];
    uc[MC_OFF / 8 + 16] = bad_sigreturn_rsp as *const () as u64; // RIP
    uc[MC_OFF / 8 + 15] = NONCANONICAL; // RSP
    // SAFETY: кадр — на своём стеке; ядро должно снять программу.
    unsafe {
        asm!("mov rsp, {uc}", "syscall", uc = in(reg) uc.as_ptr(), in("rax") SYS_RT_SIGRETURN, options(noreturn));
    }
}

fn offset_overflow() -> ! {
    const SYS_PREADV: usize = 295;
    const SYS_PWRITEV: usize = 296;
    write(1, b"offset across 2^64\n");
    // SAFETY: буфер и вектор на стеке. Паника — в ядре, до возврата из вызова.
    unsafe {
        let zero = syscall3(SYS_OPEN, c"/dev/zero".as_ptr() as usize, O_RDONLY, 0);
        check(zero >= 0, b"open /dev/zero");
        let mut buf = [0u8; 8];
        let iov = [buf.as_mut_ptr() as u64, buf.len() as u64];
        let off = usize::MAX - 7;
        let r = syscall6(
            SYS_PREADV,
            zero as usize,
            iov.as_ptr() as usize,
            1,
            off,
            0,
            0,
        );
        check(r == -EINVAL, b"preadv across 2^64: EINVAL");

        let null = syscall3(SYS_OPEN, c"/dev/null".as_ptr() as usize, O_WRONLY, 0);
        check(null >= 0, b"open /dev/null");
        let one = [
            b"abcdefgh".as_ptr() as u64,
            8u64,
            b"ijklmnop".as_ptr() as u64,
            8u64,
        ];
        let r = syscall6(
            SYS_PWRITEV,
            null as usize,
            one.as_ptr() as usize,
            2,
            off,
            0,
            0,
        );
        check(r == -EINVAL, b"pwritev across 2^64: EINVAL");
        let pid = syscall3(SYS_GETPID, 0, 0, 0);
        check(pid > 0, b"kernel alive after offset overflow");
    }
    exit(0)
}

/// `recvmsg` с `MSG_PEEK` оставляет датаграмму: второе чтение видит те же байты,
/// третье без флага забирает её. EPOLLET сообщает eventfd один раз, пока
/// счётчик не прочитают и не запишут снова.
fn peek_and_edge() {
    const SYS_BIND: usize = 49;
    const SYS_SENDTO: usize = 44;
    const SYS_RECVMSG: usize = 47;
    const SYS_GETSOCKNAME: usize = 51;
    const SYS_EPOLL_CREATE1: usize = 291;
    const SYS_EPOLL_CTL: usize = 233;
    const SYS_EPOLL_WAIT: usize = 232;
    const SYS_EVENTFD2: usize = 290;
    const MSG_PEEK: usize = 2;
    const MSG_DONTWAIT: usize = 0x40;
    const EPOLLET: u32 = 1 << 31;
    // SAFETY: адреса, заголовок сообщения и буферы живут на стеке.
    unsafe {
        let sock = syscall3(SYS_SOCKET, AF_INET, SOCK_DGRAM, 0);
        check(sock >= 0, b"udp socket");
        let mut addr = [0u8; 16];
        addr[0] = AF_INET as u8;
        check(
            syscall3(SYS_BIND, sock as usize, addr.as_ptr() as usize, 16) == 0,
            b"bind udp",
        );
        let mut len = 16u32;
        check(
            syscall6(
                SYS_GETSOCKNAME,
                sock as usize,
                addr.as_mut_ptr() as usize,
                &mut len as *mut u32 as usize,
                0,
                0,
                0,
            ) == 0,
            b"getsockname",
        );
        addr[4] = 127;
        addr[7] = 1;
        let payload = b"peek-me";
        let sent = syscall6(
            SYS_SENDTO,
            sock as usize,
            payload.as_ptr() as usize,
            payload.len(),
            0,
            addr.as_ptr() as usize,
            16,
        );
        check(sent == payload.len() as isize, b"sendto loopback");
        // Порт UDP занят этим сокетом: второй сокет на нём перехватывал бы
        // датаграммы первого (ядро отдаёт первому найденному).
        let thief = syscall3(SYS_SOCKET, AF_INET, SOCK_DGRAM, 0);
        check(thief >= 0, b"second udp socket");
        let mut same = addr;
        same[4..8].fill(0);
        check(
            syscall3(SYS_BIND, thief as usize, same.as_ptr() as usize, 16) == -EADDRINUSE,
            b"bind udp to a taken port: EADDRINUSE",
        );
        check(
            syscall3(SYS_CLOSE, thief as usize, 0, 0) == 0,
            b"close second udp socket",
        );

        let mut buf = [0u8; 16];
        let iov = [buf.as_mut_ptr() as u64, buf.len() as u64];
        let mut hdr = [0u8; 56];
        hdr[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_le_bytes());
        hdr[24..32].copy_from_slice(&1u64.to_le_bytes());
        let mut got = -1isize;
        let start = clock_us(CLOCK_MONOTONIC);
        while clock_us(CLOCK_MONOTONIC).saturating_sub(start) < 200_000 {
            got = syscall3(
                SYS_RECVMSG,
                sock as usize,
                hdr.as_mut_ptr() as usize,
                MSG_PEEK | MSG_DONTWAIT,
            );
            if got >= 0 {
                break;
            }
            let ts = [0u64, 1_000_000u64];
            syscall3(SYS_NANOSLEEP, ts.as_ptr() as usize, 0, 0);
        }
        check(
            got == payload.len() as isize && &buf[..payload.len()] == payload,
            b"recvmsg MSG_PEEK",
        );
        buf.fill(0);
        let again = syscall3(
            SYS_RECVMSG,
            sock as usize,
            hdr.as_mut_ptr() as usize,
            MSG_PEEK | MSG_DONTWAIT,
        );
        check(
            again == payload.len() as isize && &buf[..payload.len()] == payload,
            b"recvmsg MSG_PEEK leaves the datagram",
        );
        buf.fill(0);
        let taken = syscall3(
            SYS_RECVMSG,
            sock as usize,
            hdr.as_mut_ptr() as usize,
            MSG_DONTWAIT,
        );
        check(
            taken == payload.len() as isize && &buf[..payload.len()] == payload,
            b"recvmsg takes the datagram",
        );
        let empty = syscall3(
            SYS_RECVMSG,
            sock as usize,
            hdr.as_mut_ptr() as usize,
            MSG_DONTWAIT,
        );
        check(empty == -EAGAIN, b"recvmsg after take: EAGAIN");

        let ep = syscall3(SYS_EPOLL_CREATE1, 0, 0, 0);
        let evfd = syscall3(SYS_EVENTFD2, 0, 0, 0);
        check(ep >= 0 && evfd >= 0, b"epoll and eventfd for ET");
        let one = 1u64;
        check(
            syscall3(SYS_WRITE, evfd as usize, &one as *const u64 as usize, 8) == 8,
            b"eventfd arm",
        );
        let mut ev = [0u8; 12];
        ev[..4].copy_from_slice(&(1u32 | EPOLLET).to_le_bytes());
        check(
            syscall6(
                SYS_EPOLL_CTL,
                ep as usize,
                1,
                evfd as usize,
                ev.as_ptr() as usize,
                0,
                0,
            ) == 0,
            b"epoll_ctl EPOLLET",
        );
        let mut out = [0u8; 12];
        let n = syscall6(
            SYS_EPOLL_WAIT,
            ep as usize,
            out.as_mut_ptr() as usize,
            1,
            0,
            0,
            0,
        );
        check(n == 1, b"epoll_wait edge: first");
        let n = syscall6(
            SYS_EPOLL_WAIT,
            ep as usize,
            out.as_mut_ptr() as usize,
            1,
            0,
            0,
            0,
        );
        check(n == 0, b"epoll_wait edge: not again");
        let mut word = [0u8; 8];
        check(
            syscall3(SYS_READ, evfd as usize, word.as_mut_ptr() as usize, 8) == 8,
            b"eventfd read",
        );
        check(
            syscall6(
                SYS_EPOLL_WAIT,
                ep as usize,
                out.as_mut_ptr() as usize,
                1,
                0,
                0,
                0,
            ) == 0,
            b"epoll_wait edge: drained",
        );
        check(
            syscall3(SYS_WRITE, evfd as usize, &one as *const u64 as usize, 8) == 8,
            b"eventfd rearm",
        );
        check(
            syscall6(
                SYS_EPOLL_WAIT,
                ep as usize,
                out.as_mut_ptr() as usize,
                1,
                0,
                0,
                0,
            ) == 1,
            b"epoll_wait edge: new write",
        );
    }
}

/// close_range не паникует на пустом и перевёрнутом диапазоне и закрывает
/// ровно запрошенные номера. epoll_wait отдаёт по событию на каждый готовый
/// fd (не по байтам буфера) и молчит после close этого fd.
fn close_range_and_epoll(fd: isize) {
    const SYS_CLOSE_RANGE: usize = 436;
    const SYS_PWRITEV: usize = 296;
    const SYS_EVENTFD2: usize = 290;
    const SYS_EPOLL_CREATE1: usize = 291;
    const SYS_EPOLL_CTL: usize = 233;
    const SYS_EPOLL_WAIT: usize = 232;
    const EPOLL_CTL_ADD: usize = 1;
    const EBADF: isize = 9;
    const N: usize = 16;
    // SAFETY: диапазоны и буферы на стеке; ядро отвечает ошибкой, не останавливаясь.
    unsafe {
        let r = syscall6(SYS_CLOSE_RANGE, 5, 3, 0, 0, 0, 0);
        check(r == -EINVAL, b"close_range with first > last: EINVAL");
        let r = syscall6(SYS_CLOSE_RANGE, 2000, 3000, 0, 0, 0, 0);
        check(r == 0, b"close_range past the fd table: 0");
        let mut byte = [0u8; 1];
        let r = syscall6(
            SYS_PREAD64,
            fd as usize,
            byte.as_mut_ptr() as usize,
            1,
            1 << 20,
            0,
            0,
        );
        check(
            r == 1 && byte[0] == b'x',
            b"file intact after inverted close_range",
        );

        let extra = syscall3(
            SYS_OPEN,
            c"/tmp/span".as_ptr() as usize,
            O_RDWR | O_CREAT,
            0o600,
        );
        check(extra >= 0, b"open /tmp/span");
        let r = syscall6(SYS_CLOSE_RANGE, extra as usize, extra as usize, 0, 0, 0, 0);
        check(r == 0, b"close_range of one fd");
        let r = syscall3(SYS_READ, extra as usize, byte.as_mut_ptr() as usize, 1);
        check(r == -EBADF, b"fd closed by close_range: EBADF");

        // Два вектора у края смещения: переполнение `at + n` не пишет их в начало файла.
        let iov = [b"Z".as_ptr() as u64, 1u64, b"Z".as_ptr() as u64, 1u64];
        let r = syscall6(
            SYS_PWRITEV,
            fd as usize,
            iov.as_ptr() as usize,
            2,
            usize::MAX,
            0,
            0,
        );
        check(r == -EINVAL, b"pwritev at offset 2^64-1: EINVAL");
        let r = syscall6(
            SYS_PREAD64,
            fd as usize,
            byte.as_mut_ptr() as usize,
            1,
            0,
            0,
            0,
        );
        check(r == 1 && byte[0] == 0, b"pwritev did not land at offset 0");

        let ep = syscall3(SYS_EPOLL_CREATE1, 0, 0, 0);
        check(ep >= 0, b"epoll_create1 for the event count");
        let mut evs = [0isize; N];
        for (i, e) in evs.iter_mut().enumerate() {
            *e = syscall3(SYS_EVENTFD2, 0, 0, 0);
            check(*e >= 0, b"eventfd2");
            let one = 1u64;
            let w = syscall3(SYS_WRITE, *e as usize, &one as *const u64 as usize, 8);
            check(w == 8, b"eventfd write");
            let mut ev = [0u8; 12];
            ev[..4].copy_from_slice(&1u32.to_le_bytes());
            ev[4..].copy_from_slice(&(i as u64).to_le_bytes());
            let c = syscall6(
                SYS_EPOLL_CTL,
                ep as usize,
                EPOLL_CTL_ADD,
                *e as usize,
                ev.as_ptr() as usize,
                0,
                0,
            );
            check(c == 0, b"epoll_ctl add eventfd");
        }
        let mut out = [0u8; N * 12];
        let n = syscall6(
            SYS_EPOLL_WAIT,
            ep as usize,
            out.as_mut_ptr() as usize,
            N,
            0,
            0,
            0,
        );
        let mut seen = [false; N];
        if n == N as isize {
            for i in 0..N {
                let mut data = [0u8; 8];
                data.copy_from_slice(&out[i * 12 + 4..i * 12 + 12]);
                let data = u64::from_le_bytes(data) as usize;
                if data < N {
                    seen[data] = true;
                }
            }
        }
        check(
            n == N as isize && seen.iter().all(|s| *s),
            b"epoll_wait returns one event per ready fd",
        );
        for e in evs {
            check(syscall3(SYS_CLOSE, e as usize, 0, 0) == 0, b"close eventfd");
        }
        let n = syscall6(
            SYS_EPOLL_WAIT,
            ep as usize,
            out.as_mut_ptr() as usize,
            N,
            0,
            0,
            0,
        );
        check(n == 0, b"epoll_wait after close: no event");
    }
}

/// Подписка epoll держит ссылку на файл: два epoll, подписанные друг на
/// друга, никогда бы не освободились. Как в Linux: себя — EINVAL, кольцо и
/// вложенность глубже четырёх — ELOOP.
fn epoll_loops() {
    const SYS_EPOLL_CREATE1: usize = 291;
    const SYS_EPOLL_CTL: usize = 233;
    const EPOLL_CTL_ADD: usize = 1;
    const ELOOP: isize = 40;
    let ev = [1u32, 0, 0];
    // SAFETY: struct epoll_event на стеке.
    unsafe {
        let ctl = |ep: isize, fd: isize| {
            syscall6(
                SYS_EPOLL_CTL,
                ep as usize,
                EPOLL_CTL_ADD,
                fd as usize,
                ev.as_ptr() as usize,
                0,
                0,
            )
        };
        let mut eps = [0isize; 7];
        for e in eps.iter_mut() {
            *e = syscall3(SYS_EPOLL_CREATE1, 0, 0, 0);
        }
        check(eps.iter().all(|&e| e >= 0), b"epoll_create1");
        check(ctl(eps[0], eps[0]) == -EINVAL, b"epoll into itself: EINVAL");
        check(ctl(eps[0], eps[1]) == 0, b"epoll into epoll");
        check(ctl(eps[1], eps[0]) == -ELOOP, b"epoll loop: ELOOP");
        // ctl(a, b) кладёт b в a. Цепочка 5 ⊃ 4 ⊃ 3 ⊃ 2 ⊃ 1: под epoll 5
        // четыре уровня — допустимо; положить её в 6 — пятый уровень, ELOOP.
        let chain =
            ctl(eps[2], eps[1]) == 0 && ctl(eps[3], eps[2]) == 0 && ctl(eps[4], eps[3]) == 0;
        check(chain && ctl(eps[5], eps[4]) == 0, b"epoll nested 4 deep");
        check(ctl(eps[6], eps[5]) == -ELOOP, b"epoll nested 5 deep: ELOOP");
        // То же, если глубину наращивать сверху вниз: 0 ⊃ 1 ⊃ 2 ⊃ 3 ⊃ 4.
        let mut down = [0isize; 6];
        for e in down.iter_mut() {
            *e = syscall3(SYS_EPOLL_CREATE1, 0, 0, 0);
        }
        check(
            down.windows(2).take(4).all(|w| ctl(w[0], w[1]) == 0),
            b"epoll nested 4 deep from the top",
        );
        check(
            ctl(down[4], down[5]) == -ELOOP,
            b"epoll nested 5 deep from the top: ELOOP",
        );
        // Слои, где каждый подписан на весь следующий: путей — произведение.
        let mut layers = [[0isize; 8]; 3];
        for e in layers.iter_mut().flatten() {
            *e = syscall3(SYS_EPOLL_CREATE1, 0, 0, 0);
        }
        let mut refused = 0;
        for w in layers.windows(2) {
            for &outer in &w[0] {
                for &inner in &w[1] {
                    match ctl(outer, inner) {
                        0 => {}
                        e => {
                            check(e == -EINVAL, b"epoll path limit: EINVAL");
                            refused += 1;
                        }
                    }
                }
            }
        }
        check(refused > 0, b"epoll graph with many paths is refused");
        for &fd in eps.iter().chain(&down).chain(layers.iter().flatten()) {
            syscall3(SYS_CLOSE, fd as usize, 0, 0);
        }
    }
}

/// Подключённый сокет UDP получает датаграммы только от своего адреса.
fn connected_udp() {
    const SYS_BIND: usize = 49;
    const SYS_SENDTO: usize = 44;
    const SYS_RECVFROM: usize = 45;
    const SYS_GETSOCKNAME: usize = 51;
    const MSG_DONTWAIT: usize = 0x40;
    // SAFETY: адреса и буферы живут на стеке.
    unsafe {
        let mut socks = [(0usize, [0u8; 16]); 3];
        for (fd, addr) in socks.iter_mut() {
            let s = syscall3(SYS_SOCKET, AF_INET, SOCK_DGRAM, 0);
            check(s >= 0, b"udp socket for connect");
            *fd = s as usize;
            addr[0] = AF_INET as u8;
            let mut len = 16u32;
            let named = syscall3(SYS_BIND, *fd, addr.as_ptr() as usize, 16) == 0
                && syscall3(
                    SYS_GETSOCKNAME,
                    *fd,
                    addr.as_mut_ptr() as usize,
                    &mut len as *mut u32 as usize,
                ) == 0;
            check(named, b"bind udp for connect");
            addr[4..8].copy_from_slice(&[127, 0, 0, 1]);
        }
        let [(me, mine), (friend, peer), (stranger, _)] = socks;
        check(
            syscall3(SYS_CONNECT, me, peer.as_ptr() as usize, 16) == 0,
            b"connect udp",
        );
        let send = |from: usize, data: &[u8]| {
            syscall6(
                SYS_SENDTO,
                from,
                data.as_ptr() as usize,
                data.len(),
                0,
                mine.as_ptr() as usize,
                16,
            )
        };
        let mut buf = [0u8; 16];
        let mut recv = |flags: usize| {
            let n = syscall6(SYS_RECVFROM, me, buf.as_mut_ptr() as usize, 16, flags, 0, 0);
            (n, buf[0])
        };
        check(send(stranger, b"forged") == 6, b"sendto from a stranger");
        sleep_ms(100);
        check(
            recv(MSG_DONTWAIT).0 == -EAGAIN,
            b"connected udp: no datagram from a stranger",
        );
        check(
            send(stranger, b"forged") == 6 && send(friend, b"real") == 4,
            b"sendto from the peer",
        );
        check(recv(0) == (4, b'r'), b"connected udp: datagram of the peer");
        for (fd, _) in socks {
            syscall3(SYS_CLOSE, fd, 0, 0);
        }
    }
}

fn sleep_ms(ms: u64) {
    const SYS_NANOSLEEP: usize = 35;
    let ts = [ms / 1000, ms % 1000 * 1_000_000];
    // SAFETY: struct timespec на стеке.
    unsafe { syscall3(SYS_NANOSLEEP, ts.as_ptr() as usize, 0, 0) };
}

/// Вызов, который уже ждёт, работает с тем файлом, с которым начат: другой
/// поток закрывает дескриптор, и под номером оказывается другой файл.
fn read_keeps_its_file() {
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    const SYS_EVENTFD2: usize = 290;
    const SYS_DUP: usize = 32;
    const SYS_DUP2: usize = 33;
    const SYS_EXIT: usize = 60;
    static GOT: AtomicU64 = AtomicU64::new(0);
    static CTID: AtomicU32 = AtomicU32::new(1);
    extern "C" fn reader(fd: usize) -> ! {
        let mut value = 0u64;
        // SAFETY: буфер на стеке потока; поток завершает только себя.
        unsafe {
            syscall3(SYS_READ, fd, &mut value as *mut u64 as usize, 8);
            GOT.store(value, Ordering::SeqCst);
            loop {
                syscall3(SYS_EXIT, 0, 0, 0);
            }
        }
    }
    let stack = mmap(
        0,
        0x4000,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
    );
    check(stack > 0, b"stack of the reader");
    // SAFETY: стек и TLS живут до конца программы.
    unsafe {
        let a = syscall3(SYS_EVENTFD2, 0, 0, 0);
        let b = syscall3(SYS_EVENTFD2, 7, 0, 0);
        let keep = syscall3(SYS_DUP, a as usize, 0, 0);
        check(a >= 0 && b >= 0 && keep >= 0, b"eventfds of the reader");
        let top = stack as usize + 0x4000;
        let tid = spawn_thread(top, stack as usize, CTID.as_ptr(), reader, a as usize);
        check(tid > 0, b"reader thread");
        sleep_ms(200);
        check(
            syscall3(SYS_DUP2, b as usize, a as usize, 0) == a,
            b"dup2 over the descriptor being read",
        );
        let one = 1u64;
        syscall3(SYS_WRITE, keep as usize, &one as *const u64 as usize, 8);
        for _ in 0..50 {
            if GOT.load(Ordering::SeqCst) != 0 {
                break;
            }
            sleep_ms(100);
        }
        check(
            GOT.load(Ordering::SeqCst) == 1,
            b"read that waited returns data of its own file",
        );
        for fd in [a, b, keep] {
            syscall3(SYS_CLOSE, fd as usize, 0, 0);
        }
    }
}

/// Файл усечён, пока отображён: кадры за концом уходят вместе с последним
/// отображением, а не остаются до удаления файла.
fn truncated_map() {
    const SYS_STATFS: usize = 137;
    const SYS_UNLINK: usize = 87;
    const FILES: usize = 16;
    const SIZE: usize = 1 << 20;
    let free = || {
        let mut st = [0u64; 15];
        // SAFETY: struct statfs на стеке, путь с нулём в конце.
        unsafe {
            syscall3(
                SYS_STATFS,
                c"/tmp".as_ptr() as usize,
                st.as_mut_ptr() as usize,
                0,
            )
        };
        st[3]
    };
    let before = free();
    let mut fds = [0usize; FILES];
    // SAFETY: отображение своё, запись — в его пределах.
    unsafe {
        for fd in fds.iter_mut() {
            let name = c"/tmp/truncated".as_ptr() as usize;
            let f = syscall3(SYS_OPEN, name, O_RDWR | O_CREAT, 0o600);
            check(f >= 0, b"open /tmp/truncated");
            *fd = f as usize;
            syscall3(SYS_UNLINK, name, 0, 0);
            check(
                syscall3(SYS_FTRUNCATE, *fd, SIZE, 0) == 0,
                b"ftruncate to 1 MiB",
            );
            let rw = PROT_READ | PROT_WRITE;
            let map = syscall6(SYS_MMAP, 0, SIZE, rw, MAP_SHARED, *fd, 0);
            check(map > 0, b"mmap shared");
            for at in (0..SIZE).step_by(4096) {
                ((map as usize + at) as *mut u8).write_volatile(1);
            }
            check(
                syscall3(SYS_FTRUNCATE, *fd, 0, 0) == 0
                    && syscall3(SYS_MUNMAP, map as usize, SIZE, 0) == 0,
                b"ftruncate to 0 and munmap",
            );
        }
        // Осталось бы 16 МиБ (4096 кадров); чужие расходы — меньше четверти.
        check(
            free() + 1024 > before,
            b"frames of truncated mapped files are released",
        );
        for fd in fds {
            syscall3(SYS_CLOSE, fd, 0, 0);
        }
    }
}

/// Находка 14: ядро пишет в память программы только туда, куда может
/// писать она сама.
fn page_rights() {
    // SAFETY: страница только для чтения; ядро не должно в неё писать.
    unsafe {
        let page = syscall6(
            SYS_MMAP,
            0,
            4096,
            PROT_READ,
            MAP_PRIVATE | MAP_ANONYMOUS,
            usize::MAX,
            0,
        );
        check(page > 0, b"mmap read-only page");
        let fd = syscall3(SYS_OPEN, c"/tmp/big".as_ptr() as usize, O_RDONLY, 0);
        check(fd >= 0, b"open /tmp/big read-only");
        let r = syscall6(SYS_PREAD64, fd as usize, page as usize, 16, 0, 0, 0);
        check(r == -EFAULT, b"pread into read-only page: EFAULT");
        let r = syscall3(SYS_READ, fd as usize, page as usize, 16);
        check(r == -EFAULT, b"read into read-only page: EFAULT");

        // MAP_SHARED файла, открытого только на чтение: mprotect не добавляет записи.
        let map = syscall6(SYS_MMAP, 0, 4096, PROT_READ, MAP_SHARED, fd as usize, 0);
        check(map > 0, b"mmap MAP_SHARED of read-only file");
        let r = syscall3(SYS_MPROTECT, map as usize, 4096, PROT_READ | PROT_WRITE);
        check(
            r == -EACCES,
            b"mprotect PROT_WRITE on read-only MAP_SHARED: EACCES",
        );

        // MAP_SHARED_VALIDATE (0x03): известные флаги — обычное общее
        // отображение; MAP_SYNC (постоянная память, DAX) — EOPNOTSUPP, как у
        // Linux на обычном файле. Принятый молча, он убеждал InnoDB не делать
        // fsync redo-журнала. У анонимной памяти и у типа 0x07 — EINVAL.
        let map = syscall6(
            SYS_MMAP,
            0,
            4096,
            PROT_READ,
            MAP_SHARED_VALIDATE,
            fd as usize,
            0,
        );
        check(map > 0, b"mmap MAP_SHARED_VALIDATE of a file");
        let r = syscall6(
            SYS_MMAP,
            0,
            4096,
            PROT_READ,
            MAP_SHARED_VALIDATE | MAP_SYNC,
            fd as usize,
            0,
        );
        check(
            r == -EOPNOTSUPP,
            b"mmap MAP_SHARED_VALIDATE|MAP_SYNC: EOPNOTSUPP",
        );
        let r = syscall6(
            SYS_MMAP,
            0,
            4096,
            PROT_READ,
            MAP_SHARED | MAP_SYNC,
            fd as usize,
            0,
        );
        check(
            r > 0,
            b"mmap MAP_SHARED|MAP_SYNC: flag ignored, as in Linux",
        );
        let r = syscall6(
            SYS_MMAP,
            0,
            4096,
            PROT_READ,
            MAP_SHARED_VALIDATE | MAP_ANONYMOUS,
            usize::MAX,
            0,
        );
        check(r == -EINVAL, b"anonymous MAP_SHARED_VALIDATE: EINVAL");
        let r = syscall6(SYS_MMAP, 0, 4096, PROT_READ, 0x07, fd as usize, 0);
        check(r == -EINVAL, b"mmap with map type 0x07: EINVAL");
    }
}

/// Обзор: NT (бит 14 RFLAGS) ставится popfq в кольце 3; не сброшенный на
/// входе в syscall, он давал #GP на `iretq` ядра — перезагрузку.
/// Обзор, третья очередь: close_range с CLOSE_RANGE_CLOEXEC помечает, а не
/// закрывает (раньше закрывал всё); FUTEX_CMP_REQUEUE есть (musl ждёт его в
/// pthread_cond_*).
fn cloexec_and_requeue() {
    const SYS_CLOSE_RANGE: usize = 436;
    const SYS_FCNTL: usize = 72;
    const F_GETFD: usize = 1;
    const FUTEX_CMP_REQUEUE: usize = 4 | 128;
    // SAFETY: номера файлов и слова на стеке.
    unsafe {
        let fd = syscall3(
            SYS_OPEN,
            c"/tmp/cloexec".as_ptr() as usize,
            O_RDWR | O_CREAT,
            0o600,
        ) as usize;
        check(
            syscall6(SYS_CLOSE_RANGE, fd, fd, 8, 0, 0, 0) == -EINVAL,
            b"close_range unknown flag: EINVAL",
        );
        check(
            syscall6(SYS_CLOSE_RANGE, fd, fd, 4, 0, 0, 0) == 0,
            b"close_range CLOEXEC",
        );
        check(
            syscall3(SYS_FCNTL, fd, F_GETFD, 0) == 1,
            b"close_range CLOEXEC: fd open, FD_CLOEXEC set",
        );
        let word = 5u32;
        let other = 0u32;
        let (a, b) = (&word as *const u32 as usize, &other as *const u32 as usize);
        check(
            syscall6(SYS_FUTEX, a, FUTEX_CMP_REQUEUE, 1, 1, b, 6) == -EAGAIN,
            b"FUTEX_CMP_REQUEUE value differs: EAGAIN",
        );
        check(
            syscall6(SYS_FUTEX, a, FUTEX_CMP_REQUEUE, 1, 1, b, 5) == 0,
            b"FUTEX_CMP_REQUEUE without waiters: 0",
        );
    }
}

fn nested_task() {
    // SAFETY: NT ставится на время одного вызова и снимается.
    let pid = unsafe {
        let pid: isize;
        asm!(
            "pushfq", "or qword ptr [rsp], 0x4000", "popfq",
            "syscall",
            "pushfq", "and qword ptr [rsp], ~0x4000", "popfq",
            inlateout("rax") SYS_GETPID as isize => pid,
            out("rcx") _, out("r11") _,
        );
        pid
    };
    check(pid > 0, b"syscall with NT set: kernel survives");
    // Ещё одно возвращение в программу (через iretq планировщика).
    // SAFETY: без аргументов.
    let r = unsafe { syscall3(SYS_GETPID, 0, 0, 0) };
    check(r == pid, b"getpid after NT");
    // Тот же флаг при исключении (первая запись в ленивую страницу) и при
    // прерываниях таймера: возврат — через `iretq`.
    let page = mmap(0, 4096, 3, 0x22);
    check(page > 0, b"mmap for NT");
    // SAFETY: страница своя; NT снимается в том же блоке.
    unsafe {
        asm!(
            "pushfq", "or qword ptr [rsp], 0x4000", "popfq",
            "mov byte ptr [{page}], 1",
            "2:", "dec {n}", "jnz 2b",
            "pushfq", "and qword ptr [rsp], ~0x4000", "popfq",
            page = in(reg) page,
            n = inout(reg) 200_000_000u64 => _,
        );
    }
    check(true, b"page fault and timer with NT set: kernel survives");
}

fn trap_flag() -> ! {
    write(1, b"setting TF\n");
    // SAFETY: намеренно: после popfq следующая инструкция даёт #DB.
    unsafe { asm!("pushfq", "or qword ptr [rsp], 0x100", "popfq", "nop", "nop") };
    write(1, b"not reached\n");
    exit(0)
}

/// Этап 7: вызов вне профиля манифеста (`fork`) завершает процесс.
fn outside_profile() -> ! {
    write(1, b"fork\n");
    // SAFETY: в профиле bun fork нет: ядро завершает процесс до вызова.
    unsafe { syscall3(57, 0, 0, 0) };
    write(1, b"FAIL: fork returned\n");
    exit(0)
}

/// Этап 7: память сверх бюджета (`memory_mib = 16`): учитываемое отображение —
/// ENOMEM сразу, а с MAP_NORESERVE отказ приходит при записи, SIGSEGV.
fn memory_budget() -> ! {
    const LEN: usize = 64 << 20;
    check(
        mmap(0, LEN, 3, 0x22) == -12,
        b"mmap 64 MiB beyond the budget: ENOMEM",
    );
    let p = mmap(0, LEN, 3, 0x4022);
    check(p > 0, b"mmap 64 MiB, MAP_NORESERVE");
    write(1, b"touching 64 MiB with a 16 MiB budget\n");
    for off in (0..LEN).step_by(4096) {
        // SAFETY: страница внутри отображения; запись — по обращению.
        unsafe { ((p as usize + off) as *mut u8).write_volatile(1) };
    }
    write(1, b"FAIL: 64 MiB touched\n");
    exit(0)
}

/// Этап 7: дескрипторов не больше бюджета (`fds = 16`): `dup` сверх — EMFILE.
fn fd_budget() -> ! {
    let mut opened = 0;
    loop {
        // SAFETY: dup(1) не трогает память программы.
        let r = unsafe { syscall3(32, 1, 0, 0) };
        if r < 0 {
            check(r == -24, b"dup beyond the fds budget: EMFILE");
            break;
        }
        opened += 1;
        if opened > 64 {
            check(false, b"dup beyond the fds budget: EMFILE");
            break;
        }
    }
    check(
        opened == 13,
        b"fds budget 16: 13 dup after stdin, stdout, stderr",
    );
    exit(0)
}

/// Временные порты машины общие: `bind` без `listen` держит их не больше 128
/// на программу, а её соединения и после отказа открываются.
fn ports() -> ! {
    const SYS_BIND: usize = 49;
    let any = [2u16, 0, 0, 0, 0, 0, 0, 0];
    let mut fds = [0usize; 1024];
    let mut hold = || {
        let mut open = 0;
        // SAFETY: адрес — struct sockaddr_in на стеке.
        let (held, r) = until_error(1000, |i| unsafe {
            let fd = syscall3(SYS_SOCKET, AF_INET, SOCK_STREAM, 0);
            if fd < 0 {
                return fd;
            }
            fds[i] = fd as usize;
            open = i + 1;
            syscall3(SYS_BIND, fd as usize, any.as_ptr() as usize, 16)
        });
        check(held == 128 && r == -EADDRINUSE, b"bind without listen: 128 ports, then EADDRINUSE");
        let to = [2u16, 9u16.to_be(), 0x000a, 0x0202, 0, 0, 0, 0]; // 10.0.2.2:9
        // SAFETY: как выше.
        let r = unsafe {
            let fd = syscall3(SYS_SOCKET, AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) as usize;
            let r = syscall3(SYS_CONNECT, fd, to.as_ptr() as usize, 16);
            syscall3(SYS_CLOSE, fd, 0, 0);
            r
        };
        check(r == -EINPROGRESS, b"connect still finds a port");
        for &fd in &fds[..open] {
            // SAFETY: закрытие своего дескриптора.
            unsafe { syscall3(SYS_CLOSE, fd, 0, 0) };
        }
    };
    hold();
    // Закрытые сокеты порты вернули.
    hold();
    exit(0)
}

/// Ядро собрано с отказами в памяти (`WSOS_ALLOC_FAULTS`). Отказ — ошибка без
/// следов: `select` не теряет событие и не портит набор, `close_range`
/// закрывает всё или ничего.
fn no_memory() -> ! {
    const SYS_PIPE: usize = 22;
    const SYS_SELECT: usize = 23;
    const SYS_FCNTL: usize = 72;
    const SYS_CLOSE_RANGE: usize = 436;
    const F_DUPFD: usize = 0;
    const F_GETFD: usize = 1;
    const FIRST: usize = 100;
    const COUNT: usize = 16;
    /// Вызов до успеха: сам он в памяти тоже может получить отказ.
    fn insist(mut f: impl FnMut() -> isize) -> isize {
        (0..1000).map(|_| f()).find(|&r| r != -ENOMEM).unwrap_or(-ENOMEM)
    }

    let mut pipe = [0i32; 2];
    // SAFETY: два числа на стеке.
    let r = insist(|| unsafe { syscall3(SYS_PIPE, pipe.as_mut_ptr() as usize, 0, 0) });
    check(r == 0, b"pipe");
    let read = pipe[0] as usize;
    // SAFETY: байт из статической строки.
    let r = insist(|| unsafe { syscall3(SYS_WRITE, pipe[1] as usize, b"x".as_ptr() as usize, 1) });
    check(r == 1, b"write to the pipe");

    // Проверок тысячи: в лог — только ошибка.
    let sure = |ok: bool, what: &[u8]| {
        if !ok {
            check(false, what);
        }
    };
    let mut refused = [0usize; 2];
    for _ in 0..1000 {
        let mut set = [0u64; 16];
        set[read / 64] = 1 << (read % 64);
        let asked = set;
        let now = [0u64; 2];
        // SAFETY: набор и срок на стеке.
        let r = unsafe {
            syscall6(SYS_SELECT, read + 1, set.as_mut_ptr() as usize, 0, 0, now.as_ptr() as usize, 0)
        };
        refused[0] += usize::from(r == -ENOMEM);
        sure(r == 1 || r == -ENOMEM, b"select: the pipe is ready, or ENOMEM");
        sure(set == asked, b"select: the set names the pipe");
    }
    for _ in 0..1000 {
        for fd in FIRST..FIRST + COUNT {
            // SAFETY: копия своего дескриптора.
            let r = insist(|| unsafe { syscall3(SYS_FCNTL, read, F_DUPFD, fd) });
            sure(r == fd as isize, b"F_DUPFD");
        }
        // SAFETY: только вопрос о дескрипторе.
        let is_open = |fd: usize| unsafe { syscall3(SYS_FCNTL, fd, F_GETFD, 0) } >= 0;
        loop {
            // SAFETY: закрываются только копии, созданные выше.
            let r = unsafe { syscall3(SYS_CLOSE_RANGE, FIRST, FIRST + COUNT - 1, 0) };
            sure(r == 0 || r == -ENOMEM, b"close_range: 0 or ENOMEM");
            let open = (FIRST..FIRST + COUNT).filter(|&fd| is_open(fd)).count();
            sure(open == if r == 0 { 0 } else { COUNT }, b"close_range closes all or nothing");
            if r == 0 {
                break;
            }
            refused[1] += 1;
        }
    }
    // `mremap` порциями: отказ на любой из них оставляет память на прежнем
    // месте и целой, а новое место — свободным.
    const SYS_MREMAP: usize = 25;
    const SYS_MSYNC: usize = 26;
    const SYS_MUNMAP: usize = 11;
    const PAGE: usize = 4096;
    // Три порции по 32 МиБ. Страниц мало, а таблиц много: отказ нужен и на
    // переносе, и на возврате, поэтому кругов сотни.
    const SIZE: usize = 96 << 20;
    const STEP: usize = 2 << 20;
    const EDGE: usize = 16 * PAGE;
    let mut moves = [0usize; 2];
    for _ in 0..600 {
        // Область шире переносимой: снять её середину — значит разрезать.
        let whole = insist(|| mmap(0, SIZE + 2 * EDGE, 3, 0x22)) as usize;
        let at = whole + EDGE;
        let cell = |base: usize, page: usize| (base + page * STEP) as *mut usize;
        for page in 0..SIZE / STEP {
            // SAFETY: своё отображение.
            unsafe { cell(at, page).write_volatile(page + 1) };
        }
        // SAFETY: переносится своё отображение; прежний адрес после успеха не читается.
        let r = unsafe { syscall6(SYS_MREMAP, at, SIZE, SIZE + EDGE, 1, 0, 0) };
        sure(r > 0 || r == -ENOMEM, b"mremap: an address or ENOMEM");
        let moved = r > 0;
        moves[usize::from(moved)] += 1;
        let now = if moved { r as usize } else { at };
        // SAFETY: своё отображение.
        let kept = (0..SIZE / STEP).all(|page| unsafe { cell(now, page).read_volatile() } == page + 1);
        sure(kept, b"mremap keeps every page");
        // SAFETY: только вопрос об адресах; затем снимаются свои отображения.
        unsafe {
            let left = (0..SIZE / STEP).any(|p| syscall3(SYS_MSYNC, at + p * STEP, PAGE, 1) == 0);
            sure(left != moved, b"mremap frees the old addresses");
            let r = insist(|| syscall3(SYS_MUNMAP, whole, SIZE + 2 * EDGE, 0));
            sure(r == 0, b"munmap of the old area");
            if moved {
                let r = insist(|| syscall3(SYS_MUNMAP, now, SIZE + EDGE, 0));
                sure(r == 0, b"munmap of the new area");
            }
        }
    }
    check(moves[0] > 0 && moves[1] > 0, b"mremap was refused and succeeded");
    check(refused[0] > 0, b"select was refused memory at least once");
    check(refused[1] > 0, b"close_range was refused memory at least once");
    exit(0)
}

/// Профиль `cgo` исполняет только файлы выпуска. Текст /proc ядро составляет
/// при открытии, часть его пишет программа: кодом он не бывает.
fn exec_mapping() -> ! {
    const PRIVATE: usize = 2;
    let map = |path: &core::ffi::CStr, prot: usize| {
        // SAFETY: путь кончается нулём; отображение — по новому адресу.
        unsafe {
            let fd = syscall3(SYS_OPEN, path.as_ptr() as usize, O_RDONLY, 0);
            check(fd >= 0, b"open for mmap");
            syscall6(SYS_MMAP, 0, 4096, prot, PRIVATE, fd as usize, 0)
        }
    };
    check(map(c"/bin/hostile-exec", 5) > 0, b"release file mapped as code");
    check(map(c"/proc/self/maps", 1) > 0, b"/proc/self/maps mapped for reading");
    check(map(c"/proc/self/maps", 5) == -EACCES, b"/proc/self/maps as code: EACCES");
    check(map(c"/proc/self/maps", 4) == -EACCES, b"/proc/self/maps, exec only: EACCES");
    exit(0)
}

/// Находка 13: адреса стека, `mmap` и кучи (`brk`) — строкой в лог; тест
/// сравнивает строки двух процессов.
fn aslr() -> ! {
    let local = 0u64;
    let stack = &local as *const u64 as u64;
    let map = mmap(0, 4096, 3, 0x22) as u64;
    // SAFETY: brk(0) только читает конец кучи.
    let brk = unsafe { syscall3(12, 0, 0, 0) } as u64;
    let mut line = [0u8; 96];
    let mut n = 0;
    for (name, v) in [
        (&b"aslr stack="[..], stack),
        (b" mmap=", map),
        (b" brk=", brk),
    ] {
        line[n..n + name.len()].copy_from_slice(name);
        n += name.len();
        for i in (0..12).rev() {
            line[n] = b"0123456789abcdef"[(v >> (i * 4) & 0xf) as usize];
            n += 1;
        }
    }
    line[n] = b'\n';
    write(1, &line[..=n]);
    exit(0)
}

/// Находка 12: с UMIP `sgdt` в кольце 3 даёт #GP — адрес GDT ядра программе
/// не виден.
fn umip() -> ! {
    write(1, b"sgdt\n");
    let mut gdtr = [0u8; 10];
    // SAFETY: sgdt пишет 10 байт в буфер на стеке (если UMIP нет).
    unsafe { asm!("sgdt [{p}]", p = in(reg) gdtr.as_mut_ptr()) };
    write(1, b"FAIL: sgdt without UMIP\n");
    exit(0)
}

fn bad_rsp() -> ! {
    write(1, b"push with non-canonical rsp\n");
    // SAFETY: намеренно: push по неканоническому адресу даёт #SS.
    unsafe { asm!("mov rsp, {sp}", "push rax", sp = in(reg) NONCANONICAL, options(noreturn)) }
}

/// Вызывает `f(i)` для i = 0, 1, ... пока он не вернёт ошибку; возвращает
/// число успехов и ошибку. `max` — страховка от бесконечного цикла.
fn until_error(max: usize, mut f: impl FnMut(usize) -> isize) -> (usize, isize) {
    for i in 0..max {
        let r = f(i);
        if r < 0 {
            return (i, r);
        }
    }
    (max, 0)
}

fn path(prefix: &[u8], i: usize, buf: &mut [u8; 32]) -> usize {
    buf[..prefix.len()].copy_from_slice(prefix);
    let mut n = prefix.len();
    let mut digits = [0u8; 20];
    let (mut v, mut k) = (i, 0);
    loop {
        digits[k] = b'0' + (v % 10) as u8;
        k += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    while k > 0 {
        k -= 1;
        buf[n] = digits[k];
        n += 1;
    }
    buf[n] = 0;
    buf.as_ptr() as usize
}

/// Аудит 22 декабря 2026, В-1: текст `/proc/self/maps` (до 786 КиБ) не
/// записывался на процесс, и открытия выбирали всю кучу ядра.
fn maps_memory() -> ! {
    const PAGES: usize = 15_000;
    let area = mmap(0, PAGES * 4096, PROT_READ, 0x4022);
    check(area > 0, b"mmap 15000 pages");
    // Права через страницу разные: каждая — отдельная область.
    let (split, _) = until_error(PAGES / 2, |i| {
        // SAFETY: страница своего отображения, данных в ней нет.
        unsafe { syscall3(SYS_MPROTECT, area as usize + i * 8192, 4096, 0) }
    });
    check(split == PAGES / 2, b"15000 areas");
    // SAFETY: путь — строка с нулём в конце.
    let open = || unsafe {
        syscall3(
            SYS_OPEN,
            c"/proc/self/maps".as_ptr() as usize,
            O_RDONLY,
            0,
        )
    };
    let close = |fd: usize| {
        // SAFETY: закрытие своего дескриптора.
        unsafe { syscall3(SYS_CLOSE, fd, 0, 0) };
    };
    // Предел кучи процесса — 8 МиБ, текст — около 700 КиБ.
    const MOST: usize = 12;
    let mut fds = [0usize; 1024];
    let (opened, r) = until_error(fds.len(), |i| {
        let fd = open();
        if fd >= 0 {
            fds[i] = fd as usize;
        }
        fd
    });
    check(
        r == -ENOMEM && opened > 0 && opened <= MOST,
        b"open /proc/self/maps: ENOMEM at the heap limit",
    );
    // Текст цел: последняя строка — область стека или vDSO с концом строки.
    let mut text = [0u8; 4096];
    let (mut size, mut last) = (0usize, 0u8);
    loop {
        let n = read(fds[0], &mut text);
        if n <= 0 {
            break;
        }
        size += n as usize;
        last = text[n as usize - 1];
    }
    check(
        size > PAGES * 40 && last == b'\n',
        b"/proc/self/maps is complete",
    );
    for &fd in &fds[..opened] {
        close(fd);
    }
    // Отображение держит текст и без дескриптора.
    let mut held = [0usize; 1024];
    let (mapped, r) = until_error(held.len(), |i| {
        let fd = open();
        if fd < 0 {
            return fd;
        }
        // SAFETY: новое отображение своего файла.
        let at = unsafe { syscall6(SYS_MMAP, 0, 4096, PROT_READ, MAP_PRIVATE, fd as usize, 0) };
        close(fd as usize);
        if at > 0 {
            held[i] = at as usize;
        }
        at
    });
    check(
        r == -ENOMEM && mapped > 0 && mapped <= MOST,
        b"mapped /proc/self/maps: ENOMEM at the heap limit",
    );
    for &at in &held[..mapped] {
        // SAFETY: своё отображение, ссылок на него нет.
        unsafe { syscall3(SYS_MUNMAP, at, 4096, 0) };
    }
    let fd = open();
    check(fd >= 0, b"the heap is returned after munmap");
    close(fd as usize);
    replaced_paths(&mut || until_error(fds.len(), |i| {
        let fd = open();
        if fd >= 0 {
            fds[i] = fd as usize;
        }
        fd
    }).0, opened);
    exit(0)
}

/// `dup2` поверх дескриптора с длинным путём возвращает кучу за этот путь.
/// `fill` открывает файлы до предела кучи и говорит, сколько их вышло.
fn replaced_paths(fill: &mut dyn FnMut() -> usize, before: usize) {
    const SYS_DUP2: usize = 33;
    const SYS_MKDIR: usize = 83;
    const PART: usize = 250;
    const SLOTS: core::ops::Range<usize> = 100..900;
    // `/tmp`, каталоги по 250 букв и файл в последнем.
    let mut name = [0u8; 4096];
    name[..4].copy_from_slice(b"/tmp");
    let mut n = 4;
    for _ in 0..14 {
        name[n] = b'/';
        name[n + 1..n + 1 + PART].fill(b'd');
        n += 1 + PART;
        // SAFETY: путь — строка с нулём в конце.
        let r = unsafe { syscall3(SYS_MKDIR, name.as_ptr() as usize, 0o700, 0) };
        check(r == 0, b"mkdir of a long path");
    }
    name[n..n + 2].copy_from_slice(b"/f");
    // SAFETY: как выше; O_RDWR | O_CREAT.
    let long = unsafe { syscall3(SYS_OPEN, name.as_ptr() as usize, 0o102, 0o600) };
    check(long >= 0, b"open a long path");
    for from in [long as usize, 1] {
        for slot in SLOTS {
            // SAFETY: дескрипторы свои, памяти вызов не трогает.
            let r = unsafe { syscall3(SYS_DUP2, from, slot, 0) };
            check(r == slot as isize, b"dup2");
        }
    }
    // 800 путей по 3,5 КиБ — почти 3 МиБ из 8: четыре текста из дюжины.
    check(fill() + 1 >= before, b"the heap of replaced paths is returned");
}

/// Аудит 22 декабря 2026, В-2: `poll` с 1024 записями одного epoll обходил
/// вложенные подписки заново для каждой записи и каждого пути — сотни
/// миллионов шагов без уступки, и машину сбрасывал сторож CPU 0.
fn repeated_epoll() -> ! {
    const SYS_DUP: usize = 32;
    const SYS_DUP2: usize = 33;
    const SYS_EVENTFD2: usize = 290;
    const SYS_EPOLL_CREATE1: usize = 291;
    const SYS_EPOLL_CTL: usize = 233;
    const SYS_EPOLL_WAIT: usize = 232;
    const FILES: usize = 12;
    const SLOTS: usize = 800;
    /// Путей: 1 + 7 × (1 + 7) = 57 при пределе ядра 64.
    const WAYS: usize = 7;
    const SOON_US: u64 = 5_000_000;
    // SAFETY: все указатели ниже — на живые переменные программы.
    unsafe {
        let ctl = |ep: usize, fd: usize| {
            let ev = [1u32, fd as u32, 0];
            syscall6(SYS_EPOLL_CTL, ep, 1, fd, ev.as_ptr() as usize, 0, 0)
        };
        let new_epoll = || {
            let ep = syscall3(SYS_EPOLL_CREATE1, 0, 0, 0);
            check(ep >= 0, b"epoll_create1");
            ep as usize
        };
        let mut files = [0usize; FILES];
        for f in &mut files {
            let r = syscall3(SYS_EVENTFD2, 0, 0, 0);
            check(r >= 0, b"eventfd2");
            *f = r as usize;
        }
        let (inner, middle, outer) = (new_epoll(), new_epoll(), new_epoll());
        // Подписка — на пару «номер, файл»: под тем же номером другой файл —
        // ещё одна, пока прежний открыт.
        let mut added = 0;
        for &f in &files {
            for slot in 0..SLOTS {
                let fd = 100 + slot;
                if syscall3(SYS_DUP2, f, fd, 0) >= 0 && ctl(inner, fd) == 0 {
                    added += 1;
                }
            }
        }
        check(added == FILES * SLOTS, b"9600 subscriptions");
        for fd in 100..100 + SLOTS {
            syscall3(SYS_CLOSE, fd, 0, 0);
        }
        for (up, down) in [(middle, inner), (outer, middle)] {
            for _ in 0..WAYS {
                let fd = syscall3(SYS_DUP, down, 0, 0);
                check(fd >= 0 && ctl(up, fd as usize) == 0, b"epoll by one more way");
            }
        }
        let mut fds: [PollFd; 1024] = core::array::from_fn(|_| PollFd::new(outer, POLLIN));
        let timed = |what: &[u8], f: &mut dyn FnMut() -> isize| {
            let from = clock_us(CLOCK_MONOTONIC);
            let r = f();
            check(clock_us(CLOCK_MONOTONIC) - from < SOON_US, what);
            r
        };
        // Со сроком: и готовность, и подписка на пробуждение.
        for ms in [0, 50] {
            let r = timed(b"poll of 1024 equal epolls is quick", &mut || {
                syscall3(SYS_POLL, fds.as_mut_ptr() as usize, fds.len(), ms)
            });
            check(r == 0, b"nothing is ready");
        }
        let one = 1u64;
        let n = syscall3(SYS_WRITE, files[FILES - 1], &one as *const u64 as usize, 8);
        check(n == 8, b"eventfd write");
        let r = timed(b"poll of ready epolls is quick", &mut || {
            syscall3(SYS_POLL, fds.as_mut_ptr() as usize, fds.len(), usize::MAX)
        });
        check(
            r == 1024 && fds.iter().all(|p| p.revents == POLLIN),
            b"every record is ready",
        );
        let mut events = [0u32; 3 * 16];
        let r = timed(b"epoll_wait is quick", &mut || {
            syscall6(SYS_EPOLL_WAIT, outer, events.as_mut_ptr() as usize, 16, 0, 0, 0)
        });
        check(r == WAYS as isize, b"every way is reported");
        // `close` обходит подписки каждого epoll один раз, а не каждого `dup`.
        let mut dups = 0;
        while syscall3(SYS_DUP, inner, 0, 0) >= 0 {
            dups += 1;
        }
        check(dups > 900, b"epoll duplicated up to the fd limit");
        let r = timed(b"closing 50 of them is quick", &mut || {
            (0..50).fold(0, |r, i| r | syscall3(SYS_CLOSE, 900 + i, 0, 0))
        });
        check(r == 0, b"close");
    }
    exit(0)
}

static PARK: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static CTID: [core::sync::atomic::AtomicU32; 512] =
    [const { core::sync::atomic::AtomicU32::new(0) }; 512];

extern "C" fn parked(_: usize) -> ! {
    loop {
        futex_wait(&PARK, 0);
    }
}

fn limits() -> ! {
    let mut buf = [0u8; 32];
    // SAFETY: строки путей с нулём в конце в buf.
    let (dirs, r) = until_error(100_000, |i| unsafe {
        syscall3(SYS_MKDIR, path(b"/tmp/d", i, &mut buf), 0o755, 0)
    });
    check(r == -ENOSPC, b"tmpfs nodes: ENOSPC");
    for i in 0..dirs {
        // SAFETY: как выше.
        unsafe { syscall3(SYS_RMDIR, path(b"/tmp/d", i, &mut buf), 0, 0) };
    }

    let mut fds = [0usize; 1024];
    // SAFETY: создание сокетов без указателей.
    let (udp, r) = until_error(1024, |i| unsafe {
        let fd = syscall3(SYS_SOCKET, AF_INET, SOCK_DGRAM, 0);
        if fd >= 0 {
            fds[i] = fd as usize;
        }
        fd
    });
    check(
        r == -ENOBUFS && udp > 4,
        b"UDP sockets: ENOBUFS before the fd limit",
    );
    for &fd in &fds[..udp] {
        // SAFETY: закрытие своего дескриптора.
        unsafe { syscall3(SYS_CLOSE, fd, 0, 0) };
    }

    // TCP: буферы выделяет connect; закрытые соединения ещё держат их.
    let addr = [2u16, 9u16.to_be(), 0x000a, 0x0202, 0, 0, 0, 0]; // 10.0.2.2:9

    // Соединение, которое ещё устанавливается (SynSent): recv — EAGAIN, а не
    // 0 (конец потока), getpeername — ENOTCONN, как в Linux. Терминатор TLS
    // на быстром процессоре читал программу до SYN-ACK и закрывал соединение.
    {
        const SYS_RECVFROM: usize = 45;
        const SYS_GETPEERNAME: usize = 52;
        const ENOTCONN: isize = 107;
        const ECONNREFUSED: isize = 111;
        let mut buf = [0u8; 16];
        let mut peer = [0u8; 16];
        let mut len = 16u32;
        // SAFETY: адрес, буфер и длина — на стеке.
        let (connect, recv, name) = unsafe {
            let fd = syscall3(SYS_SOCKET, AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) as usize;
            let c = syscall3(SYS_CONNECT, fd, addr.as_ptr() as usize, 16);
            let r = syscall6(
                SYS_RECVFROM,
                fd,
                buf.as_mut_ptr() as usize,
                buf.len(),
                0,
                0,
                0,
            );
            let n = syscall3(
                SYS_GETPEERNAME,
                fd,
                peer.as_mut_ptr() as usize,
                &mut len as *mut u32 as usize,
            );
            syscall3(SYS_CLOSE, fd, 0, 0);
            (c, r, n)
        };
        // Между connect и recv хост мог уже ответить RST (порт 9 закрыт): на
        // нескольких ядрах вызовы идут через ядро 0, и сеть успевает
        // опроситься. Тогда recv — ECONNREFUSED, как в Linux; но не 0.
        check(
            connect == -EINPROGRESS
                && (recv == -EAGAIN || recv == -ECONNREFUSED)
                && name == -ENOTCONN,
            b"connecting socket: recv EAGAIN or ECONNREFUSED (not 0), getpeername ENOTCONN",
        );
    }
    // SAFETY: адрес — struct sockaddr_in на стеке.
    let (tcp, r) = until_error(1024, |i| unsafe {
        let fd = syscall3(SYS_SOCKET, AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        if fd < 0 {
            return fd;
        }
        fds[i] = fd as usize;
        let r = syscall3(SYS_CONNECT, fd as usize, addr.as_ptr() as usize, 16);
        if r == -EINPROGRESS { 0 } else { r }
    });
    check(r == -ENOBUFS && tcp > 4, b"TCP connects: ENOBUFS");
    for &fd in &fds[..=tcp.min(1023)] {
        // SAFETY: как выше.
        unsafe { syscall3(SYS_CLOSE, fd, 0, 0) };
    }

    // Дескрипторы: dup до предела таблицы (EMFILE), затем один epoll,
    // подписанный на все: таблица и список подписок растут без паники.
    {
        const SYS_DUP: usize = 32;
        const SYS_EPOLL_CREATE1: usize = 291;
        const SYS_EPOLL_CTL: usize = 233;
        const EMFILE: isize = 24;
        // SAFETY: вызовы без указателей.
        let ep = unsafe { syscall3(SYS_EPOLL_CREATE1, 0, 0, 0) };
        // SAFETY: как выше.
        let (dups, r) = until_error(2048, |i| unsafe {
            let fd = syscall3(SYS_DUP, 1, 0, 0);
            if fd >= 0 {
                fds[i] = fd as usize;
            }
            fd
        });
        check(
            ep >= 0 && r == -EMFILE && dups > 1000,
            b"fds: EMFILE at the table limit",
        );
        let ev = [1u32, 0, 0];
        // SAFETY: struct epoll_event на стеке.
        let (added, _) = until_error(dups, |i| unsafe {
            syscall6(
                SYS_EPOLL_CTL,
                ep as usize,
                1,
                fds[i],
                ev.as_ptr() as usize,
                0,
                0,
            )
        });
        check(added == dups, b"epoll: every fd subscribed");
        for &fd in fds[..dups].iter().chain([ep as usize].iter()) {
            // SAFETY: закрытие своего дескриптора.
            unsafe { syscall3(SYS_CLOSE, fd, 0, 0) };
        }
    }

    // Потоки: каждый спит на futex со своим стеком.
    const STACK: usize = 16 * 1024;
    // SAFETY: анонимная память под стеки.
    let stacks = unsafe {
        syscall6(
            SYS_MMAP,
            0,
            STACK * 512,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            usize::MAX,
            0,
        )
    };
    check(stacks > 0, b"mmap thread stacks");
    // SAFETY: у каждого потока свой стек и своё слово ctid.
    let (threads, r) = until_error(511, |i| unsafe {
        spawn_thread(
            stacks as usize + (i + 1) * STACK,
            0,
            CTID[i].as_ptr(),
            parked,
            i,
        )
    });
    check(
        r == -EAGAIN && threads >= 200,
        b"threads: EAGAIN at the process limit",
    );

    // Области: страницы через одну с разными правами не сливаются.
    // SAFETY: новые анонимные области, программа их не трогает.
    let (_, r) = until_error(100_000, |i| unsafe {
        let prot = if i % 2 == 0 {
            PROT_READ
        } else {
            PROT_READ | PROT_WRITE
        };
        syscall6(
            SYS_MMAP,
            0,
            4096,
            prot,
            MAP_PRIVATE | MAP_ANONYMOUS,
            usize::MAX,
            0,
        )
    });
    check(r == -ENOMEM, b"memory areas: ENOMEM");
    // SAFETY: выход всего процесса.
    unsafe { syscall3(SYS_EXIT_GROUP, 0, 0, 0) };
    exit(0)
}

/// Таймеры `timer_create`: каждый неверный аргумент —
/// ошибка вызова, предел — `EAGAIN`, а случайные вызовы из нескольких
/// потоков, выход потока с взведённым таймером и выход процесса с полным
/// набором ничего не ломают. Все сигналы заблокированы: таймер, сработавший
/// сразу, оставляет сигнал ждать, и программу он не завершает.
mod timers {
    use super::*;
    use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering::Relaxed};

    const SYS_RT_SIGPROCMASK: usize = 14;
    const SYS_RT_SIGTIMEDWAIT: usize = 128;
    const SYS_CREATE: usize = 222;
    const SYS_SETTIME: usize = 223;
    const SYS_DELETE: usize = 226;
    const BOOTTIME: usize = 7;
    const THREAD_ID: u32 = 4;
    /// Предел таймеров процесса (`posix_timer.rs`).
    const MAX: usize = 256;
    const RT: u32 = 40;
    const KERNEL: usize = 0xffff_8000_0000_0000;
    const WILD: [usize; 6] = [
        1,
        NONCANONICAL as usize,
        KERNEL,
        usize::MAX,
        usize::MAX - 15,
        0x7fff_ffff_fff8,
    ];

    fn event(value: u64, sig: u32, notify: u32, tid: u32) -> [u64; 8] {
        let mut e = [0u64; 8];
        e[0] = value;
        e[1] = u64::from(sig) | u64::from(notify) << 32;
        e[2] = u64::from(tid);
        e
    }

    fn raw_create(clock: usize, event: usize, out: usize) -> isize {
        // SAFETY: адреса проверяет ядро, запись — только в свой `out`.
        unsafe { syscall3(SYS_CREATE, clock, event, out) }
    }

    /// Таймер потоку `tid`: номер или ошибка.
    fn create(tid: u32, sig: u32, value: u64) -> isize {
        let (e, mut id) = (event(value, sig, THREAD_ID, tid), u32::MAX);
        let r = raw_create(BOOTTIME, e.as_ptr() as usize, &raw mut id as usize);
        if r == 0 { id as isize } else { r }
    }

    fn raw_set(id: usize, flags: usize, new: usize, old: usize) -> isize {
        // SAFETY: как в `raw_create`.
        unsafe { syscall6(SYS_SETTIME, id, flags, new, old, 0, 0) }
    }

    fn set(id: usize, flags: usize, spec: [i64; 4]) -> isize {
        raw_set(id, flags, spec.as_ptr() as usize, 0)
    }

    fn delete(id: usize) -> isize {
        // SAFETY: без указателей.
        unsafe { syscall3(SYS_DELETE, id, 0, 0) }
    }

    fn tid() -> u32 {
        // SAFETY: без аргументов.
        unsafe { syscall3(SYS_GETTID, 0, 0, 0) as u32 }
    }

    /// Маска сигналов: `how` — 0 добавить, 1 убрать, 2 заменить.
    fn mask(how: usize, set: u64) {
        // SAFETY: маска на стеке.
        unsafe { syscall6(SYS_RT_SIGPROCMASK, how, &raw const set as usize, 0, 8, 0, 0) };
    }

    /// Забирает ждущий сигнал `sig` за `ms`: его `si_value` или ошибка.
    fn wait_signal(sig: u32, ms: u64) -> Result<u64, isize> {
        let (set, ts) = (1u64 << (sig - 1), [ms / 1000, ms % 1000 * 1_000_000]);
        let mut info = [0u64; 16];
        // SAFETY: всё на стеке, siginfo_t — 128 байт.
        let r = unsafe {
            syscall6(
                SYS_RT_SIGTIMEDWAIT,
                &raw const set as usize,
                info.as_mut_ptr() as usize,
                ts.as_ptr() as usize,
                8,
                0,
                0,
            )
        };
        if r == sig as isize {
            Ok(info[3])
        } else {
            Err(r)
        }
    }

    fn arguments(me: u32) {
        let good = event(7, RT, THREAD_ID, me);
        let mut id = 0u32;
        let out = &raw mut id as usize;
        for clock in [0, 2, 3, 8, 9, 11, 1 << 32 | 7, usize::MAX] {
            check(
                raw_create(clock, good.as_ptr() as usize, out) == -EINVAL,
                b"timer_create: wrong clock",
            );
        }
        check(
            raw_create(BOOTTIME, 0, out) == -EINVAL,
            b"timer_create: no sigevent",
        );
        for sig in [0, 65, 1 << 31, u32::MAX] {
            check(create(me, sig, 0) == -EINVAL, b"timer_create: wrong signal");
        }
        for notify in [0, 1, 2, 3, 5, u32::MAX] {
            let e = event(0, RT, notify, me);
            check(
                raw_create(BOOTTIME, e.as_ptr() as usize, out) == -EINVAL,
                b"timer_create: wrong notify",
            );
        }
        for tid in [0, u32::MAX, i32::MAX as u32, 1 << 31, me + 1000] {
            check(
                create(tid, RT, 0) == -EINVAL,
                b"timer_create: not a thread of the process",
            );
        }
        for p in WILD {
            check(
                raw_create(BOOTTIME, p, out) == -EFAULT,
                b"timer_create: bad sigevent pointer",
            );
        }
        // Отказ на записи номера не оставляет таймера (иначе предел кончится).
        let mut leaked = false;
        for i in 0..MAX * 4 {
            leaked |= raw_create(BOOTTIME, good.as_ptr() as usize, WILD[i % WILD.len()]) != -EFAULT;
        }
        check(!leaked, b"timer_create: bad timerid pointer, 1024 times");
        check(
            create(me, RT, 7) == 0,
            b"timer_create: nothing was left, id 0",
        );

        for id in [1, MAX, u32::MAX as usize, 1 << 32, usize::MAX] {
            check(
                set(id, 0, [0, 0, 1, 0]) == -EINVAL,
                b"timer_settime: wrong id",
            );
            check(delete(id) == -EINVAL, b"timer_delete: wrong id");
        }
        for spec in [
            [0, 0, -1, 0],
            [0, 0, 0, -1],
            [0, 0, 0, 1_000_000_000],
            [0, 0, i64::MIN, i64::MIN],
            [-1, 0, 1, 0],
            [0, i64::MAX, 1, 0],
            [1, 0, 1, 0],
            [i64::MAX, 0, 0, 0],
        ] {
            check(
                set(0, 0, spec) == -EINVAL,
                b"timer_settime: wrong time or a period",
            );
        }
        check(
            raw_set(0, 0, 0, 0) == -EINVAL,
            b"timer_settime: no new value",
        );
        for p in WILD {
            check(
                raw_set(0, 0, p, 0) == -EFAULT,
                b"timer_settime: bad new pointer",
            );
        }
        // Сроки у края часов: таймер взведён и не срабатывает.
        for (flags, s) in [
            (0, i64::MAX),
            (1, i64::MAX),
            (0, 1 << 44),
            (1, 1 << 44),
            (usize::MAX, i64::MAX),
        ] {
            check(
                set(0, flags, [0, 0, s, 999_999_999]) == 0,
                b"timer_settime: a time beyond the clock",
            );
        }
        check(
            wait_signal(RT, 20) == Err(-EAGAIN),
            b"timer_settime: it does not fire",
        );
        let far = [0i64, 0, i64::MAX, 0];
        for p in WILD {
            check(
                raw_set(0, 0, far.as_ptr() as usize, p) == -EFAULT,
                b"timer_settime: bad old pointer",
            );
        }
        check(
            delete(0) == 0 && delete(0) == -EINVAL,
            b"timer_delete: once",
        );
    }

    fn limit(me: u32) {
        let (n, r) = until_error(MAX * 2, |_| create(me, RT, 0));
        check(
            n == MAX && r == -EAGAIN,
            b"timers: EAGAIN at the process limit",
        );
        check(
            delete(100) == 0 && create(me, RT, 0) == 100,
            b"timers: a freed id is reused",
        );
        let mut ok = true;
        for id in 0..MAX {
            ok &= delete(id) == 0;
        }
        check(ok, b"timers: all deleted");
    }

    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: usize) -> usize {
            // xorshift64*
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32) as usize % n
        }
    }

    /// Случайный срок: снять, уже прошёл, вот-вот, никогда, неверный.
    fn spec(rng: &mut Rng) -> ([i64; 4], bool) {
        let v = match rng.below(8) {
            0 => [0, 0],
            1 => [0, 1],
            2..=4 => [0, rng.below(3_000_000) as i64],
            5 => [rng.below(1 << 20) as i64, 0],
            6 => [i64::MAX - rng.below(4) as i64, 999_999_999],
            _ => [-1, 0],
        };
        ([0, 0, v[0], v[1]], v[0] >= 0)
    }

    /// Случайные вызовы одного потока: каждый ответ сверяется с моделью.
    fn model(me: u32, seed: u64) {
        let mut rng = Rng(seed);
        let mut live = [false; MAX];
        for _ in 0..10_000 {
            let id = rng.below(MAX + 8);
            let known = live.get(id).copied().unwrap_or(false);
            let ok = match rng.below(8) {
                0..=2 => {
                    // Меньше сигналов, чем таймеров: один номер — у многих.
                    let sig = [RT, RT + 1, 64, 1, SIGUSR1 as u32][rng.below(5)];
                    let r = create(me, sig, id as u64);
                    match live.iter().position(|l| !l) {
                        Some(free) => {
                            live[free] = true;
                            r == free as isize
                        }
                        None => r == -EAGAIN,
                    }
                }
                3 => {
                    let r = delete(id);
                    if known {
                        live[id] = false;
                    }
                    r == if known { 0 } else { -EINVAL }
                }
                _ => {
                    let (s, valid) = spec(&mut rng);
                    let want = if known && valid { 0 } else { -EINVAL };
                    set(id, rng.below(2), s) == want
                }
            };
            if !ok {
                check(false, b"timers: a random call disagrees with the model");
            }
        }
        check(true, b"timers: 10000 random calls agree with the model");
        for (id, live) in live.iter().enumerate() {
            if *live {
                delete(id);
            }
        }
        // После бури таймер по-прежнему точен: свой сигнал и своё значение.
        for sig in [RT, RT + 1] {
            while wait_signal(sig, 0).is_ok() {}
        }
        let id = create(me, RT, 0xdead_beef_1234_5678);
        check(
            id == 0 && set(0, 0, [0, 0, 0, 1_000_000]) == 0,
            b"timers: armed after the storm",
        );
        check(
            wait_signal(RT, 5000) == Ok(0xdead_beef_1234_5678),
            b"timers: si_value is its own",
        );
        check(delete(0) == 0, b"timers: deleted after the storm");
    }

    const STACK: usize = 16 * 1024;
    static DONE: AtomicU32 = AtomicU32::new(0);
    static ODD: AtomicUsize = AtomicUsize::new(0);

    fn stack() -> usize {
        let p = mmap(
            0,
            STACK,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
        );
        check(p > 0, b"mmap a thread stack");
        p as usize + STACK
    }

    fn leave() -> ! {
        // SAFETY: завершает только этот поток.
        unsafe { syscall3(SYS_EXIT, 0, 0, 0) };
        exit(1)
    }

    /// Поток взводит таймер себе и выходит, не дожидаясь срока.
    extern "C" fn short(ns: usize) -> ! {
        let id = create(tid(), RT, 0);
        if id < 0 || set(id as usize, 0, [0, 0, 0, ns as i64]) != 0 {
            ODD.fetch_add(1, Relaxed);
        }
        leave()
    }

    fn exits(me: u32) {
        let top = stack();
        for i in 0..MAX {
            CTID[0].store(1, Relaxed);
            // SAFETY: стек свободен: прошлый поток уже завершился.
            let t = unsafe { spawn_thread(top, 0, CTID[0].as_ptr(), short, 1 + i * 8_000) };
            if t <= 0 {
                check(false, b"timers: thread started");
            }
            while CTID[0].load(Relaxed) != 0 {
                futex_wait(&CTID[0], 1);
            }
            if create(t as u32, RT, 0) != -EINVAL {
                check(false, b"timers: no timer for a finished thread");
            }
        }
        check(
            ODD.load(Relaxed) == 0,
            b"timers: 256 threads left with an armed timer",
        );
        sleep_ms(20);
        check(
            wait_signal(RT, 0) == Err(-EAGAIN),
            b"timers: their signals reach nobody else",
        );
        // Таймер без потока остаётся таймером: взводится и удаляется.
        let mut ok = true;
        for id in 0..MAX {
            ok &= set(id, 0, [0, 0, 0, 1]) == 0 && set(id, 0, [0, 0, 5, 0]) == 0 && delete(id) == 0;
        }
        check(
            ok && create(me, RT, 0) == 0 && delete(0) == 0,
            b"timers: orphans rearmed and deleted",
        );
    }

    static TIDS: [AtomicU32; 4] = [const { AtomicU32::new(0) }; 4];

    /// Случайные вызовы над общими таймерами: допустима любая из своих ошибок.
    fn shared(rng: &mut Rng, calls: usize) {
        for _ in 0..calls {
            let r = match rng.below(6) {
                0 | 1 => create(
                    TIDS[rng.below(4)].load(Relaxed),
                    RT + rng.below(2) as u32,
                    1,
                )
                .min(0),
                2 => delete(rng.below(MAX)),
                _ => set(rng.below(MAX), rng.below(2), spec(rng).0),
            };
            if ![0, -EINVAL, -EAGAIN].contains(&r) {
                ODD.fetch_add(1, Relaxed);
            }
        }
    }

    extern "C" fn worker(i: usize) -> ! {
        TIDS[i].store(tid(), Relaxed);
        shared(&mut Rng(0x9e37_79b9_7f4a_7c15 ^ i as u64), 8_000);
        DONE.fetch_add(1, Relaxed);
        leave()
    }

    fn threads(me: u32) {
        TIDS[0].store(me, Relaxed);
        for (i, ctid) in CTID.iter().enumerate().take(4).skip(1) {
            ctid.store(1, Relaxed);
            // SAFETY: у каждого потока свой стек и своё слово ctid.
            let t = unsafe { spawn_thread(stack(), 0, ctid.as_ptr(), worker, i) };
            check(t > 0, b"timers: worker started");
        }
        shared(&mut Rng(0x1234_5678_9abc_def1), 8_000);
        for ctid in CTID.iter().take(4).skip(1) {
            while ctid.load(Relaxed) != 0 {
                futex_wait(ctid, 1);
            }
        }
        check(
            DONE.load(Relaxed) == 3 && ODD.load(Relaxed) == 0,
            b"timers: 32000 calls from 4 threads over the same timers",
        );
        for id in 0..MAX {
            delete(id);
        }
        check(
            create(me, RT, 0) == 0 && delete(0) == 0,
            b"timers: none left",
        );
    }

    static HITS: AtomicUsize = AtomicUsize::new(0);

    extern "C" fn on_signal(_: usize) {
        HITS.fetch_add(1, Relaxed);
    }

    #[unsafe(naked)]
    extern "C" fn sigreturn() {
        core::arch::naked_asm!("mov eax, 15", "syscall", "ud2")
    }

    /// Полный набор таймеров срабатывает, пока поток зовёт те же вызовы.
    fn storm(me: u32) {
        let act = [
            on_signal as *const () as u64,
            SA_RESTORER,
            sigreturn as *const () as u64,
            0,
        ];
        // SAFETY: struct kernel_sigaction на стеке.
        let r = unsafe { syscall6(SYS_RT_SIGACTION, SIGUSR1, act.as_ptr() as usize, 0, 8, 0, 0) };
        check(r == 0, b"rt_sigaction SIGUSR1");
        while wait_signal(SIGUSR1 as u32, 0).is_ok() {}
        mask(1, 1 << (SIGUSR1 - 1));
        for _ in 0..MAX {
            create(me, SIGUSR1 as u32, 0);
        }
        let mut ok = true;
        for round in 0..8 {
            for id in 0..MAX {
                ok &= set(
                    id,
                    0,
                    [0, 0, 0, 1 + ((id * 37 + round) % 64) as i64 * 20_000],
                ) == 0;
            }
        }
        sleep_ms(20);
        mask(0, 1 << (SIGUSR1 - 1));
        check(
            ok && HITS.load(Relaxed) >= 8,
            b"timers: 256 timers fire into a handler",
        );
    }

    pub fn run() -> ! {
        mask(2, u64::MAX);
        let me = tid();
        arguments(me);
        limit(me);
        model(me, 0x5eed_0f71_3e25);
        let mut seed = [0u8; 8];
        check(random(&mut seed), b"getrandom");
        let seed = u64::from_le_bytes(seed) | 1;
        let mut digits = [0u8; 20];
        write(1, b"seed ");
        write(1, fmt_u64(seed, &mut digits));
        write(1, b"\n");
        model(me, seed);
        exits(me);
        threads(me);
        storm(me);
        // Процесс выходит с полным набором: сроки — и до конца выхода, и после.
        for id in 0..MAX {
            set(id, 0, [0, 0, 0, id as i64 * 2_000_000]);
        }
        write(1, b"timers done\n");
        exit(0)
    }
}

extern "C" fn restorer() {}

const SA_NODEFER: u64 = 0x4000_0000;
const SA_RESETHAND: u64 = 0x8000_0000;
const SIGSEGV: usize = 11;

/// Обработчик SIGSEGV: действие уже сброшено (SA_RESETHAND), сигнал
/// повторяется и завершает процесс.
extern "C" fn reraise(_sig: usize) {
    // SAFETY: простые вызовы без указателей.
    let pid = unsafe { syscall3(SYS_GETPID, 0, 0, 0) } as usize;
    // SAFETY: как выше.
    unsafe { syscall3(SYS_TGKILL, pid, pid, SIGSEGV) };
    write(1, b"not reached after re-raise\n");
    exit(0)
}

/// Страниц в файле из дыр: вдвое больше `data_mib` владельца.
const HOLES: usize = 4096;
const HOLES_FILE: &core::ffi::CStr = c"/data/holes";

fn open_or_die(path: &core::ffi::CStr, flags: usize) -> usize {
    // SAFETY: путь — строка с нулём в конце.
    let fd = unsafe { syscall3(SYS_OPEN, path.as_ptr() as usize, flags, 0o600) };
    check(fd >= 0, b"open the file in /data");
    fd as usize
}

fn dig() -> ! {
    let fd = open_or_die(HOLES_FILE, O_RDWR | O_CREAT);
    // SAFETY: только номер файла и длина.
    let r = unsafe { syscall3(SYS_FTRUNCATE, fd, HOLES * 4096, 0) };
    check(r == 0, b"a file of holes");
    exit(0)
}

/// Читает дыры чужого файла: платит читатель, и на пределе его `tmp_mib` ядро
/// его завершает.
fn holes() -> ! {
    let fd = open_or_die(HOLES_FILE, O_RDONLY);
    // SAFETY: новое отображение файла, чтение в его пределах.
    unsafe {
        let at = syscall6(SYS_MMAP, 0, HOLES * 4096, PROT_READ, MAP_SHARED, fd, 0);
        check(at > 0, b"map the file of holes");
        for page in 0..HOLES {
            ((at as usize + page * 4096) as *const u8).read_volatile();
            if page % 256 == 255 {
                write(1, b"holes: one more MiB\n");
            }
        }
    }
    check(false, b"holes: the reader pays for the pages");
    exit(1)
}

/// Пишет по байту в страницу, пока есть место: сколько страниц поместилось.
fn pages_until_full(fd: usize) -> usize {
    for page in 0..HOLES {
        // SAFETY: буфер из одного байта.
        let r = unsafe {
            syscall6(SYS_PWRITE64, fd, b"x".as_ptr() as usize, 1, page * 4096, 0, 0)
        };
        if r != 1 {
            check(r == -28, b"fill: ENOSPC at the limit");
            return page;
        }
    }
    HOLES
}

/// `data_mib = 8` — 2048 страниц вместе с листьями и прочими файлами области.
fn fill_own() -> ! {
    let own = |n: usize| (1900..2048).contains(&n);
    let (other, dug) = (open_or_die(c"/data/other", O_RDWR | O_CREAT), open_or_die(HOLES_FILE, O_RDWR));
    // SAFETY: только номер файла и длина.
    let empty = |fd: usize| unsafe { syscall3(SYS_FTRUNCATE, fd, 0, 0) } == 0;
    check(own(pages_until_full(other)), b"fill: the reader took nothing");
    check(empty(other), b"fill: empty the other file");
    // Страницы, которые оплатил читатель, при записи переходят к владельцу.
    check(own(pages_until_full(dug)), b"fill: written pages are paid by the owner");
    check(empty(dug) && own(pages_until_full(other)), b"fill: the place came back");
    check(empty(other), b"fill: empty the other file again");
    exit(0)
}

fn refault() -> ! {
    let act = [
        reraise as *const () as u64,
        SA_RESTORER | SA_NODEFER | SA_RESETHAND,
        restorer as *const () as u64,
        0,
    ];
    // SAFETY: struct kernel_sigaction на стеке.
    let r = unsafe { syscall6(SYS_RT_SIGACTION, SIGSEGV, act.as_ptr() as usize, 0, 8, 0, 0) };
    check(r == 0, b"rt_sigaction SIGSEGV with SA_RESETHAND");
    // SAFETY: намеренно недопустимое чтение — исключение для обработчика.
    let v = unsafe { core::ptr::read_volatile(core::ptr::dangling::<u64>()) };
    exit(v as usize)
}

fn bad_handler() -> ! {
    let act = [NONCANONICAL, SA_RESTORER, restorer as *const () as u64, 0];
    // SAFETY: struct kernel_sigaction на стеке.
    let r = unsafe { syscall6(SYS_RT_SIGACTION, SIGUSR1, act.as_ptr() as usize, 0, 8, 0, 0) };
    check(r == 0, b"rt_sigaction with non-canonical handler");
    // SAFETY: простой вызов без указателей.
    let pid = unsafe { syscall3(SYS_GETPID, 0, 0, 0) } as usize;
    // SAFETY: как выше.
    unsafe { syscall3(SYS_TGKILL, pid, pid, SIGUSR1) };
    write(1, b"not reached\n");
    exit(0)
}
