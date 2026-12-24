//! Этап 2: виртуальная память — brk, mmap (в том числе резерв на гигабайты с
//! MAP_NORESERVE), страницы по обращению, mprotect, munmap, MADV_DONTNEED,
//! исполнение кода из страницы RWX (как JIT), освобождение памяти.
#![no_std]
#![no_main]

use wsos_userland::*;

const MIB: usize = 1024 * 1024;
const GIB: usize = 1024 * MIB;

/// Вызовы над десятками таблиц страниц ядро выполняет порциями: сделано должно
/// быть всё, до последней страницы, а соседнее — остаться целым.
///
/// # Safety
/// Других потоков у программы нет.
unsafe fn in_pieces() {
    const SPAN: usize = 160 * MIB;
    // По странице у начала и конца каждых 2 МиБ: все таблицы заняты.
    let places = || (0..SPAN).step_by(2 * MIB).flat_map(|at| [at, at + 2 * MIB - 4096]);
    let rw = PROT_READ | PROT_WRITE;
    let anon = MAP_PRIVATE | MAP_ANONYMOUS;
    // SAFETY: системные вызовы с проверкой результатов; память — только своя.
    unsafe {
        let base = mmap(0, SPAN + 8192, rw, anon | MAP_NORESERVE);
        check(base > 0, b"mmap 160 MiB");
        let edge = base as *mut u64;
        let last = (base as usize + SPAN + 4096) as *mut u64;
        let a = base as usize + 4096;
        edge.write_volatile(11);
        last.write_volatile(22);
        let fill = |v: u64| places().for_each(|at| ((a + at) as *mut u64).write_volatile(v));
        let all = |v: u64| places().all(|at| ((a + at) as *const u64).read_volatile() == v);

        fill(1);
        check(
            syscall3(SYS_MPROTECT, a, SPAN, PROT_READ) == 0 && all(1),
            b"mprotect 160 MiB keeps data",
        );
        check(syscall3(SYS_MPROTECT, a, SPAN, rw) == 0, b"mprotect it back");
        fill(2);
        check(
            syscall3(SYS_MADVISE, a, SPAN, MADV_DONTNEED) == 0 && all(0),
            b"MADV_DONTNEED empties 160 MiB",
        );
        fill(3);
        check(
            mmap(a, SPAN, rw, anon | MAP_FIXED | MAP_NORESERVE) as usize == a && all(0),
            b"MAP_FIXED over 160 MiB gives new pages",
        );
        fill(4);
        check(
            syscall6(SYS_MREMAP, a, SPAN, 4096, 0, 0, 0) as usize == a
                && (a as *const u64).read_volatile() == 4,
            b"mremap shrinks 160 MiB",
        );
        check(
            mmap(a, SPAN, rw, anon | MAP_FIXED | MAP_NORESERVE) as usize == a && all(0),
            b"the cut part was free",
        );
        fill(5);
        check(syscall3(SYS_MUNMAP, a, SPAN, 0) == 0, b"munmap 160 MiB");
        check(
            edge.read_volatile() == 11 && last.read_volatile() == 22,
            b"the neighbours are intact",
        );
        syscall3(SYS_MUNMAP, a - 4096, SPAN + 8192, 0);

        let heap = (syscall3(SYS_BRK, 0, 0, 0) as usize).next_multiple_of(4096);
        let grown = syscall3(SYS_BRK, heap + SPAN, 0, 0) as usize == heap + SPAN;
        check(grown, b"brk grows by 160 MiB");
        for at in places() {
            ((heap + at) as *mut u64).write_volatile(6);
        }
        check(
            syscall3(SYS_BRK, heap, 0, 0) as usize == heap,
            b"brk shrinks by 160 MiB",
        );
        syscall3(SYS_BRK, heap + SPAN, 0, 0);
        check(
            places().all(|at| ((heap + at) as *const u64).read_volatile() == 0),
            b"the heap grows again with zeroes",
        );
    }
}

#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    // SAFETY: системные вызовы с проверкой результатов; память программы.
    unsafe {
        // brk: куча растёт, новая память обнулена и доступна для записи.
        let base = syscall3(SYS_BRK, 0, 0, 0) as usize;
        let end = syscall3(SYS_BRK, base + 3 * MIB, 0, 0) as usize;
        check(end == base + 3 * MIB, b"brk grows the heap");
        let heap = base as *mut u64;
        check(heap.read_volatile() == 0, b"new heap is zeroed");
        heap.add(MIB / 8).write_volatile(0xfeed);
        check(
            heap.add(MIB / 8).read_volatile() == 0xfeed,
            b"heap is writable",
        );
        check(
            syscall3(SYS_BRK, base + MIB, 0, 0) as usize == base + MIB,
            b"brk shrinks the heap",
        );

        // Резерв как у Bun: 8 ГиБ PROT_NONE + MAP_NORESERVE, потом 1 МиБ в начале — RW.
        let reserve = mmap(
            0,
            8 * GIB,
            PROT_NONE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
        );
        check(reserve > 0, b"mmap 8 GiB PROT_NONE NORESERVE");
        let r = reserve as usize;
        check(
            syscall3(SYS_MPROTECT, r, MIB, PROT_READ | PROT_WRITE) == 0,
            b"mprotect part of the reserve RW",
        );
        let words = r as *mut u64;
        let mut sum = 0u64;
        for i in (0..MIB / 8).step_by(512) {
            sum += words.add(i).read_volatile();
            words.add(i).write_volatile(i as u64);
        }
        check(sum == 0, b"pages on demand are zeroed");
        let mut ok = true;
        for i in (0..MIB / 8).step_by(512) {
            ok &= words.add(i).read_volatile() == i as u64;
        }
        check(ok, b"pages keep their data");

        // PROT_NONE сохраняет данные: снять права и вернуть.
        check(
            syscall3(SYS_MPROTECT, r, MIB, PROT_NONE) == 0,
            b"mprotect PROT_NONE",
        );
        check(
            syscall3(SYS_MPROTECT, r, MIB, PROT_READ | PROT_WRITE) == 0,
            b"mprotect back to RW",
        );
        check(
            words.add(512).read_volatile() == 512,
            b"data survives PROT_NONE",
        );

        // MADV_DONTNEED: страница снова нулевая.
        check(
            syscall3(SYS_MADVISE, r, 4096, MADV_DONTNEED) == 0,
            b"madvise DONTNEED",
        );
        check(
            words.read_volatile() == 0 && words.add(512).read_volatile() == 512,
            b"DONTNEED zeroes only its range",
        );

        // MAP_FIXED поверх части резерва.
        let fixed = mmap(
            r + 4 * MIB,
            64 * 1024,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
        );
        check(
            fixed as usize == r + 4 * MIB,
            b"mmap MAP_FIXED inside the reserve",
        );
        (fixed as *mut u8).write_volatile(1);

        // Код в странице RWX (JIT): mov eax, 42; ret.
        let jit = mmap(
            0,
            4096,
            PROT_READ | PROT_WRITE | PROT_EXEC,
            MAP_PRIVATE | MAP_ANONYMOUS,
        ) as *mut u8;
        check(jit as isize > 0, b"mmap RWX");
        for (i, b) in [0xb8u8, 42, 0, 0, 0, 0xc3].iter().enumerate() {
            jit.add(i).write_volatile(*b);
        }
        let f: extern "C" fn() -> u32 = core::mem::transmute(jit);
        check(f() == 42, b"execute code from an RWX page");

        // Много страниц и munmap: память возвращается (ядро считает user_pages).
        let big = mmap(
            0,
            32 * MIB,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
        );
        check(big > 0, b"mmap 32 MiB");
        for off in (0..32 * MIB).step_by(4096) {
            (big as *mut u8).add(off).write_volatile(1);
        }
        check(
            syscall3(SYS_MUNMAP, big as usize, 32 * MIB, 0) == 0,
            b"munmap 32 MiB",
        );

        // mremap: рост на месте (за областью свободно), данные сохраняются;
        // уменьшение; перенос не поддерживается (ENOMEM).
        let grow = mmap(
            0,
            3 * MIB,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
        ) as usize;
        syscall3(SYS_MUNMAP, grow + MIB, 2 * MIB, 0);
        (grow as *mut u64).write_volatile(77);
        let r2 = syscall6(SYS_MREMAP, grow, MIB, 2 * MIB, 1, 0, 0);
        check(r2 as usize == grow, b"mremap grows in place");
        (grow as *mut u8).add(2 * MIB - 1).write_volatile(1);
        check(
            (grow as *const u64).read_volatile() == 77,
            b"mremap keeps data",
        );
        check(
            syscall6(SYS_MREMAP, grow, 2 * MIB, 4096, 0, 0, 0) as usize == grow,
            b"mremap shrinks",
        );
        check(
            syscall3(SYS_MUNMAP, grow, 4096, 0) == 0,
            b"munmap after mremap",
        );
        check(
            syscall3(SYS_MUNMAP, r, 8 * GIB, 0) == 0,
            b"munmap the reserve",
        );
        in_pieces();
    }
    write(1, b"vm done\n");
    exit(0)
}
