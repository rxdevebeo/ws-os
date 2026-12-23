//! Этап 4: файлы — open/openat, read, pread64, lseek, fstat/stat, getdents64,
//! readlink, символьные ссылки, getcwd/chdir, access, mmap файла, синтетические
//! /proc/self/maps и /dev/urandom, writev в stdout, ошибка ENOENT; запись (tmpfs):
//! создание, запись, дописывание, переименование, удаление, каталоги, копия
//! файла архива при записи; sendfile в UDP-сокет без адреса.
#![no_std]
#![no_main]

use wsos_userland::*;

const SYS_OPEN: usize = 2;
const SYS_CLOSE: usize = 3;
const SYS_STAT: usize = 4;
const SYS_FSTAT: usize = 5;
const SYS_LSEEK: usize = 8;
const SYS_PREAD64: usize = 17;
const SYS_WRITEV: usize = 20;
const SYS_PREADV: usize = 295;
const SYS_PWRITEV: usize = 296;
const SYS_ACCESS: usize = 21;
const SYS_GETCWD: usize = 79;
const SYS_CHDIR: usize = 80;
const SYS_READLINK: usize = 89;
const SYS_GETDENTS64: usize = 217;
const SYS_READ: usize = 0;
const SYS_WRITE: usize = 1;
const SYS_RENAME: usize = 82;
const SYS_MKDIR: usize = 83;
const SYS_RMDIR: usize = 84;
const SYS_UNLINK: usize = 87;
const SYS_FTRUNCATE: usize = 77;
const SYS_SENDFILE: usize = 40;
const SYS_SOCKET: usize = 41;
const AF_INET: usize = 2;
const SOCK_DGRAM: usize = 2;
const O_RDWR: usize = 2;
const O_CREAT: usize = 0o100;
const O_EXCL: usize = 0o200;
const O_TRUNC: usize = 0o1000;
const O_APPEND: usize = 0o2000;
const O_RDONLY: usize = 0;
const O_WRONLY: usize = 1;
const O_DIRECTORY: usize = 0o200000;
const MOTD: &[u8] = b"Hello from the WS-OS rootfs!\n";

fn open(path: &[u8], flags: usize) -> isize {
    // SAFETY: путь — строка с нулём в конце.
    unsafe { syscall3(SYS_OPEN, path.as_ptr() as usize, flags, 0o644) }
}

fn fwrite(fd: isize, data: &[u8]) -> isize {
    // SAFETY: буфер программы.
    unsafe { syscall3(SYS_WRITE, fd as usize, data.as_ptr() as usize, data.len()) }
}

/// Две порции ядра и ещё немного.
const LONG: usize = (2 << 20) + 5000;
static mut LONG_DATA: [u8; LONG] = [0; LONG];

fn path_call(nr: usize, a: &[u8], b: &[u8]) -> isize {
    // SAFETY: пути — строки с нулём в конце.
    unsafe { syscall3(nr, a.as_ptr() as usize, b.as_ptr() as usize, 0o755) }
}

fn read(fd: usize, buf: &mut [u8]) -> isize {
    // SAFETY: буфер программы.
    unsafe { syscall3(SYS_READ, fd, buf.as_mut_ptr() as usize, buf.len()) }
}

#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    // SAFETY: системные вызовы с буферами программы.
    unsafe {
        let fd = open(b"/etc/motd\0", O_RDONLY);
        check(fd >= 3, b"open /etc/motd");
        let mut buf = [0u8; 128];
        let n = read(fd as usize, &mut buf);
        check(
            n as usize == MOTD.len() && &buf[..n as usize] == MOTD,
            b"read the whole file",
        );
        check(
            read(fd as usize, &mut buf) == 0,
            b"read at end of file returns 0",
        );
        check(
            syscall3(SYS_LSEEK, fd as usize, 6, 0) == 6,
            b"lseek SEEK_SET",
        );
        let n = read(fd as usize, &mut buf[..4]);
        check(n == 4 && &buf[..4] == b"from", b"read after lseek");
        let n = syscall6(
            SYS_PREAD64,
            fd as usize,
            buf.as_mut_ptr() as usize,
            5,
            0,
            0,
            0,
        );
        check(n == 5 && &buf[..5] == b"Hello", b"pread64 at offset 0");
        let mut st = [0u64; 18];
        check(
            syscall3(SYS_FSTAT, fd as usize, st.as_mut_ptr() as usize, 0) == 0,
            b"fstat",
        );
        let mode = st[3] as u32;
        check(
            st[6] == MOTD.len() as u64 && mode & 0o170000 == 0o100000,
            b"fstat size and regular file",
        );

        // mmap файла: данные совпадают, за концом файла — нули.
        let p = syscall6(SYS_MMAP, 0, 4096, PROT_READ, MAP_PRIVATE, fd as usize, 0) as *const u8;
        check((p as isize) > 0, b"mmap a file");
        check(
            core::slice::from_raw_parts(p, MOTD.len()) == MOTD && *p.add(MOTD.len()) == 0,
            b"file mapping holds the file data",
        );
        check(syscall3(SYS_CLOSE, fd as usize, 0, 0) == 0, b"close");
        check(
            syscall3(SYS_CLOSE, fd as usize, 0, 0) == -9,
            b"close twice is EBADF",
        );

        // Символьная ссылка и readlink.
        let fd = open(b"/etc/link\0", O_RDONLY);
        check(
            fd >= 0 && read(fd as usize, &mut buf) as usize == MOTD.len(),
            b"open through a symlink",
        );
        syscall3(SYS_CLOSE, fd as usize, 0, 0);
        let n = syscall3(
            SYS_READLINK,
            c"/etc/link".as_ptr() as usize,
            buf.as_mut_ptr() as usize,
            buf.len(),
        );
        check(n == 4 && &buf[..4] == b"motd", b"readlink");
        check(
            syscall3(
                SYS_STAT,
                c"/etc/sub/../motd".as_ptr() as usize,
                st.as_mut_ptr() as usize,
                0,
            ) == 0
                && st[6] == MOTD.len() as u64,
            b"stat with ..",
        );

        // Каталог: getdents64 видит файлы, ссылку и подкаталог.
        let dir = open(b"/etc\0", O_RDONLY | O_DIRECTORY);
        check(dir >= 0, b"open a directory");
        let mut dents = [0u8; 1024];
        let n = syscall3(
            SYS_GETDENTS64,
            dir as usize,
            dents.as_mut_ptr() as usize,
            dents.len(),
        ) as usize;
        let mut found = 0;
        let mut off = 0;
        while off < n {
            let reclen = u16::from_le_bytes([dents[off + 16], dents[off + 17]]) as usize;
            let name = &dents[off + 19..off + reclen];
            let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())];
            if name == b"motd" || name == b"link" || name == b"sub" {
                found += 1;
            }
            off += reclen;
        }
        check(found == 3, b"getdents64 lists motd, link and sub");
        check(
            syscall3(
                SYS_GETDENTS64,
                dir as usize,
                dents.as_mut_ptr() as usize,
                dents.len(),
            ) == 0,
            b"getdents64 end",
        );

        // cwd и относительные пути.
        check(
            syscall3(SYS_CHDIR, c"/etc/sub".as_ptr() as usize, 0, 0) == 0,
            b"chdir",
        );
        let n = syscall3(SYS_GETCWD, buf.as_mut_ptr() as usize, buf.len(), 0);
        check(n == 9 && &buf[..8] == b"/etc/sub", b"getcwd");
        let fd = open(b"a.txt\0", O_RDONLY);
        check(
            fd >= 0 && read(fd as usize, &mut buf) == 2 && &buf[..2] == b"A\n",
            b"open a relative path",
        );

        // Ошибки.
        check(open(b"/nope\0", O_RDONLY) == -2, b"missing file is ENOENT");
        check(
            open(b"/proc/self/maps\0", O_WRONLY) == -13,
            b"writing a synthetic file is EACCES",
        );

        // Запись (tmpfs).
        let fd = open(b"/tmp/new.txt\0", O_RDWR | O_CREAT | O_EXCL);
        check(
            fd >= 3 && fwrite(fd, b"hello ") == 6 && fwrite(fd, b"tmpfs") == 5,
            b"create and write a file",
        );
        check(
            open(b"/tmp/new.txt\0", O_RDWR | O_CREAT | O_EXCL) == -17,
            b"O_EXCL on an existing file is EEXIST",
        );
        let fd2 = open(b"/tmp/new.txt\0", O_RDONLY);
        let n = read(fd2 as usize, &mut buf);
        check(
            n == 11 && &buf[..11] == b"hello tmpfs",
            b"read back through another descriptor",
        );
        let fa = open(b"/tmp/new.txt\0", O_WRONLY | O_APPEND);
        check(fwrite(fa, b"!") == 1, b"O_APPEND write");
        check(
            syscall3(
                SYS_STAT,
                c"/tmp/new.txt".as_ptr() as usize,
                st.as_mut_ptr() as usize,
                0,
            ) == 0
                && st[6] == 12,
            b"stat size after append",
        );
        check(
            syscall3(SYS_FTRUNCATE, fd as usize, 5, 0) == 0
                && syscall3(SYS_FSTAT, fd2 as usize, st.as_mut_ptr() as usize, 0) == 0
                && st[6] == 5,
            b"ftruncate",
        );
        check(
            path_call(SYS_MKDIR, b"/tmp/d\0", b"") == 0
                && path_call(SYS_MKDIR, b"/tmp/d\0", b"") == -17,
            b"mkdir, then EEXIST",
        );
        check(
            path_call(SYS_RENAME, b"/tmp/new.txt\0", b"/tmp/d/moved.txt\0") == 0,
            b"rename into a directory",
        );
        check(
            open(b"/tmp/new.txt\0", O_RDONLY) == -2 && open(b"/tmp/d/moved.txt\0", O_RDONLY) >= 0,
            b"renamed file is at the new path",
        );
        check(
            path_call(SYS_RMDIR, b"/tmp/d\0", b"") == -39,
            b"rmdir of a non-empty directory is ENOTEMPTY",
        );
        check(
            path_call(SYS_UNLINK, b"/tmp/d/moved.txt\0", b"") == 0
                && path_call(SYS_RMDIR, b"/tmp/d\0", b"") == 0,
            b"unlink and rmdir",
        );
        check(
            syscall3(SYS_LSEEK, fd2 as usize, 0, 0) == 0 && read(fd2 as usize, &mut buf) == 5,
            b"unlinked file stays readable while open",
        );
        let fm = open(b"/etc/motd\0", O_WRONLY | O_TRUNC);
        check(
            fm >= 3 && fwrite(fm, b"changed\n") == 8,
            b"write to an archive file (copied to memory)",
        );
        let fm = open(b"/etc/motd\0", O_RDONLY);
        check(
            read(fm as usize, &mut buf) == 8 && &buf[..8] == b"changed\n",
            b"archive file shows the new content",
        );
        check(
            syscall3(SYS_ACCESS, c"/bin/files".as_ptr() as usize, 1, 0) == 0,
            b"access X_OK on a program",
        );

        // Синтетические файлы.
        let fd = open(b"/proc/self/maps\0", O_RDONLY);
        let mut maps = [0u8; 2048];
        let n = read(fd as usize, &mut maps) as usize;
        let text = &maps[..n];
        check(
            n > 0 && text.windows(4).any(|w| w == b"r-xp"),
            b"/proc/self/maps lists an executable area",
        );
        let fd = open(b"/dev/urandom\0", O_RDONLY);
        let mut r = [0u8; 16];
        check(
            read(fd as usize, &mut r) == 16 && r.iter().any(|&b| b != 0),
            b"/dev/urandom gives random bytes",
        );

        // writev в stdout, как printf в musl.
        let parts: [&[u8]; 2] = [b"writev ", b"works\n"];
        let iov = [
            parts[0].as_ptr() as usize,
            parts[0].len(),
            parts[1].as_ptr() as usize,
            parts[1].len(),
        ];
        check(
            syscall3(SYS_WRITEV, 1, iov.as_ptr() as usize, 2) == 13,
            b"writev to stdout",
        );

        // Больше мегабайта за вызов: файл пишется и читается целиком, как в
        // Linux. Короткую запись LMDB считает отказом диска.
        let long = &raw mut LONG_DATA;
        let long = &mut *long;
        for (i, b) in long.iter_mut().enumerate() {
            *b = (i / 4096 + i) as u8;
        }
        let fd = open(b"/tmp/long\0", O_RDWR | O_CREAT | O_TRUNC);
        check(fwrite(fd, long) == LONG as isize, b"a long write is whole");
        let half = LONG / 2 + 3;
        let iov = [long.as_ptr() as usize, half, long.as_ptr() as usize + half, LONG - half];
        let at = |nr: usize| syscall6(nr, fd as usize, iov.as_ptr() as usize, 2, LONG, 0, 0);
        check(at(SYS_PWRITEV) == LONG as isize, b"a long pwritev is whole");
        long.fill(0);
        check(at(SYS_PREADV) == LONG as isize, b"a long preadv is whole");
        let same = |d: &[u8]| d.iter().enumerate().all(|(i, &b)| b == (i / 4096 + i) as u8);
        check(same(long), b"a long pwritev is written in order");
        long.fill(0);
        check(
            syscall3(SYS_LSEEK, fd as usize, 0, 0) == 0
                && read(fd as usize, long) == LONG as isize
                && same(long),
            b"a long read is whole",
        );
        check(
            syscall3(SYS_LSEEK, fd as usize, LONG + 100, 0) >= 0
                && read(fd as usize, long) == LONG as isize - 100,
            b"a long read stops at the end of the file",
        );

        // sendfile в UDP-сокет без адреса: ядро брало лок сокета дважды и
        // паниковало (LockBud, 13 декабря 2026); ответ — EDESTADDRREQ.
        let sock = syscall3(SYS_SOCKET, AF_INET, SOCK_DGRAM, 0);
        let motd = open(b"/etc/motd\0", O_RDONLY);
        check(
            sock >= 0 && motd >= 0,
            b"UDP socket and /etc/motd for sendfile",
        );
        check(
            syscall6(SYS_SENDFILE, sock as usize, motd as usize, 0, 4, 0, 0) == -89,
            b"sendfile to an unconnected UDP socket is EDESTADDRREQ",
        );
    }
    write(1, b"files done\n");
    exit(0)
}
