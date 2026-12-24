"""Собирает ramdisk-контейнер WS-OS: образ сайта (FAT) и файлы программ (cpio).

  bundle.py OUT [--site FAT.img] [--rootfs КАТАЛОГ] [--secrets КАТАЛОГ [--sealed]]
                [--manifest ФАЙЛ] [--base КАТАЛОГ [--append-base]]

Формат (kernel/src/bundle.rs): заголовок 4 КиБ — магия b"WSOSBNDL", версия
(u32 = 1), число разделов (u32), затем записи по 32 байта: имя (16 байт, с
нулями), смещение (u64), длина (u64). Разделы выровнены по 4 КиБ. Разделы:
"site" — образ FAT32 сайта, "rootfs" — архив cpio newc (символьные ссылки,
каталоги, права), "secrets" — cpio секретов развёртывания (ключ хоста SSH,
сертификат и ключ TLS; kernel/src/secrets.rs), "manifest" — манифест образа
(текст, kernel/src/apps.rs, крейт manifest), "id" — SHA-256 остальных разделов
(hex): по нему ядро отличает новый образ от прежнего (kernel/src/boot.rs,
счётчик неудачных загрузок). Ramdisk без магии ядро считает образом сайта, как раньше.

--base КАТАЛОГ — слой базы (этап 15, manifest/src/bundle.rs): рантайм и
библиотеки, которые меняются редко. Архив базы пишется в OUT.base, в контейнер
идёт раздел "base" — ссылка "SHA256-HEX ДЛИНА"; ядро кладёт --rootfs поверх
базы. Выпуск подписывают по OUT (ссылка внутри), заливают
`cat OUT.sig OUT [OUT.base] | ssh HOST release set`: без OUT.base, если на
сервере та же база. --append-base дописывает базу в OUT (ramdisk образа:
загрузчик передаёт ядру один файл).

Раздела "configs" (SHA-256 файлов из ключа config манифеста) этот скрипт не
пишет: такой выпуск собирать командой wsos.

Рядом с каталогом базы (без неё — с --rootfs) может лежать КАТАЛОГ.components
(tools/components.py): он идёт в раздел "components" — состав для `wsos audit`.

--sealed — без закрытых секретов (vault/, audit/, tls/, program/ и ключ хоста
SSH): машина с TPM держит свои на томе, владелец передаёт их по SSH
(tools/secrets-send.sh).

Владелец файлов в архиве — 0, время — как на диске (не позже SOURCE_DATE_EPOCH,
если задано), у секретов — 0. У базы оно в разделе "base-times", а в архиве 0:
база узнаётся по SHA-256.
"""

import hashlib
import os
import stat
import struct
import sys

ALIGN = 4096


# То же правило — manifest/src/bundle.rs, private_secret.
PRIVATE_DIRS = {"vault", "audit", "tls", "program"}
PRIVATE_FILE = os.path.join("ssh", "host_ed25519")


def fresh(path, mode):
    """Новый файл на месте path: ссылка на его месте удаляется, а не открывается."""
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "wb")


def cpio_newc(root, follow=False, sealed=False, newest=0, apart=None):
    """apart — список, куда идёт время записей; в архиве оно тогда 0."""
    root = os.path.realpath(root)  # корень назвал владелец: он может быть ссылкой
    out = bytearray()
    ino = 1

    def when(st):
        return min(max(st.st_mtime_ns // 10**9, 0), newest)

    def entry(name, mode, data=b"", time=0):
        nonlocal ino
        if apart is not None and name != "TRAILER!!!":
            apart.append(time)
            time = 0
        name_b = name.encode() + b"\0"
        hdr = "070701" + "".join(
            f"{v:08x}" for v in (ino, mode, 0, 0, 1, time, len(data), 0, 0, 0, 0, len(name_b), 0)
        )
        ino += 1
        out.extend(hdr.encode())
        out.extend(name_b)
        out.extend(b"\0" * (-len(out) % 4))
        out.extend(data)
        out.extend(b"\0" * (-len(out) % 4))

    # Данные программ и библиотек (ELF) — с границы страницы: ядро отображает
    # их страницы процессам прямо из архива (kernel/src/user/vm.rs). Сдвиг —
    # записью каталога «.» с нулями вместо данных: корень уже есть, и разбор
    # её пропускает.
    def align(namesize):
        head = 110 + namesize + 3 & ~3
        if (len(out) + head) % ALIGN:
            pad = -(len(out) + 112 + head) % ALIGN
            entry(".", stat.S_IFDIR | 0o755, b"\0" * pad)

    # Всё открывается относительно открытого каталога: подмена пути на ходу не
    # приведёт в архив файл извне.
    for dirpath, dirnames, filenames, dirfd in os.fwalk(root):
        dirnames.sort()
        rel_dir = os.path.relpath(dirpath, root)
        if sealed and rel_dir == ".":
            dirnames[:] = [d for d in dirnames if d not in PRIVATE_DIRS]
        if rel_dir != ".":
            entry(rel_dir, stat.S_IFDIR | 0o755, time=when(os.stat(dirfd)))
        for name in sorted(filenames + [d for d in dirnames if stat.S_ISLNK(os.lstat(d, dir_fd=dirfd).st_mode)]):
            path = os.path.join(dirpath, name)
            rel = os.path.normpath(os.path.join(rel_dir, name))
            if sealed and rel == PRIVATE_FILE:
                continue
            # Секреты — по содержимому: ядро ссылок в их разделе не
            # разбирает, и вместо ключа программа получила бы путь (certbot
            # кладёт в live/ именно ссылки).
            if follow and os.path.islink(path) and not os.path.isfile(path):
                sys.exit(f"bundle: {path}: ссылка ведёт не на файл ({os.readlink(path)})")
            st = os.stat(name, dir_fd=dirfd, follow_symlinks=follow)
            if stat.S_ISLNK(st.st_mode):
                entry(rel, stat.S_IFLNK | 0o777, os.readlink(name, dir_fd=dirfd).encode(), when(st))
            elif stat.S_ISREG(st.st_mode):
                flags = os.O_RDONLY | os.O_NONBLOCK | (0 if follow else os.O_NOFOLLOW)
                with os.fdopen(os.open(name, flags, dir_fd=dirfd), "rb") as f:
                    st = os.fstat(f.fileno())
                    if not stat.S_ISREG(st.st_mode):
                        sys.exit(f"bundle: {path}: уже не файл")
                    data = f.read()
                perm = 0o755 if st.st_mode & 0o111 else 0o644
                if data.startswith(b"\x7fELF"):
                    align(len(rel.encode()) + 1)
                entry(rel, stat.S_IFREG | perm, data, when(st))
    entry("TRAILER!!!", 0)
    return bytes(out)


def main():
    args = sys.argv[1:]
    if not args or args[0].startswith("-"):
        sys.exit(__doc__)
    out_path, sections = args[0], []
    base, append_base = None, False
    sealed = "--sealed" in args
    date = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    newest = min(int(date), 0xFFFFFFFF) if date.isdecimal() else 0xFFFFFFFF

    def components(folder):
        path = folder.rstrip("/") + ".components"
        if os.path.isfile(path):
            with open(path, "rb") as f:
                sections.append(("components", f.read()))

    i = 1
    while i < len(args):
        if args[i] == "--site" and i + 1 < len(args):
            with open(args[i + 1], "rb") as f:
                sections.append(("site", f.read()))
            i += 2
        elif args[i] == "--manifest" and i + 1 < len(args):
            with open(args[i + 1], "rb") as f:
                sections.append(("manifest", f.read()))
            i += 2
        elif args[i] == "--base" and i + 1 < len(args):
            times = []
            base = cpio_newc(args[i + 1], newest=newest, apart=times)
            sections.append(("base", f"{hashlib.sha256(base).hexdigest()} {len(base)}".encode()))
            if any(times):
                sections.append(("base-times", struct.pack(f"<{len(times)}I", *times)))
            components(args[i + 1])
            i += 2
        elif args[i] == "--append-base":
            append_base = True
            i += 1
        elif args[i] == "--sealed":
            i += 1
        elif args[i] in ("--rootfs", "--secrets") and i + 1 < len(args):
            secret = args[i] == "--secrets"
            sections.append((args[i][2:], cpio_newc(args[i + 1], follow=secret, sealed=secret and sealed, newest=0 if secret else newest)))
            if not secret and "--base" not in args:
                components(args[i + 1])
            i += 2
        else:
            sys.exit(__doc__)
    digest = hashlib.sha256()
    for name, data in sections:
        digest.update(name.encode() + b"\0" + struct.pack("<Q", len(data)))
        digest.update(data)
    sections.append(("id", digest.hexdigest().encode()))
    header = bytearray(b"WSOSBNDL" + struct.pack("<II", 1, len(sections)))
    offset = ALIGN
    layout = []
    for name, data in sections:
        header.extend(name.encode().ljust(16, b"\0") + struct.pack("<QQ", offset, len(data)))
        layout.append((offset, data))
        offset += (len(data) + ALIGN - 1) // ALIGN * ALIGN
    assert len(header) <= ALIGN
    # Секреты в контейнере — файл только для владельца (аудит 2026-12-17, P2-H7).
    mode = 0o600 if any(name == "secrets" for name, _ in sections) else 0o666
    with fresh(out_path + ".tmp", mode) as f:
        f.write(header.ljust(ALIGN, b"\0"))
        for off, data in layout:
            f.seek(off)
            f.write(data)
        f.truncate(offset)
        if base is not None and append_base:
            f.seek(offset)
            f.write(base)
    if base is not None and not append_base:
        with fresh(out_path + ".base.tmp", 0o666) as f:
            f.write(base)
        os.replace(out_path + ".base.tmp", out_path + ".base")
    os.replace(out_path + ".tmp", out_path)
    note = ""
    if base is not None:
        where = "appended" if append_base else f"in {out_path}.base"
        note = f"; base {hashlib.sha256(base).hexdigest()[:12]} {len(base) // 1024} KiB {where}"
    print(f"bundle {out_path}: " + ", ".join(f"{n} {len(d) // 1024} KiB" for n, d in sections) + note)


if __name__ == "__main__":
    main()
