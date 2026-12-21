"""Генерирует kernel/src/font.rs — растровый шрифт 8×16 для вывода лога на экран.

Источник — консольный шрифт PSF1 из пакета console-setup-linux (по умолчанию
Terminus Font, SIL Open Font License 1.1; текст лицензии —
docs/technical/licenses/OFL-Terminus.txt). Берутся печатные символы ASCII 0x20..0x7E:
лог ядра только на английском.

  python3 -I tools/gen-font.py [шрифт.psf.gz] > kernel/src/font.rs
"""

import gzip
import struct
import sys

DEFAULT = "/usr/share/consolefonts/Lat15-Terminus16.psf.gz"


def load_psf1(path):
    data = gzip.open(path).read() if path.endswith(".gz") else open(path, "rb").read()
    magic, mode, height = struct.unpack("<HBB", data[:4])
    if magic != 0x0436:
        sys.exit(f"{path}: не PSF1")
    count = 512 if mode & 0x01 else 256
    glyphs = [data[4 + i * height: 4 + (i + 1) * height] for i in range(count)]
    if not mode & 0x02:
        sys.exit(f"{path}: нет таблицы Unicode")
    table = {}
    pos, glyph = 4 + count * height, 0
    while glyph < count and pos + 2 <= len(data):
        (cp,) = struct.unpack("<H", data[pos:pos + 2])
        pos += 2
        if cp == 0xFFFF:
            glyph += 1
        elif cp != 0xFFFE:
            table.setdefault(cp, glyph)
    return height, glyphs, table


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT
    height, glyphs, table = load_psf1(path)
    if height != 16:
        sys.exit(f"{path}: высота {height}, нужна 16")
    print("//! Растровый шрифт 8×16, символы ASCII 0x20..0x7E. Сгенерирован")
    print("//! `tools/gen-font.py` из Terminus Font (Lat15-Terminus16.psf.gz).")
    print("//! Copyright (c) 2010 Dimitar Toshkov Zhekov, with Reserved Font Name")
    print("//! \"Terminus Font\". SIL Open Font License 1.1: docs/technical/licenses/OFL-Terminus.txt.")
    print()
    print("pub const WIDTH: usize = 8;")
    print("pub const HEIGHT: usize = 16;")
    print("pub const FIRST: u8 = 0x20;")
    print("pub const LAST: u8 = 0x7E;")
    print()
    print("/// Строка глифа — байт, старший бит — левый пиксель.")
    print("pub static GLYPHS: [[u8; HEIGHT]; (LAST - FIRST + 1) as usize] = [")
    for cp in range(0x20, 0x7F):
        glyph = glyphs[table.get(cp, table.get(ord("?")))]
        rows = ", ".join(f"0x{b:02x}" for b in glyph)
        label = repr(chr(cp))
        print(f"    [{rows}], // {label}")
    print("];")


if __name__ == "__main__":
    main()
