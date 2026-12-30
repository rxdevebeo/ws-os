#!/usr/bin/env python3
"""tools/vhd.py: описание диска, граница МиБ, перенос копии GPT. Без ВМ."""

import importlib.util
import pathlib
import struct
import unittest
import zlib

spec = importlib.util.spec_from_file_location("vhd", pathlib.Path(__file__).with_name("vhd.py"))
vhd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vhd)
S = vhd.SECTOR


def gpt_image(sectors):
    """Образ как у tools/build.sh: защитный MBR, GPT с одним разделом."""
    entries = bytearray(128 * 128)
    struct.pack_into("<16s16sQQ", entries, 0, b"E" * 16, b"U" * 16, 34, sectors - 34)
    disk = bytearray(sectors * S)
    disk[450] = 0xEE
    struct.pack_into("<II", disk, 454, 1, sectors - 1)
    disk[510:512] = b"\x55\xaa"
    disk[34 * S:35 * S] = b"D" * S

    def header(own, other, table):
        h = bytearray(S)
        struct.pack_into("<8sIIIIQQQQ16sQIII", h, 0, b"EFI PART", 0x10000, 92, 0, 0, own, other,
                         34, sectors - 34, b"G" * 16, table, 128, 128, zlib.crc32(entries))
        struct.pack_into("<I", h, 16, zlib.crc32(h[:92]))
        return h

    disk[S:2 * S] = header(1, sectors - 1, 2)
    disk[2 * S:34 * S] = entries
    disk[(sectors - 33) * S:(sectors - 1) * S] = entries
    disk[(sectors - 1) * S:] = header(sectors - 1, 1, sectors - 33)
    return bytes(disk)


def check_header(test, disk, lba, other):
    """Заголовок GPT в секторе `lba`: последний сектор для данных и таблица."""
    h = bytearray(disk[lba * S:(lba + 1) * S])
    test.assertEqual(h[:8], b"EFI PART")
    crc, = struct.unpack_from("<I", h, 16)
    struct.pack_into("<I", h, 16, 0)
    test.assertEqual(zlib.crc32(h[:92]), crc)
    test.assertEqual(struct.unpack_from("<QQ", h, 24), (lba, other))
    table, count, size, table_crc = struct.unpack_from("<QIII", h, 72)
    test.assertEqual(zlib.crc32(disk[table * S:table * S + count * size]), table_crc)
    return struct.unpack_from("<Q", h, 48)[0], table


class Vhd(unittest.TestCase):
    def test_footer(self):
        data, gpt = vhd.convert(b"\x01" * S, 1)
        self.assertFalse(gpt)
        self.assertEqual(len(data), vhd.MIB + S)
        f = bytearray(data[-S:])
        self.assertEqual(f[:8], b"conectix")
        self.assertEqual(struct.unpack_from(">QQ", f, 40), (vhd.MIB, vhd.MIB))
        self.assertEqual(struct.unpack_from(">I", f, 60)[0], 2)
        crc, = struct.unpack_from(">I", f, 64)
        struct.pack_into(">I", f, 64, 0)
        self.assertEqual(crc, ~sum(f) & 0xFFFFFFFF)

    def test_gpt_moves_to_the_new_end(self):
        # Из второго образа новая копия ложится поверх прежней.
        for sectors in (3000, 4 * vhd.MIB // S - 10):
            image = gpt_image(sectors)
            data, gpt = vhd.convert(image, 4)
            disk, last = data[:-S], 4 * vhd.MIB // S - 1
            self.assertTrue(gpt)
            usable, table = check_header(self, disk, 1, last)
            self.assertEqual(table, 2)
            self.assertEqual(usable, last - 33)
            self.assertEqual(check_header(self, disk, last, 1), (usable, last - 32))
            self.assertEqual(struct.unpack_from("<I", disk, 458)[0], last)
            self.assertEqual(disk[34 * S:35 * S], b"D" * S)
            # Прежней копии посреди диска нет.
            self.assertEqual(disk.count(b"EFI PART"), 2)

    def test_exact_size_keeps_the_disk(self):
        image = gpt_image(vhd.MIB // S)
        self.assertEqual(vhd.convert(image, 1)[0][:-S], image)

    def test_not_smaller_than_azure_takes(self):
        for sectors in (3000, 20 * vhd.MIB // S):
            self.assertEqual(len(vhd.convert(gpt_image(sectors))[0]), 20 * vhd.MIB + S)
        self.assertEqual(len(vhd.convert(gpt_image(20 * vhd.MIB // S + 1))[0]), 21 * vhd.MIB + S)

    def test_same_image_same_file(self):
        image = gpt_image(3000)
        self.assertEqual(vhd.convert(image), vhd.convert(image))

    def test_refuses_bad_input(self):
        broken = bytearray(gpt_image(3000))
        broken[S + 40] ^= 1
        for image, size in ((b"", None), (b"x", None), (bytes(2 * vhd.MIB), 1), (bytes(broken), None)):
            with self.assertRaises(SystemExit):
                vhd.convert(image, size)


if __name__ == "__main__":
    unittest.main()
