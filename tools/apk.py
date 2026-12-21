"""Пакеты Alpine (.apk) для tools/fetch-musl.sh.

  apk.py verify APKINDEX PKG.apk...   сверка: SHA-1 управляющей части с полем C:
                                      индекса, SHA-256 данных с datahash пакета
  apk.py extract КАТАЛОГ PKG.apk...   распаковка данных (без служебных файлов)

Пакет — три склеенных потока gzip: подпись, управляющая часть (.PKGINFO),
данные (tar).
"""

import base64
import hashlib
import io
import posixpath
import sys
import tarfile
import zlib


def segments(data):
    out, pos = [], 0
    while pos < len(data):
        d = zlib.decompressobj(31)
        d.decompress(data[pos:])
        end = len(data) - len(d.unused_data)
        out.append(data[pos:end])
        pos = end
    return out


def index(path):
    """Контрольные суммы по «имя-версия». В записи индекса C: идёт раньше P:
    и V:, поэтому запись учитывается по пустой строке в её конце."""
    sums, rec = {}, {}
    for line in list(open(path)) + ["\n"]:
        line = line.rstrip("\n")
        if line:
            rec[line[:1]] = line[2:]
        elif rec:
            if {"P", "V", "C"} <= rec.keys():
                sums[f"{rec['P']}-{rec['V']}"] = rec["C"]
            rec = {}
    return sums


def verify(index_path, apks):
    sums = index(index_path)
    for path in apks:
        segs = segments(open(path, "rb").read())
        control, payload = segs[1], b"".join(segs[2:])
        key = path.rsplit("/", 1)[-1].removesuffix(".apk")
        q1 = "Q1" + base64.b64encode(hashlib.sha1(control).digest()).decode()
        info = tarfile.open(fileobj=io.BytesIO(zlib.decompress(control, 31))).extractfile(".PKGINFO").read().decode()
        datahash = next(l.split(" = ", 1)[1] for l in info.splitlines() if l.startswith("datahash = "))
        if sums.get(key) != q1 or hashlib.sha256(payload).hexdigest() != datahash:
            sys.exit(f"{key}: контрольная сумма не совпадает")
        print(f"{key}: сверен")


def inside(member):
    """Ссылка на абсолютный путь — внутрь каталога распаковки, а не хоста."""
    if member.issym() and member.linkname.startswith("/"):
        here = posixpath.dirname("/" + member.name)
        return member.replace(linkname=posixpath.relpath(member.linkname, here))
    return member


def extract(out, apks):
    for path in apks:
        segs = segments(open(path, "rb").read())
        payload = b"".join(zlib.decompress(s, 31) for s in segs[2:])
        t = tarfile.open(fileobj=io.BytesIO(payload))
        t.extractall(out, members=[inside(m) for m in t.getmembers() if not m.name.startswith(".")], filter="data")


def main():
    if len(sys.argv) < 4 or sys.argv[1] not in ("verify", "extract"):
        sys.exit(__doc__)
    (verify if sys.argv[1] == "verify" else extract)(sys.argv[2], sys.argv[3:])


if __name__ == "__main__":
    main()
