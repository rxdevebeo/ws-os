"""Начальный корпус фаззера архива: файлы, каталоги, ссылки и длинные имена
в трёх форматах. `python3 seed.py corpus/tar`."""
import io
import os
import sys
import tarfile

FORMATS = {"ustar": tarfile.USTAR_FORMAT, "gnu": tarfile.GNU_FORMAT, "pax": tarfile.PAX_FORMAT}


def archive(fmt, long):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=fmt, bufsize=512) as tar:
        for name, kind, data in [
            ("dir", tarfile.DIRTYPE, b""),
            ("dir/empty", tarfile.REGTYPE, b""),
            ("dir/" + "n" * (150 if long else 20), tarfile.REGTYPE, b"x" * 700),
            ("link", tarfile.SYMTYPE, b""),
        ]:
            info = tarfile.TarInfo(name)
            info.type, info.size = kind, len(data)
            if kind == tarfile.SYMTYPE:
                info.linkname = "dir/empty"
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue().rstrip(b"\0") + bytes(1024)


for name, fmt in FORMATS.items():
    for long in (False, True):
        if long and fmt == tarfile.USTAR_FORMAT:
            continue  # имя в 154 байта без каталогов в ustar не помещается
        with open(os.path.join(sys.argv[1], f"{name}-{int(long)}"), "wb") as f:
            f.write(archive(fmt, long))
