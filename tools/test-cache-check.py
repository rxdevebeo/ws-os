"""Сверка кэша сред с закреплёнными суммами (tools/cache-check.sh).

    python3 -I tools/test-cache-check.py

Без сети: кэш поддельный. Старые версии в кэше — отказ сборки с именем
скрипта, а не образ, состав которого расходится с image.lock.
"""
import hashlib
import os
import re
import subprocess
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run(*args, **env):
    return subprocess.run(args, cwd=ROOT, env={**os.environ, **env}, capture_output=True, text=True)


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(path, mode)


def main():
    with tempfile.TemporaryDirectory() as tmp:
        one, two = (hashlib.sha256(t.encode()).hexdigest() for t in ("one", "two"))
        fetch, cache = os.path.join(tmp, "fetch-x.sh"), os.path.join(tmp, "dl")
        write(fetch, f'# {"0" * 64}\nA={one}\nP=("two 1.0 {two}")\n')
        check = lambda *skip: run("tools/cache-check.sh", fetch, cache, *skip)
        assert check().returncode == 1, "кэша нет"
        write(f"{cache}/alpine/main/one.apk", "one")
        got = check()
        assert got.returncode == 1 and fetch in got.stderr, got
        assert check(two).returncode == 0, "лишняя сумма не нужна"
        write(f"{cache}/two.zip", "two")
        assert check().returncode == 0, "архивы на месте, комментарий не в счёт"
        write(f"{cache}/two.zip", "old")
        assert check().returncode == 1, "прежняя версия под тем же именем"

        # Настоящие скрипты: среда в кэше есть, но не та.
        wsos = os.path.join(tmp, "home", "wsos")
        for name in ("bun-musl/bun-linux-x64-musl/bun", "bun/bun-linux-x64/bun", "dl-musl/root/lib/ld-musl-x86_64.so.1",
                     "dl-node/root/usr/bin/node", "dl-php/root/usr/bin/php84", "dl-frankenphp/frankenphp-gnu",
                     "dl-php/root/etc/ssl/cert.pem", "dl-native/bin/musl-gcc"):
            write(f"{wsos}/{name}", "old", 0o755)
        # Сценарии называют путь к Bun из кэша сами: это не «свой Bun».
        named = f"{wsos}/bun-musl/bun-linux-x64-musl/bun"
        env = {"XDG_CACHE_HOME": os.path.dirname(wsos), "WSOS_TARGET_DIR": os.path.join(tmp, "target"), "WSOS_FETCH": "0", "WSOS_BUN_UNPINNED": "0", "BUN": ""}
        got = run("tools/bun-rootfs.sh", **{**env, "BUN": named})
        assert got.returncode == 1 and "архивов: 4)" in got.stderr, got
        write(f"{tmp}/own/bun", "own", 0o755)
        got = run("tools/bun-rootfs.sh", **{**env, "BUN": f"{tmp}/own/bun"})
        assert got.returncode == 1 and "архивов: 3)" in got.stderr, got
        for script, libc, wants in (("bun", "musl", "musl"), ("bun", "glibc", "bun-glibc"), ("node", "", "node"),
                                    ("php", "", "php"), ("frankenphp", "", "frankenphp"), ("native", "", "native"), ("runtime", "", "musl")):
            got = run(f"tools/{script}-rootfs.sh", **env, **({"LIBC": libc} if libc else {}))
            assert got.returncode == 1 and f"запустите tools/fetch-{wants}.sh" in got.stderr, (script, got)
    # Каждая сумма скрипта — у файла, который он оставляет в кэше.
    kinds = re.search(r"find .*", open(f"{ROOT}/tools/cache-check.sh", encoding="utf-8").read())[0]
    assert all(k in kinds for k in ("*.apk", "*.zip", "*.deb", "*.tar.xz", "*-gnu"))
    print("ok   сборка из устаревшего кэша сред — отказ с именем скрипта")


if __name__ == "__main__":
    main()
