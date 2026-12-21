"""Файлы /asset/N для nginx на стенде (tools/hetzner-bench.sh): те же байты,
что отдаёт userland/js/load.js — буквы по номеру байта.

  asset.py КАТАЛОГ N [N...]
"""
import os
import sys

out = sys.argv[1]
os.makedirs(out, exist_ok=True)
for kb in map(int, sys.argv[2:]):
    data = bytes(97 + ((i * 7 + (i >> 10)) % 26) for i in range(kb * 1024))
    with open(os.path.join(out, str(kb)), "wb") as f:
        f.write(data)
