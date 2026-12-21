# WS-OS, задание до веба: каталог пакетов и файл паролей на томе /data.
# Повторный запуск ничего не меняет: существующий htpasswd не трогается,
# загруженные пакеты остаются. Пароль — только для теста (wsos / wsos-secret),
# формат apache htpasswd: {SHA} — base64(SHA-1), его проверяет passlib.
import base64
import hashlib
import os

DATA = os.environ.get("DATA_DIR", "/data")
packages = os.path.join(DATA, "packages")
os.makedirs(packages, exist_ok=True)

htpasswd = os.path.join(DATA, "htpasswd")
if not os.path.exists(htpasswd):
    digest = base64.b64encode(hashlib.sha1(b"wsos-secret").digest()).decode()
    with open(htpasswd, "w") as f:
        f.write(f"wsos:{{SHA}}{digest}\n")
    print("seed: htpasswd created")
else:
    print("seed: htpasswd exists")

entries = sorted(os.listdir(packages))
names = ", ".join(f"{e} ({os.path.getsize(os.path.join(packages, e))} B)" for e in entries)
print(f"seed: packages dir ready, {len(entries)} files: {names or '-'}")
print("seed: /data: " + ", ".join(sorted(os.listdir(DATA))))
