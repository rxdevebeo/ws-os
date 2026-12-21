# Для каждого пакета — последняя версия, у которой все файлы выложены не позже чем 14 дней назад.
import json, sys, urllib.request, datetime
from packaging.version import Version
cut = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=14)
for name in sys.argv[1:]:
    base = name.split('[')[0]
    d = json.load(urllib.request.urlopen(f"https://pypi.org/pypi/{base}/json"))
    ok = []
    for v, files in d["releases"].items():
        try: pv = Version(v)
        except Exception: continue
        if pv.is_prerelease or not files or any(f.get("yanked") for f in files): continue
        t = max(datetime.datetime.fromisoformat(f["upload_time_iso_8601"].replace("Z", "+00:00")) for f in files)
        if t <= cut: ok.append((pv, v))
    print(f"{name}=={max(ok)[1]}")
