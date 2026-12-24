"""Home Assistant: ядро с журналом в SQLite и автоматизации через API. Ставятся только
пакеты нужных интеграций: доставлять остальные при работе ему нечем — другую программу он не запустит."""
import time
from _py import PyApp

# Требования интеграций и всего, на что они опираются.
NEED = '''import json, pathlib, re
root = pathlib.Path("lib/homeassistant")
text = (root / "bootstrap.py").read_text()
todo = set(re.findall(r'^    "(\\w+)"', re.search(r"^DEFAULT_INTEGRATIONS = \\{(.*?)^\\}", text, re.S | re.M)[1], re.M))
todo |= {"homeassistant", "persistent_notification", "isal", "logger", "network", "system_log", "labs", "frontend", "recorder", "history", "logbook", "api", "config", "zeroconf"}
seen, need = set(), set()
while todo:
    d = todo.pop()
    seen.add(d)
    m = json.loads((root / "components" / d / "manifest.json").read_text())
    need |= set(m.get("requirements", []))
    todo |= set(m.get("dependencies", [])) - seen
pathlib.Path("need.txt").write_text("\\n".join(sorted(need)))
'''
START = '''import os, sys
conf = "/data/configuration.yaml"
if not os.path.exists("/data/automations.yaml"):
    open("/data/automations.yaml", "w").write("[]\\n")
open(conf, "w").write(f"""homeassistant:
  external_url: {os.environ['SITE_URL']}
http:
  server_host: 127.0.0.1
  server_port: {os.environ['PORT']}
  use_x_forwarded_for: true
  trusted_proxies: [127.0.0.1]
frontend:
config:
api:
history:
logbook:
recorder:
  commit_interval: 1
automation: !include automations.yaml
""")
os.environ["KUBERNETES_SERVICE_HOST"] = ""  # без признака контейнера не запускается
sys.argv = ["hass", "--config", "/data", "--skip-pip"]
from homeassistant.__main__ import main
sys.exit(main())
'''


class Recipe(PyApp):
    versions = ("2026.12.2", "2026.12.3")
    services = ()
    variants = ("l",)
    alone = True
    public = True
    memory = 1024
    wait = 180
    synced = "last"  # автоматизации пишутся заменой файла, без fsync

    def build(self, b):
        (b.out / "need.py").write_text(NEED)
        (b.out / "start.py").write_text(START)
        self.pip(b, "homeassistant=={V}", extra="python need.py && pip install -q --disable-pip-version-check --root-user-action=ignore --no-compile "
                 f"--target /app/{self.name}/lib -c lib/homeassistant/package_constraints.txt -r need.txt")
        self.finish(b)

    def programs(self, v):
        return {"": self.run(v, "{HERE}/start.py", data_files=8192)}

    def setup(self, s):
        s.http.headers.pop("Authorization", None)
        client = s.http.base + "/"
        if "refresh" not in s.memo:
            code = s.http("POST", "/api/onboarding/users", {"client_id": client, "name": "Root", "username": "root1", "password": s.pw, "language": "en"}, timeout=60).json["auth_code"]
            a = s.http("POST", "/auth/token", form={"grant_type": "authorization_code", "code": code, "client_id": client}).json
            s.memo["refresh"], s.memo["client"] = a["refresh_token"], client
        else:  # пропуск живёт полчаса
            a = s.http("POST", "/auth/token", form={"grant_type": "refresh_token", "refresh_token": s.memo["refresh"], "client_id": s.memo["client"]}).json
        s.http.headers["Authorization"] = "Bearer " + a["access_token"]

    def main(self, s):
        s.http("GET", "/").find("(<html|<!DOCTYPE)")
        name = f"sensor.t{time.time_ns()}"
        s.http("POST", "/api/states/" + name, {"state": "21.5", "attributes": {"unit_of_measurement": "C"}}, ok=(200, 201))
        time.sleep(3)
        assert "21.5" in s.http("GET", "/api/history/period?filter_entity_id=" + name).text
        self.write(s, "main1")
        assert self.has(s, "main1")

    def write(self, s, mark):
        s.http("POST", "/api/config/automation/config/" + mark, {"alias": mark, "triggers": [{"trigger": "event", "event_type": mark}], "conditions": [], "actions": []}, timeout=15)

    def has(self, s, mark):
        return s.http("GET", "/api/config/automation/config/" + mark, ok=(200, 404)).status == 200
