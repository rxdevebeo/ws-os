"""pypiserver: частный индекс пакетов."""
import io, zipfile
from _py import PyApp


class Recipe(PyApp):
    versions = ("2.4.2", "2.4.3")
    services = ()
    variants = ("l",)
    memory = 256
    synced = False

    def build(self, b):
        self.pip(b, "pypiserver=={V}", "passlib")
        (b.out / "ready.py").write_text("import os\nos.makedirs('/data/packages', exist_ok=True)\n")
        self.finish(b)

    def programs(self, v):
        return {"ready": self.run(v, "{HERE}/ready.py", job=True),
                "": self.run(v, "-m", "pypiserver", "run", "-i", "127.0.0.1", "-p", "{PORT}", "-P", ".", "-a", ".", "--server", "wsgiref", "--disable-fallback", "/data/packages")}

    def main(self, s):
        if not self.has(s, "hello"):  # пакет той же версии второй раз не принимается
            self.write(s, "hello")
        s.http("GET", "/simple/").find("(hello)")

    def write(self, s, mark):
        w = io.BytesIO()
        with zipfile.ZipFile(w, "w") as z:
            z.writestr(f"{mark}/__init__.py", "")
            z.writestr(f"{mark}-1.0.dist-info/METADATA", f"Metadata-Version: 2.1\nName: {mark}\nVersion: 1.0\n")
        name = f"{mark}-1.0-py3-none-any.whl"
        s.http("POST", "/", form={":action": "file_upload", "name": mark, "version": "1.0"}, files={"content": (name, w.getvalue(), "application/octet-stream")}, timeout=15)

    def has(self, s, mark):
        a = s.http("GET", f"/packages/{mark}-1.0-py3-none-any.whl", ok=None)
        return a.status == 200 and a.body[:2] == b"PK"
