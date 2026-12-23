"""HedgeDoc: заметка, выгрузка, ревизии (их считает рабочий поток)."""
from _node import NodeApp


class Recipe(NodeApp):
    versions = ("1.12.0", "1.12.3")
    services = ("pg",)

    def build(self, b):
        b.image(f"quay.io/hedgedoc/hedgedoc:{b.v}-alpine", ("/hedgedoc/.", "./"))
        b.sh("rm -rf $OUT/.git $OUT/.yarn")
        self.launcher(b)

    def programs(self, v):
        url = "sqlite:/data/hd.db" if v == "l" else f"postgres://hedgedoc:{self.pw}@{self.target.host}:5432/hedgedoc"
        host, port = self.site.removeprefix("http://").split(":")
        return {"": self.run({"CMD_DB_URL": url, "CMD_HOST": "127.0.0.1", "CMD_PORT": "{PORT}", "CMD_DOMAIN": host, "CMD_URL_ADDPORT": "true", "CMD_SESSION_SECRET": self.pw,
                              "CMD_ALLOW_FREEURL": "true", "CMD_UPLOADS_PATH": "/data/uploads", "CMD_TMP_PATH": "/tmp", "CMD_CSP_ENABLE": "false", "CMD_TOOBUSY_LAG": "1000", "CMD_RATE_LIMIT_NEW_NOTES": "0"})}

    def setup(self, s): ...

    def main(self, s):
        self.write(s, "hello")
        s.http("GET", "/hello").find("(<html)")
        s.http("GET", "/").find("(HedgeDoc)")

    def write(self, s, mark):
        s.http("POST", f"/new/{mark}", raw=f"# {mark}\n\nbody-{mark}\n".encode(), headers={"Content-Type": "text/markdown"}, ok=(200, 201, 409), timeout=15)

    def has(self, s, mark):
        return f"body-{mark}" in s.http("GET", f"/{mark}/download", ok=None).text
