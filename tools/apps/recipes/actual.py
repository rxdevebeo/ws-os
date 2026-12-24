"""Actual Budget: сервер синхронизации, файл бюджета."""
import time
from _node import NodeApp


class Recipe(NodeApp):
    versions = ("26.11.0", "26.12.0")
    variants = ("l",)

    def build(self, b):
        b.image(f"ghcr.io/actualbudget/actual-server:{b.v}-alpine", ("/app/.", "./"))
        self.launcher(b)

    def programs(self, v):
        return {"": self.run({"ACTUAL_DATA_DIR": "/data", "ACTUAL_HOSTNAME": "127.0.0.1", "ACTUAL_PORT": "{PORT}"})}

    def setup(self, s):
        if not s.http("GET", "/account/needs-bootstrap").json["data"]["bootstrapped"]:
            s.http("POST", "/account/bootstrap", {"password": s.pw})
        s.http.headers["X-Actual-Token"] = s.http("POST", "/account/login", {"loginMethod": "password", "password": s.pw}).json["data"]["token"]

    def main(self, s):
        mark = f"hello{time.time_ns()}"  # тот же файл второй раз сервер не примет
        self.write(s, mark)
        assert self.has(s, mark)
        assert s.http("GET", "/sync/download-user-file", headers={"X-Actual-File-Id": mark}).body == f"budget-{mark}".encode()
        s.http("GET", "/").find("(<html|<!DOCTYPE html)")

    def write(self, s, mark):
        s.http("POST", "/sync/upload-user-file", raw=f"budget-{mark}".encode(), headers={"Content-Type": "application/encrypted-file", "X-Actual-File-Id": mark, "X-Actual-Name": mark, "X-Actual-Format": "2"}, timeout=15)

    def has(self, s, mark):
        return any(f["fileId"] == mark for f in s.http("GET", "/sync/list-user-files").json["data"])
