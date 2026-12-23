"""Node-RED: поток с узлом функции, ответ по HTTP."""
import time
from _node import NodeApp


class Recipe(NodeApp):
    versions = ("5.0.11", "5.0.12")
    variants = ("l",)
    entry = "node_modules/node-red/red.js"

    def build(self, b):
        self.node(b, f"npm install --no-audit --no-fund --omit=dev node-red@{b.v}")
        self.launcher(b)
        (b.out / "settings.js").write_text("module.exports = { uiPort: process.env.PORT, uiHost: '127.0.0.1', userDir: '/data', flowFile: 'flows.json', credentialSecret: 'stand', "
                                           "externalModules: { palette: { allowInstall: false } }, telemetry: { enabled: false }, functionGlobalContext: {} };\n")

    def programs(self, v):
        p = self.run({})
        p["command"] += ["-u", "/data", "-s", "/app/nodered/settings.js"]
        return {"": p}

    def setup(self, s): ...

    def main(self, s):
        if not any(n.get("label") == "hello" for n in s.http("GET", "/flows").json):
            s.http("POST", "/flow", {"label": "hello", "nodes": [
                {"id": "a1", "type": "http in", "url": "/hello", "method": "get", "x": 1, "y": 1, "wires": [["a2"]]},
                {"id": "a2", "type": "function", "func": "msg.payload = 'sum ' + (40 + 2); return msg;", "outputs": 1, "x": 2, "y": 1, "wires": [["a3"]]},
                {"id": "a3", "type": "http response", "statusCode": "", "headers": {}, "x": 3, "y": 1, "wires": []}], "configs": []})
        # Ответ на POST приходит раньше, чем поток начнёт принимать запросы.
        for n in range(20):
            if s.http("GET", "/hello", ok=None).status == 200:
                break
            time.sleep(0.5)
        s.http("GET", "/hello").find("(sum 42)")
        s.http("GET", "/").find("(Node-RED)")

    def write(self, s, mark):
        s.http("POST", "/flow", {"label": mark, "nodes": [], "configs": []}, timeout=15)

    def has(self, s, mark):
        return any(n.get("label") == mark for n in s.http("GET", "/flows").json)
