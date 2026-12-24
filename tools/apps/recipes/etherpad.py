"""Etherpad: документ через API, страница редактора."""
from _node import NodeApp

# Etherpad переводит свой TypeScript и собирает скрипты страниц при каждом
# запуске, esbuild для этого запускает процесс. Здесь его ответы записаны при
# сборке выпуска (ESBUILD_RECORD=1), на машине они берутся из файлов.
ESBUILD = """const fs = require('node:fs'), path = require('node:path');
const saved = path.join(__dirname, '../saved'), record = process.env.ESBUILD_RECORD === '1';
const real = () => require('./main.js');
const plain = (k, v) => typeof v === 'function' ? 'function' : v;
const file = (...call) => path.join(saved, require('node:crypto').createHash('sha256').update(JSON.stringify(call, plain)).digest('hex') + '.json');
const pack = (r) => JSON.stringify({ ...r, outputFiles: r.outputFiles?.map((f) => ({ path: f.path, hash: f.hash, base64: Buffer.from(f.contents).toString('base64') })) });
const unpack = (text) => {
  const r = JSON.parse(text);
  r.outputFiles = r.outputFiles?.map(({ path, hash, base64 }) => { const contents = Buffer.from(base64, 'base64'); return { path, hash, contents, text: contents.toString() }; });
  return r;
};
const sync = (name) => (...args) => {
  const at = file(name, ...args);
  if (!record) {
    if (!fs.existsSync(at)) throw new Error(`esbuild: ${name} не записан при сборке: ${JSON.stringify(args, plain).slice(0, 300)}`);
    return unpack(fs.readFileSync(at, 'utf8'));
  }
  const r = real()[name](...args);
  fs.mkdirSync(saved, { recursive: true });
  fs.writeFileSync(at, pack(r));
  return r;
};
exports.version = '%s';
exports.transformSync = sync('transformSync');
exports.buildSync = sync('buildSync');
exports.transform = async (...args) => exports.transformSync(...args);
exports.build = async (...args) => exports.buildSync(...args);
exports.initialize = async () => {};
exports.stop = async () => {};
"""


class Recipe(NodeApp):
    versions = ("3.3.29", "3.3.30")
    services = ("pg",)
    entry = "node/server.ts"
    # Версия pnpm — для журнала; при остановке сам ждёт 5 с и выходит с кодом 1, на Linux тоже.
    usual = r"spawn pnpm EACCES|exited with code 1"
    where = "/src"
    flags = ("--require", "/app/etherpad/src/node_modules/tsx/dist/cjs/index.cjs")
    # Список плагинов пишется рядом с кодом при каждом запуске.
    more = {"writable": ["/app/etherpad/var"]}

    def build(self, b):
        self.pnpm(b)
        self.launcher(b)
        # Без этого списка Etherpad ищет плагины командой pnpm.
        (b.out / "var/installed_plugins.json").write_text('{"plugins": [{"name": "ep_etherpad-lite", "version": "%s"}]}' % b.v)
        (b.out / "KEY.txt").write_text("stand-api-key")
        for lib in b.out.glob("node_modules/.pnpm/esbuild@*/node_modules/esbuild/lib"):
            package = lib.parent / "package.json"
            package.write_text(package.read_text().replace('"main": "lib/main.js"', '"main": "lib/saved.js"'))
            (lib / "saved.js").write_text(ESBUILD.replace("%s", lib.parts[-4].removeprefix("esbuild@").split("_")[0]))
        port = str(19000 + int(b.v.split(".")[-1]))  # версии собираются рядом
        env = {"NODE_ENV": "production", "ESBUILD_RECORD": "1", "PORT": port, "IP": "127.0.0.1", "MINIFY": "false", "DB_TYPE": "sqlite", "DB_FILENAME": "/tmp/pads.db", "AUTHENTICATION_METHOD": "apikey", "ADMIN_PASSWORD": "record", "UPDATE_CHECK": "false"}
        command = " ".join(["node", *self.flags, "/app/etherpad/start.cjs", "/app/etherpad/src", self.entry, "--apikey", "/app/etherpad/KEY.txt", "--sessionkey", "/tmp/key"])
        (b.out / "record.sh").write_text(f"""{command} >/tmp/log 2>&1 &
n=0
until wget -qO /dev/null http://127.0.0.1:{port}/p/record; do n=$((n+1)); [ $n -lt 60 ] || {{ cat /tmp/log; exit 1; }}; sleep 1; done
wget -qO /dev/null http://127.0.0.1:{port}/ && wget -qO /dev/null http://127.0.0.1:{port}/p/record/timeslider
""")
        self.node(b, "sh record.sh && rm record.sh", args=" ".join(f"-e {k}={x}" for k, x in env.items()))

    def pnpm(self, b):
        # У pnpm node_modules из ссылок: копировать их надо ссылками.
        b.sh("""docker pull -q etherpad/etherpad:$V >/dev/null; c=$(docker create etherpad/etherpad:$V); trap 'docker rm $c >/dev/null' EXIT; docker cp -q $c:/opt/etherpad-lite/. $OUT/; rm -rf $OUT/.git""")

    def programs(self, v):
        env = {"IP": "127.0.0.1", "PORT": "{PORT}", "AUTHENTICATION_METHOD": "apikey", "ADMIN_PASSWORD": self.pw, "TITLE": "Stand", "UPDATE_CHECK": "false", "MINIFY": "false"}
        env |= {"DB_TYPE": "sqlite", "DB_FILENAME": "/data/pads.db"} if v == "l" else {"DB_TYPE": "postgres", "DB_HOST": self.target.host, "DB_PORT": "5432", "DB_NAME": "etherpad", "DB_USER": "etherpad", "DB_PASS": self.pw}
        p = self.run(env)
        p["command"] += ["--apikey", "/app/etherpad/KEY.txt", "--sessionkey", "/data/SESSIONKEY.txt"]
        return {"": p}

    def api(self, s, name, timeout=15, **args):
        a = s.http("POST", f"/api/1.2.15/{name}", form={"apikey": "stand-api-key", **args}, timeout=timeout).json
        return a

    def setup(self, s): ...

    def main(self, s):
        self.write(s, "hello")
        s.http("GET", "/p/hello").find("(<html)")
        s.http("GET", "/p/hello/export/txt").find("(text-hello)")
        s.http("GET", "/").find("(<html)")

    def write(self, s, mark):
        a = self.api(s, "createPad", padID=mark, text=f"text-{mark}\n")
        assert a["code"] == 0 or "already" in a["message"], str(a)

    def has(self, s, mark):
        a = self.api(s, "getText", padID=mark)
        return a["code"] == 0 and f"text-{mark}" in a["data"]["text"]
