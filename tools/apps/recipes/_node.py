"""Готовые сервисы на Node: запуск из своего каталога и клиент Socket.IO."""
import json, os, time
from group import App, Failed

# Рабочий каталог у программ — «/»: сервис переходит в свой сам. Других
# процессов программа не запускает: fork своего же кода становится потоком.
START = """const { EventEmitter } = require('node:events');
const { resolve } = require('node:path');
const { Worker } = require('node:worker_threads');
require('node:child_process').fork = (file, args = [], options = {}) => {
  if (!Array.isArray(args)) [args, options] = [[], args];
  const w = new Worker(resolve(__dirname, 'thread.cjs'), { argv: args, workerData: resolve(options.cwd ?? '.', file), env: options.env ?? process.env, stderr: options.stdio?.[2] === 'pipe' });
  const p = Object.assign(new EventEmitter(), { pid: w.threadId, connected: true, stdout: w.stdout, stderr: w.stderr, send: (m) => (w.postMessage(m), true), kill: () => (w.terminate(), true) });
  w.on('message', (m) => p.emit('message', m));
  w.on('error', (e) => console.error('worker', file, e));
  w.on('exit', (code) => { p.connected = false; p.emit('exit', code, null); p.emit('close', code, null); });
  return p;
};
// Свой же Node с файлом — тоже поток; остальные программы запускать нельзя.
const { spawn } = require('node:child_process');
require('node:child_process').spawn = (command, args = [], options = {}) => {
  if (command !== 'node' && command !== process.execPath) return spawn(command, args, options);
  const at = args.findIndex((a) => !a.startsWith('-'));
  const p = require('node:child_process').fork(args[at], args.slice(at + 1), { ...options, stdio: ['pipe', 'pipe', 'pipe'] });
  return Object.assign(p, { stdin: new (require('node:stream').PassThrough)(), stdout: p.stdout, stderr: p.stderr });
};
const [, , dir, file] = process.argv;
process.chdir(dir);
process.argv.splice(1, 3, require('node:path').resolve(dir, file));
require('node:module').runMain();
"""
THREAD = """const { parentPort, workerData } = require('node:worker_threads');
process.argv[1] = workerData;
process.send = (m) => (parentPort.postMessage(m), true);
parentPort.on('message', (m) => process.emit('message', m));
import(require('node:url').pathToFileURL(workerData));
"""


class NodeApp(App):
    profile = "node"
    memory = 512
    more = {}
    entry = "app.js"
    where = ""
    flags = ()
    binary = "/bin/node"  # свой Node сервиса, если он собран под другую версию

    def launcher(self, b):
        (b.out / "start.cjs").write_text(START)
        (b.out / "thread.cjs").write_text(THREAD)

    def node(self, b, command, apk="", args=""):
        """Команда в Alpine — той же системе, что у базы группы."""
        apk = f"apk add -q --no-cache {apk} && " if apk else ""
        b.sh(f'docker run --rm --network host -e npm_config_cache=/cache -e HOME=/tmp -v /srv/apps/npm:/cache {args} -v "$OUT":/app/{self.name} -w /app/{self.name} node:24-alpine sh -c {json.dumps(apk + command)}')

    def run(self, env, entry=None, **more):
        here = f"/app/{self.name}"
        return dict(command=[self.binary, *self.flags, here + "/start.cjs", here + self.where, entry or self.entry], file_locks=True, memory_mib=self.memory,
                    env={"NODE_ENV": "production", "TMPDIR": "/tmp"} | env) | self.more | more


class SocketIO:
    """Socket.IO поверх обычных запросов (transport=polling), только emit с ответом."""

    def __init__(self, http, hello, path="/socket.io/"):
        """`hello` — первое событие сервера: обработчики он может подключить позже соединения, и ранний вызов пропадёт."""
        self.http, self.url, self.n = http, f"{path}?EIO=4&transport=polling", 0
        first = http("GET", self.url).text
        self.url += "&sid=" + json.loads(first[1:])["sid"]
        self.send("40")
        self.wait(lambda p: p.startswith(f'42["{hello}"'))

    def send(self, packet):
        self.http("POST", self.url, raw=packet.encode(), headers={"Content-Type": "text/plain;charset=UTF-8"})

    def wait(self, good):
        end = time.time() + 60  # «пинги» сервера ожидание не продлевают
        while time.time() < end:
            for p in self.http("GET", self.url, timeout=30).text.split("\x1e"):
                if p == "2":
                    self.send("3")
                elif good(p):
                    return p
        raise Failed("Socket.IO: ответа нет")

    def emit(self, *event):
        self.n += 1
        self.send(f"42{self.n}" + json.dumps(event))
        head = f"43{self.n}"
        return json.loads(self.wait(lambda p: p.startswith(head + "["))[len(head):])

    def close(self):
        self.send("41")
