// Жадный сосед проверки квот /data (tools/test-quota.sh): спрашивает у базы,
// что делать, и делает.
//   fill   файл растёт, пока не откажут; затем удаляется
//   names  пустые файлы с длинными именами, пока не откажут; затем удаляются
//   flood  мелкие файлы, пока не откажут; остаются до drain
//   empty  то же пустыми файлами: памяти под файлы они не занимают
//   rewrite  переписывает их все на месте, трижды; пустым меняет права
//   drain  удаляет их
//   move   перенос файла в /data со стороны
//   bulk   перезапись файла в 32 МиБ по кругу, без fsync, по 8 записей разом
//   map    то же через MAP_SHARED: запись в память, без write
//   mapread  read() прямо в отображённый файл, fsync и сумма содержимого
//   mapsum   сумма содержимого того же файла
//   sync   мелкая запись и fsync без паузы
// QUOTA_DIR — где файл bulk и sync: /db — tools/test-db-neighbour.sh.
import fs from "node:fs";
import { promisify } from "node:util";

const write = promisify(fs.write);

const who = process.env.QUOTA_NAME;
const dir = process.env.QUOTA_DIR ?? "/data";
const say = (text) => console.log(`quota-${who}: ${text}`);
const code = (f) => {
  try {
    f();
    return "ok";
  } catch (e) {
    return e?.code ?? "error";
  }
};
// Случайные байты: нулевые страницы стали бы дырами.
const chunk = crypto.getRandomValues(new Uint8Array(1 << 20));
let bulk = 0;
let syncs = 0;
let fd = -1;
let mapped = null;
const sum = (data) => new Bun.CryptoHasher("sha256").update(data).digest("hex");

const once = {
  fill() {
    const f = fs.openSync("/data/fill", "w");
    let bytes = 0;
    const why = code(() => {
      for (;;) bytes += fs.writeSync(f, chunk);
    });
    fs.closeSync(f);
    say(`fill stopped at ${bytes >> 20} MiB: ${why}`);
  },
  names() {
    let n = 0;
    const why = code(() => {
      for (; ; n++) fs.closeSync(fs.openSync(`/data/${String(n).padStart(200, "n")}`, "w"));
    });
    say(`names stopped at ${n}: ${why}`);
    for (let i = 0; i < n; i++) fs.unlinkSync(`/data/${String(i).padStart(200, "n")}`);
  },
  empty() {
    once.flood("", "empty");
  },
  flood(text = "x".repeat(100), what = "flood") {
    fs.mkdirSync("/data/flood", { recursive: true });
    let n = 0;
    const why = code(() => {
      for (; ; n++) {
        if (n % 10000 === 0) say(`${what} at ${n}`);
        fs.writeFileSync(`/data/flood/${n}`, text);
      }
    });
    // Созданный, но не записанный: места под его страницу нет.
    code(() => fs.unlinkSync(`/data/flood/${n}`));
    say(`${what} stopped at ${n}: ${why}`);
  },
  rewrite() {
    const names = fs.readdirSync("/data/flood");
    let n = 0;
    const why = code(() => {
      const empty = fs.statSync(`/data/flood/${names[0]}`).size === 0;
      for (const round of [1, 2, 3])
        for (const name of names) {
          if (empty) fs.chmodSync(`/data/flood/${name}`, 0o600 + round);
          else {
            const f = fs.openSync(`/data/flood/${name}`, "r+");
            fs.writeSync(f, `${round}`.repeat(100), 0);
            fs.closeSync(f);
          }
          n++;
        }
    });
    say(`rewrite stopped at ${n} of ${3 * names.length}: ${why}`);
  },
  drain() {
    fs.rmSync("/data/flood", { recursive: true, force: true });
    say("drained");
  },
  move() {
    say(`rename into /data: ${code(() => {
      fs.writeFileSync("/tmp/out.tmp", "x");
      fs.renameSync("/tmp/out.tmp", "/data/in");
    })}`);
  },
  mapread() {
    fs.writeFileSync("/data/mapped", Buffer.alloc(1 << 20, 1));
    const f = fs.openSync("/data/mapped", "r+");
    fs.fsyncSync(f);
    const map = Bun.mmap("/data/mapped", { shared: true });
    const from = fs.openSync("/dev/urandom", "r");
    for (let at = 0; at < map.length; at += 65536) fs.readSync(from, map, at, 65536, null);
    fs.closeSync(from);
    fs.fsyncSync(f);
    fs.closeSync(f);
    say(`mapread ${sum(map)}`);
  },
  mapsum() {
    say(`mapsum ${sum(fs.readFileSync("/data/mapped"))}`);
  },
  clean() {
    code(() => fs.unlinkSync("/data/fill"));
    say("cleaned");
  },
};

let last = "idle";
for (;;) {
  const now = await (await fetch(`http://127.0.0.1:3000/phase?who=${who}`)).text();
  if (now !== last) {
    if (last === "bulk") say(`bulk wrote ${bulk} MiB`);
    if (last === "map") say(`map wrote ${bulk} MiB`);
    if (last === "sync") say(`sync made ${syncs}`);
    [bulk, syncs, last] = [0, 0, now];
    once[now]?.();
  }
  const until = performance.now() + 300;
  if (now === "bulk") {
    if (fd < 0) fd = fs.openSync(`${dir}/bulk`, "w");
    // Асинхронные записи идут в пуле потоков: порция одна на программу, а не
    // на поток.
    while (performance.now() < until) {
      await Promise.all(Array.from({ length: 8 }, () => write(fd, chunk, 0, chunk.length, (bulk++ % 32) << 20)));
    }
  } else if (now === "map") {
    if (!mapped) {
      const f = fs.openSync("/data/mapbulk", "w");
      fs.ftruncateSync(f, 32 << 20);
      fs.closeSync(f);
      mapped = Bun.mmap("/data/mapbulk", { shared: true });
    }
    while (performance.now() < until) mapped.set(chunk, (bulk++ % 32) << 20);
  } else if (now === "sync") {
    if (fd < 0) fd = fs.openSync(`${dir}/bulk`, "w");
    while (performance.now() < until) {
      fs.writeSync(fd, `${syncs++}`.padEnd(64), 0);
      fs.fsyncSync(fd);
    }
  } else {
    await Bun.sleep(300);
  }
}
