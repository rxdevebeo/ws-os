// Нативные модули npm под профилем bun (tools/test-npm.sh, manifests/npm.toml).
//   GET /run?name=M  работа модуля M: «ok …» или причина
//   GET /list        имена модулей
// Модули LAZY загружаются первым запросом, остальные — при старте.
const fs = require("node:fs");
const LAZY = ["better-sqlite3", "snappy"];
const svg = '<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40"><rect width="20" height="20" fill="red"/></svg>';
const eq = (a, b) => {
  if (!Buffer.from(a).equals(Buffer.from(b))) throw new Error("result differs");
};

const modules = {
  sharp: async (sharp) => {
    const jpeg = await sharp({ create: { width: 2000, height: 1500, channels: 3, background: "#0963c8" } }).jpeg().toBuffer();
    const sizes = [];
    for (const format of ["png", "webp", "avif"]) {
      const out = await sharp(jpeg).resize(300).toFormat(format).toBuffer();
      const meta = await sharp(out).metadata();
      if (meta.width !== 300 || meta.height !== 225) throw new Error(`${format}: ${meta.width}x${meta.height}`);
      sizes.push(`${format} ${out.length}`);
    }
    // Путь через файл: libvips сама читает и пишет, а не Bun.
    await sharp(Buffer.from(svg)).png().toFile("/tmp/sharp.png");
    if ((await sharp("/tmp/sharp.png").metadata()).width !== 40) throw new Error("file");
    return sizes.join(", ");
  },
  bcrypt: async (m) => (await m.compare("p", await m.hash("p", 8))) && !m.compareSync("q", m.hashSync("p", 4)),
  argon2: async (m) => m.verify(await m.hash("p"), "p"),
  "@node-rs/argon2": async (m) => m.verify(await m.hash("p"), "p"),
  "@node-rs/bcrypt": async (m) => m.verify("p", await m.hash("p", { cost: 8 })),
  "better-sqlite3": async (Database) => {
    const db = new Database("/data/native.db");
    db.pragma("journal_mode = WAL");
    db.exec("create table if not exists t(id integer primary key, v text)");
    const insert = db.prepare("insert into t(v) values (?)");
    db.transaction(() => { for (let i = 0; i < 1000; i++) insert.run(`v${i}`); })();
    const { n } = db.prepare("select count(*) n from t").get();
    await db.backup("/tmp/native-copy.db");
    db.close();
    return n >= 1000 && `${n} rows`;
  },
  "@napi-rs/canvas": async ({ createCanvas }) => {
    const canvas = createCanvas(200, 100);
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = "red";
    ctx.fillRect(0, 0, 50, 50);
    if (ctx.getImageData(10, 10, 1, 1).data[0] !== 255) throw new Error("pixel");
    return `png ${(await canvas.encode("png")).length}`;
  },
  "@resvg/resvg-js": async ({ Resvg }) => `png ${new Resvg(svg).render().asPng().length}`,
  lightningcss: async (m) => m.transform({ filename: "a.css", code: Buffer.from("a { color: #ff0000 }"), minify: true }).code.toString() === "a{color:red}",
  snappy: async (m) => { const b = Buffer.alloc(100000, "ab"); eq(await m.uncompress(await m.compress(b)), b); return true; },
  "msgpackr-extract": async (m) => typeof m.extractStrings === "function",
  bufferutil: async (m) => { const b = Buffer.from([1, 2, 3, 4]); m.unmask(b, Buffer.from([1, 2, 3, 4])); eq(b, [0, 0, 0, 0]); return true; },
  "utf-8-validate": async (m) => m(Buffer.from("привет")) && !m(Buffer.from([0xff])),
  "sodium-native": async (m) => { const out = Buffer.alloc(32); m.crypto_generichash(out, Buffer.from("x")); const k = m.sodium_malloc(32); m.randombytes_buf(k); return out.some((v) => v); },
};

const loaded = {};
const load = (name) => {
  try {
    loaded[name] ??= { module: require(name) };
  } catch (e) {
    loaded[name] = { error: e };
  }
  return loaded[name];
};
for (const name of Object.keys(modules)) if (!LAZY.includes(name)) load(name);

// node:http — тот же код под Bun и Node.js (tools/test-node.sh).
require("node:http").createServer(async (request, response) => {
  const url = new URL(request.url, "http://app");
  if (url.pathname === "/list") return response.end(`${Object.keys(modules).join("\n")}\n`);
  if (url.pathname !== "/run") return response.end("native\n");
  const name = url.searchParams.get("name");
  try {
    const { module, error } = load(name);
    if (error) throw error;
    const out = await modules[name](module);
    response.end(out ? `ok ${out}\n` : `wrong result: ${out}\n`);
  } catch (e) {
    console.log(`${name}: ${e?.stack ?? e}`);
    response.end(`${String(e?.message ?? e).split("\n")[0]}\n`);
  }
}).listen(Number(process.env.PORT ?? 3000), "0.0.0.0", () => console.log("native modules listening"));
