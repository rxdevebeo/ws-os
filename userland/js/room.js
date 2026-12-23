// Программы проверки общего места (tools/test-room.sh, manifests/room.toml).
//   GET /fill?dir=D       файл растёт, пока не откажут; ответ — "МиБ причина"
//   GET /put?dir=D&mib=N  файл на N МиБ и fsync; ответ — "ok" или причина
import fs from "node:fs";

// Случайные байты: нулевые страницы стали бы дырами.
const chunk = crypto.getRandomValues(new Uint8Array(1 << 20));

function write(path, mib) {
  const f = fs.openSync(path, "w");
  let bytes = 0;
  try {
    // Последние страницы — по одной: занять всё, что дают.
    for (let part = chunk; bytes < mib << 20; ) {
      try {
        bytes += fs.writeSync(f, part);
      } catch (e) {
        if (part.length === 4096) return [bytes, e.code];
        part = chunk.subarray(0, 4096);
      }
    }
    fs.fsyncSync(f);
    return [bytes, "ok"];
  } catch (e) {
    return [bytes, e.code ?? String(e)];
  } finally {
    fs.closeSync(f);
  }
}

Bun.serve({
  port: Number(process.env.PORT),
  idleTimeout: 255,
  fetch(req) {
    const url = new URL(req.url);
    const dir = url.searchParams.get("dir");
    if (url.pathname === "/fill") {
      const [bytes, why] = write(`${dir}/fill`, 1000);
      return new Response(`${bytes >> 20} ${why}\n`);
    }
    if (url.pathname === "/put") {
      const [bytes, why] = write(`${dir}/put`, Number(url.searchParams.get("mib")));
      return new Response(why === "ok" ? "ok\n" : `${why} after ${bytes >> 20} MiB\n`);
    }
    return new Response("room\n");
  },
});
