// Программы проверки общего места (tools/test-room.sh, manifests/room.toml).
//   GET /fill?dir=D       файл растёт, пока не откажут или до 1000 МиБ; ответ —
//                         "МиБ причина" (&file=ИМЯ — другой файл)
//   GET /drop?dir=D       удаляет файл, оставленный /fill (&file=put — /put)
//   GET /names?dir=D&n=N  до N пустых файлов, пока не откажут; ответ — "сколько причина"
//   GET /rename?dir=D     перенос файла на новое имя, когда имён больше нет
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
  async fetch(req) {
    const url = new URL(req.url);
    const dir = url.searchParams.get("dir");
    if (url.pathname === "/fill") {
      const [bytes, why] = write(`${dir}/${url.searchParams.get("file") ?? "fill"}`, 1000);
      return new Response(`${bytes >> 20} ${why}\n`);
    }
    if (url.pathname === "/put") {
      const [bytes, why] = write(`${dir}/put`, Number(url.searchParams.get("mib")));
      return new Response(why === "ok" ? "ok\n" : `${why} after ${bytes >> 20} MiB\n`);
    }
    if (url.pathname === "/drop") {
      fs.unlinkSync(`${dir}/${url.searchParams.get("file") ?? "fill"}`);
      return new Response("ok\n");
    }
    if (url.pathname === "/names") {
      const n = Number(url.searchParams.get("n"));
      fs.mkdirSync(`${dir}/names`, { recursive: true });
      for (let i = 0; i < n; i++) {
        try {
          fs.closeSync(fs.openSync(`${dir}/names/${i}`, "w"));
        } catch (e) {
          return new Response(`${i} ${e.code ?? e}\n`);
        }
        // Проверка здоровья не должна принять цикл за зависание.
        if (i % 500 === 0) await Bun.sleep(1);
      }
      return new Response(`${n} ok\n`);
    }
    if (url.pathname === "/rename") {
      try {
        fs.renameSync(`${dir}/names/0`, `${dir}/names/moved`);
        return new Response("ok\n");
      } catch (e) {
        return new Response(`${e.code ?? e}\n`);
      }
    }
    return new Response("room\n");
  },
});
