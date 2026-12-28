// Программа проверки tools/test-secret-wipe.sh: читает свой секрет и ничего от
// него не оставляет у себя — остаться может только копия в ядре.
//   GET /read?n=N  N раз прочитать секрет буфером каждого размера и затереть его.
//                  До конца файла не дочитывать: пустое чтение заняло бы в ядре
//                  тот же блок памяти и само стёрло бы копию, которую ищет тест
import fs from "node:fs";

const buffer = Buffer.alloc(1 << 18);
const SIZES = [1 << 12, 1 << 13, 1 << 14, 1 << 16, 1 << 18];

Bun.serve({
  port: Number(process.env.PORT ?? 3000),
  fetch(req) {
    const url = new URL(req.url);
    if (url.pathname !== "/read") return new Response("ok\n");
    let total = 0;
    for (let i = 0; i < Number(url.searchParams.get("n")); i++) {
      for (const size of SIZES) {
        const fd = fs.openSync("/run/secrets/marked", "r");
        total += fs.readSync(fd, buffer, 0, size, null);
        fs.closeSync(fd);
        buffer.fill(0);
      }
    }
    return new Response(`${total}\n`);
  },
});
console.log("wipe: listening");
