// Программа проверки VMGENID (tools/test-vmgenid.sh): всё время печатает
// случайные числа ядра. Клоны одного снимка не должны напечатать одинаковых.
//   GET /mark?v=X  записать X в /data/mark с fsync; GET /mark — прочитать
import fs from "node:fs";

const fd = fs.openSync("/dev/urandom", "r");
const line = () => {
  const b = Buffer.alloc(16);
  fs.readSync(fd, b, 0, 16, null);
  fs.writeSync(1, `random ${b.toString("hex")}\n`);
};
setInterval(line, 40);
process.on("SIGTERM", () => {
  for (let i = 0; i < 5; i++) line();
  process.exit(0);
});

Bun.serve({
  port: Number(process.env.PORT ?? 3000),
  fetch(req) {
    const v = new URL(req.url).searchParams.get("v");
    if (v !== null) {
      const f = fs.openSync("/data/mark", "w");
      fs.writeSync(f, v);
      fs.fsyncSync(f);
      fs.closeSync(f);
    }
    return new Response(fs.existsSync("/data/mark") ? fs.readFileSync("/data/mark", "utf8") : "none");
  },
});
console.log("vmgenid app listening");
