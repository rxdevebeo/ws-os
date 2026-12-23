// Задание проверки квот /data (tools/test-quota.sh): создаёт имена до отказа
// и ждёт два замера бюджетов.
import fs from "node:fs";

let n = 0;
let why = "ok";
try {
  for (; n < 1000; n++) fs.closeSync(fs.openSync(`/data/${n}`, "w"));
} catch (e) {
  why = e?.code;
}
console.log(`quota-filler: names stopped at ${n}: ${why}`);
await Bun.sleep(11000);
for (let i = 0; i < n; i++) fs.unlinkSync(`/data/${i}`);
