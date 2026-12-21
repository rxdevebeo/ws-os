// Программа-жертва проверки частных /data и /tmp (tools/test-isolation.sh,
// manifests/isolation.toml): кладёт файлы в свои /data и /tmp и живёт
// дальше. Соседняя программа их видеть не должна.
import fs from "node:fs";

fs.writeFileSync("/data/secret.txt", "victim-data");
fs.writeFileSync("/tmp/secret.txt", "victim-tmp");
fs.rmSync("/data/own-link", { force: true });
fs.symlinkSync("/data/secret.txt", "/data/own-link");
const own = fs.readFileSync("/data/own-link", "utf8");
console.log(`victim: wrote /data/secret.txt and /tmp/secret.txt, own link reads ${own}`);
// Память, которой у соседки нет: rss каждой — её собственная. Файл выпуска
// читается на каждом запуске: чужие правки сюда не доходят.
const ballast = new Uint8Array(96 << 20).fill(1);
console.log(`victim: rss ${process.memoryUsage().rss >> 20} MiB, motd ${fs.readFileSync("/etc/motd", "utf8").trim()}`);
setInterval(() => ballast[0], 1 << 30);
