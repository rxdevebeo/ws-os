// Проверка /files при подмене выпуска (tools/test-files-swap.sh): программа
// кладёт в свой /files файл со своим именем и отдаёт его через входную точку.
//   GET /      X-Accel-Redirect на /files/who, имя программы — в X-Owner
// STUBBORN=1 — SIGTERM не завершает программу: она отвечает, пока её не убьют.
// OPEN_MS, CLOSED_MS — через сколько после старта порт закрыть и на сколько.
import { mkdirSync, renameSync, writeFileSync } from "node:fs";
const name = process.env.OWNER;
mkdirSync("/files", { recursive: true });
writeFileSync("/files/who.new", name);
renameSync("/files/who.new", "/files/who");
if (process.env.STUBBORN) process.on("SIGTERM", () => {});
const serve = () => Bun.serve({
  port: Number(process.env.PORT),
  fetch: () => new Response(null, { headers: { "X-Accel-Redirect": "/files/who", "X-Owner": name } }),
});
const server = serve();
if (process.env.CLOSED_MS) {
  await Bun.sleep(Number(process.env.OPEN_MS));
  await server.stop(true);
  await Bun.sleep(Number(process.env.CLOSED_MS));
  serve();
}
