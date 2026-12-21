// Задания проверки расписания (tools/test-schedule.sh, manifests/schedule.toml).
//   без аргумента  сервер: 200 на всё
//   tick, yearly   строка в лог и выход
//   flaky          выход с кодом 3
//   slow           работает 75 с: следующий срок пропускается; по SIGTERM
//                  выходит сразу
const job = process.argv[2];
if (!job) {
  Bun.serve({ port: Number(process.env.PORT), fetch: () => new Response("ok\n") });
  console.log("app listening");
} else {
  console.log(`${job} ran`);
  if (job === "flaky") process.exit(3);
  if (job === "slow") {
    process.on("SIGTERM", () => {
      console.log("slow got SIGTERM");
      process.exit(0);
    });
    await Bun.sleep(75_000);
    console.log("slow done");
  }
  process.exit(0);
}
