// Программа, которая поднимается 10 с (tools/test-breaker.sh). На запрос
// отвечает, сколько миллисекунд уже слушает; GET /exit завершает её с кодом 1.
await Bun.sleep(10_000);
let since = 0;
Bun.serve({
  port: Number(process.env.PORT ?? 3000),
  hostname: "0.0.0.0",
  fetch(req) {
    if (new URL(req.url).pathname === "/exit") {
      setTimeout(() => process.exit(1), 50);
    }
    return new Response(String(Date.now() - since));
  },
});
since = Date.now();
console.log("slow-start: listening");
