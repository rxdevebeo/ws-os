// Приложение проверки часов (tools/test-clock.sh): следит, что время не идёт
// назад ни в одном потоке.
//   GET /now    Date.now(), performance.now() и наибольший шаг назад (мкс по
//               Date.now(), должен быть 0), наибольший шаг вперёд, мс
let last = Date.now();
let back = 0;
let jump = 0;
const look = () => {
  for (let i = 0; i < 20_000; i++) {
    const now = Date.now();
    if (now < last) back = Math.max(back, last - now);
    if (now - last > jump) jump = now - last;
    last = now;
  }
};
setInterval(look, 20);
Bun.serve({
  port: 3000,
  fetch: () => {
    const text = `${Date.now()} ${performance.now().toFixed(0)} ${back} ${jump}\n`;
    jump = 0;
    return new Response(text);
  },
});
console.log("clock app listening");
