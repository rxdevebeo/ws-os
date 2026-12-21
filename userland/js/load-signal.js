// Программы tools/test-load-signal.sh: busy — 35 мс работы каждые 100 мс,
// calm — ничего, faller — выход с кодом 1 через секунду.
const role = process.argv[2];
setInterval(() => {
  if (role !== "busy") return;
  const until = performance.now() + 35;
  while (performance.now() < until);
}, 100);
if (role === "faller") setTimeout(() => process.exit(1), 1000);
console.log(`${role}: ready`);
