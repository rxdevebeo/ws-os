// Фоновая программа без порта (tools/test-net-budget.sh): открывает 40
// соединений и держит их, сколько дало ядро.
import net from "node:net";

const open = () =>
  new Promise((resolve) => {
    const s = net.connect({ host: process.env.SINK_HOST, port: Number(process.env.SINK_TCP) });
    s.once("connect", () => resolve(s));
    s.once("error", () => resolve(null));
  });
const held = (await Promise.all(Array.from({ length: 40 }, open))).filter(Boolean);
let alive = held.length;
for (const s of held) s.once("close", () => alive--);
console.log(`worker: open ${held.length} refused ${40 - held.length}`);
setInterval(() => console.log(`worker: still open ${alive}`), 10_000);
