// Исходящие соединения и DNS: tools/test-bun.sh запускает HTTP-сервер на хосте
// (в user-сети QEMU хост — 10.0.2.2) и передаёт его порт и признак доступа в
// интернет: bun /app/net.js ПОРТ online|offline.
import dgram from "node:dgram";
import dns from "node:dns/promises";
import net from "node:net";

const [port, online] = [Number(process.argv[2]), process.argv[3] === "online"];
const results = [];
const check = (ok, what) => {
  results.push(ok);
  console.log(`${ok ? "ok" : "FAIL"} ${what}`);
};
const attempt = async (what, f) => {
  try {
    await f();
  } catch (e) {
    check(false, `${what}: ${e?.code ?? ""} ${e?.message ?? e}`);
  }
};

const host = `http://10.0.2.2:${port}`;
await attempt("fetch from the host", async () => {
  const res = await fetch(`${host}/hello.txt`);
  const body = await res.text();
  check(res.status === 200 && body === "hello from the host\n", `fetch ${host}/hello.txt: ${res.status}`);
});
await attempt("fetch 1 MiB", async () => {
  const buf = await (await fetch(`${host}/big.bin`)).arrayBuffer();
  check(buf.byteLength === 1 << 20, `fetch 1 MiB: ${buf.byteLength} bytes`);
});
await attempt("parallel fetch", async () => {
  const bodies = await Promise.all([1, 2, 3, 4].map(() => fetch(`${host}/hello.txt`).then((r) => r.text())));
  check(bodies.every((b) => b === "hello from the host\n"), "4 parallel fetches");
});

// Отказ в соединении: на порту 1 хоста никто не слушает.
const refused = () =>
  new Promise((resolve) => {
    const s = net.connect({ host: "10.0.2.2", port: 1 });
    s.on("connect", () => resolve(null));
    s.on("error", (e) => resolve(e));
  });
await attempt("refused", async () => {
  await refused(); // первый вызов — ещё и компиляция кода node:net
  const t0 = performance.now();
  const err = await refused();
  check(err?.code === "ECONNREFUSED", `connect to a closed port: ${err?.code} in ${Math.round(performance.now() - t0)} ms`);
});

await attempt("dns localhost", async () => {
  const a = await dns.lookup("localhost", { family: 4 });
  check(a.address === "127.0.0.1", `dns.lookup localhost (/etc/hosts): ${a.address}`);
});

// Петля: сервер в этой же программе, сервер ядра (порт 8080) и свой адрес
// (в user-сети QEMU гость получает 10.0.2.15 по DHCP).
const server = Bun.serve({
  port: 0,
  fetch(req) {
    const path = new URL(req.url).pathname;
    if (path === "/big") return new Response("y".repeat(1 << 20));
    return new Response(`loop ${path}`);
  },
});
const local = `http://127.0.0.1:${server.port}`;
await attempt("loopback fetch", async () => {
  const body = await (await fetch(`${local}/a`)).text();
  check(body === "loop /a", `fetch ${local}/a: ${body}`);
});
await attempt("loopback localhost", async () => {
  const body = await (await fetch(`http://localhost:${server.port}/b`)).text();
  check(body === "loop /b", `fetch localhost: ${body}`);
});
await attempt("loopback 1 MiB", async () => {
  const buf = await (await fetch(`${local}/big`)).arrayBuffer();
  check(buf.byteLength === 1 << 20, `loopback 1 MiB: ${buf.byteLength} bytes`);
});
await attempt("loopback parallel", async () => {
  const bodies = await Promise.all([1, 2, 3, 4, 5, 6, 7, 8].map((i) => fetch(`${local}/${i}`).then((r) => r.text())));
  check(bodies.every((b, i) => b === `loop /${i + 1}`), "8 parallel loopback fetches");
});
await attempt("own address", async () => {
  const body = await (await fetch(`http://10.0.2.15:${server.port}/own`)).text();
  check(body === "loop /own", `fetch own address 10.0.2.15: ${body}`);
});
await attempt("kernel server", async () => {
  const res = await fetch("http://127.0.0.1:8080/healthz");
  check(res.status === 200, `fetch kernel http://127.0.0.1:8080/healthz: ${res.status}`);
});
await attempt("loopback refused", async () => {
  const err = await new Promise((resolve) => {
    const s = net.connect({ host: "127.0.0.1", port: 1 });
    s.on("connect", () => resolve(null));
    s.on("error", (e) => resolve(e));
  });
  check(err?.code === "ECONNREFUSED", `connect to a closed local port: ${err?.code}`);
});
await attempt("loopback udp", async () => {
  const a = dgram.createSocket("udp4");
  const b = dgram.createSocket("udp4");
  await new Promise((r) => b.bind(0, "127.0.0.1", r));
  const got = new Promise((resolve) => b.on("message", (msg, rinfo) => resolve([String(msg), rinfo.address])));
  a.send("ping", b.address().port, "127.0.0.1");
  const [msg, from] = await Promise.race([got, Bun.sleep(3000).then(() => ["timeout", ""])]);
  check(msg === "ping", `udp over loopback: ${msg} from ${from}`);
  a.close();
  b.close();
});
server.stop(true);

if (online) {
  await attempt("dns example.com", async () => {
    const a = await dns.lookup("example.com", { family: 4 });
    check(/^\d+\.\d+\.\d+\.\d+$/.test(a.address), `dns.lookup example.com (UDP to the DHCP DNS server): ${a.address}`);
  });
  await attempt("fetch by name", async () => {
    const res = await fetch("http://example.com/");
    const text = await res.text();
    check(res.status === 200 && text.includes("Example Domain"), `fetch http://example.com/: ${res.status}`);
  });
} else {
  console.log("skip dns and fetch by name: the host is offline");
}

console.log(results.every(Boolean) ? "net test done" : "net test FAILED");
process.exit(results.every(Boolean) ? 0 : 1);
