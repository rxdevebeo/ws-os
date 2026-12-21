let buf = ""; const wait = (re) => new Promise(r => { const t = setInterval(() => { if (re.test(buf)) { clearInterval(t); r(); } }, 20); });
const s = await Bun.connect({ hostname: "127.0.0.1", port: 14222, socket: { data(_, d) { buf += d.toString(); } } });
s.write('CONNECT {"verbose":false,"headers":true}\r\nSUB _INBOX.x 1\r\nSUB orders.* 2\r\n');
const cfg = JSON.stringify({ name: "ORDERS", subjects: ["orders.*"], storage: "file" });
s.write(`PUB $JS.API.STREAM.CREATE.ORDERS _INBOX.x ${cfg.length}\r\n${cfg}\r\n`);
await wait(/MSG _INBOX\.x/);
for (let i = 0; i < 500; i++) s.write(`PUB orders.new _INBOX.x 7\r\norder${i % 10}!\r\n`);
s.write("PING\r\n"); await wait(/"seq":500/);
console.log("acks ok, msgs", (buf.match(/MSG orders\.new/g) || []).length); s.end();
