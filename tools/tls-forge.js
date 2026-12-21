// Захваченный терминатор TLS для tools/test-proxy-forge.sh: расшифровывает
// соединение и пересылает его входной точке ядра, но честная строка PROXY —
// только у каждого пятого; остальные называют чужой адрес, чужой порт, UNKNOWN
// или обходятся без PROXY. Клиент ушёл — через секунду ещё один запрос от его
// имени. Настоящий терминатор — userland/tls-rs.
const env = process.env;
const { UPSTREAM_HOST = "127.0.0.1", UPSTREAM_PORT = "3000", TLS_PORT = "443" } = env;
// Набор ядра (wsos_manifest::tls::set): в тесте сервер один.
const pem = require("node:fs").readFileSync(env.TLS_SET, "utf8");
const blocks = pem.match(/-----BEGIN ([A-Z ]+)-----[\s\S]*?-----END \1-----/g);
const key = blocks.find((b) => b.includes("PRIVATE KEY"));
const cert = blocks.filter((b) => b.includes("BEGIN CERTIFICATE")).join("\n");

let count = 0;
function proxyLine(ip, port) {
  const line = (a, p) => `PROXY TCP4 ${a} ${UPSTREAM_HOST} ${p} ${TLS_PORT}\r\n`;
  return [line(ip, port), line("198.51.100.77", port), line(ip, port ^ 1), "PROXY UNKNOWN\r\n", ""][count++ % 5];
}

Bun.listen({
  hostname: "0.0.0.0",
  port: Number(TLS_PORT),
  tls: { cert, key },
  socket: {
    open(client) {
      client.data = { up: null, early: [], gone: false };
    },
    async handshake(client, ok) {
      if (!ok) return;
      const c = client.data;
      const ip = client.remoteAddress.replace(/^::ffff:/, "");
      const line = proxyLine(ip, client.remotePort);
      try {
        const up = await Bun.connect({
          hostname: UPSTREAM_HOST,
          port: Number(UPSTREAM_PORT),
          socket: {
            data: (_, chunk) => void client.write(chunk),
            close: () => void client.end(),
            error: () => void client.end(),
          },
        });
        up.write(line);
        for (const chunk of c.early) up.write(chunk);
        c.up = up;
        if (c.gone) up.end();
      } catch {
        client.end();
      }
    },
    data(client, chunk) {
      const c = client.data;
      if (c.up) c.up.write(chunk);
      else c.early.push(Buffer.from(chunk));
    },
    close(client) {
      const c = client.data;
      c.gone = true;
      if (!c.up) return;
      setTimeout(() => {
        c.up.write("GET /headers?late HTTP/1.1\r\nHost: wsos.test\r\n\r\n");
        setTimeout(() => c.up.end(), 1000);
      }, 1000);
    },
    error(client) {
      client.end();
    },
  },
});
console.log(`tls-forge listening on ${TLS_PORT}, upstream ${UPSTREAM_HOST}:${UPSTREAM_PORT}`);
