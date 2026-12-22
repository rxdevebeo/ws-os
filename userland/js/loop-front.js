// Эхо на порту терминатора TLS (tools/test-loopback.sh): он открыт и снаружи.
import net from "node:net";

net.createServer((s) => {
  s.on("error", () => {});
  s.pipe(s);
}).listen(Number(process.env.TLS_PORT), () => console.log("front: ready"));
