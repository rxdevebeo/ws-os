// «База» на 127.0.0.1 (tools/test-loopback.sh): TCP 3306 — эхо, UDP 5300 —
// приём без ответа.
import net from "node:net";

net.createServer((s) => {
  s.on("error", () => {});
  s.pipe(s);
}).listen(3306, "127.0.0.1", () => console.log("base: ready"));
await Bun.udpSocket({ hostname: "127.0.0.1", port: 5300, socket: { data() {} } });
