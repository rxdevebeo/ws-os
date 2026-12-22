// «База» (tools/test-loopback.sh): TCP 3306 — эхо, а на «who» — имя программы
// на другом конце; UDP 5300 — приём без ответа.
import fs from "node:fs";
import net from "node:net";

const named = (path) => {
  try {
    return fs.readFileSync(`/sys/wsos/peer/${path}`, "utf8").trim();
  } catch (e) {
    return e.code;
  }
};
net.createServer((s) => {
  s.on("error", () => {});
  s.once("data", (first) => {
    if (first.toString() === "who") {
      // Порт сервера вместо порта клиента — не соединение соседа: ENOENT.
      s.end(`${named(`${s.remoteAddress}:${s.remotePort}`)} ${named(`${s.remoteAddress}:3306`)}`);
      return;
    }
    s.write(first);
    s.pipe(s);
  });
}).listen(3306, () => console.log("base: ready"));
await Bun.udpSocket({ hostname: "127.0.0.1", port: 5300, socket: { data() {} } });
