// Вместо общей базы (tools/test-net-budget.sh): 8 соединений на всех, в
// лог — сколько открыто.
import net from "node:net";

const server = net.createServer((s) => {
  s.on("error", () => {});
  server.getConnections((_, n) => console.log(`base: open ${n}`));
});
server.maxConnections = 8;
server.listen(3306, "127.0.0.1");
