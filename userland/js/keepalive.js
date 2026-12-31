// Приложение проверки keep-alive исходящих соединений (RESILIENCE Т1,
// tools/test-keepalive.sh, tools/netlab.py keepalive).
//   GET /open?id=I&host=H&port=P[&keep=S]  соединение к H:P; с keep —
//                      socket.setKeepAlive(true, S * 1000)
//   GET /send?id=I     строка в это соединение
//   GET /state?id=I    "open|connecting|closed КОД МС" — МС от открытия до закрытия
import net from "node:net";

const socks = {};
Bun.serve({
  port: Number(process.env.PORT ?? 3000),
  fetch(req) {
    const u = new URL(req.url);
    const q = (k) => u.searchParams.get(k);
    if (u.pathname === "/open") {
      const st = (socks[q("id")] = { t0: Date.now(), state: "connecting" });
      const s = st.sock = net.connect({ host: q("host"), port: Number(q("port")) });
      s.on("connect", () => {
        st.state = "open";
        if (q("keep")) s.setKeepAlive(true, Number(q("keep")) * 1000);
      });
      s.on("error", (e) => (st.err = e.code ?? String(e)));
      s.on("close", () => {
        st.state = "closed";
        st.after = Date.now() - st.t0;
      });
      return new Response("ok\n");
    }
    if (u.pathname === "/send") {
      socks[q("id")].sock.write("hello\n");
      return new Response("ok\n");
    }
    if (u.pathname === "/state") {
      const st = socks[q("id")];
      return new Response(st ? `${st.state} ${st.err ?? "-"} ${st.after ?? 0}\n` : "none\n");
    }
    return new Response("keepalive\n");
  },
});
console.log("keepalive app listening");
