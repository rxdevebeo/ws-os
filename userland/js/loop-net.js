// Соединения с базой и с front (tools/test-loopback.sh) для loop-hog.js и loop-calm.js.
import net from "node:net";

/** Байт, вернувшихся из `want` отправленных на `port` по новому соединению. */
export function exchange(want, ms = 60_000, port = 3306) {
  return new Promise((resolve) => {
    let bytes = 0;
    let open = false;
    const s = net.connect({ host: "127.0.0.1", port }, () => {
      open = true;
      s.write(Buffer.alloc(want));
    });
    const done = () => {
      clearTimeout(timer);
      s.destroy();
      resolve(bytes);
    };
    const timer = setTimeout(() => {
      console.log(`exchange with ${port} from ${s.localPort}: ${open ? `${bytes} of ${want} bytes` : "no connection"} in ${ms} ms`);
      done();
    }, ms);
    s.on("data", (d) => (bytes += d.length) >= want && done());
    s.on("error", done);
  });
}

/** Имя этой программы, как его видит база. */
export function who(host) {
  return new Promise((resolve) => {
    let text = "";
    const s = net.connect({ host, port: 3306 }, () => s.write("who"));
    s.on("data", (d) => (text += d));
    s.on("end", () => resolve(text));
    s.on("error", (e) => {
      // База ещё не слушает.
      if (e.code === "ECONNREFUSED") setTimeout(() => resolve(who(host)), 500);
      else resolve(e.code);
    });
  });
}
