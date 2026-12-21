// Сокеты IPv6 программы (tools/test-ipv6.sh, manifests/ipv6-app.toml).
//   GET /whoami               адрес клиента от входной точки (X-Forwarded-For)
//   GET /self                 свои слушающие сокеты: `::` отвечает и на ::1, и
//                             на 127.0.0.1 (адрес — ::ffff:127.0.0.1), а
//                             0.0.0.0 — не на ::1
//   GET /connect?host=&port=  соединение TCP: адреса сторон и первые данные
//                             или код ошибки
//   GET /udp?host=&port=      датаграмма и ответ на неё: данные и отправитель
import dgram from "node:dgram";
import net from "node:net";

const seen = [];
const listener = (host, port) =>
    new Promise((ok, fail) => {
        const server = net.createServer((s) => {
            seen.push(`${s.remoteAddress}>${s.localAddress}`);
            s.end("hello");
        });
        server.on("error", fail);
        server.listen({ host, port }, () => ok(server.address()));
    });

const connect = (host, port) =>
    new Promise((done) => {
        const s = net.connect({ host, port });
        let ends = "";
        let data = "";
        s.setTimeout(10000, () => s.destroy(new Error("timeout")));
        s.on("connect", () => (ends = `${s.remoteFamily} ${s.localAddress}>${s.remoteAddress}`));
        s.on("data", (d) => (data += d));
        s.on("error", (e) => done(`error ${e.code ?? e.message}`));
        s.on("close", () => done(`${ends} ${data}`));
    });

const udp = (host, port) =>
    new Promise((done) => {
        const s = dgram.createSocket("udp6");
        const timer = setTimeout(() => (s.close(), done("error timeout")), 10000);
        const finish = (text) => (clearTimeout(timer), s.close(), done(text));
        s.on("error", (e) => finish(`error ${e.code ?? e.message}`));
        s.on("message", (m, from) => finish(`${from.family} ${from.address} ${m}`));
        s.send("ping", port, host, (e) => e && finish(`error ${e.code ?? e.message}`));
    });

async function self() {
    const bound = await listener("::", 4100);
    await listener("0.0.0.0", 4101);
    const got = [
        `${bound.family} ${bound.address}`,
        await connect("::1", 4100),
        await connect("127.0.0.1", 4100),
        await connect("::1", 4101),
        ...seen,
    ];
    const want = [
        "IPv6 ::",
        "IPv6 ::1>::1 hello",
        "IPv4 127.0.0.1>127.0.0.1 hello",
        "error ECONNREFUSED",
        "::1>::1",
        "::ffff:127.0.0.1>::ffff:127.0.0.1",
    ];
    return (got.join("\n") === want.join("\n") ? "ok " : "wrong ") + got.join("; ");
}
let result;

const server = Bun.serve({
    hostname: "::",
    port: 3000,
    idleTimeout: 60,
    async fetch(request) {
        const url = new URL(request.url);
        const at = [url.searchParams.get("host"), Number(url.searchParams.get("port"))];
        switch (url.pathname) {
            case "/whoami":
                return new Response(`xff=${request.headers.get("x-forwarded-for")}\n`);
            case "/self":
                return new Response(await (result ??= self()));
            case "/connect":
                return new Response(await connect(...at));
            case "/udp":
                return new Response(await udp(...at));
        }
        return new Response("not found", { status: 404 });
    },
});
console.log(`ipv6 app listening on ${server.port}`);
