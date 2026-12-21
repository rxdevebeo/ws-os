// Программа с правом dns:* (tools/test-dns.sh): спрашивает о любом имени.
const r = await Bun.dns.lookup("other.test", { family: 4 }).catch((e) => [{ address: e?.code ?? String(e) }]);
console.log(`any: other.test ${r.map((a) => a.address).join(" ")}`);
setInterval(() => {}, 1 << 30);
