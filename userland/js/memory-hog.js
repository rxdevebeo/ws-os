// Программа, которая занимает всю память, какую дадут, и не отдаёт
// (tools/test-memory.sh, manifests/memory.toml).
const held = [];
let refused = false;
setInterval(() => {
  try {
    for (let i = 0; i < 4; i++) held.push(new Uint8Array(8 << 20).fill(1));
  } catch (e) {
    if (!refused) console.log(`hog: refused at ${held.length * 8} MiB: ${e?.message}`);
    refused = true;
  }
}, 20);
Bun.serve({ port: Number(process.env.PORT), fetch: () => new Response(`${held.length * 8}\n`) });
