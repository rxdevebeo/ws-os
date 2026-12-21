const s = Bun.serve({ port: 18095, fetch: () => new Response("from bun") }); setTimeout(()=>s.stop(true), 6000);
