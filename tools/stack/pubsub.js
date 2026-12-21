const server = Bun.serve({ port: 18096,
  fetch(req, srv) { return srv.upgrade(req) ? undefined : new Response("no"); },
  websocket: { open(ws){ ws.subscribe("room"); }, message(ws, m){ server.publish("room", "echo:"+m); } } });
let got = 0; const clients = [];
for (let i=0;i<3;i++){ const c = new WebSocket("ws://127.0.0.1:18096"); clients.push(c);
  c.onmessage = () => { if (++got === 9) { console.log("got", got); clients.forEach(x=>x.close()); server.stop(true); } }; }
await Promise.all(clients.map(c=>new Promise(r=>c.onopen=r)));
clients.forEach((c,i)=>c.send("hi"+i));
