"""Elysia на Bun: bun:sqlite или Bun.sql с PostgreSQL."""
from _js import JsApp

SERVER = r'''
import { Elysia } from 'elysia';
import { SQL } from 'bun';
import { Database } from 'bun:sqlite';
let all;
if (process.env.DATABASE_URL) {
  const sql = new SQL(process.env.DATABASE_URL, { max: 6, connectionTimeout: 5, ...(process.env.DB_CA ? { tls: { ca: await Bun.file(process.env.DB_CA).text() } } : {}) });
  all = (q, a = []) => sql.unsafe(q, a);
} else {
  const db = new Database('/data/app.db', { create: true });
  db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA busy_timeout = 5000');
  all = async (q, a = []) => db.query(q.replace(/\$\d/g, '?')).all(...a);
}
const init = async () => { for (;;) { try { return await all('CREATE TABLE IF NOT EXISTS notes (title TEXT PRIMARY KEY)'); } catch (e) { console.error(e.message); await Bun.sleep(1000); } } };
await init();
new Elysia()
  .get('/', async ({ set }) => { set.headers['content-type'] = 'text/html'; return `<h1>notes: ${Number((await all('SELECT count(*) AS n FROM notes'))[0].n)}</h1>`; })
  .get('/api/notes', async ({ query }) => [...(await all('SELECT title FROM notes WHERE title = $1', [query.title]))])
  .post('/api/notes', async ({ body }) => { await all('INSERT INTO notes VALUES ($1) ON CONFLICT (title) DO NOTHING', [body.title]); return { title: body.title }; })
  .listen({ port: Number(process.env.PORT), hostname: '127.0.0.1' });
'''


class Recipe(JsApp):
    profile = "bun"
    deps = {"elysia": "1.4.34"}
    steps = "npm install --no-audit --no-fund"
    files = {"server.js": SERVER}
    command = ("/bin/bun", "{HERE}/server.js")
