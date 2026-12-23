"""Hono на Bun с bun:sqlite."""
from _js import JsApp

SERVER = r'''
import { Hono } from 'hono';
import { Database } from 'bun:sqlite';
const db = new Database('/data/app.db', { create: true });
db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA busy_timeout = 5000; CREATE TABLE IF NOT EXISTS notes (title TEXT PRIMARY KEY)');
const app = new Hono();
app.get('/', (c) => c.html(`<h1>notes: ${db.query('SELECT count(*) AS n FROM notes').get().n}</h1>`));
app.get('/api/notes', (c) => c.json(db.query('SELECT title FROM notes WHERE title = ?').all(c.req.query('title'))));
app.post('/api/notes', async (c) => { const { title } = await c.req.json(); db.query('INSERT OR IGNORE INTO notes VALUES (?)').run(title); return c.json({ title }); });
export default { port: Number(process.env.PORT), hostname: '127.0.0.1', fetch: app.fetch };
'''


class Recipe(JsApp):
    profile = "bun"
    services = ()
    variants = ("l",)
    public = False
    deps = {"hono": "5.0.5"}
    steps = "npm install --no-audit --no-fund"
    files = {"server.js": SERVER}
    command = ("/bin/bun", "{HERE}/server.js")
