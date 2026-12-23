"""Express по образцу RealWorld: пользователи, JWT, статьи."""
from _js import JsApp

SERVER = r'''
import express from 'express';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
const db = await import(process.env.DB_MODULE);
const app = express();
app.disable('x-powered-by');
app.use(express.json());
const secret = process.env.JWT_SECRET;
const auth = (q, r, next) => { try { q.user = jwt.verify((q.get('authorization') ?? '').replace(/^Token /, ''), secret); next(); } catch { r.status(401).json({ errors: ['token'] }); } };
await db.query('CREATE TABLE IF NOT EXISTS users (name TEXT PRIMARY KEY, hash TEXT)').catch((e) => console.error(e.message));
app.post('/api/users', async (q, r) => {
  const { username, password } = q.body.user;
  await db.query('INSERT INTO users VALUES ($1, $2) ON CONFLICT (name) DO NOTHING', [username, await bcrypt.hash(password, 8)]);
  r.status(201).json({ user: { username, token: jwt.sign({ username }, secret) } });
});
app.post('/api/users/login', async (q, r) => {
  const { username, password } = q.body.user;
  const [u] = await db.query('SELECT hash FROM users WHERE name = $1', [username]);
  if (!u || !(await bcrypt.compare(password, u.hash))) return r.status(422).json({ errors: ['login'] });
  r.json({ user: { username, token: jwt.sign({ username }, secret) } });
});
app.get('/', async (q, r) => r.send(`<h1>notes: ${await db.count()}</h1>`));
app.get('/api/notes', async (q, r) => r.json(await db.find(q.query.title)));
app.post('/api/notes', auth, async (q, r) => r.json(await db.add(q.body.title)));
app.use((e, q, r, next) => { console.error(e.message); r.status(500).json({ errors: [e.message] }); });
const server = app.listen(process.env.PORT, '127.0.0.1');
process.on('SIGTERM', () => server.close(() => process.exit(0)));
'''


class Recipe(JsApp):
    deps = {"express": "5.3.0", "jsonwebtoken": "9.0.3", "bcryptjs": "3.0.3"}
    steps = "npm install --no-audit --no-fund"
    files = {"server.mjs": SERVER}
    command = ("/bin/node", "{HERE}/server.mjs")

    def env(self, v):
        return super().env(v) | {"JWT_SECRET": self.pw}

    def setup(self, s):
        user = {"user": {"username": "root1", "password": s.admin}}
        s.http("POST", "/api/users", user)
        s.http.headers["Authorization"] = "Token " + s.http("POST", "/api/users/login", user).json["user"]["token"]
