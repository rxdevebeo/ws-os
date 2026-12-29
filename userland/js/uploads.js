// Uploads that continue after a lost connection, a restart or a deploy: the
// tus protocol (https://tus.io, version 1.0.0) for the client tus-js-client or
// Uppy. The unfinished file grows in /db, the finished one moves to /files.
// Replace who() with the login of your application.
import fs from "node:fs";
import { mkdir, open, readdir, readFile, rename, rm, stat, writeFile } from "node:fs/promises";

const PARTS = "/db/uploads";
const DONE = process.env.UPLOADS_DONE ?? "/files/uploads";
const LONGEST = 2 * 1024 ** 3; // bytes of one file
const UNFINISHED = 10; // uploads of one visitor at a time
const KEEP_MS = 24 * 3600 * 1000; // an abandoned upload lives this long

/** The visitor, or undefined: read your session here. */
const who = (req) => /(?:^|; )user=(\w+)/.exec(req.headers.get("cookie") ?? "")?.[1];

await mkdir(PARTS, { recursive: true });
await mkdir(DONE, { recursive: true });

const ID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const part = (id) => `${PARTS}/${id}`;
const card = (id) => `${PARTS}/${id}.json`;
const file = (id) => `${DONE}/${id}`;
const answer = (status, headers = {}) =>
  new Response(null, { status, headers: { "Tus-Resumable": "1.0.0", "Cache-Control": "no-store", ...headers } });

/** Writes data and waits for the disk: after a power cut it is still there. */
async function save(path, data) {
  await writeFile(`${path}.new`, data, { flush: true });
  await rename(`${path}.new`, path);
}

const read = async (id) => JSON.parse(await readFile(card(id), "utf8"));

async function create(req, user) {
  const length = Number(req.headers.get("upload-length") ?? NaN);
  if (!Number.isSafeInteger(length) || length < 0) return answer(400);
  if (length > LONGEST) return answer(413);
  let mine = 0;
  for (const name of await readdir(PARTS)) {
    if (!name.endsWith(".json")) continue;
    const other = await read(name.slice(0, -5)).catch(() => ({}));
    mine += other.user === user && !other.done;
  }
  if (mine >= UNFINISHED) return answer(429);
  const id = crypto.randomUUID();
  await writeFile(part(id), "", { flush: true });
  await save(card(id), JSON.stringify({ user, length, metadata: req.headers.get("upload-metadata") ?? "" }));
  if (length === 0) await finish(id);
  return answer(201, { Location: `/uploads/${id}` });
}

// Who writes each file now. The visitor is back before the server sees that the
// old connection is dead, so the new request stops the old one.
const writers = new Map();
async function takeOver(id) {
  const old = writers.get(id);
  if (!old) return;
  await old.reader.cancel().catch(() => {});
  await old.ended;
}

async function append(req, id, { length }) {
  if (req.headers.get("content-type") !== "application/offset+octet-stream") return answer(415);
  await takeOver(id);
  if (writers.has(id)) return answer(423);
  const reader = (req.body ?? new Blob([]).stream()).getReader();
  const { promise: ended, resolve: end } = Promise.withResolvers();
  writers.set(id, { reader, ended });
  try {
    const out = await open(part(id), "r+");
    let at = (await out.stat()).size;
    try {
      if (req.headers.get("upload-offset") !== String(at)) return answer(409);
      if (Number(req.headers.get("content-length") ?? 0) > length - at) return answer(413);
      for (;;) {
        const { done, value } = await reader.read().catch(() => ({ done: true })); // the connection is lost
        if (done) break;
        if (at + value.length > length) return answer(413);
        for (let n = 0; n < value.length; ) {
          n += (await out.write(value, n, value.length - n, at + n)).bytesWritten;
        }
        at += value.length;
      }
    } finally {
      await out.datasync(); // also after a lost connection: these bytes are not sent again
      await out.close();
    }
    if (at === length) await finish(id);
    return answer(204, { "Upload-Offset": String(at) });
  } finally {
    writers.delete(id);
    end();
  }
}

/** Moves a whole file to its place. Safe to repeat after a failure. */
const finishing = new Map();
function finish(id) {
  if (!finishing.has(id)) finishing.set(id, move(id).finally(() => finishing.delete(id)));
  return finishing.get(id);
}
async function move(id) {
  const about = await read(id);
  if (about.done) return;
  const out = await open(file(id), "w");
  try {
    for await (const piece of fs.createReadStream(part(id), { highWaterMark: 1 << 20 })) await out.writeFile(piece);
    await out.sync();
  } finally {
    await out.close();
  }
  await save(card(id), JSON.stringify({ ...about, done: true }));
  await rm(part(id), { force: true });
}

async function sweep() {
  for (const name of await readdir(PARTS)) {
    const id = name.split(".")[0];
    if ((await read(id).catch(() => ({}))).done) continue;
    const newest = Math.max(...(await Promise.all([part(id), card(id)].map((p) => stat(p).then((s) => s.mtimeMs, () => 0)))));
    if (writers.has(id) || finishing.has(id) || Date.now() - newest < KEEP_MS) continue;
    await Promise.all([part(id), card(id), `${card(id)}.new`].map((p) => rm(p, { force: true })));
  }
}
setInterval(() => sweep().catch(console.error), 3600 * 1000);

Bun.serve({
  port: 3000,
  hostname: "0.0.0.0",
  maxRequestBodySize: LONGEST,
  idleTimeout: 120,
  async fetch(req) {
    const { pathname } = new URL(req.url);
    if (pathname === "/healthz") return new Response("ok");
    const [, top, id, rest] = pathname.split("/");
    if (top !== "uploads" || rest !== undefined) return answer(404);
    if (req.method === "OPTIONS") {
      return answer(204, { "Tus-Version": "1.0.0", "Tus-Extension": "creation,termination", "Tus-Max-Size": String(LONGEST) });
    }
    const user = who(req);
    if (!user) return answer(401);
    if (id === undefined) return req.method === "POST" ? create(req, user) : answer(405);
    // Someone else's upload and a missing one look the same.
    const about = ID.test(id) ? await read(id).catch(() => null) : null;
    if (about?.user !== user) return answer(404);
    switch (req.method) {
      case "HEAD": {
        await takeOver(id);
        const at = about.done ? about.length : (await stat(part(id))).size;
        if (at === about.length) await finish(id); // the last answer was lost
        return answer(200, { "Upload-Offset": String(at), "Upload-Length": String(about.length) });
      }
      case "PATCH":
        return about.done ? answer(409) : append(req, id, about);
      case "DELETE":
        await takeOver(id);
        await finishing.get(id)?.catch(() => {});
        await Promise.all([part(id), card(id), file(id)].map((p) => rm(p, { force: true })));
        return answer(204);
      case "GET":
        if (!about.done) return answer(404);
        if (!DONE.startsWith("/files/")) return new Response(Bun.file(file(id)));
        return new Response(null, { headers: { "X-Accel-Redirect": file(id), "Content-Type": "application/octet-stream" } });
      default:
        return answer(405);
    }
  },
});
