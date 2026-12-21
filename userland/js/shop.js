// Приложение для замеров (этап 11а): каталог магазина в памяти, без базы
// данных и без зависимостей. Работа — как у обычного веб-приложения:
// маршрутизация, разбор запроса, JSON, отрисовка HTML по шаблону с
// экранированием, поиск, сортировка и страницы, агрегаты, подпись токенов
// (HMAC), ETag и 304, сжатие gzip по Accept-Encoding.
//
//   GET  /                     главная: HTML, категории и 24 товара
//   GET  /p/:id                страница товара: HTML, похожие товары
//   GET  /api/products?q=&category=&min=&max=&sort=price|-price|rating|name&page=&per=
//                              поиск по каталогу (JSON)
//   GET  /api/products/:id     товар и 8 похожих (JSON)
//   POST /api/cart             {"items":[{"id":N,"qty":N}],"coupon":"..."}:
//                              проверка, цены, скидки, налог (JSON)
//   POST /api/login            {"user":"..."}: подписанный токен
//   GET  /api/me               Authorization: Bearer <токен> — проверка подписи
//   GET  /api/stats            агрегаты по категориям: число, средняя цена,
//                              медиана и p90 цены, средний рейтинг
//   GET  /api/report.csv?category=   выгрузка CSV
//   GET  /health               "ok"
//
// Каталог детерминирован (свой генератор псевдослучайных чисел): у всех
// экземпляров и у Linux — одни и те же данные. Нагрузка — tools/bench/shop.lua.

const PRODUCTS = Number(process.env.SHOP_PRODUCTS ?? 5000);
const SECRET = new TextEncoder().encode(process.env.SHOP_SECRET ?? "bench-secret-not-for-production");

// ---- Данные -------------------------------------------------------------

let seed = 0x2545f491;
function rand() {
  // xorshift32
  seed ^= seed << 13;
  seed ^= seed >>> 17;
  seed ^= seed << 5;
  return (seed >>> 0) / 4294967296;
}
const pick = (a) => a[Math.floor(rand() * a.length)];

const CATEGORIES = ["books", "music", "garden", "kitchen", "toys", "sports", "tools", "office", "outdoor", "beauty", "games", "pets"];
const ADJ = ["red", "quiet", "smart", "classic", "compact", "deluxe", "eco", "rapid", "solid", "light", "golden", "urban", "nordic", "vintage"];
const NOUN = ["lamp", "kettle", "chair", "notebook", "speaker", "backpack", "drill", "mug", "puzzle", "jacket", "brush", "tent", "board", "clock"];
const WORDS = "made from durable materials with a careful finish and tested for everyday use in the home office garden or on the road".split(" ");

const products = [];
for (let id = 1; id <= PRODUCTS; id++) {
  const name = `${pick(ADJ)} ${pick(ADJ)} ${pick(NOUN)} ${id}`;
  const words = [];
  for (let i = 0, n = 20 + Math.floor(rand() * 40); i < n; i++) words.push(pick(WORDS));
  products.push({
    id,
    name,
    category: pick(CATEGORIES),
    price: Math.round((2 + rand() * 498) * 100) / 100,
    rating: Math.round((1 + rand() * 4) * 10) / 10,
    reviews: Math.floor(rand() * 2000),
    stock: Math.floor(rand() * 50),
    tags: [pick(ADJ), pick(NOUN), pick(CATEGORIES)],
    description: words.join(" ") + (rand() < 0.1 ? " <limited> & \"special\" edition" : ""),
  });
}
const byId = new Map(products.map((p) => [p.id, p]));
const lower = products.map((p) => (p.name + " " + p.tags.join(" ")).toLowerCase());

// ---- Утилиты ------------------------------------------------------------

const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ESC[c]);
const money = (x) => x.toFixed(2);

function etagOf(body) {
  return `"${Bun.hash(body).toString(36)}"`;
}

// Ответ с ETag (304 по If-None-Match) и gzip, если клиент его принимает и
// тело не меньше 1 КиБ.
function reply(req, body, type, extra = {}) {
  const etag = etagOf(body);
  if (req.headers.get("if-none-match") === etag) {
    return new Response(null, { status: 304, headers: { etag } });
  }
  const headers = { "content-type": type, etag, vary: "accept-encoding", ...extra };
  if (body.length >= 1024 && (req.headers.get("accept-encoding") ?? "").includes("gzip")) {
    headers["content-encoding"] = "gzip";
    return new Response(Bun.gzipSync(body, { level: 4 }), { headers });
  }
  return new Response(body, { headers });
}

const json = (req, value, extra) => reply(req, JSON.stringify(value), "application/json", extra);
const html = (req, body) => reply(req, body, "text/html; charset=utf-8");
const fail = (status, message) => Response.json({ error: message }, { status });

function hmac(data) {
  const h = new Bun.CryptoHasher("sha256", SECRET);
  h.update(data);
  return h.digest("base64url");
}

function sign(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${body}.${hmac(body)}`;
}

function verify(token) {
  const dot = token.lastIndexOf(".");
  if (dot < 0) return null;
  const body = token.slice(0, dot);
  const mac = token.slice(dot + 1);
  const want = hmac(body);
  if (mac.length !== want.length || !crypto.timingSafeEqual(Buffer.from(mac), Buffer.from(want))) return null;
  const payload = JSON.parse(Buffer.from(body, "base64url").toString());
  return payload.exp > Date.now() ? payload : null;
}

// ---- Каталог ------------------------------------------------------------

function search(params) {
  const q = (params.get("q") ?? "").toLowerCase().trim();
  const category = params.get("category");
  const min = Number(params.get("min") ?? 0) || 0;
  const max = Number(params.get("max") ?? Infinity) || Infinity;
  const sort = params.get("sort") ?? "rating";
  const per = Math.min(Math.max(Number(params.get("per") ?? 20) || 20, 1), 100);
  const page = Math.max(Number(params.get("page") ?? 1) || 1, 1);
  const terms = q ? q.split(/\s+/) : [];
  const found = [];
  for (let i = 0; i < products.length; i++) {
    const p = products[i];
    if (category && p.category !== category) continue;
    if (p.price < min || p.price > max) continue;
    if (terms.length && !terms.every((t) => lower[i].includes(t))) continue;
    found.push(p);
  }
  const cmp = {
    price: (a, b) => a.price - b.price,
    "-price": (a, b) => b.price - a.price,
    name: (a, b) => a.name.localeCompare(b.name),
    rating: (a, b) => b.rating - a.rating || b.reviews - a.reviews,
  }[sort];
  if (!cmp) return null;
  found.sort(cmp);
  const items = found.slice((page - 1) * per, page * per).map(({ description, ...short }) => short);
  return { total: found.length, page, per, items };
}

// Похожие: та же категория, ближе по цене и с общими тегами.
function related(p, n) {
  const scored = [];
  for (const o of products) {
    if (o.id === p.id || o.category !== p.category) continue;
    const shared = o.tags.filter((t) => p.tags.includes(t)).length;
    scored.push([shared * 10 - Math.abs(o.price - p.price) / 10 + o.rating, o]);
  }
  scored.sort((a, b) => b[0] - a[0]);
  return scored.slice(0, n).map(([, o]) => o);
}

function percentile(sorted, q) {
  if (!sorted.length) return 0;
  const i = Math.min(sorted.length - 1, Math.floor(q * sorted.length));
  return sorted[i];
}

function stats() {
  const groups = new Map();
  for (const p of products) {
    let g = groups.get(p.category);
    if (!g) groups.set(p.category, (g = { prices: [], rating: 0, stock: 0 }));
    g.prices.push(p.price);
    g.rating += p.rating;
    g.stock += p.stock;
  }
  const out = [];
  for (const [category, g] of groups) {
    g.prices.sort((a, b) => a - b);
    const sum = g.prices.reduce((s, x) => s + x, 0);
    out.push({
      category,
      count: g.prices.length,
      avgPrice: +money(sum / g.prices.length),
      median: percentile(g.prices, 0.5),
      p90: percentile(g.prices, 0.9),
      avgRating: +(g.rating / g.prices.length).toFixed(2),
      stock: g.stock,
    });
  }
  out.sort((a, b) => a.category.localeCompare(b.category));
  return out;
}

const COUPONS = { SAVE10: { pct: 10 }, BIG50: { off: 50, min: 300 } };
const TAX = 0.2;

function cart(body) {
  if (!body || !Array.isArray(body.items) || body.items.length === 0 || body.items.length > 50) return [400, { error: "items: 1..50" }];
  const lines = [];
  let subtotal = 0;
  for (const it of body.items) {
    const p = byId.get(Number(it?.id));
    const qty = Number(it?.qty);
    if (!p) return [404, { error: `no product ${it?.id}` }];
    if (!Number.isInteger(qty) || qty < 1 || qty > 99) return [400, { error: "qty: 1..99" }];
    const available = Math.min(qty, p.stock);
    const sum = Math.round(p.price * available * 100) / 100;
    subtotal += sum;
    lines.push({ id: p.id, name: p.name, price: p.price, qty, available, sum });
  }
  let discount = 0;
  const c = body.coupon ? COUPONS[String(body.coupon).toUpperCase()] : null;
  if (c?.pct) discount = (subtotal * c.pct) / 100;
  if (c?.off && subtotal >= c.min) discount = c.off;
  const taxed = Math.max(subtotal - discount, 0);
  const tax = taxed * TAX;
  return [200, { lines, subtotal: +money(subtotal), discount: +money(discount), tax: +money(tax), total: +money(taxed + tax), coupon: c ? String(body.coupon).toUpperCase() : null }];
}

// ---- HTML ---------------------------------------------------------------

function layout(title, content) {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>${esc(title)} — Bench Shop</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>body{font:15px/1.5 system-ui,sans-serif;margin:0 auto;max-width:1100px;padding:0 16px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:12px}
.card{border:1px solid #ddd;border-radius:8px;padding:12px}.price{font-weight:600}
nav a{margin-right:10px}</style></head>
<body><header><h1><a href="/">Bench Shop</a></h1><nav>${CATEGORIES.map((c) => `<a href="/api/products?category=${c}">${esc(c)}</a>`).join("")}</nav></header>
<main>${content}</main><footer><p>${products.length} products · rendered ${new Date().toISOString().slice(0, 10)}</p></footer></body></html>`;
}

function card(p) {
  return `<div class="card"><a href="/p/${p.id}">${esc(p.name)}</a>
<div class="price">$${money(p.price)}</div><div>${"★".repeat(Math.round(p.rating))}${"☆".repeat(5 - Math.round(p.rating))} (${p.reviews})</div>
<div>${p.stock > 0 ? `${p.stock} in stock` : "out of stock"}</div></div>`;
}

function home() {
  const top = products.slice().sort((a, b) => b.rating * Math.log1p(b.reviews) - a.rating * Math.log1p(a.reviews)).slice(0, 24);
  return layout("Home", `<h2>Popular</h2><div class="grid">${top.map(card).join("")}</div>`);
}

function productPage(p) {
  const rel = related(p, 8);
  return layout(
    p.name,
    `<article><h2>${esc(p.name)}</h2><p class="price">$${money(p.price)} · ${esc(p.category)}</p>
<p>${esc(p.description)}</p><ul>${p.tags.map((t) => `<li>${esc(t)}</li>`).join("")}</ul></article>
<h3>Related</h3><div class="grid">${rel.map(card).join("")}</div>`,
  );
}

// ---- Сервер -------------------------------------------------------------

async function body(req) {
  try {
    return await req.json();
  } catch {
    return null;
  }
}

Bun.serve({
  port: Number(process.env.PORT ?? 3000),
  async fetch(req) {
    const url = new URL(req.url);
    const path = url.pathname;
    if (req.method === "GET") {
      if (path === "/") return html(req, home());
      if (path === "/health") return new Response("ok\n");
      if (path.startsWith("/p/")) {
        const p = byId.get(Number(path.slice(3)));
        return p ? html(req, productPage(p)) : new Response("not found\n", { status: 404 });
      }
      if (path === "/api/products") {
        const r = search(url.searchParams);
        return r ? json(req, r) : fail(400, "sort: price, -price, rating, name");
      }
      if (path.startsWith("/api/products/")) {
        const p = byId.get(Number(path.slice(14)));
        return p ? json(req, { ...p, related: related(p, 8).map((o) => ({ id: o.id, name: o.name, price: o.price })) }) : fail(404, "no such product");
      }
      if (path === "/api/stats") return json(req, stats());
      if (path === "/api/report.csv") {
        const category = url.searchParams.get("category");
        const rows = ["id,name,category,price,rating,stock"];
        for (const p of products) {
          if (!category || p.category === category) rows.push(`${p.id},"${p.name.replace(/"/g, '""')}",${p.category},${money(p.price)},${p.rating},${p.stock}`);
        }
        return reply(req, rows.join("\n") + "\n", "text/csv");
      }
      if (path === "/api/me") {
        const auth = req.headers.get("authorization") ?? "";
        const user = auth.startsWith("Bearer ") ? verify(auth.slice(7)) : null;
        return user ? Response.json({ user: user.sub, exp: user.exp }) : fail(401, "bad token");
      }
    } else if (req.method === "POST") {
      if (path === "/api/cart") {
        const [status, value] = cart(await body(req));
        return Response.json(value, { status });
      }
      if (path === "/api/login") {
        const b = await body(req);
        const user = typeof b?.user === "string" && /^[a-z0-9_]{1,32}$/.test(b.user) ? b.user : null;
        if (!user) return fail(400, "user: [a-z0-9_]{1,32}");
        return Response.json({ token: sign({ sub: user, exp: Date.now() + 3600_000 }) });
      }
    }
    return new Response("not found\n", { status: 404 });
  },
});
console.log(`shop: ${products.length} products on port ${process.env.PORT ?? 3000}`);
