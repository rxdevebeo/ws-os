// Вкладка «Servers»: что происходит на серверах. Только чтение; для изменений
// страница показывает команды терминала.
// Имена, логи и файлы пришли с сервера — в страницу они попадают только текстом.
// Общее с page.js: $, el, call, notice. Файл загружается первым.
"use strict";

const REFRESH = 5000;
const DETAIL = 3000;
/* program — чей экран открыт; update — чем вкладка обновляет себя; past —
   точки графиков и события по серверам; range — минут на графиках. */
const view = { servers: [], file: "", chosen: null, tab: "overview", place: null, asked: 0, program: null, update: null, past: new Map(), range: 15, logs: null };
const TABS = { overview: "Overview", requests: "Requests", logs: "Logs", security: "Security", storage: "Storage", events: "Events", releases: "Releases", files: "Files" };

const number = (v, digits = 0) => (v === null || v === undefined ? "–" : v.toFixed(digits));
const mib = (v) => (v >= 10240 ? `${(v / 1024).toFixed(0)} GiB` : v >= 1024 ? `${(v / 1024).toFixed(1)} GiB` : `${v.toFixed(v > 0 && v < 10 ? 1 : 0)} MiB`);
const bytes = (v) => (v >= 1048576 ? `${(v / 1048576).toFixed(1)} MiB` : v >= 1024 ? `${(v / 1024).toFixed(1)} KiB` : `${v} B`);
function span(s) {
  const [d, h, m] = [Math.floor(s / 86400), Math.floor(s / 3600) % 24, Math.floor(s / 60) % 60];
  return d ? `${d} d ${h} h` : h ? `${h} h ${m} min` : m ? `${m} min` : `${Math.floor(s)} s`;
}
const ms = (us) => (us >= 1e6 ? `${(us / 1e6).toFixed(2)} s` : us >= 1e5 ? `${(us / 1e3).toFixed(0)} ms` : us >= 1e3 ? `${(us / 1e3).toFixed(1)} ms` : `${us.toFixed(0)} µs`);
const pct = (v) => `${v.toFixed(v > 0 && v < 10 ? 1 : 0)} %`;
const short = (v) => (v >= 1e6 ? `${(v / 1e6).toFixed(1)}M` : v >= 1e4 ? `${(v / 1e3).toFixed(0)}k` : v >= 10 || Number.isInteger(v) ? v.toFixed(0) : v.toFixed(v < 1 ? 2 : 1));
const clock = (t) => new Date(t).toLocaleTimeString([], { hourCycle: "h23" });
const chosen = () => view.servers.find((s) => s.name === view.chosen);

/** Слово о сервере и его цвет. */
function health(s) {
  if (s.error) return [s.now ? "connection lost" : "no connection", "bad"];
  if (!s.now) return ["connecting", "soft"];
  if (s.now.health !== "ok") return [s.now.health || "unknown", "bad"];
  if (s.now.problems.length) return [`ok, notes: ${s.now.problems.length}`, "warn"];
  return ["ok", "good"];
}

function openTab(name) {
  const servers = name === "servers";
  sessionStorage.setItem("wsos-tab", name);
  $("main").hidden = $("tools").hidden = servers;
  $("servers").hidden = !servers;
  $("tab-project").setAttribute("aria-current", servers ? "false" : "page");
  $("tab-servers").setAttribute("aria-current", servers ? "page" : "false");
  if (servers && !$("server-list")) frame();
  if (servers) refresh();
}

function frame() {
  const name = el("input", { id: "server-name", placeholder: "wsos@example.com:22", "aria-label": "Address of a server", spellcheck: false });
  $("servers").replaceChildren(
    el("aside", {},
      el("section", { className: "card" },
        el("h2", {}, "Servers"),
        el("div", { id: "server-list" }),
        el("form", {
          className: "row",
          onsubmit: async (e) => {
            e.preventDefault();
            const added = name.value.trim();
            if (added && (await change("add", added))) {
              name.value = "";
              choose(added);
            }
          },
        }, name, el("button", { type: "submit" }, "Add")),
        el("p", { className: "soft" }, "SSH keys stay on this computer: ssh takes them as in the terminal. The host key must be known already: connect once with ssh. This tab does not change programs, settings or data."),
        el("p", { id: "server-file", className: "soft path" }))),
    el("div", { id: "server" }));
}

async function change(op, name) {
  try {
    await call("/api/servers/change", { op, name });
    notice("");
    await refresh();
    return true;
  } catch (e) {
    notice(e.message);
    return false;
  }
}

let timer;
async function refresh() {
  clearTimeout(timer);
  if ($("servers").hidden) return;
  const turn = ++view.asked;
  try {
    const answer = await call("/api/servers");
    if (turn !== view.asked) return;
    view.servers = answer.servers;
    $("server-file").textContent = answer.file ? `The list: ${answer.file}` : "";
    if (!chosen()) choose(view.servers[0]?.name ?? null);
    else {
      await remember();
      if (turn !== view.asked) return;
      list();
      head();
      view.update?.();
    }
  } catch (e) {
    notice(e.message);
    if (e.status === 401) return;
  }
  // Пока соединения нет, ответ ждут чаще.
  const waiting = view.servers.some((s) => !s.now && !s.error);
  if (turn === view.asked) timer = setTimeout(refresh, waiting ? 1000 : REFRESH);
}

/** Дочитать точки графиков и события выбранного сервера. */
async function remember() {
  const name = view.chosen;
  let past = view.past.get(name);
  const answer = await call("/api/servers/history", { name, from: past?.next ?? 0 });
  // Номера пошли заново: сервер убирали из списка или `wsos ui` запущен снова.
  if (past && answer.next < past.next) {
    view.past.delete(name);
    return remember();
  }
  past ??= { points: [], events: [] };
  past.next = answer.next;
  past.points = past.points.concat(answer.points).slice(-720);
  past.events = past.events.concat(answer.events).slice(-200);
  view.past.set(name, past);
}
const lately = () => view.past.get(view.chosen) ?? { points: [], events: [] };

function list() {
  const focus = document.activeElement?.dataset?.server;
  $("server-list").replaceChildren(...view.servers.map((s) => {
    const [word, tone] = health(s);
    return el("button", {
      type: "button", className: "server", "data-server": s.name, "aria-current": s.name === view.chosen ? "true" : "false",
      onclick: () => choose(s.name),
    }, el("span", { className: "name" }, s.name),
      el("span", { className: "row" }, el("span", { className: tone }, word), el("span", { className: "grow" }), spark(s.spark ?? [], "Processor of the server lately")));
  }));
  if (!view.servers.length) $("server-list").append(el("p", { className: "soft" }, "The list is empty."));
  if (focus) [...$("server-list").children].find((b) => b.dataset.server === focus)?.focus({ preventScroll: true });
}

function choose(name) {
  view.chosen = name;
  view.place = view.program = view.update = view.logs = null;
  list();
  if (!chosen()) return $("server").replaceChildren();
  $("server").replaceChildren(
    el("section", { className: "card" }, el("div", { id: "server-head" }),
      el("nav", { className: "row", "aria-label": "Server" }, ...Object.entries(TABS).map(([id, title]) =>
        el("button", { type: "button", "data-tab": id, onclick: () => part(id) }, title)))),
    el("div", { id: "part" }));
  head();
  part(view.tab);
  // Точки другого сервера ещё не спрашивали.
  if (!view.past.has(name)) refresh();
}

function part(id, program = null) {
  view.tab = id;
  view.program = program;
  view.update = null;
  for (const b of document.querySelectorAll("[data-tab]")) b.setAttribute("aria-current", b.dataset.tab === id ? "page" : "false");
  $("part").replaceChildren();
  if (program) return programScreen(program);
  ({ overview, requests, logs, security, storage, events, releases, files })[id]();
}

/** Сменить содержимое, не теряя место клавиатуры: по `data-key`. */
function redraw(node, ...children) {
  const key = node.contains(document.activeElement) ? document.activeElement.dataset.key : null;
  node.replaceChildren(...children.filter((c) => c !== null && c !== undefined));
  if (key) [...node.querySelectorAll("[data-key]")].find((b) => b.dataset.key === key)?.focus({ preventScroll: true });
}

function head() {
  const s = chosen();
  const [word, tone] = health(s);
  const facts = s.now ? [`WS-OS ${s.now.version ?? "?"}`, `up ${span(s.now.uptime_s ?? 0)}`] : [];
  if (s.now && s.error) facts.push(`the numbers are ${span(s.age_s)} old`);
  $("server-head").replaceChildren(
    el("div", { className: "row" }, el("h1", {}, s.name), el("strong", { className: tone }, word), el("span", { className: "soft" }, facts.join(" · ")),
      el("span", { className: "grow" }),
      s.refused ? el("button", { type: "button", onclick: () => change("retry", s.name) }, "Connect again") : null,
      el("button", {
        type: "button", className: "small", title: "Remove from this list. Nothing changes on the server",
        onclick: () => confirm(`Remove ${s.name} from this list? Nothing changes on the server.`) && change("remove", s.name),
      }, "Remove")),
    s.error ? el("p", { className: "bad" }, s.error) : "");
}

const card = (title, ...inside) => el("section", { className: "card" }, el("h2", {}, title), ...inside);
const table = (names, rows) => el("div", { className: "wide", tabIndex: 0 }, el("table", {},
  el("thead", {}, el("tr", {}, ...names.map((n) => el("th", {}, n)))),
  el("tbody", {}, ...rows.map((r) => el("tr", {}, ...r.map((c) => (c instanceof Node && c.tagName === "TD" ? c : el("td", {}, c ?? "–"))))))));
const waits = () => el("p", { className: "soft card" }, chosen().error ? "No data yet." : "Waiting for the server…");

function gauge(title, part, whole, text) {
  const share = whole > 0 ? Math.min(1, Math.max(0, part / whole)) : 0;
  return el("div", {}, el("div", { className: "row" }, el("span", {}, title), el("span", { className: "grow" }), el("span", {}, text)),
    el("meter", { min: 0, max: 1, low: 0.8, high: 0.95, optimum: 0, value: share, "aria-label": title }));
}

/* ---------- Графики ---------- */

function svg(tag, props = {}, ...children) {
  const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [name, value] of Object.entries(props)) e.setAttribute(name, value);
  e.append(...children);
  return e;
}

/** Линия по точкам; `null` и пропуск во времени её рвут. */
function path(points, x, y, gap) {
  let [d, last] = ["", null];
  for (const [t, v] of points) {
    if (v === null || v === undefined) { last = null; continue; }
    d += `${last !== null && t - last <= gap ? "L" : "M"}${x(t).toFixed(1)} ${y(v).toFixed(1)}`;
    last = t;
  }
  return d;
}

function spark(values, title) {
  const top = Math.max(1, ...values.filter((v) => v !== null && v !== undefined));
  const points = values.map((v, i) => [i, v]);
  const start = 40 - values.length;
  return svg("svg", { class: "spark", viewBox: "0 0 82 20", width: 82, height: 20, role: "img", "aria-label": title },
    svg("path", { class: "line s1", d: path(points, (i) => 1 + (start + i) * 2, (v) => 18 - (v / top) * 16, 1) }));
}

/** Круглый верх шкалы не ниже `v`. */
function ceiling(v) {
  if (!(v > 0)) return 1;
  const unit = 10 ** Math.floor(Math.log10(v));
  return [1, 2, 4, 5, 10].map((n) => n * unit).find((n) => n >= v * 0.999);
}

/**
 * График по времени. `series` — [имя, точка → значение]; `show` пишет значение;
 * `top` — предел, если шкала ему равна, `least` — наименьший верх шкалы. Узел живёт, `update` меняет линии: так
 * не пропадают подсказка под мышью и раскрытая таблица.
 */
function chart(title, series, show, { top, note, least = 0 } = {}) {
  const plot = el("div", { className: "plot", tabIndex: 0, role: "group", "aria-label": `${title}. Arrow keys read the values` });
  const tip = el("div", { className: "tip", hidden: true });
  const values = series.map(() => el("strong", {}, "–"));
  const numbers = el("div", { className: "wide" });
  const all = el("details", { ontoggle: () => update() }, el("summary", {}, "Table"), numbers);
  const key = (i) => svg("svg", { class: "key", width: 14, height: 10, "aria-hidden": "true" }, svg("path", { class: `line s${i + 1}`, d: "M0 5H14" }));
  const node = el("figure", { className: "chart" },
    el("figcaption", {}, el("span", { className: "title" }, title), ...series.map(([name], i) =>
      el("span", { className: "legend" }, series.length > 1 ? key(i) : null, series.length > 1 ? `${name} ` : "", values[i]))),
    plot, note ? el("p", { className: "soft" }, note) : null, all);
  let [points, at, place] = [[], null, null];
  const get = (p, i) => series[i][1](p) ?? null;
  const word = (v) => (v === null ? "–" : show(v));

  function point() {
    plot.querySelector(".cross")?.remove();
    tip.hidden = at === null || !points.length;
    if (tip.hidden) return;
    const near = points.reduce((a, b) => (Math.abs(b.t - at) < Math.abs(a.t - at) ? b : a));
    at = near.t;
    const cross = svg("g", { class: "cross" }, svg("path", { class: "grid", d: `M${place.x(at)} ${place.y(place.max)}V${place.y(0)}` }));
    series.forEach((_, i) => {
      const v = get(near, i);
      if (v !== null) cross.append(svg("circle", { class: `dot s${i + 1}`, cx: place.x(at), cy: place.y(v), r: 4 }));
    });
    plot.querySelector("svg").append(cross);
    tip.replaceChildren(el("div", { className: "soft" }, clock(at)), ...series.map(([name], i) =>
      el("div", {}, series.length > 1 ? key(i) : null, " ", el("strong", {}, word(get(near, i))), series.length > 1 ? ` ${name}` : "")));
    // Стиль ставится из кода: политика страницы запрещает его только в разметке.
    const x = place.x(at);
    tip.style.left = x > place.width / 2 ? "" : `${x + 10}px`;
    tip.style.right = x > place.width / 2 ? `${place.width - x + 10}px` : "";
  }
  function update() {
    const end = lately().points.at(-1)?.t ?? Date.now();
    const start = end - view.range * 60000;
    points = lately().points.filter((p) => p.t >= start && series.some((_, i) => get(p, i) !== null));
    const last = lately().points.at(-1);
    values.forEach((v, i) => (v.textContent = last ? word(get(last, i)) : "–"));
    const [width, height] = [plot.clientWidth || 400, 132];
    const max = top?.() || ceiling(points.reduce((m, p) => Math.max(m, ...series.map((_, i) => get(p, i) ?? 0)), least));
    const [left, bottom] = [58, height - 18];
    const x = (t) => left + ((t - start) / (end - start)) * (width - left - 6);
    const y = (v) => bottom - (Math.min(v, max) / max) * (bottom - 8);
    place = { x, y, max, width, start, end, left };
    const drawing = svg("svg", { width, height, "aria-hidden": "true" });
    for (const v of [0, max / 2, max]) {
      drawing.append(svg("path", { class: "grid", d: `M${left} ${y(v)}H${width - 6}` }), svg("text", { x: left - 6, y: y(v) + 4, "text-anchor": "end" }, show(v)));
    }
    for (const [t, anchor] of [[start, "start"], [(start + end) / 2, "middle"], [end, "end"]]) {
      drawing.append(svg("text", { x: x(t), y: height - 3, "text-anchor": anchor }, clock(t).slice(0, 5)));
    }
    series.forEach((_, i) => drawing.append(svg("path", { class: `line s${i + 1}`, d: path(points.map((p) => [p.t, get(p, i)]), x, y, 25000) })));
    plot.replaceChildren(drawing, tip);
    if (!points.length) plot.append(el("p", { className: "soft empty" }, "Nothing measured in this time"));
    point();
    if (all.open) {
      const step = Math.max(1, Math.floor(points.length / 30));
      numbers.replaceChildren(table(["Time", ...series.map(([name]) => name)],
        points.filter((_, i) => (points.length - 1 - i) % step === 0).reverse().map((p) => [clock(p.t), ...series.map((_, i) => word(get(p, i)))])));
    }
  }
  plot.addEventListener("pointermove", (e) => {
    const { left } = plot.getBoundingClientRect();
    at = place.start + ((e.clientX - left - place.left) / (place.width - place.left - 6)) * (place.end - place.start);
    point();
  });
  const leave = () => { at = null; point(); };
  plot.addEventListener("pointerleave", leave);
  plot.addEventListener("blur", leave);
  plot.addEventListener("keydown", (e) => {
    const step = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
    if (e.key === "Escape") return leave();
    if (!step || !points.length) return;
    e.preventDefault();
    const i = at === null ? points.length - 1 : points.findIndex((p) => p.t === at) + step;
    at = points[Math.min(points.length - 1, Math.max(0, i))].t;
    point();
  });
  return { node, update };
}

/** Срок для всех графиков вкладки. */
const period = () => el("div", { className: "row period", role: "group", "aria-label": "Time on the charts" }, ...[5, 15, 60].map((n) => el("button", {
  type: "button", className: "small", "aria-pressed": String(view.range === n),
  onclick: (e) => {
    view.range = n;
    for (const b of e.target.parentNode.children) b.setAttribute("aria-pressed", String(b === e.target));
    view.update?.();
  },
}, `${n} min`)));
const charts = (all) => el("div", { className: "charts" }, ...all.map((c) => c.node));
addEventListener("resize", () => !$("servers").hidden && view.update?.());

const tile = (title, value, tone = "", note = "") => el("div", { className: "tile" }, el("div", { className: "soft" }, title), el("strong", { className: tone }, value), note ? el("div", { className: "soft" }, note) : null);

/* ---------- Состояние ---------- */

const STATE = { running: "good", partial: "bad", "not-ready": "bad", "job-failed": "bad", quarantine: "bad" };
const system = (p) => p.system !== null && p.system !== undefined;
const near = (p) => el("td", { className: p.near >= 95 ? "bad" : p.near >= 80 ? "warn" : "" }, p.near === null ? "–" : `${number(p.near)} % ${p.near_what}`);

function programs(list, ours) {
  const recent = lately().points.slice(-40);
  return table(["Name", ...(ours ? ["What it does"] : []), "State", "Instances", "CPU, %", "", "Memory", "Nearest limit"], list.map((p) => [
    el("button", { type: "button", className: "link", "data-key": p.name, onclick: () => part("overview", p.name) }, p.name),
    ...(ours ? [el("td", { className: "soft" }, p.system)] : []),
    el("td", { className: STATE[p.state] || "soft" }, p.state || "–"), p.run || null, number(p.cpu, 1),
    el("td", {}, spark(recent.map((t) => t.programs?.[p.name]?.cpu), `Processor of ${p.name} lately`)), mib(p.memory_mib), near(p),
  ]));
}

function feed(count) {
  const all = lately().events.slice(-count).reverse();
  if (!all.length) return el("p", { className: "soft" }, "Nothing has happened since this page follows the server.");
  const word = { bad: "problem", warn: "attention", good: "better", note: "change" };
  return el("ul", { className: "events" }, ...all.map((e) => el("li", {},
    el("span", { className: "soft" }, clock(e.t)), el("span", { className: e.tone === "note" ? "soft" : e.tone }, word[e.tone]), el("span", {}, e.text))));
}

function overview() {
  const now = () => chosen().now;
  const lines = [
    chart("Processor", [["Your programs", (p) => p.cpu], ["WS-OS", (p) => p.cpu_os]], pct, { least: 1 }),
    chart("Memory in use", [["In use", (p) => p.mem]], mib, { top: () => now()?.memory_mib }),
    chart("Requests a second", [["Requests", (p) => p.rps]], short),
    chart("Time of an answer", [["p50", (p) => p.p50], ["p95", (p) => p.p95], ["p99", (p) => p.p99]], ms),
    chart("Answers 5xx a second", [["5xx", (p) => p.e5]], short),
  ];
  const [problems, own, ours, happened] = [1, 2, 3, 4].map(() => el("div"));
  const shown = [
    problems, el("section", { className: "card" }, el("div", { className: "row" }, el("h2", {}, "Load"), period()), charts(lines),
      el("p", { className: "soft" }, "100 % of the processor is one processor.")),
    own, ours, el("section", { className: "card" }, el("div", { className: "row" }, el("h2", {}, "Latest events"), el("button", { type: "button", className: "small", onclick: () => part("events") }, "All events")), happened)];
  view.update = () => {
    const n = now();
    if (!n) return $("part").replaceChildren(waits());
    if (!problems.isConnected) $("part").replaceChildren(...shown);
    problems.hidden = !n.problems.length;
    redraw(problems, card("Problems", el("ul", { className: "problems" }, ...n.problems.map((p) =>
      el("li", {}, el("strong", {}, p.program ? `${p.code}, ${p.program}: ` : `${p.code}: `), p.text,
        p.next ? el("div", { className: "soft" }, "Start with: ", el("code", {}, p.next)) : null)))));
    const [mine, os] = [n.programs.filter((p) => !system(p)), n.programs.filter(system)];
    redraw(own, el("section", { className: "card mine" }, el("h2", {}, "Your programs"),
      mine.length ? programs(mine, false) : el("p", { className: "soft" }, "None in this release."),
      chosen().roles ? null : el("p", { className: "soft" }, "The manifest of the server cannot be read with this key, so programs of WS-OS that are in it, such as HTTPS, are here too.")));
    redraw(ours, el("section", { className: "card ours" }, el("h2", {}, "Programs of WS-OS"),
      el("p", { className: "soft" }, "They come with the system and serve your programs."), programs(os, true)));
    redraw(happened, feed(5));
    for (const c of lines) c.update();
  };
  view.update();
}

/* ---------- Одна программа ---------- */

function programScreen(name) {
  const of = (key) => (p) => p.programs?.[name]?.[key];
  const lines = [
    chart("Processor", [["Processor", of("cpu")]], pct, { least: 1 }),
    chart("Memory", [["Memory", of("mem")]], mib),
    chart("Waited, share of time", [["processor", of("wait_cpu")], ["its limit", of("wait_quota")], ["disk", of("wait_disk")], ["hypervisor", of("wait_steal")]], pct,
      { least: 1, note: "Time when a thread was ready to work and could not. All threads together: it can be over 100 %." }),
  ];
  const [top, budgets] = [el("div"), el("div")];
  const log = el("div", { className: "wide log-lines", tabIndex: 0 });
  const back = el("button", { type: "button", onclick: () => part("overview") }, "← All programs");
  const read = async () => {
    const answer = await ask({ what: "log", program: name, lines: 50 }, log);
    if (!answer) return;
    log.replaceChildren(...(answer.lines.length ? answer.lines.map(line) : [el("p", { className: "soft" }, "Nothing found.")]));
    log.scrollTop = log.scrollHeight;
  };
  // У процессов ядра (`wsos:`) своего лога и бюджетов нет.
  const kernel = name.startsWith("wsos:");
  $("part").replaceChildren(
    el("section", { className: "card" }, el("div", { className: "row" }, back, el("h2", {}, name), el("span", { className: "grow" }), period()), top, charts(lines)),
    kernel ? "" : budgets,
    kernel ? "" : el("section", { className: "card" }, el("div", { className: "row" }, el("h2", {}, "Last lines of its log"),
      el("span", { className: "row" }, el("button", { type: "button", className: "small", onclick: read }, "Read again"),
        el("button", { type: "button", className: "small", onclick: () => { view.logs = { program: name, live: true }; part("logs"); } }, "Follow live"))), log));
  view.update = () => {
    const p = chosen().now?.programs.find((p) => p.name === name);
    if (!p) return redraw(top, el("p", { className: "soft" }, "The server does not show this program now."));
    const threads = p.processes.reduce((n, x) => n + x.threads, 0);
    redraw(top, el("div", { className: "tiles" },
      tile("Whose", system(p) ? "WS-OS" : "yours", "", p.system ?? ""),
      p.state ? tile("State", p.state, STATE[p.state] || "", p.run ? `${p.run} instances` : "") : null,
      tile("Processor", p.cpu === null ? "–" : pct(p.cpu), "", p.cpu_limit ? `limit ${p.cpu_limit} %` : "no limit"),
      tile("Memory", mib(p.memory_mib)), tile("Threads", threads)));
    redraw(budgets, card("Limits", ...p.processes.filter((x) => x.budgets.length).map((x) => el("div", { className: "process" },
      p.processes.length > 1 ? el("h3", {}, `Process ${x.pid}`) : null,
      table(["What", "Used", "Limit", "Share", "Lately"], x.budgets.map((b) => {
        const share = b.limit ? (b.used * 100) / b.limit : 0;
        const size = (v) => (b.unit === "MiB" ? (v && v < 1 ? `${(v * 1024).toFixed(0)} KiB` : mib(v)) : short(v));
        return [b.name, size(b.used), size(b.limit), el("td", { className: share >= 95 ? "bad" : share >= 80 ? "warn" : "" }, pct(share)),
          el("td", {}, spark(lately().points.slice(-40).map((t) => t.programs?.[name]?.near?.[b.name]), `${b.name} lately`))];
      }))))));
    for (const c of lines) c.update();
  };
  view.update();
  if (!kernel) read();
}

/* ---------- Запросы ---------- */

/**
 * Подробный поток: спрашивает, пока открыта вкладка. `take` получает ответ,
 * `ended` — причину конца.
 */
function live(question, take, ended) {
  const [name, tab, node] = [view.chosen, view.tab, $("part").firstChild];
  let [stopped, again] = [false, true];
  const same = () => !stopped && name === view.chosen && tab === view.tab && node?.isConnected && !$("servers").hidden;
  (async function next() {
    if (!same()) return;
    try {
      const answer = await call("/api/servers/live", { name, ...question(), again });
      again = false;
      if (!same()) return;
      take(answer);
      if (answer.ended) return ended(answer.ended);
    } catch (e) {
      if (same()) ended(e.message);
      return;
    }
    setTimeout(next, DETAIL);
  })();
  return () => (stopped = true);
}

const PHASE = { app: "the program works", queue: "waits for a free place", reply: "is sent to the visitor" };
const bars = (rows) => el("div", { className: "bars" }, ...rows.map(([title, share, text]) =>
  el("div", { className: "bar" }, el("span", {}, title), svg("svg", { width: "100%", height: 12, "aria-hidden": "true" },
    svg("rect", { class: "s1", width: `${Math.max(share > 0 ? 0.5 : 0, share)}%`, height: 12, rx: 3 })), el("span", {}, text))));

function detail(g) {
  const all = g.latency.reduce((n, [, c]) => n + c, 0);
  // Ступеней до сотни: на экране — по степеням двойки.
  const steps = new Map();
  for (const [top, n] of g.latency) {
    const step = 2 ** Math.ceil(Math.log2(Math.max(1, top)));
    steps.set(step, (steps.get(step) ?? 0) + n);
  }
  return el("div", { className: "columns even" },
    el("div", {}, el("h3", {}, "Where the time goes"), bars(g.phases.map(([name, share]) => [el("span", { title: PHASE[name] ?? "" }, name), share, pct(share)]))),
    el("div", {}, el("h3", {}, "How long answers take"), bars([...steps].sort((a, b) => a[0] - b[0]).map(([top, n]) => [`up to ${ms(top)}`, (n * 100) / all, short(n)]))));
}

function requests() {
  const state = { window: "all", sort: "total_us", path: null, answer: null };
  const [top, paths] = [el("div"), el("div")];
  const note = el("p", { className: "soft", role: "status" }, "Asking the server…");
  const slow = el("pre", { className: "command", hidden: true, tabIndex: 0 });
  const choice = (key, options) => el("select", { onchange: (e) => { state[key] = e.target.value; draw(); } }, ...Object.entries(options).map(([value, title]) => el("option", { value }, title)));
  const start = () => {
    note.replaceChildren("Asking the server…");
    live(() => ({ what: "requests" }), (a) => { state.answer = a; draw(); }, (why) =>
      note.replaceChildren(el("span", { className: "bad" }, why), " ", el("button", { type: "button", className: "small", onclick: start }, "Connect again")));
  };
  const text = (what) => async () => {
    slow.hidden = false;
    const answer = await ask({ what: "text", text: what }, slow);
    if (answer) slow.replaceChildren(answer.text || "None.");
  };
  $("part").replaceChildren(
    el("section", { className: "card" }, el("div", { className: "row" }, el("h2", {}, "Requests"),
      el("span", { className: "row" }, choice("window", { all: "All that the server remembers", recent: "Since this tab was opened" }))), note, top),
    el("section", { className: "card" }, el("div", { className: "row" }, el("h2", {}, "By path"),
      choice("sort", { total_us: "Most time first", p95_us: "Slowest first", errors: "Errors first", requests: "Most requests first" })), paths),
    el("section", { className: "card" }, el("h2", {}, "One by one"), el("div", { className: "row" },
      el("button", { type: "button", onclick: text("slow") }, "Slow requests"), el("button", { type: "button", onclick: text("errors") }, "Failed requests")), slow));
  const title = (p) => `${p.method === "-" ? "" : `${p.method} `}${p.domain || (p.port ? `:${p.port}` : "")}${p.path.startsWith("(") ? " " : ""}${p.path}`;
  function draw() {
    if (!state.answer) return;
    if (!state.answer.ready) return note.replaceChildren("Waiting for the server…");
    const w = state.answer[state.window];
    const g = w.all;
    note.replaceChildren(`For ${span(w.seconds)}.`, w.counted < w.asked ? ` Paths are known for ${short(w.counted)} of ${short(w.asked)} requests; slow and failed ones were kept first, so the times lean to them.` : "");
    const time = (us) => (g.requests ? ms(us) : "–");
    redraw(top, el("div", { className: "tiles" }, tile("Requests", short(w.asked), "", w.seconds ? `${short(w.asked / w.seconds)} a second` : ""),
      tile("p50", time(g.p50_us)), tile("p95", time(g.p95_us)), tile("Longest", time(g.max_us)),
      tile("4xx", short(g.refused)), tile("5xx", short(g.errors), g.errors ? "bad" : "")), g.requests ? detail(g) : null);
    const rows = [...w.paths].sort((a, b) => b[state.sort] - a[state.sort]);
    const id = (p) => `${title(p)} ${p.program}`;
    const open = rows.find((p) => id(p) === state.path);
    redraw(paths, rows.length ? table(["Request", "Program", "Requests", "4xx", "5xx", "p50", "p95", "Longest", "Share of time"], rows.slice(0, 50).map((p) => [
      el("button", { type: "button", className: "link", "data-key": id(p), "aria-expanded": String(p === open), onclick: () => { state.path = p === open ? null : id(p); draw(); } }, title(p)),
      p.program || null, short(p.requests), short(p.refused), el("td", { className: p.errors ? "bad" : "" }, short(p.errors)), ms(p.p50_us), ms(p.p95_us), ms(p.max_us), g.total_us ? pct((p.total_us * 100) / g.total_us) : null,
    ])) : el("p", { className: "soft" }, "No requests in this time."),
    rows.length > 50 ? el("p", { className: "soft" }, `${rows.length - 50} more paths are not shown.`) : null,
    open ? el("div", { className: "chosen" }, el("h3", {}, title(open)), detail(open)) : null);
  }
  start();
}

/* ---------- Защита, диск, события ---------- */

/** Ответы сервера текстом, по одному: он держит мало соединений. */
function texts(all) {
  const boxes = all.map(([title, what, about]) => {
    const out = el("pre", { className: "command", tabIndex: 0 });
    const read = async () => {
      const answer = await ask({ what: "text", text: what }, out);
      if (answer) out.replaceChildren(answer.text.trim() || "Nothing.");
    };
    return [el("section", { className: "card" }, el("div", { className: "row" }, el("h2", {}, title), el("button", { type: "button", className: "small", onclick: read }, "Read again")),
      about ? el("p", { className: "soft" }, about) : null, out), read, out];
  });
  return [boxes.map((b) => b[0]), async () => {
    for (const [, read, out] of boxes) if (out.isConnected) await read();
  }];
}

function counted(title, names, bad) {
  const c = chosen().now.counters;
  return card(title, el("div", { className: "tiles" }, ...names.filter(([, key]) => c[key] !== null).map(([word, key]) =>
    tile(word, short(c[key]), c[key] && bad.includes(key) ? "bad" : ""))));
}

function security() {
  const top = el("div");
  const [boxes, read] = texts([
    ["Forbidden actions", "breaches", "What programs tried and the system refused."],
    ["Certificates", "tls"],
    ["Bans", "bans"],
    ["Scanners", "scanners", "Strangers who look for open ports and known holes. Counted, not limited."],
  ]);
  $("part").replaceChildren(top, ...boxes);
  view.update = () => {
    if (!chosen().now) return redraw(top, waits());
    const until = chosen().now.counters.tls_cert_not_after;
    const days = until ? Math.floor((until * 1000 - Date.now()) / 86400000) : null;
    redraw(top, counted("Since boot", [
      ["Forbidden actions", "breaches"], ["Refused system calls", "user_syscall_denied"], ["Refused connections out", "user_outbound_denied"],
      ["Refused names in DNS", "user_dns_denied"], ["Programs in quarantine", "programs_quarantined"], ["Failed SSH logins", "ssh_auth_failures"],
      ["Bans now", "bans_active"], ["Requests over the limit", "req_rate_limited"], ["Trap paths", "scan_path"], ["Closed ports", "scan_port"]],
    ["breaches", "programs_quarantined"]),
    days === null ? null : el("p", { className: days < 14 ? "bad card" : "card" }, `The first certificate ends in ${days} days, ${new Date(until * 1000).toLocaleDateString()}.`));
  };
  view.update();
  read();
}

function storage() {
  const lines = [chart("Disk requests a second", [["reads", (p) => p.dr], ["writes", (p) => p.dw]], short)];
  const [room, top] = [el("div"), el("div")];
  $("part").replaceChildren(room, el("section", { className: "card" }, el("div", { className: "row" }, el("h2", {}, "Data volume"), period()), charts(lines)), top);
  view.update = () => {
    if (!chosen().now) return redraw(room, waits());
    const c = chosen().now.counters;
    const space = (title, used, whole) => (whole > 0 ? gauge(title, used, whole, `${mib(used / 1048576)} of ${mib(whole / 1048576)}`) : null);
    const all = [space("/data", c.vol_used_blocks * 4096, c.vol_blocks * 4096), space("/files", c.files_bytes, c.files_bytes + c.files_free_bytes), space("/db", c.db_bytes, c.db_bytes + c.db_free_bytes)].filter(Boolean);
    redraw(room, card("Space", all.length ? el("div", { className: "gauges" }, ...all) : el("p", { className: "soft" }, "This server has no data disk.")));
    redraw(top, counted("Since boot", [["Commits", "vol_commits"], ["Errors of the volume", "vol_errors"], ["Errors of the disk", "disk_errors"], ["Slow disk requests", "blk_slow"],
      ["Files in /files", "files_count"], ["Errors of /files", "files_errors"], ["Commits of /db", "db_commits"], ["Errors of /db", "db_errors"]],
    ["vol_errors", "disk_errors", "files_errors", "db_errors"]),
    c.vol_commits ? el("p", { className: "soft card" }, `The longest commit took ${ms(c.vol_commit_us_max)}.`) : null);
    for (const l of lines) l.update();
  };
  view.update();
}

function events() {
  const all = el("div");
  const [boxes, read] = texts([["Jobs", "jobs", "Programs that run on a schedule."]]);
  $("part").replaceChildren(card("Events",
    el("p", { className: "soft" }, "Reboots, restarts, releases, problems and refusals, from the time this page follows the server. They are kept until wsos ui is closed."),
    el("div", { className: "row" }, el("button", { type: "button", className: "small", onclick: () => { view.logs = { grep: "ssh-login" }; part("logs"); } }, "SSH logins, in the log")), all), ...boxes);
  view.update = () => redraw(all, feed(200));
  view.update();
  read();
}

/* ---------- Выпуски ---------- */

function releases() {
  view.update = releases;
  const s = chosen();
  if (!s.now) return $("part").replaceChildren(waits());
  const r = s.now.release;
  // Порт команды wsos берут из окружения, а не из адреса.
  const port = s.name.match(/^(?:[^:]*|.*\]):(\d+)$/)?.[1];
  const host = (port ? s.name.slice(0, -port.length - 1) : s.name).replace(/[[\]]/g, "");
  const rows = r.slots.map((slot) => [
    slot.slot === r.running ? `${slot.slot}, running` : slot.slot,
    el("td", { className: slot.state === "trial" ? "warn" : "" }, slot.state),
    slot.id, el("td", { className: "path", title: slot.sha256 ?? "" }, slot.sha256?.slice(0, 16) ?? "–"), slot.kib ? mib(slot.kib / 1024) : null,
  ]);
  $("part").replaceChildren(card("Releases",
    el("p", {}, !r.enabled ? "This server takes no releases: it runs what is in its image."
      : r.trial ? "A release is on trial: confirm it, or the previous one comes back."
        : r.running ? `Slot ${r.running} runs.` : "The programs of the image run, no release yet."),
    r.next_boot !== r.running && r.enabled ? el("p", { className: "warn" }, `The next boot starts ${r.next_boot ? `slot ${r.next_boot}` : "the image"}.`) : null,
    rows.length ? table(["Slot", "State", "Release", "SHA-256", "Size"], rows) : null,
    el("p", { className: "soft" }, "A server keeps two releases. To change them, in a terminal", port ? el("span", {}, ", with ", el("code", {}, `WSOS_SSH_PORT=${port}`), " in the environment") : "", ":"),
    el("pre", { className: "command" }, `wsos confirm ${host}\nwsos rollback ${host}`)));
}

/* ---------- Вопросы к серверу ---------- */

/** Ответ для того же сервера и той же вкладки, иначе — ничего. */
async function ask(question, into) {
  const [name, tab] = [view.chosen, view.tab];
  const mark = (into.turn = (into.turn || 0) + 1);
  const same = () => name === view.chosen && tab === view.tab && into.isConnected && into.turn === mark;
  into.replaceChildren(el("p", { className: "soft" }, "Asking the server…"));
  try {
    const answer = await call("/api/servers/ask", { name, ...question });
    return same() ? answer : null;
  } catch (e) {
    if (same()) into.replaceChildren(el("p", { className: "bad" }, e.message));
    return null;
  }
}

function logs() {
  const from = view.logs ?? {};
  view.logs = null;
  const input = (id, title, props) => el("label", {}, title, el("input", { id, spellcheck: false, ...props }));
  const names = (chosen().now?.programs ?? []).filter((p) => !p.name.startsWith("wsos:"));
  const group = (title, list) => (list.length ? el("optgroup", { label: title }, ...list.map((p) => el("option", { value: p.name }, p.name))) : null);
  const what = el("select", { id: "l-what" }, el("option", { value: "log" }, "Log"), el("option", { value: "requests" }, "Requests"));
  const program = el("select", { id: "l-program" }, el("option", { value: "" }, "all"), group("Your programs", names.filter((p) => !system(p))), group("WS-OS", names.filter(system)));
  program.value = from.program ?? "";
  const out = el("div", { className: "wide log-lines", tabIndex: 0 });
  const note = el("p", { className: "soft", role: "status" });
  const follow = el("button", { type: "button", "aria-pressed": "false", onclick: () => (stop ? halt("Stopped.") : start()) }, "Follow live");
  let stop = null;
  function halt(why = "") {
    stop?.();
    stop = null;
    follow.textContent = "Follow live";
    follow.setAttribute("aria-pressed", "false");
    note.textContent = why;
  }
  function start() {
    halt("Asking the server…");
    out.turn = (out.turn || 0) + 1; // ответ на прежний вопрос уже не нужен
    follow.textContent = "Stop";
    follow.setAttribute("aria-pressed", "true");
    out.replaceChildren();
    const question = { what: "log", program: program.value, grep: $("l-grep").value.trim() };
    let [id, next] = [0, 0];
    stop = live(() => ({ ...question, id, from: next }), (answer) => {
      // Другой номер потока — сервер начал лог сначала.
      if (answer.id !== id) out.replaceChildren();
      ({ id, next } = answer);
      const low = out.scrollTop + out.clientHeight >= out.scrollHeight - 30;
      out.append(...answer.lines.map(line));
      while (out.childElementCount > 2000) out.firstChild.remove();
      if (low) out.scrollTop = out.scrollHeight;
      note.textContent = "New lines appear by themselves.";
    }, halt);
  }
  async function read(e) {
    e?.preventDefault();
    halt();
    const answer = await ask({
      what: what.value, program: program.value, lines: Number($("l-lines").value), since: $("l-since").value.trim(), grep: $("l-grep").value.trim(),
    }, out);
    if (!answer) return;
    out.replaceChildren(...answer.lines.map(line));
    if (!answer.lines.length) out.append(el("p", { className: "soft" }, "Nothing found."));
    out.scrollTop = out.scrollHeight;
  }
  what.addEventListener("change", () => (follow.disabled = what.value !== "log"));
  $("part").replaceChildren(card("Logs",
    el("form", { className: "filters", onsubmit: read },
      el("label", {}, "What", what), el("label", {}, "Program", program),
      input("l-lines", "Lines", { type: "number", min: 1, max: 1000, value: 200 }),
      input("l-since", "Not older than", { placeholder: "30m, 6h, 2d" }),
      input("l-grep", "Contains", { placeholder: "text", value: from.grep ?? "" }),
      el("button", { type: "submit", className: "main" }, "Read"), follow),
    el("p", { className: "soft" }, "Lines marked “program” or “mixed” hold words of programs and visitors."), note, out));
  if (from.live) start();
  else read();
}

function line(r) {
  const time = String(r.time ?? "").replace("T", " ").slice(0, 19);
  const tone = /^(error|crit)/i.test(r.level) ? "bad" : /^warn/i.test(r.level) ? "warn" : "";
  if (r.msg !== undefined) {
    return el("div", { className: tone }, el("span", { className: "soft" }, `${time} ${r.source === "kernel" ? r.subsystem : `${r.source} ${r.program ?? r.subsystem ?? ""}`} `), String(r.msg));
  }
  const rest = Object.entries(r).filter(([k]) => k !== "time").map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`);
  return el("div", {}, el("span", { className: "soft" }, `${time} `), rest.join("  "));
}

/* ---------- Файлы ---------- */

function files() {
  const out = el("div", { id: "files" });
  $("part").replaceChildren(card("Files", el("p", { className: "soft" }, "What programs keep in /data. The key needs the right data. A file is read from a snapshot, which is removed at once. Each reading is in the journal of the server."),
    el("div", { id: "crumbs", className: "row path" }), out));
  look(view.place ?? {});
}

function crumbs({ program, path = "", table: name }) {
  const step = (title, to) => el("button", { type: "button", className: "small", onclick: () => look(to) }, title);
  const parts = path.split("/").filter(Boolean);
  $("crumbs").replaceChildren(step("programs", {}),
    ...(program ? [step(program, { program, path: "" })] : []),
    ...parts.map((p, i) => step(p, { program, path: parts.slice(0, i + 1).join("/") })),
    ...(name ? [el("span", {}, name)] : []));
}

async function look(place) {
  view.place = place;
  crumbs(place);
  const out = $("files");
  const { program, path = "", table: name } = place;
  const answer = await ask(program ? { what: "data", program, path, table: name } : { what: "programs" }, out);
  if (!answer) return;
  const open = (title, to) => el("button", { type: "button", className: "link", onclick: () => look(to) }, title);
  const save = () => el("button", { type: "button", onclick: (e) => download(e.target, program, path) }, "Download");
  if (answer.programs) {
    out.replaceChildren(answer.programs.length ? table(["Program"], answer.programs.map((p) => [open(p, { program: p, path: "" })]))
      : el("p", { className: "soft" }, "No program has /data."));
  } else if (answer.list) {
    const rank = (e) => (e.what === "dir" ? 0 : 1);
    const rows = answer.list.sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name)).map((e) => [
      e.what === "link" ? e.name : open(e.what === "dir" ? `${e.name}/` : e.name, { program, path: path ? `${path}/${e.name}` : e.name }),
      /^\d+$/.test(e.what) ? bytes(Number(e.what)) : e.what,
    ]);
    out.replaceChildren(rows.length ? table(["Name", "Size"], rows) : el("p", { className: "soft" }, "Empty."));
  } else if (answer.tables) {
    out.replaceChildren(el("p", {}, "An SQLite database. ", save()),
      table(["Table", "Rows", "Columns"], answer.tables.map((t) => [open(t.name, { program, path, table: t.name }), t.rows, t.columns.join(", ")])));
  } else if (answer.rows !== undefined) {
    const [names, ...rows] = answer.rows.trimEnd().split("\n");
    const more = rows.at(-1)?.startsWith("…") && rows.pop();
    out.replaceChildren(table(names.split("\t"), rows.map((r) => r.split("\t"))),
      more ? el("p", { className: "soft" }, "Only the first 100 rows are here. For the rest: wsos data, option --rows.") : "");
  } else if (answer.text !== undefined) {
    out.replaceChildren(el("p", {}, save()), el("pre", { className: "command", tabIndex: 0 }, answer.text));
  } else {
    out.replaceChildren(el("p", {}, `${bytes(answer.binary)}, not text or too long to show. `, save()));
  }
}

async function download(button, program, path) {
  button.disabled = true;
  try {
    const answer = await fetch("/api/servers/file", {
      method: "POST", headers: { "X-Wsos-Session": session, "Content-Type": "application/json" },
      body: JSON.stringify({ name: view.chosen, program, path }),
    });
    if (!answer.ok) throw new Error((await answer.json()).error);
    const url = URL.createObjectURL(await answer.blob());
    el("a", { href: url, download: path.split("/").at(-1) }).click();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
    notice("");
  } catch (e) {
    notice(e.message);
  }
  button.disabled = false;
}
