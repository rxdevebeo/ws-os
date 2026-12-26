// Страница `wsos ui`. О ключах манифеста она не знает ничего: форма строится по
// `wsos schema --json`, секции, ошибки и права приходят от разбора ядра.
// Чужой текст (файл, вывод команд) попадает в страницу только текстом.
"use strict";

const $ = (id) => document.getElementById(id);

/** Элемент: свойства, обработчики `on…`, дети. */
function el(tag, props = {}, ...children) {
  const e = document.createElement(tag);
  for (const [name, value] of Object.entries(props)) {
    if (value === undefined || value === null) continue;
    if (name in e) e[name] = value;
    else e.setAttribute(name, value);
  }
  e.append(...children.flat().filter((c) => c !== null && c !== undefined));
  return e;
}

let session = sessionStorage.getItem("wsos-session") || "";
let schema = {};
let project = {};
let draft = null; // ответ /api/view о черновике
let savedText = "";
let revision = null;
const past = []; // тексты для Undo
const opened = new Set(); // раскрытые списки ключей

async function call(path, body) {
  const options = { headers: { "X-Wsos-Session": session } };
  if (body !== undefined) {
    options.method = "POST";
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  let answer;
  try {
    answer = await fetch(path, options);
  } catch {
    throw Object.assign(new Error("wsos ui does not answer: is it still running in the terminal?"), { status: 0 });
  }
  const data = await answer.json().catch(() => ({ error: `error ${answer.status}` }));
  if (!answer.ok) throw Object.assign(new Error(data.error), { status: answer.status });
  return data;
}

function notice(text, ...buttons) {
  $("notice").hidden = !text;
  $("notice").replaceChildren(text || "", ...buttons);
}

// Правки идут по очереди: каждая — от текста, который оставила прежняя.
let queue = Promise.resolve();
function later(work) {
  queue = queue.then(work).catch((e) => notice(e.message));
  return queue;
}

/* ---------- Мастер: проекта ещё нет ---------- */

function wizard() {
  const pick = (name, items, chosen, change) =>
    items.map((i) =>
      el("label", { className: "choice" },
        el("input", { type: "radio", name, value: i.name, checked: i.name === chosen, onchange: change }), i.text));
  const guess = project.scenarios.find((s) => s.guess) || project.scenarios[0];
  const databases = el("fieldset", {});
  const program = el("div", { className: "ask" });
  const command = el("pre", { className: "command" });
  const input = (id, placeholder, props = {}) => el("input", { id, placeholder, spellcheck: false, oninput: show, ...props });
  const domain = input("w-domain", "example.com, www.example.com");
  const outbound = input("w-outbound", "api.stripe.com, db.example.com:5432");
  const memory = input("w-memory", "", { type: "number", min: 1 });
  const chosen = (name) => document.querySelector(`input[name=${name}]:checked`)?.value;
  const scenario = () => project.scenarios.find((s) => s.name === chosen("scenario")) || guess;

  function answers() {
    const s = scenario();
    const a = { scenario: s.name, domain: domain.value.trim() };
    if (s.databases.length > 1) a.database = chosen("database") || s.databases[0].name;
    if (s.program) {
      a.outbound = outbound.value.trim();
      if (memory.value) a.memory = memory.value;
    }
    return a;
  }
  function show() {
    const words = Object.entries(answers()).filter(([, v]) => v).map(([k, v]) => `--${k} ${/^[\w.,:-]+$/.test(v) ? v : `"${v}"`}`);
    command.textContent = `wsos init --yes ${words.join(" ")}`;
  }
  function changed() {
    const s = scenario();
    databases.hidden = s.databases.length < 2;
    databases.replaceChildren(el("legend", {}, "Database"), ...pick("database", s.databases, s.databases[0].name, show));
    program.hidden = !s.program;
    memory.placeholder = s.memory;
    show();
  }
  async function create(e) {
    e.preventDefault();
    try {
      const made = await call("/api/init", answers());
      notice("");
      await load();
      $("saved").textContent = made.said.join(", ").replace(/ +/g, " ");
    } catch (e) {
      notice(e.message);
    }
  }
  const form = el("form", { className: "ask card", onsubmit: create },
    el("div", {}, el("h1", {}, "New project"),
      el("p", { className: "soft" }, "Writes wsos.toml and, if there is no code yet, a small app that answers. Files that exist are not changed.")),
    el("fieldset", {}, el("legend", {}, "What does the site run on?"), ...pick("scenario", project.scenarios, guess.name, changed)),
    el("div", {}, el("label", { className: "title", htmlFor: "w-domain" }, "Domain names"), domain,
      el("p", { className: "soft" }, "HTTPS certificates come from Let's Encrypt. Empty: no HTTPS.")),
    databases, program,
    el("div", {}, el("p", { className: "soft" }, "The same in a terminal:"), command),
    el("div", {}, el("button", { type: "submit", className: "main" }, "Create")));
  program.append(
    el("div", {}, el("label", { className: "title", htmlFor: "w-outbound" }, "Outside services"), outbound,
      el("p", { className: "soft" }, "HTTPS services by name go through the gateway, others need a port. Empty: the app connects nowhere.")),
    el("div", {}, el("label", { className: "title", htmlFor: "w-memory" }, "Memory, MiB"), memory));
  $("main").replaceChildren(form);
  $("save").hidden = $("undo").hidden = true;
  changed();
}

/* ---------- Форма: по таблице полей ---------- */

const lines = (text) => text.split("\n").map((l) => l.trim()).filter(Boolean);

/** Поле ввода по типу значения. `put(undefined)` убирает ключ. */
function control(f, id, value, put) {
  const fits = {
    bool: (v) => typeof v === "boolean",
    int: (v) => typeof v === "number",
    choice: (v) => typeof v === "string",
    string: (v) => typeof v === "string",
    list: Array.isArray,
  }[f.type];
  // Новый тип значения или не то значение: правка — в тексте файла.
  if (!fits || (value !== undefined && !fits(value))) {
    return el("span", { className: "soft" }, `${JSON.stringify(value) ?? "not set"}: change it in the file`);
  }
  if (f.type === "bool") {
    return el("input", { id, type: "checkbox", checked: value ?? f.default ?? false, onchange: (e) => put(e.target.checked) });
  }
  if (f.type === "int") {
    return el("input", {
      id, type: "number", min: f.min, max: f.max, value: value ?? "", placeholder: f.default ?? "",
      onchange: (e) => put(e.target.value === "" ? undefined : Number(e.target.value)),
    });
  }
  if (f.type === "list" && f.values) {
    const has = value || [];
    // Слова не из списка (их принимает не каждая версия) не теряются.
    return [...new Set([...f.values, ...has])].map((word, i) =>
      el("label", { className: "choice" },
        el("input", {
          id: i ? `${id}/${word}` : id, type: "checkbox", checked: has.includes(word),
          onchange: (e) => {
            const next = e.target.checked ? [...has, word] : has.filter((w) => w !== word);
            put(next.length ? next : undefined);
          },
        }), word));
  }
  if (f.values) {
    const words = [...new Set([...f.values, ...(value ? [value] : [])])];
    return el("select", { id, onchange: (e) => put(e.target.value || undefined) },
      el("option", { value: "" }, "not set"),
      ...words.map((w) => el("option", { value: w, selected: w === value }, w)));
  }
  if (f.type === "list") {
    const has = value || [];
    return el("textarea", {
      id, rows: Math.min(8, Math.max(2, has.length)), spellcheck: false, value: has.join("\n"),
      placeholder: ["one per line", ...(f.example || [])].join("\n"),
      onchange: (e) => put(lines(e.target.value).length ? lines(e.target.value) : undefined),
    });
  }
  return el("input", {
    id, type: "text", spellcheck: false, value: value ?? "", placeholder: f.example?.[0] ?? "",
    onchange: (e) => put(e.target.value === "" ? undefined : e.target.value),
  });
}

function field(section, f) {
  const id = `${section.id}/${f.key}`;
  const entry = section.keys.find((k) => k.key === f.key);
  const put = (value) =>
    edit(value === undefined ? { op: "unset", section: section.id, key: f.key } : { op: "set", section: section.id, key: f.key, value });
  const wrong = entry && draft.error?.line === entry.line;
  // Многострочный элемент списка форма бы разорвала.
  const broken = Array.isArray(entry?.value) && !f.values && entry.value.some((v) => v !== v.trim() || !v || v.includes("\n"));
  const facts = [f.expect];
  if (f.default !== undefined) facts.push(`without the key: ${f.default}`);
  if (f.needs_any) facts.push(`needs ${f.needs_any.join(" or ")}`);
  return el("div", { className: entry ? "field set" : "field" },
    el("label", { htmlFor: id }, f.key, f.required ? " *" : ""),
    el("div", { className: "control" }, broken
      ? el("span", { className: "soft" }, `${JSON.stringify(entry.value)}: change it in the file`)
      : control(f, id, entry?.value, put)),
    entry && !f.required
      ? el("button", { type: "button", className: "small", title: `Remove ${f.key} from the file`, onclick: () => put(undefined) }, "Unset")
      : el("span"),
    wrong ? el("p", { className: "bad" }, draft.error.text) : null,
    el("p", { className: "help" }, `${f.text}. `.replace(/\.\. $/, ". "), el("span", {}, facts.filter(Boolean).join("; "))));
}

function sectionCard(section) {
  const about = schema.sections.find((s) => s.kind === section.kind);
  const known = about ? about.keys : [];
  const has = (f) => section.keys.some((k) => k.key === f.key);
  const shown = known.filter((f) => f.level === "basic" || f.required || has(f));
  const rest = known.filter((f) => !shown.includes(f));
  const more = ["advanced", "expert", ...new Set(rest.map((f) => f.level))]
    .filter((l, i, all) => all.indexOf(l) === i)
    .map((level) => [level, rest.filter((f) => f.level === level)])
    .filter(([, fields]) => fields.length)
    .map(([level, fields]) => {
      const id = `${section.id}?${level}`;
      return el("details", {
        open: opened.has(id),
        ontoggle: (e) => (e.target.open ? opened.add(id) : opened.delete(id)),
      }, el("summary", {}, `More keys: ${level} (${fields.length})`), ...fields.map((f) => field(section, f)));
    });
  const strange = section.keys.filter((k) => !known.some((f) => f.key === k.key));
  const wrong = section.line > 0 && draft.error?.line === section.line;
  return el("section", { className: "card" },
    el("div", { className: "row" },
      el("h2", {}, section.id ? `[${section.id}]` : "The machine"),
      section.id ? el("button", { type: "button", className: "small", onclick: () => edit({ op: "remove", section: section.id }) }, "Remove") : null),
    el("p", { className: "soft" }, about ? about.text : "Unknown kind of section"),
    wrong ? el("p", { className: "bad" }, draft.error.text) : null,
    ...strange.map((k) => el("p", { className: "bad" }, `${k.key}: no such key (line ${k.line})`)),
    ...shown.map((f) => field(section, f)), ...more);
}

function adder() {
  const kinds = schema.sections.filter((s) => s.kind);
  const kind = el("select", { id: "add-kind", "aria-label": "Kind of section" }, ...kinds.map((s) => el("option", { value: s.kind }, s.kind)));
  const name = el("input", { id: "add-name", placeholder: "name", "aria-label": "Name of the section", spellcheck: false });
  return el("form", {
    className: "card row",
    onsubmit: (e) => {
      e.preventDefault();
      edit({ op: "add", kind: kind.value, name: name.value.trim() });
    },
  }, "Add a section", el("span", {}, kind), el("span", {}, name), el("button", { type: "submit" }, "Add"));
}

/* ---------- Файл, права, запуск ---------- */

function gutter() {
  const wrong = draft.error?.line;
  const count = draft.text.split("\n").length;
  const out = $("numbers");
  out.replaceChildren();
  for (let i = 1; i <= count; i++) out.append(i === wrong ? el("b", {}, `${i}`) : `${i}`, "\n");
  out.scrollTop = $("file").scrollTop;
}

function rights() {
  if (draft.error) return [el("p", { className: "soft" }, "Shown when the file has no errors.")];
  const line = (text) => el("li", { className: `${text.startsWith("  ") ? "in" : ""} ${text.startsWith("WARNING") ? "bad" : ""}`.trim() }, text.trim());
  const changes = draft.changes || [];
  return [
    changes.length ? el("h3", {}, "Changes against the saved file") : null,
    changes.length ? el("p", { className: "soft" }, "+ wider, - narrower, ~ other") : null,
    changes.length ? el("ul", {}, ...changes.map((c) => el("li", { className: c.startsWith("+") ? "warn" : "" }, el("code", {}, c)))) : null,
    ...draft.rights.flatMap((g) => [el("h3", {}, g.who), el("ul", {}, ...g.what.map(line))]),
  ].filter(Boolean);
}

/** Всё, что зависит от черновика. Фокус и прокрутка остаются на месте. */
function render() {
  const at = document.activeElement;
  const id = at && at !== document.body ? at.id : "";
  if ($("file") !== at || $("file").value !== draft.text) $("file").value = draft.text;
  const form = $("form");
  form.replaceChildren(
    ...(draft.sections
      ? [...draft.sections.map(sectionCard), adder()]
      : [el("section", { className: "card" }, el("h2", {}, "The file cannot be read"), el("p", { className: "bad" }, `Line ${draft.error.line}: ${draft.error.text}`))]));
  if (id && document.activeElement?.id !== id) $(id)?.focus({ preventScroll: true });
  gutter();
  $("rights").replaceChildren(...rights());
  $("wrong").textContent = draft.error ? `${draft.error.line ? `Line ${draft.error.line}: ` : ""}${draft.error.text}` : "";
  $("fine").textContent = draft.error ? "" : `No errors. Needs WS-OS ${draft.needs}.`;
  status();
}

const dirty = () => draft && draft.text !== savedText;

function status() {
  $("save").hidden = $("undo").hidden = false;
  $("undo").disabled = !past.length;
  $("saved").textContent = dirty() ? "not saved" : "saved";
  for (const b of document.querySelectorAll("[data-run]")) b.disabled = busy(b.dataset.slot);
  $("unsaved").hidden = !dirty();
}

async function show(body, remember = true) {
  const before = draft?.text;
  draft = await call("/api/view", body);
  if (remember && before !== undefined && before !== draft.text) past.push(before);
  render();
}

const edit = (change) => later(async () => {
  notice("");
  try {
    await show({ text: draft.text, change });
  } catch (e) {
    render(); // поле — к тому, что в файле
    throw e;
  }
});

function save(over) {
  return later(async () => {
    if (!dirty()) return;
    try {
      const done = await call("/api/save", { text: draft.text, revision: over ? over.revision : revision });
      revision = done.revision;
      savedText = draft.text;
      notice("");
      await show({ text: draft.text }, false);
    } catch (e) {
      if (e.status !== 409) throw e;
      changedOutside();
    }
  });
}

function changedOutside() {
  notice("wsos.toml was changed outside of this page.",
    el("button", { type: "button", onclick: () => later(load) }, "Take the file"),
    el("button", { type: "button", onclick: async () => save({ revision: (await call("/api/state")).revision }) }, "Keep mine"));
}

let typing;
function editor() {
  const file = el("textarea", {
    id: "file", spellcheck: false, wrap: "off", "aria-label": "wsos.toml",
    oninput: () => {
      clearTimeout(typing);
      typing = setTimeout(() => later(() => show({ text: file.value })), 250);
    },
    onscroll: () => ($("numbers").scrollTop = file.scrollTop),
  });
  // Кнопки формы — от того, что уже набрано.
  file.addEventListener("blur", () => {
    clearTimeout(typing);
    if (file.value !== draft.text) later(() => show({ text: file.value }));
  });
  return el("section", { className: "card" },
    el("div", { className: "row" }, el("h2", {}, "wsos.toml"), el("span", { id: "fine", className: "soft" })),
    el("p", { id: "wrong", className: "bad", role: "status" }),
    el("div", { className: "file" }, el("pre", { id: "numbers", "aria-hidden": "true" }), file));
}

const tasks = [null, null]; // ответ /api/state без вывода
const seen = [0, 0];
const busy = (slot) => !!tasks[slot]?.running;

function runButton(slot, text, body, main) {
  return el("button", {
    type: "button", "data-run": "", "data-slot": slot, className: main ? "main" : "",
    onclick: async () => {
      notice("");
      // Сначала — правка поля, из которого ушли на кнопку.
      await save();
      if (dirty()) return; // не сохранилось, причина уже показана
      try {
        await call("/api/run", body());
        seen[slot] = 0;
        $(`log${slot}`).textContent = "";
        await poll();
      } catch (e) {
        notice(e.message);
      }
    },
  }, text);
}

function output(slot) {
  return [
    el("div", { className: "row" }, el("span", { id: `state${slot}`, role: "status" }), el("span", { id: `open${slot}` }),
      el("button", { id: `stop${slot}`, type: "button", hidden: true, onclick: () => call("/api/stop", { slot }).catch((e) => notice(e.message)) }, "Stop")),
    el("pre", { id: `command${slot}`, className: "command", hidden: true }),
    el("pre", { id: `log${slot}`, className: "log", tabIndex: 0, hidden: true }),
  ];
}

function steps() {
  const remember = (name) => (e) => localStorage.setItem(`wsos-${name}`, e.target.value.trim());
  const input = (name, placeholder, title) => el("label", {}, title,
    el("input", { id: `d-${name}`, placeholder, spellcheck: false, value: localStorage.getItem(`wsos-${name}`) || "", onchange: remember(name), oninput: preview }));
  const check = (id, title) => el("label", { className: "choice" }, el("input", { id, type: "checkbox", onchange: preview }), title);
  const server = (what) => () => ({
    what, host: $("d-host").value.trim(), check: $("d-check").value.trim(), key: $("d-key").value.trim(),
    live: $("d-live").checked, accept_rights: $("d-accept").checked,
  });
  async function preview(e) {
    // Согласие — на права для этого сервера.
    if (e?.target.id === "d-host") $("d-accept").checked = false;
    const out = $("d-command");
    out.hidden = true;
    if (!$("d-host").value.trim()) return;
    try {
      out.textContent = (await call("/api/command", server("deploy")())).command;
    } catch {
      out.textContent = "";
    }
    out.hidden = !out.textContent;
  }
  const box = el("div", { className: "steps" },
    el("section", { className: "card" },
      el("h2", {}, "Check on this computer"),
      el("p", { className: "soft" }, "Starts the project in real WS-OS under QEMU. The first start builds the system. While it runs, every save and every edit of the code reaches the machine in seconds."),
      el("div", { className: "row" }, runButton(0, "Start", () => ({ what: "dev" }), true), runButton(0, "Test failures", () => ({ what: "test" })),
        el("span", { className: "soft" }, "resets, power loss, no network")),
      ...output(0)),
    el("section", { className: "card" },
      el("h2", {}, "Deploy"),
      el("p", { className: "soft" }, `To a server that already runs WS-OS. SSH and signing keys stay on this computer: the page never reads them.`),
      el("div", { className: "form" },
        input("host", "203.0.113.5 or wsos@example.com", "Server"),
        input("check", "https://example.com/", "Address to check: no answer brings the old release back"),
        input("key", "default: ~/.config/wsos/release/ed25519", "File of the signing key"),
        check("d-live", "Without a reboot"),
        check("d-accept", "I compared the rights and accept the changes")),
      el("div", { className: "row" }, runButton(1, "Compare rights", server("rights")), runButton(1, "Deploy", server("deploy"), true), runButton(1, "Status", server("status"))),
      el("pre", { id: "d-command", className: "command", hidden: true }),
      ...output(1)));
  setTimeout(preview);
  return box;
}

function workbench() {
  $("main").replaceChildren(
    el("p", { id: "unsaved", className: "soft", hidden: true }, "The buttons below save the file first."),
    el("div", { className: "columns" },
      el("div", { id: "form" }),
      el("div", { className: "side" }, editor(),
        el("section", { className: "card" }, el("h2", {}, "What it may do"), el("div", { id: "rights", className: "rights", tabIndex: 0 })))),
    steps());
  seen.fill(0);
  render();
}

// Цвета и перемещения курсора терминала.
const plain = (text) => text.replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "").replace(/\r/g, "");

function showTask(slot, t) {
  tasks[slot] = t && { ...t, log: "" };
  if (!t || !$(`log${slot}`)) return;
  const log = $(`log${slot}`);
  const end = log.scrollHeight - log.scrollTop - log.clientHeight < 40;
  if (t.from < seen[slot] || (t.from > seen[slot] && !t.log)) log.textContent = "";
  if (t.log) log.append(plain(t.log));
  seen[slot] = t.next;
  log.hidden = false;
  if (end) log.scrollTop = log.scrollHeight;
  $(`command${slot}`).hidden = false;
  $(`command${slot}`).textContent = t.command;
  $(`stop${slot}`).hidden = !t.running;
  const state = $(`state${slot}`);
  state.textContent = t.running ? `${t.what}: running` : t.code === 0 ? `${t.what}: done` : t.code === -1 ? `${t.what}: stopped` : `${t.what}: failed (code ${t.code})`;
  state.className = !t.running && t.code > 0 ? "bad" : "";
  const at = t.running && log.textContent.match(/open (https?:\/\/127\.0\.0\.1:\d+\/\S*)/);
  const link = $(`open${slot}`);
  if (!at) link.replaceChildren();
  else if (link.firstChild?.href !== at[1]) link.replaceChildren(el("a", { href: at[1], target: "_blank", rel: "noopener noreferrer" }, `Open ${at[1]}`));
}

let known; // версия файла, о которой уже сказано
async function poll() {
  const s = await call(`/api/state?log0=${seen[0]}&log1=${seen[1]}`);
  s.tasks.forEach((t, slot) => showTask(slot, t));
  if (!$("form")) {
    if (s.revision) await load();
    return;
  }
  status();
  if (s.revision && s.revision !== revision && s.revision !== known) {
    known = s.revision;
    // Своих правок нет — просто новый текст.
    if (dirty()) changedOutside();
    else later(load);
  }
}

async function load() {
  project = await call("/api/project");
  $("dir").textContent = project.dir;
  if (project.revision === null) return wizard();
  revision = project.revision;
  savedText = project.text;
  const first = !$("form");
  if (draft && draft.text !== project.text) past.push(draft.text);
  draft = project;
  notice("");
  if (first) workbench();
  else render();
}

async function start() {
  const token = location.hash.slice(1);
  if (token) {
    // Ссылка больше не нужна ни в адресе, ни в истории.
    history.replaceState(null, "", "/");
    session = (await call("/api/login", { token })).session;
    sessionStorage.setItem("wsos-session", session);
  }
  schema = await call("/api/schema");
  await load();
  openTab(sessionStorage.getItem("wsos-tab") || "project");
  let failed = false;
  for (;;) {
    try {
      await poll();
      if (failed) notice("");
      failed = false;
    } catch (e) {
      failed = true;
      notice(e.message);
      if (e.status === 401) return;
    }
    await new Promise((r) => setTimeout(r, document.hidden ? 5000 : 1000));
  }
}

$("tab-project").onclick = () => openTab("project");
$("tab-servers").onclick = () => openTab("servers");
$("save").onclick = () => save();
$("undo").onclick = () => later(() => show({ text: past.pop() }, false));
addEventListener("beforeunload", (e) => dirty() && e.preventDefault());
addEventListener("hashchange", () => location.reload());
start().catch((e) => {
  notice(e.message);
  $("main").replaceChildren();
});
