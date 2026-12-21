// Управляющий процесс (этап 8): прогноз нагрузки и задержки
// входной точки ядра на следующее окно метрик (10 с) в shadow mode.
//
// Чтение — /sys/wsos/metrics (окно входной точки: gw_window,
// gw_window_rps_x10, gw_window_p95_us); запись — /sys/wsos/forecast
// («window=N rps=X p95_us=Y»), /sys/wsos/params (предложения «имя значение»)
// и /sys/wsos/heartbeat (пульс раз в секунду: без него ядро через 15 с
// возвращает параметры к статическим). Ядро само сравнивает прогноз с фактом
// и с базовым уровнем «как в прошлом окне» (/sys/wsos/forecast), а
// предложения в режиме shadow только записывает в журнал (/sys/wsos/journal).
//
// Модели (по каждой величине — RPS и p95):
//   ewma  — экспоненциальное среднее (alpha 0.3);
//   holt  — двойное экспоненциальное сглаживание (уровень и тренд);
//   hw    — Holt-Winters (alpha 0.3, beta 0.1, gamma 0.4: подобраны вне
//           машины по истории замера), аддитивная сезонность с периодом SEASON окон
//           (по умолчанию 360 — час; до первого полного сезона — как holt).
// В прогноз идёт модель с наименьшей ошибкой за последние 30 окон.
//
// Предложение (раз в 30 с): gw_limit_max по закону Литтла — прогноз RPS ×
// p50 задержки × 2, в шагах 4, не больше шага за раз.
import fs from "node:fs";

const SEASON = Number(process.env.SEASON ?? 360) || 360;
const RECENT = 30;

class Ewma {
  constructor(a) { this.a = a; this.v = null; }
  forecast() { return this.v; }
  update(x) { this.v = this.v === null ? x : this.a * x + (1 - this.a) * this.v; }
}

class Holt {
  constructor(a, b) { this.a = a; this.b = b; this.l = null; this.t = 0; }
  forecast() { return this.l === null ? null : Math.max(0, this.l + this.t); }
  update(x) {
    if (this.l === null) { this.l = x; return; }
    const prev = this.l;
    this.l = this.a * x + (1 - this.a) * (this.l + this.t);
    this.t = this.b * (this.l - prev) + (1 - this.b) * this.t;
  }
}

class HoltWinters {
  constructor(a, b, g, m) { this.a = a; this.b = b; this.g = g; this.m = m; this.l = null; this.t = 0; this.s = []; this.n = 0; }
  season(i) { return this.s.length === this.m ? this.s[i % this.m] : 0; }
  forecast() { return this.l === null ? null : Math.max(0, this.l + this.t + this.season(this.n)); }
  update(x) {
    // Сезонная компонента окна n — s[n % m]; у первого окна она 0 (иначе
    // сезон сдвигается на окно и поправка ложится не туда).
    if (this.l === null) { this.l = x; this.s.push(0); }
    else {
      const prev = this.l;
      const s = this.season(this.n);
      this.l = this.a * (x - s) + (1 - this.a) * (this.l + this.t);
      this.t = this.b * (this.l - prev) + (1 - this.b) * this.t;
      if (this.s.length < this.m) this.s.push(x - this.l);
      else this.s[this.n % this.m] = this.g * (x - this.l) + (1 - this.g) * s;
    }
    this.n++;
  }
}

// Набор моделей одной величины с выбором лучшей по недавней ошибке.
class Series {
  constructor() {
    this.models = { ewma: new Ewma(0.3), holt: new Holt(0.5, 0.3), hw: new HoltWinters(0.3, 0.1, 0.4, SEASON) };
    this.errors = Object.fromEntries(Object.keys(this.models).map((k) => [k, []]));
  }
  update(x) {
    for (const [k, m] of Object.entries(this.models)) {
      const f = m.forecast();
      if (f !== null) {
        const e = this.errors[k];
        e.push(Math.abs(f - x));
        if (e.length > RECENT) e.shift();
      }
      m.update(x);
    }
  }
  mae(k) {
    const e = this.errors[k];
    return e.length ? e.reduce((a, b) => a + b, 0) / e.length : Infinity;
  }
  best() {
    return Object.keys(this.models).reduce((a, b) => (this.mae(b) < this.mae(a) ? b : a));
  }
  forecast() {
    return this.models[this.best()].forecast();
  }
}

const read = (p) => {
  try { return fs.readFileSync(p, "utf8"); } catch { return ""; }
};
const write = (p, text) => {
  try { fs.writeFileSync(p, text); return true; } catch (e) { console.log(`control: ${p}: ${e.code ?? e}`); return false; }
};
const metrics = () => Object.fromEntries(read("/sys/wsos/metrics").split("\n").map((l) => l.split(" ")).filter((f) => f.length === 2).map(([k, v]) => [k, Number(v)]));

const rps = new Series();
const p95 = new Series();
let lastWindow = null;
let windows = 0;
let lastProposal = 0;

function tick() {
  write("/sys/wsos/heartbeat", "1\n");
  const m = metrics();
  const next = m.gw_window;
  if (next === undefined || next === lastWindow) return;
  if (lastWindow !== null) {
    // Окно next-1 закрылось: факт — в модели.
    rps.update((m.gw_window_rps_x10 ?? 0) / 10);
    p95.update(m.gw_window_p95_us ?? 0);
    windows++;
  }
  lastWindow = next;
  const fr = rps.forecast();
  const fp = p95.forecast();
  if (fr !== null && fp !== null) {
    write("/sys/wsos/forecast", `window=${next} rps=${fr.toFixed(3)} p95_us=${Math.round(fp)}\n`);
  }
  if (windows > 0 && windows % 6 === 0) {
    const fmt = (s) => Object.keys(s.models).map((k) => `${k} ${s.mae(k).toFixed(1)}`).join(", ");
    console.log(`control: window ${next}, rps model ${rps.best()} (mae ${fmt(rps)}), p95 model ${p95.best()} (mae ${fmt(p95)})`);
  }
  const now = Date.now();
  if (fr !== null && now - lastProposal >= 30_000) {
    lastProposal = now;
    const params = Object.fromEntries(read("/sys/wsos/params").split("\n").filter((l) => l && !l.startsWith("#")).map((l) => l.split(" ")).map((f) => [f[0], { value: +f[1], min: +f[3], max: +f[4], step: +f[5] }]));
    const lim = params.gw_limit_max;
    if (lim) {
      const p50 = (m.gw_window_p50_us ?? 0) / 1e6;
      let want = Math.ceil((fr * p50 * 2) / 4) * 4;
      want = Math.min(lim.max, Math.max(lim.min, want));
      want = Math.min(lim.value + lim.step, Math.max(lim.value - lim.step, want));
      if (want !== lim.value) write("/sys/wsos/params", `gw_limit_max ${want}\n`);
    }
  }
}

console.log(`control: forecasting gateway windows (season ${SEASON} windows)`);
setInterval(tick, 1000);
tick();
