//! `wsos top HOST`: живой экран состояния машины.
//!
//! Сервер по одному сеансу SSH отдаёт поток `watch --json` (ответы `status`,
//! `ps` и `metrics` раз в период), а считает доли и рисует этот компьютер.
//! Хватает ключа с группой `status`; только просмотр.
//!
//! Вид — как у htop: шкалы слева, сводка справа, таблица под цветной шапкой.

use crate::console::Refusal;
use crate::json::Value;
use crate::screen::{Line, Tone, View, duration, items, ms, num, or_dash, short, size, text};
use std::collections::BTreeMap;
use wsos_manifest::json::Json;

pub struct Options {
    pub seconds: u32,
    /// Один кадр (две строки потока: доли — разница между ними) и выход.
    pub once: bool,
}

/// Уже этого сводка встаёт под шкалы, а не справа от них.
const TWO_COLUMNS: usize = 72;
/// Делений в шкале ближайшего предела.
const GAUGE: usize = 10;

/// Счёт процессора одной программы с загрузки.
struct Cpu {
    used_us: f64,
    throttled_us: f64,
    /// % одного процессора; 0 — предела нет.
    limit: f64,
}

/// Одна строка потока.
struct Sample {
    boot: String,
    uptime_us: f64,
    cpus: f64,
    memory_kib: (f64, f64),
    cpu: BTreeMap<String, Cpu>,
    metrics: BTreeMap<String, f64>,
    raw: Value,
}

impl Sample {
    fn parse(line: &str) -> Result<Sample, Refusal> {
        let raw = Value::parse(line).map_err(Refusal::from)?;
        if let Value::Obj(_) = raw.get("error") {
            return Err(Refusal::answer(&raw, line));
        }
        let ps = raw.get("ps");
        if *ps == Value::Null {
            return Err(Refusal::from("the answer of watch has no ps".to_string()));
        }
        let memory = ps.get("memory");
        Ok(Sample {
            boot: text(raw.get("status").get("boot_id")),
            uptime_us: num(ps.get("uptime_us")),
            cpus: num(ps.get("cpus")),
            memory_kib: (num(memory.get("total_kib")), num(memory.get("free_kib"))),
            cpu: items(ps.get("cpu"))
                .iter()
                .map(|c| {
                    let cpu = Cpu {
                        used_us: num(c.get("used_us")),
                        throttled_us: num(c.get("throttled_us")),
                        limit: num(c.get("limit_percent")),
                    };
                    (text(c.get("name")), cpu)
                })
                .collect(),
            metrics: raw
                .get("metrics")
                .get("metrics")
                .numbers()
                .into_iter()
                .filter_map(|(k, v)| Some((k, v.parse().ok()?)))
                .collect(),
            raw,
        })
    }

    fn metric(&self, name: &str) -> f64 {
        self.metrics.get(name).copied().unwrap_or(0.0)
    }
}

/// Два замера одной загрузки: разницы за время между ними.
struct Span<'a> {
    before: Option<&'a Sample>,
    now: &'a Sample,
}

impl<'a> Span<'a> {
    fn new(before: Option<&'a Sample>, now: &'a Sample) -> Span<'a> {
        Span {
            // Перезагрузка обнулила счётчики: сравнивать не с чем.
            before: before.filter(|b| b.boot == now.boot && b.uptime_us < now.uptime_us),
            now,
        }
    }

    fn us(&self) -> Option<f64> {
        self.before.map(|b| self.now.uptime_us - b.uptime_us)
    }

    fn grown(&self, name: &str) -> f64 {
        self.before
            .map_or(0.0, |b| (self.now.metric(name) - b.metric(name)).max(0.0))
    }

    /// Прирост счётчика в секунду.
    fn rate(&self, name: &str) -> Option<f64> {
        Some(self.grown(name) * 1e6 / self.us()?)
    }

    /// Прирост поля счёта программы на мкс прошедшего времени. Счёта раньше
    /// не было — программа появилась за промежуток: он считается с нуля.
    fn cpu(&self, name: &str, field: fn(&Cpu) -> f64) -> Option<f64> {
        let us = self.us()?;
        let now = field(self.now.cpu.get(name)?);
        let before = self.before?.cpu.get(name).map_or(0.0, field);
        Some((now - before).max(0.0) / us)
    }
}

/// Программа на экране: все её экземпляры вместе.
#[derive(Default)]
struct Row {
    name: String,
    state: String,
    run: String,
    cpu: Option<f64>,
    cpu_limit: f64,
    /// Ожидание квоты всеми потоками, мс за секунду.
    held: Option<f64>,
    memory_mib: f64,
    threads: f64,
    /// Самый близкий к пределу бюджет.
    near: Option<(f64, String)>,
}

impl Row {
    fn approach(&mut self, pct: f64, budget: &str) {
        if self.near.as_ref().is_none_or(|(p, _)| pct > *p) {
            self.near = Some((pct, budget.to_string()));
        }
    }

    fn state_tone(&self) -> Tone {
        match self.state.as_str() {
            "job-failed" | "quarantine" | "not-ready" | "partial" => Tone::Bad,
            "running" => Tone::Good,
            _ => Tone::Dim,
        }
    }

    /// Цвет имени: худшее из состояния и близости к пределу.
    fn tone(&self) -> Tone {
        let near = self.near.as_ref().map_or(Tone::Good, |(p, _)| Tone::of(*p));
        match (self.state_tone(), near) {
            (Tone::Bad, _) | (_, Tone::Bad) => Tone::Bad,
            (_, Tone::Warn) => Tone::Warn,
            _ => Tone::Value,
        }
    }

    /// Строка таблицы: имя шириной `name`, вся — не шире `width`.
    fn line(&self, name: usize, width: usize) -> Line {
        let dash = |s: &str| if s.is_empty() { "-".to_string() } else { s.to_string() };
        // Нули и прочерки не отвлекают от чисел.
        let busy = |v: Option<f64>| if v.is_some_and(|v| v >= 0.05) { Tone::Plain } else { Tone::Dim };
        let short_name: String = self.name.chars().take(name).collect();
        let limit = if self.cpu_limit > 0.0 { format!("{:.0}", self.cpu_limit) } else { "-".into() };
        let line = Line::default()
            .add(self.tone(), format!("{short_name:<name$} "))
            .add(self.state_tone(), format!("{:<10} ", dash(&self.state)))
            .add(Tone::Plain, format!("{:>5} ", dash(&self.run)))
            .add(busy(self.cpu), format!("{:>6} ", or_dash(self.cpu, |v| format!("{v:.1}"))))
            .add(Tone::Dim, format!("{limit:>6} "))
            .add(
                if self.held.is_some_and(|h| h >= 0.05) { Tone::Warn } else { Tone::Dim },
                format!("{:>9} ", or_dash(self.held, short)),
            )
            .add(busy(Some(self.memory_mib)), format!("{:>8.0} ", self.memory_mib))
            .add(busy(Some(self.threads)), format!("{:>7.0}  ", self.threads));
        let Some((pct, budget)) = &self.near else {
            return line.add(Tone::Dim, "-");
        };
        // Шкала — только если после неё помещаются и слова.
        let line = if line.width() + GAUGE + 2 + " 100% kernel heap".len() <= width {
            line.bar(GAUGE + 2, *pct, "").add(Tone::Plain, " ")
        } else {
            line
        };
        let tone = match Tone::of(*pct) {
            Tone::Good => Tone::Plain,
            other => other,
        };
        line.add(tone, format!("{pct:>3.0}% {budget}"))
    }
}

/// Имя бюджета манифеста — словом для экрана.
fn budget_word(budget: &str) -> &str {
    match budget {
        "memory_mib" => "memory",
        "kernel_heap_kib" => "kernel heap",
        "tmp_mib" => "/tmp",
        "data_mib" => "/data",
        "data_files" => "/data files",
        other => other,
    }
}

fn rows(span: &Span) -> Vec<Row> {
    let mut rows: BTreeMap<String, Row> = BTreeMap::new();
    let mut row = |name: String, f: &mut dyn FnMut(&mut Row)| {
        let r = rows.entry(name.clone()).or_default();
        r.name = name;
        f(r);
    };
    let ps = span.now.raw.get("ps");
    for p in items(ps.get("programs")) {
        row(text(p.get("name")), &mut |r| {
            r.state = text(p.get("state"));
            r.run = format!("{}/{}", num(p.get("running")), num(p.get("instances")));
        });
    }
    for p in items(ps.get("processes")) {
        row(text(p.get("name")), &mut |r| {
            r.threads += num(p.get("threads"));
            for b in items(p.get("budgets")) {
                let budget = text(b.get("budget"));
                let (used, limit) = (num(b.get("used")), num(b.get("limit")));
                if budget == "memory_mib" {
                    // Память — в страницах по 4 КиБ (CONSOLE.md).
                    r.memory_mib += used / 256.0;
                }
                if limit > 0.0 {
                    r.approach(used * 100.0 / limit, budget_word(&budget));
                }
            }
        });
    }
    for (name, c) in &span.now.cpu {
        row(name.clone(), &mut |r| {
            r.cpu = span.cpu(name, |c| c.used_us).map(|share| share * 100.0);
            r.held = span.cpu(name, |c| c.throttled_us).map(|share| share * 1000.0);
            r.cpu_limit = c.limit;
            if let Some(cpu) = r.cpu.filter(|_| c.limit > 0.0) {
                r.approach(cpu * 100.0 / c.limit, "cpu");
            }
        });
    }
    let mut rows: Vec<Row> = rows.into_values().collect();
    // Имена уже по порядку, а сортировка устойчива.
    rows.sort_by(|a, b| {
        let key = |r: &Row| (r.cpu.unwrap_or(0.0).round(), r.memory_mib);
        let ((ac, am), (bc, bm)) = (key(a), key(b));
        bc.total_cmp(&ac).then(bm.total_cmp(&am))
    });
    rows
}

/// Шкалы и сводка о машине: рядом, а в узком окне — друг под другом.
fn header(host: &str, span: &Span, rows: &[Row], width: usize) -> Vec<Line> {
    let now = span.now;
    let status = now.raw.get("status");
    let column = if width >= TWO_COLUMNS { width / 2 - 1 } else { width };
    let meter = |label: &str, pct: f64, value: &str| {
        let label = format!("{label:>5}");
        let bar = column.saturating_sub(label.len()).max(12);
        Line::of(Tone::Label, label).bar(bar, pct, value)
    };

    let programs: Option<f64> = span
        .us()
        .map(|_| now.cpu.keys().filter_map(|n| span.cpu(n, |c| c.used_us)).sum::<f64>() * 100.0);
    let all = now.cpus * 100.0;
    let observed = span.grown("bsp_observed_us");
    let kernel_cpu = if observed > 0.0 {
        span.grown("bsp_busy_us") * 100.0 / observed
    } else {
        100.0 - now.metric("cpu_idle_pct")
    }
    .clamp(0.0, 100.0);
    let (total, free) = now.memory_kib;
    let used = (total - free).max(0.0);
    let share = |part: f64, whole: f64| if whole > 0.0 { part * 100.0 / whole } else { 0.0 };
    let meters = [
        meter(
            "Apps",
            share(programs.unwrap_or(0.0), all),
            &format!("{}/{all:.0}%", or_dash(programs, |p| format!("{p:.1}%"))),
        ),
        meter("CPU0", kernel_cpu, &format!("{kernel_cpu:.1}%")),
        meter(
            "Mem",
            share(used, total),
            &format!("{}/{}", size(used / 1024.0), size(total / 1024.0)),
        ),
    ];

    let health = text(status.get("health"));
    let release = status.get("release");
    let programs = items(now.raw.get("ps").get("programs"));
    let running = programs.iter().filter(|p| num(p.get("running")) > 0.0).count();
    let threads: f64 = rows.iter().map(|r| r.threads).sum();
    let facts = [
        Line::of(Tone::Label, "Host: ").add(Tone::Value, host).add(
            Tone::Plain,
            format!(
                "  {}{}",
                release
                    .get("running")
                    .str()
                    .map_or("release of the image".into(), |_| format!("release {}", text(release.get("running")))),
                if release.get("trial").is_true() { " (trial)" } else { "" },
            ),
        ),
        Line::of(Tone::Label, "Health: ")
            .add(if health == "ok" { Tone::Good } else { Tone::Bad }, health)
            .add(Tone::Label, "  Uptime: ")
            .add(Tone::Value, duration(now.uptime_us / 1e6)),
        Line::of(Tone::Label, "Programs: ")
            .add(Tone::Value, programs.len().to_string())
            .add(Tone::Plain, ", ")
            .add(Tone::Good, running.to_string())
            .add(Tone::Plain, " running; ")
            .add(Tone::Value, format!("{threads:.0}"))
            .add(Tone::Plain, " threads"),
    ];
    if column == width {
        return meters.into_iter().chain(facts).collect();
    }
    meters
        .into_iter()
        .zip(facts)
        .map(|(mut left, right)| {
            left = left.add(Tone::Plain, "  ");
            left.0.extend(right.0);
            left
        })
        .collect()
}

/// Запросы, задержки и счётчики безопасности: по строке.
fn counters(span: &Span, width: usize) -> [Line; 3] {
    let now = span.now;
    let errors = span.rate("gw_responses_5xx");
    let cached = span.grown("gw_cache_hits");
    let asked = cached + span.grown("gw_cache_misses");
    let count = |name: &str| format!("{:.0}", now.metric(name));
    let mut http = Line::of(Tone::Label, " HTTP: ")
        .add(Tone::Value, or_dash(span.rate("gw_requests"), short))
        .add(Tone::Plain, " req/s  ")
        .pair(
            "5xx",
            if errors.is_some_and(|e| e > 0.0) { Tone::Bad } else { Tone::Value },
            format!("{}/s", or_dash(errors, short)),
        )
        .pair("in work", Tone::Value, count("gw_inflight"))
        .pair("queued", Tone::Value, count("gw_queued"))
        .pair("connections", Tone::Value, count("gw_active"));
    if asked > 0.0 {
        http = http.pair("cache", Tone::Value, format!("{:.0}%", cached * 100.0 / asked));
    }

    let quiet = now.metric("gw_window_requests") == 0.0;
    let time = |name: &str| if quiet { "-".into() } else { ms(now.metric(name)) };
    let latency = Line::of(Tone::Label, " Latency: ")
        .pair("p50", Tone::Value, time("gw_window_p50_us"))
        .pair("p95", Tone::Value, time("gw_window_p95_us"))
        .pair("p99", Tone::Value, time("gw_window_p99_us"))
        .add(Tone::Dim, "last closed 10 s window");

    let mut safety = [
        ("breaches", "breaches"),
        ("denied calls", "user_syscall_denied"),
        ("denied net", "user_outbound_denied"),
        ("quarantined", "programs_quarantined"),
        ("restarts", "user_restarts"),
    ]
    .iter()
    .fold(Line::of(Tone::Label, " Safety: "), |line, (word, name)| {
        let new = span.grown(name);
        if new > 0.0 {
            line.pair(word, Tone::Bad, format!("{} (+{new:.0})", count(name)))
        } else {
            line.pair(word, Tone::Value, count(name))
        }
    });
    // Пояснение — только целиком: числа важнее.
    let since = "since boot";
    if safety.width() + since.len() <= width {
        safety = safety.add(Tone::Dim, since);
    }
    [http, latency, safety]
}

/// Кадр целиком. `note` — о связи; строк — не больше `height`.
fn frame(host: &str, span: &Span, note: Option<&str>, width: usize, height: usize) -> Vec<Line> {
    let rows = rows(span);
    let mut top = header(host, span, &rows, width);
    top.extend(counters(span, width));
    if let Some(note) = note {
        top.push(Line::of(Tone::Alarm, format!(" {note}")).fill(width, Tone::Alarm));
    }

    let mut bottom: Vec<Line> = Vec::new();
    for p in items(span.now.raw.get("status").get("problems")) {
        let program = match p.get("program").str() {
            Some(_) => format!("{}: ", text(p.get("program"))),
            None => String::new(),
        };
        bottom.push(Line::of(
            Tone::Bad,
            format!(
                "! {program}{} ({}), next: {}",
                text(p.get("text")).trim(),
                text(p.get("code")),
                text(p.get("next")),
            ),
        ));
    }
    // Проблемы — не больше трети экрана: место и программам.
    let most = (height / 3).max(1);
    if bottom.len() > most {
        let more = bottom.len() - most + 1;
        bottom.truncate(most - 1);
        bottom.push(Line::of(Tone::Bad, format!("! {more} more: ssh {host} status")));
    }
    if !bottom.is_empty() {
        bottom.insert(0, Line::default());
    }

    let name = rows.iter().map(|r| r.name.chars().count()).max().unwrap_or(0).clamp(7, 24);
    top.push(Line::default());
    top.push(
        Line::of(Tone::Head, format!("{:<name$} {:<10} {:>5} ", "PROGRAM", "STATE", "RUN"))
            .add(Tone::Sorted, format!("{:>6} ", "CPU%"))
            .add(
                Tone::Head,
                format!(
                    "{:>6} {:>9} {:>8} {:>7}  NEAR LIMIT",
                    "LIMIT", "WAIT ms/s", "MEM MiB", "THREADS"
                ),
            )
            .fill(width, Tone::Head),
    );
    let room = height.saturating_sub(top.len() + bottom.len()).max(1);
    let shown = if rows.len() > room { room - 1 } else { rows.len() };
    top.extend(rows[..shown].iter().map(|r| r.line(name, width)));
    if shown < rows.len() {
        top.push(Line::of(Tone::Dim, format!("{} more", rows.len() - shown)));
    }
    top.append(&mut bottom);
    top
}

/// Отказ сервера словами для человека.
fn explain(e: &Refusal) -> String {
    if e.is("unknown-command") {
        return "the kernel of this server has no `watch` command yet: update it, or use wsos status".into();
    }
    e.to_string()
}

#[derive(Default)]
/// Два последних замера сервера.
pub struct Top {
    before: Option<Sample>,
    now: Option<Sample>,
}

impl Top {
    /// Следующая строка `watch`.
    pub fn take(&mut self, line: &str) -> Result<(), String> {
        let sample = Sample::parse(line).map_err(|e| explain(&e))?;
        self.before = self.now.replace(sample);
        Ok(())
    }

    /// То же, что на экране, — для страницы `wsos ui`; замеров нет — `null`.
    /// `system` — программы самой WS-OS и что они делают.
    pub fn json(&self, j: &mut Json, system: &BTreeMap<String, &str>) {
        let Some(now) = &self.now else {
            j.null();
            return;
        };
        // Доли есть только со второго замера.
        let number = |j: &mut Json, v: Option<f64>| {
            match v.filter(|v| v.is_finite()) {
                Some(v) => j.num(v),
                None => j.null(),
            };
        };
        let some = |j: &mut Json, v: &Value| {
            j.opt(v.str().map(|_| text(v)).as_deref());
        };
        let status = now.raw.get("status");
        let span = Span::new(self.before.as_ref(), now);
        j.obj(|j| {
            for key in ["health", "version"] {
                some(j.key(key), status.get(key));
            }
            some(j.key("commit"), status.get("build").get("commit"));
            number(j.key("uptime_s"), Some(num(status.get("uptime_s"))));
            number(j.key("cpus"), Some(now.cpus));
            number(j.key("memory_mib"), Some(now.memory_kib.0 / 1024.0));
            number(j.key("free_mib"), Some(now.memory_kib.1 / 1024.0));
            let release = status.get("release");
            j.key("release").obj(|j| {
                for key in ["running", "next_boot"] {
                    some(j.key(key), release.get(key));
                }
                j.key("enabled").bool(release.get("enabled").is_true());
                j.key("trial").bool(release.get("trial").is_true());
                j.key("slots").arr(|j| {
                    for s in items(release.get("slots")) {
                        j.obj(|j| {
                            for key in ["slot", "state", "id", "sha256"] {
                                some(j.key(key), s.get(key));
                            }
                            number(j.key("kib"), Some(num(s.get("kib"))));
                        });
                    }
                });
            });
            j.key("counters").obj(|j| {
                for name in COUNTERS {
                    number(j.key(name), now.metrics.get(*name).copied());
                }
            });
            j.key("problems").arr(|j| {
                for p in items(status.get("problems")) {
                    j.obj(|j| {
                        for key in ["code", "program", "text", "next"] {
                            some(j.key(key), p.get(key));
                        }
                    });
                }
            });
            j.key("programs").arr(|j| {
                for r in rows(&span) {
                    j.obj(|j| {
                        j.key("name").str(&r.name).key("state").str(&r.state).key("run").str(&r.run);
                        number(j.key("cpu"), r.cpu);
                        number(j.key("cpu_limit"), Some(r.cpu_limit));
                        number(j.key("memory_mib"), Some(r.memory_mib));
                        number(j.key("near"), r.near.as_ref().map(|(pct, _)| *pct));
                        j.key("near_what").opt(r.near.as_ref().map(|(_, what)| what.as_str()));
                        j.key("system").opt(role(&r.name, system));
                        number(j.key("held"), r.held);
                        j.key("processes").arr(|j| {
                            for p in items(now.raw.get("ps").get("processes")) {
                                if text(p.get("name")) == r.name {
                                    process(j, p);
                                }
                            }
                        });
                    });
                }
            });
        });
    }
}

impl Top {
    /// Последний замер точкой графиков; `t` — время этого компьютера, мс.
    /// Чего не измерить без прежнего замера, то `null`.
    pub fn point(&self, t: u64, system: &BTreeMap<String, &str>) -> Option<String> {
        let now = self.now.as_ref()?;
        let span = Span::new(self.before.as_ref(), now);
        let mut j = Json::object();
        let number = |j: &mut Json, v: Option<f64>| {
            match v.filter(|v| v.is_finite()) {
                Some(v) => j.num((v * 1000.0).round() / 1000.0),
                None => j.null(),
            };
        };
        j.key("t").num(t);
        number(j.key("mem"), Some((now.memory_kib.0 - now.memory_kib.1) / 1024.0));
        for (key, name) in [
            ("rps", "gw_requests"),
            ("e5", "gw_responses_5xx"),
            ("dr", "vol_reads"),
            ("dw", "vol_writes"),
        ] {
            number(j.key(key), span.rate(name));
        }
        let asked = now.metric("gw_window_requests") > 0.0;
        for (key, name) in [("p50", "gw_window_p50_us"), ("p95", "gw_window_p95_us"), ("p99", "gw_window_p99_us")] {
            number(j.key(key), asked.then(|| now.metric(name)));
        }
        let rows = rows(&span);
        for (key, own) in [("cpu", true), ("cpu_os", false)] {
            let of = rows.iter().filter(|r| role(&r.name, system).is_none() == own);
            // Без прежнего замера долей нет ни у кого.
            number(j.key(key), span.before.map(|_| of.filter_map(|r| r.cpu).sum()));
        }
        j.key("programs").obj(|j| {
            for r in &rows {
                j.key(&r.name).obj(|j| {
                    number(j.key("cpu"), r.cpu);
                    number(j.key("mem"), Some(r.memory_mib));
                    j.key("near").obj(|j| {
                        for (budget, pct) in nearest(now, &r.name) {
                            number(j.key(budget_word(&budget)), Some(pct));
                        }
                    });
                    for cause in ["cpu", "quota", "disk", "steal"] {
                        let name = format!("lost_us_total{{program=\"{}\",cause=\"{cause}\"}}", r.name);
                        let known = now.metrics.contains_key(&name);
                        number(j.key(&format!("wait_{cause}")), span.rate(&name).filter(|_| known).map(|us| us / 1e4));
                    }
                });
            }
        });
        Some(j.end().trim_end().to_string())
    }

    /// Что случилось между двумя замерами: важность и слова.
    pub fn events(&self) -> Vec<(&'static str, String)> {
        let (Some(before), Some(now)) = (&self.before, &self.now) else { return Vec::new() };
        let mut out = Vec::new();
        let running = |s: &Sample| {
            let release = s.raw.get("status").get("release");
            let slot = release.get("running").str().map(String::from);
            let id = items(release.get("slots")).iter().find(|x| x.get("slot").str() == slot.as_deref());
            (slot, id.map(|x| text(x.get("id"))), release.get("trial").is_true())
        };
        let (old, new) = (running(before), running(now));
        if before.boot != now.boot {
            out.push(("warn", "the machine rebooted".to_string()));
        }
        if (&old.0, &old.1) != (&new.0, &new.1) {
            let slot = new.0.as_deref().unwrap_or("image");
            out.push(("note", format!("release {} runs now, slot {slot}", new.1.as_deref().unwrap_or("-"))));
        }
        if old.2 != new.2 {
            out.push(("note", if new.2 { "the release is on trial" } else { "the trial has ended" }.into()));
        }
        let states = |s: &Sample| -> BTreeMap<String, String> {
            items(s.raw.get("ps").get("programs")).iter().map(|p| (text(p.get("name")), text(p.get("state")))).collect()
        };
        let (was, is) = (states(before), states(now));
        for (name, state) in &is {
            if let Some(old) = was.get(name).filter(|old| *old != state) {
                let bad = matches!(state.as_str(), "partial" | "not-ready" | "stopped" | "job-failed" | "quarantine");
                out.push((if bad { "bad" } else { "note" }, format!("{name}: {old} → {state}")));
            }
        }
        let problems = |s: &Sample| -> Vec<(String, String)> {
            let all = items(s.raw.get("status").get("problems")).iter();
            all.map(|p| (format!("{} {}", text(p.get("code")), text(p.get("program"))), text(p.get("text")))).collect()
        };
        let (was, is) = (problems(before), problems(now));
        for (key, words) in is.iter().filter(|p| !was.iter().any(|w| w.0 == p.0)) {
            out.push(("bad", format!("problem: {}: {words}", key.trim_end())));
        }
        for (key, _) in was.iter().filter(|p| !is.iter().any(|w| w.0 == p.0)) {
            out.push(("good", format!("no longer a problem: {}", key.trim_end())));
        }
        let span = Span::new(Some(before), now);
        for (name, tone, words) in [
            ("user_restarts", "bad", "restarts of programs"),
            ("gw_responses_5xx", "bad", "answers with an error 5xx"),
            ("breaches", "bad", "forbidden actions of programs"),
            ("user_oom_kills", "bad", "programs stopped for lack of memory"),
            ("vol_errors", "bad", "errors of the data volume"),
            ("disk_errors", "bad", "errors of the disk"),
            ("ssh_auth_failures", "warn", "failed SSH logins"),
            ("ban_signals", "warn", "signs for a ban"),
        ] {
            let n = span.grown(name);
            if n > 0.0 {
                out.push((tone, format!("{words}: {n:.0}")));
            }
        }
        out
    }

    /// Время работы, мс, и по чему видно, что выпуск другой.
    pub fn release(&self) -> Option<(f64, String)> {
        let now = self.now.as_ref()?;
        let release = now.raw.get("status").get("release");
        let slots = items(release.get("slots")).iter().map(|s| text(s.get("sha256"))).collect::<Vec<_>>().join(" ");
        Some((now.uptime_us / 1000.0, format!("{} {} {slots}", now.boot, text(release.get("running")))))
    }
}

/// Счётчики для вкладок «Storage» и «Security».
const COUNTERS: &[&str] = &[
    "gw_requests", "gw_responses_5xx", "gw_inflight", "gw_queued", "gw_active", "gw_cache_hits", "gw_cache_misses",
    "gw_websockets", "user_restarts", "programs_quarantined", "breaches", "user_syscall_denied",
    "user_outbound_denied", "user_dns_denied", "user_code_denied", "user_memory_denied", "ssh_auth_failures",
    "ssh_unauth_rejected", "ssh_active", "scan_port", "scan_udp", "scan_path", "scan_host", "bans_active",
    "req_rate_limited", "tls_cert_not_after", "vol_used_blocks", "vol_blocks", "vol_cache_bytes", "vol_reads",
    "vol_writes", "vol_commits", "vol_commit_us_max", "vol_errors", "disk_errors", "blk_slow", "cache_hits",
    "cache_misses", "files_count", "files_bytes", "files_free_bytes", "files_errors", "db_bytes", "db_free_bytes",
    "db_commits", "db_errors",
];

/// Чем программа занята в самой WS-OS; `None` — программа пользователя.
/// Процессы ядра узнаются по имени: двоеточия в именах манифеста нет.
fn role<'a>(name: &str, system: &BTreeMap<String, &'a str>) -> Option<&'a str> {
    match name {
        "wsos:http" => Some("takes HTTP requests"),
        "wsos:ssh" => Some("this console"),
        _ if name.starts_with("wsos:") => Some("part of the system"),
        _ => system.get(name).copied(),
    }
}

/// Бюджеты программы: сколько процентов предела занял самый занятый из её
/// процессов.
fn nearest(now: &Sample, program: &str) -> BTreeMap<String, f64> {
    let mut out = BTreeMap::new();
    for p in items(now.raw.get("ps").get("processes")).iter().filter(|p| text(p.get("name")) == program) {
        for b in items(p.get("budgets")) {
            let (used, limit) = (num(b.get("used")), num(b.get("limit")));
            if limit > 0.0 {
                let most: &mut f64 = out.entry(text(b.get("budget"))).or_default();
                *most = most.max(used * 100.0 / limit);
            }
        }
    }
    out
}

/// Процесс с бюджетами в понятных единицах (единицы ядра — в CONSOLE.md).
fn process(j: &mut Json, p: &Value) {
    let count = |v: &Value| Some(num(v)).filter(|v| v.is_finite()).unwrap_or(0.0);
    j.obj(|j| {
        j.key("pid").num(count(p.get("pid"))).key("threads").num(count(p.get("threads")));
        j.key("budgets").arr(|j| {
            for b in items(p.get("budgets")) {
                let name = text(b.get("budget"));
                let (part, unit) = match name.as_str() {
                    "memory_mib" => (256.0, "MiB"),
                    "kernel_heap_kib" | "tmp_mib" | "data_mib" => (1048576.0, "MiB"),
                    _ => (1.0, ""),
                };
                j.obj(|j| {
                    j.key("name").str(budget_word(&name)).key("unit").str(unit);
                    j.key("used").num(count(b.get("used")) / part).key("limit").num(count(b.get("limit")) / part);
                });
            }
        });
    });
}

impl View for Top {
    const COMMAND: &'static [&'static str] = &["watch"];
    const KEYS: &'static str = "Apps: 100% is one processor  CPU0: network and kernel";

    fn add(&mut self, line: &str, _first: bool) -> Result<(), String> {
        self.take(line)
    }

    /// Первая строка — без долей: одному кадру нужна вторая.
    fn ready(&self) -> bool {
        self.before.is_some()
    }

    fn frame(&self, host: &str, note: Option<&str>, width: usize, height: usize) -> Vec<Line> {
        let Some(now) = &self.now else { return Vec::new() };
        frame(host, &Span::new(self.before.as_ref(), now), note, width, height)
    }
}

pub fn top(host: &str, o: &Options) -> Result<(), String> {
    crate::screen::run(host, &mut Top::default(), o.seconds, o.once)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::paint;

    fn screen(host: &str, span: &Span, note: Option<&str>, width: usize, height: usize) -> Vec<Line> {
        crate::screen::screen(Top::KEYS, width, height, |w, h| frame(host, span, note, w, h))
    }

    /// Строка потока: программа `app` заняла `used` мкс к `uptime` мкс.
    fn line(boot: &str, uptime: u64, used: u64, requests: u64) -> String {
        format!(
            r#"{{"schema":1,"status":{{"boot_id":"{boot}","health":"ok","release":{{"running":"A","trial":true}},
"problems":[{{"code":"crashed","program":"app","text":"it \u001b[2Jcrashed","next":"log"}}]}},
"ps":{{"uptime_us":{uptime},"cpus":2,"memory":{{"total_kib":1048576,"free_kib":524288}},
"cpu":[{{"name":"app","used_us":{used},"throttled_us":0,"limit_percent":180}},
{{"name":"http","used_us":1000,"throttled_us":0,"limit_percent":0}}],
"programs":[{{"name":"app","state":"running","instances":2,"running":2,"port":3000}},
{{"name":"idle","state":"stopped","instances":1,"running":0,"port":null}}],
"processes":[{{"pid":1,"name":"app","threads":3,"heap_kib":9,"budgets":[{{"budget":"memory_mib","used":25600,"limit":51200}},{{"budget":"tmp_mib","used":9,"limit":0}}]}},
{{"pid":2,"name":"app","threads":4,"heap_kib":9,"budgets":[{{"budget":"memory_mib","used":46080,"limit":51200}}]}}]}},
"metrics":{{"schema":1,"metrics":{{"gw_requests":{requests},"gw_responses_5xx":0,"breaches":{requests},"gw_window_requests":5,"gw_window_p95_us":8400}}}}}}"#
        )
        .replace('\n', "")
    }

    fn sample(boot: &str, uptime: u64, used: u64, requests: u64) -> Sample {
        Sample::parse(&line(boot, uptime, used, requests))
            .map_err(|e| e.to_string())
            .unwrap()
    }

    fn plain(before: Option<&Sample>, now: &Sample, height: usize) -> String {
        paint(&frame("box", &Span::new(before, now), None, 100, height), false, false)
    }

    #[test]
    fn shares_are_differences_of_two_samples() {
        let (a, b) = (sample("x", 1_000_000, 500_000, 10), sample("x", 3_000_000, 2_900_000, 210));
        let rows = rows(&Span::new(Some(&a), &b));
        assert_eq!(rows[0].name, "app");
        // 2,4 с работы за 2 с — 120 % процессора, две трети предела.
        assert_eq!(rows[0].cpu.unwrap().round(), 120.0);
        // Экземпляры вместе: память и потоки — суммой, предел — у худшего.
        assert_eq!((rows[0].memory_mib, rows[0].threads), (280.0, 7.0));
        assert_eq!(rows[0].near, Some((90.0, "memory".to_string())));
        assert_eq!(rows[0].tone(), Tone::Warn);
        let text = plain(Some(&a), &b, usize::MAX);
        assert!(text.contains("120.0%/200%]"), "{text}");
        assert!(text.contains("100 req/s"), "{text}");
        assert!(text.contains("breaches 210 (+200)"), "{text}");
        assert!(text.contains("p95 8.4 ms"), "{text}");
        assert!(text.contains("512M/1.00G]"), "{text}");
        assert!(text.contains("release A (trial)"), "{text}");
        assert!(text.contains("Programs: 2, 1 running; 7 threads"), "{text}");
        assert!(text.contains("idle    stopped      0/1"), "{text}");
        assert!(text.contains("[||||||||| ]  90% memory"), "{text}");
    }

    #[test]
    fn a_point_and_events_come_from_two_samples() {
        let mut top = Top::default();
        let system = BTreeMap::from([("http".to_string(), "HTTPS of the sites")]);
        top.take(&line("x", 1_000_000, 500_000, 10)).unwrap();
        let point = Value::parse(&top.point(7, &system).unwrap()).unwrap();
        assert!(!matches!(point.get("cpu"), Value::Num(_)), "нет прежнего замера — нет долей");
        assert!(top.events().is_empty());
        top.take(&line("x", 3_000_000, 2_900_000, 210)).unwrap();
        let point = Value::parse(&top.point(9, &system).unwrap()).unwrap();
        let of = |keys: &[&str]| num(keys.iter().fold(&point, |v, k| v.get(k)));
        // Программы WS-OS считаются отдельно от программ пользователя.
        assert_eq!((of(&["t"]), of(&["cpu"]), of(&["cpu_os"])), (9.0, 120.0, 0.0));
        assert_eq!((of(&["rps"]), of(&["p95"]), of(&["programs", "app", "near", "memory"])), (100.0, 8400.0, 90.0));
        assert_eq!(top.events(), [("bad", "forbidden actions of programs: 200".to_string())]);
        // Другая загрузка: счётчики с нуля событиями не становятся.
        top.take(&line("y", 1_000_000, 0, 5).replace("running\",\"instances", "partial\",\"instances")).unwrap();
        let words: Vec<String> = top.events().into_iter().map(|e| e.1).collect();
        assert_eq!(words, ["the machine rebooted", "app: running → partial"]);
    }

    #[test]
    fn processor_near_its_limit_stands_out() {
        let (a, b) = (sample("x", 1_000_000, 0, 0), sample("x", 2_000_000, 1_750_000, 0));
        let rows = rows(&Span::new(Some(&a), &b));
        assert_eq!(rows[0].near.as_ref().unwrap().1, "cpu");
        assert_eq!(rows[0].tone(), Tone::Bad);
    }

    #[test]
    fn no_shares_without_a_sample_of_the_same_boot() {
        let (a, b) = (sample("x", 9_000_000, 900_000, 90), sample("y", 10_000_000, 1_000_000, 100));
        for before in [None, Some(&a)] {
            let text = plain(before, &b, usize::MAX);
            assert!(text.contains(" -/200%]"), "{text}");
            assert!(text.contains("HTTP: - req/s"), "{text}");
            assert!(!text.contains("(+"), "{text}");
        }
    }

    #[test]
    fn server_text_does_not_control_the_terminal() {
        let now = sample("x", 1, 0, 0);
        let lines = frame("box", &Span::new(None, &now), None, 100, 50);
        assert!(lines.iter().all(|l| !l.plain().contains('\x1b')));
        let problem = "! app: it  [2Jcrashed (crashed), next: log";
        assert!(lines.iter().any(|l| l.plain().contains(problem)));
    }

    #[test]
    fn a_frame_fits_the_screen() {
        let now = sample("x", 1, 0, 0);
        for height in 10..14 {
            let lines = frame("box", &Span::new(None, &now), Some("note"), 100, height);
            assert!(lines.len() <= height.max(12), "{height}: {}", lines.len());
        }
        let text = plain(None, &now, 12);
        assert!(text.contains("2 more"), "{text}");
    }

    #[test]
    fn the_screen_fills_the_window_and_never_wraps() {
        let (a, b) = (sample("x", 1_000_000, 0, 0), sample("x", 2_000_000, 1_750_000, 9));
        for (width, height) in [(1, 1), (20, 5), (71, 24), (72, 24), (80, 24), (200, 50)] {
            let lines = screen("box", &Span::new(Some(&a), &b), Some("note"), width, height);
            assert_eq!(lines.len(), height.saturating_sub(2) + 1, "{width}x{height}");
            assert!(lines.iter().all(|l| l.width() < width), "{width}x{height}");
        }
        let lines = screen("box", &Span::new(Some(&a), &b), None, 80, 24);
        assert!(lines.last().unwrap().plain().starts_with("Ctrl-CQuit"));
        // Обычное окно вмещает строку счётчиков и шапку таблицы целиком.
        let calm = screen("box", &Span::new(None, &b), None, 80, 24);
        assert!(calm.iter().any(|l| l.plain().trim_end().ends_with("restarts 0")));
        assert!(calm.iter().any(|l| l.plain().trim_end().ends_with("NEAR LIMIT")));
        assert!(paint(&lines, true, true).contains("\x1b[30;46m"));
        let mono = paint(&lines, true, false);
        // Без цвета — только место, стирание строки и остатка.
        assert!(mono.split('\x1b').skip(1).all(|s| ["[H", "[K", "[J"].iter().any(|c| s.starts_with(c))));
    }

    #[test]
    fn bars_show_the_share() {
        let bar = |pct, value| Line::default().bar(12, pct, value).plain();
        assert_eq!(bar(0.0, "0%"), "[        0%]");
        assert_eq!(bar(0.1, ""), "[|         ]");
        assert_eq!(bar(50.0, "50%"), "[|||||  50%]");
        assert_eq!(bar(300.0, "300%"), "[||||||300%]");
        assert_eq!([size(512.0), size(2000.0)], ["512M", "1.95G"]);
    }

    #[test]
    fn refusals_are_explained() {
        let refuse = |code: &str| {
            let line = format!(r#"{{"schema":1,"ok":false,"error":{{"code":"{code}","text":"why"}}}}"#);
            explain(&Sample::parse(&line).err().unwrap())
        };
        assert!(refuse("unknown-command").contains("no `watch` command"));
        assert_eq!(refuse("denied"), "why");
        assert!(Sample::parse("wsos> ").is_err() && Sample::parse(r#"{"schema":1}"#).is_err());
    }

    #[test]
    fn numbers_for_people() {
        assert_eq!([short(0.0), short(0.42), short(9.96), short(1840.4)], ["0", "0.4", "10", "1840"]);
        assert_eq!([duration(3_725.0), duration(266_400.0)], ["1:02:05", "3d 2:00"]);
    }
}
