//! `wsos requests HOST`: живой экран запросов — какой путь медленный, где
//! сбои и на что уходит время.
//!
//! Сервер отдаёт поток `trace watch --json`: свод законченных запросов по
//! путям раз в период. Этот компьютер складывает строки за последнюю минуту.
//! Запросов по одному, адресов посетителей и полных путей в потоке нет
//! (`gateway/src/digest.rs`). Нужен ключ с группой `diag`; только просмотр.

use crate::console::Refusal;
use crate::json::Value;
use crate::screen::{Line, Tone, View, duration, items, ms, num, short, text};
use wsos_manifest::json::Json;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// За сколько секунд складываются строки потока.
const WINDOW_S: f64 = 60.0;
/// Медленно и очень медленно, мкс: первое — порог `trace slow` на сервере.
const SLOW_US: f64 = 250_000.0;
const VERY_SLOW_US: f64 = 1_000_000.0;
/// Уже этого часть столбцов не показывается: нужнее путь.
const WIDE: usize = 100;
/// Столбец программы не шире.
const PROGRAM: usize = 16;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Sort {
    P95,
    Time,
    Errors,
    Rate,
}

impl Sort {
    pub const NAMES: &'static str = "p95, time, errors or rate";

    pub fn parse(name: &str) -> Option<Sort> {
        Some(match name {
            "p95" => Sort::P95,
            "time" => Sort::Time,
            "errors" => Sort::Errors,
            "rate" => Sort::Rate,
            _ => return None,
        })
    }
}

pub struct Options {
    pub seconds: u32,
    pub once: bool,
    pub sort: Sort,
}

/// Строка свода. Прежнее ядро домена и программы не называет: они пусты.
#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Debug)]
struct Key {
    method: String,
    port: u16,
    domain: String,
    program: String,
    path: String,
}

/// Запросы одного пути.
#[derive(Default, Clone)]
struct Group {
    requests: f64,
    errors: f64,
    refused: f64,
    total_us: f64,
    max_us: f64,
    phases: BTreeMap<String, f64>,
    /// Не дольше стольких мкс — столько запросов.
    latency: BTreeMap<u64, f64>,
}

impl Group {
    fn parse(v: &Value) -> Group {
        let latency = items(v.get("latency_us")).iter().map(|pair| match items(pair) {
            [top, n] => (num(top) as u64, num(n)),
            _ => (0, 0.0),
        });
        let phases = match v.get("phases_us") {
            Value::Obj(_) => v.get("phases_us").numbers(),
            _ => BTreeMap::new(),
        };
        Group {
            requests: num(v.get("requests")),
            errors: num(v.get("errors")),
            refused: num(v.get("refused")),
            total_us: num(v.get("total_us")),
            max_us: num(v.get("max_us")),
            phases: phases
                .into_iter()
                .map(|(name, us)| (clean(&name), us.parse().unwrap_or(0.0)))
                .collect(),
            latency: latency.collect(),
        }
    }

    fn merge(&mut self, other: &Group) {
        self.requests += other.requests;
        self.errors += other.errors;
        self.refused += other.refused;
        self.total_us += other.total_us;
        self.max_us = self.max_us.max(other.max_us);
        for (name, us) in &other.phases {
            *self.phases.entry(name.clone()).or_default() += us;
        }
        for (top, n) in &other.latency {
            *self.latency.entry(*top).or_default() += n;
        }
    }

    /// Длительность, которую не превысила доля `part` запросов: с точностью
    /// ступени (до четверти), не больше наибольшей.
    fn quantile(&self, part: f64) -> f64 {
        let all: f64 = self.latency.values().sum();
        let mut below = 0.0;
        for (top, n) in &self.latency {
            below += n;
            if below >= all * part {
                return (*top as f64).min(self.max_us);
            }
        }
        self.max_us
    }

    /// Фазы от самой долгой: имя и доля времени, %.
    fn shares(&self) -> Vec<(&str, f64)> {
        let all: f64 = self.phases.values().sum();
        let mut shares: Vec<_> = self
            .phases
            .iter()
            .filter(|(_, us)| **us > 0.0)
            .map(|(name, us)| (name.as_str(), us * 100.0 / all))
            .collect();
        shares.sort_by(|a, b| b.1.total_cmp(&a.1));
        shares
    }
}

fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

/// Одна строка потока.
struct Tick {
    uptime_us: f64,
    span_us: f64,
    requests: f64,
    counted: f64,
    groups: Vec<(Key, Group)>,
}

impl Tick {
    fn parse(line: &str) -> Result<Tick, Refusal> {
        let raw = Value::parse(line).map_err(Refusal::from)?;
        if let Value::Obj(_) = raw.get("error") {
            return Err(Refusal::answer(&raw, line));
        }
        if !matches!(raw.get("paths"), Value::Arr(_)) {
            return Err(Refusal::from("the answer of trace watch has no paths".to_string()));
        }
        Ok(Tick {
            uptime_us: num(raw.get("uptime_us")),
            span_us: num(raw.get("span_us")),
            requests: num(raw.get("requests")),
            counted: num(raw.get("counted")),
            groups: raw
                .get("paths")
                .items()
                .iter()
                .map(|p| {
                    let key = Key {
                        method: text(p.get("method")),
                        port: num(p.get("port")) as u16,
                        domain: text(p.get("domain")),
                        program: text(p.get("program")),
                        path: text(p.get("path")),
                    };
                    (key, Group::parse(p))
                })
                .collect(),
        })
    }
}

impl Tick {
    /// Свод за всё время — одной строкой, путей — не больше тысячи.
    fn absorb(&mut self, next: Tick) {
        self.uptime_us = next.uptime_us;
        self.span_us += next.span_us;
        self.requests += next.requests;
        self.counted += next.counted;
        for (key, group) in next.groups {
            if let Some((_, all)) = self.groups.iter_mut().find(|(k, _)| *k == key) {
                all.merge(&group);
            } else if self.groups.len() < 1000 {
                self.groups.push((key, group));
            }
        }
    }
}

/// Отказ сервера словами для человека.
fn explain(e: &Refusal) -> String {
    // Прежнее ядро понимает `trace`, а `watch` — как его аргумент.
    if ["unknown-command", "no-json", "usage"].iter().any(|c| e.is(c)) {
        return "the kernel of this server has no `trace watch` command yet: update it, or use ssh HOST trace slow".into();
    }
    if e.is("denied") {
        return format!("{e}\nthis screen needs a key with the group diag");
    }
    e.to_string()
}

pub struct Requests {
    sort: Sort,
    /// Сколько помнить, с; `None` — всё, что рассказал сервер.
    window_s: Option<f64>,
    ticks: VecDeque<Tick>,
}

impl Requests {
    fn new(sort: Sort) -> Requests {
        Requests { sort, window_s: Some(WINDOW_S), ticks: VecDeque::new() }
    }

    /// Для страницы `wsos ui`: порядок строк выбирает она.
    pub fn lasting() -> Requests {
        Requests { window_s: None, ..Requests::new(Sort::Time) }
    }

    /// Следующая строка `trace watch`; `first` — первая в сеансе.
    pub fn take(&mut self, line: &str, first: bool) -> Result<(), String> {
        let tick = Tick::parse(line).map_err(|e| explain(&e))?;
        // Первая строка сеанса говорит обо всём, что сервер помнит: прежние
        // строки повторили бы те же запросы.
        if first {
            self.ticks.clear();
        }
        let Some(window) = self.window_s else {
            match self.ticks.back_mut() {
                Some(all) => all.absorb(tick),
                None => self.ticks.push_back(tick),
            }
            return Ok(());
        };
        self.ticks.push_back(tick);
        let now = self.ticks.back().map_or(0.0, |t| t.uptime_us);
        while self.ticks.len() > 1
            && self.ticks.front().is_some_and(|t| now - (t.uptime_us - t.span_us) > window * 1e6)
        {
            self.ticks.pop_front();
        }
        Ok(())
    }

    pub fn json(&self, j: &mut Json) {
        let sum = |f: fn(&Tick) -> f64| self.ticks.iter().map(f).sum::<f64>();
        let number = |j: &mut Json, v: f64| {
            j.num(if v.is_finite() { v } else { 0.0 });
        };
        let group = |j: &mut Json, g: &Group| {
            for (key, v) in [
                ("requests", g.requests),
                ("errors", g.errors),
                ("refused", g.refused),
                ("total_us", g.total_us),
                ("p50_us", g.quantile(0.5)),
                ("p95_us", g.quantile(0.95)),
                ("max_us", g.max_us),
            ] {
                number(j.key(key), v);
            }
            j.key("phases").arr(|j| {
                for (name, pct) in g.shares() {
                    j.arr(|j| {
                        j.str(name);
                        number(j, pct);
                    });
                }
            });
            j.key("latency").arr(|j| {
                for (top, n) in &g.latency {
                    j.arr(|j| {
                        j.num(top);
                        number(j, *n);
                    });
                }
            });
        };
        let rows = self.sorted();
        let mut all = Group::default();
        for (_, g) in &rows {
            all.merge(g);
        }
        j.obj(|j| {
            number(j.key("seconds"), sum(|t| t.span_us) / 1e6);
            number(j.key("asked"), sum(|t| t.requests));
            number(j.key("counted"), sum(|t| t.counted));
            j.key("all").obj(|j| group(j, &all));
            j.key("paths").arr(|j| {
                for (key, g) in rows.iter().take(200) {
                    j.obj(|j| {
                        j.key("method").str(&key.method).key("domain").str(&key.domain).key("port").num(key.port);
                        j.key("program").str(&key.program).key("path").str(&key.path);
                        group(j, g);
                    });
                }
            });
        });
    }

    fn sorted(&self) -> Vec<(Key, Group)> {
        let mut sum: BTreeMap<&Key, Group> = BTreeMap::new();
        for (key, group) in self.ticks.iter().flat_map(|t| &t.groups) {
            sum.entry(key).or_default().merge(group);
        }
        let mut rows: Vec<(Key, Group)> = sum.into_iter().map(|(k, g)| (k.clone(), g)).collect();
        let sort = self.sort;
        let rank = |g: &Group| match sort {
            Sort::P95 => g.quantile(0.95),
            Sort::Time => g.total_us,
            Sort::Errors => g.errors,
            Sort::Rate => g.requests,
        };
        rows.sort_by(|(_, a), (_, b)| {
            rank(b).total_cmp(&rank(a)).then(b.total_us.total_cmp(&a.total_us))
        });
        rows
    }
}

/// Цвет длительности.
fn tone(us: f64) -> Tone {
    match us {
        us if us >= VERY_SLOW_US => Tone::Bad,
        us if us >= SLOW_US => Tone::Warn,
        _ => Tone::Plain,
    }
}

fn count_tone(n: f64) -> Tone {
    if n > 0.0 { Tone::Bad } else { Tone::Value }
}

/// Отношение, % до целых; малое, но не нулевое — видно.
fn percent(part: f64, whole: f64) -> String {
    match part * 100.0 / whole.max(1.0) {
        0.0 => "0%".into(),
        p if p < 1.0 => "<1%".into(),
        p => format!("{p:.0}%"),
    }
}

/// `app 92%, queue 6%`: вторая фаза — если на неё ушла хотя бы десятая доля.
fn cause(g: &Group) -> String {
    g.shares()
        .iter()
        .take(2)
        .enumerate()
        .filter(|(i, (_, pct))| *i == 0 || *pct >= 10.0)
        .map(|(_, (name, pct))| format!("{name} {pct:.0}%"))
        .collect::<Vec<_>>()
        .join(", ")
}

impl View for Requests {
    const COMMAND: &'static [&'static str] = &["trace", "watch"];
    const KEYS: &'static str = "app: the program works  queue: waits for a free place  reply: sent to the visitor";

    fn add(&mut self, line: &str, first: bool) -> Result<(), String> {
        self.take(line, first)
    }

    fn ready(&self) -> bool {
        true
    }

    fn frame(&self, host: &str, note: Option<&str>, width: usize, height: usize) -> Vec<Line> {
        let rows = self.sorted();
        let sum = |f: fn(&Tick) -> f64| self.ticks.iter().map(f).sum::<f64>();
        let seconds = sum(|t| t.span_us) / 1e6;
        let (asked, counted) = (sum(|t| t.requests), sum(|t| t.counted));
        let mut all = Group::default();
        for (_, g) in &rows {
            all.merge(g);
        }
        let rate = |n: f64| if seconds > 0.0 { short(n / seconds) } else { "-".into() };
        let time = |us: f64| if all.requests > 0.0 { ms(us) } else { "-".into() };
        let mut out = vec![
            Line::of(Tone::Label, " Requests: ")
                .add(Tone::Value, rate(asked))
                .add(Tone::Plain, " req/s  ")
                .pair("errors", count_tone(all.errors), format!("{:.0}", all.errors))
                .pair("4xx", Tone::Value, format!("{:.0}", all.refused))
                .add(Tone::Dim, format!("{host}, last {}", if seconds < 1.0 { "part of a second".into() } else { duration(seconds) })),
            Line::of(Tone::Label, " Latency:  ")
                .pair("p50", Tone::Value, time(all.quantile(0.5)))
                .pair("p95", Tone::Value, time(all.quantile(0.95)))
                .pair("max", Tone::Value, time(all.max_us)),
            all.shares().iter().filter(|(_, pct)| *pct >= 1.0).fold(
                Line::of(Tone::Label, " Time in:  "),
                |line, (name, pct)| line.pair(name, Tone::Value, format!("{pct:.0}%")),
            ),
        ];
        if counted < asked {
            out.push(Line::of(
                Tone::Warn,
                format!(
                    " Paths below: {counted:.0} of {asked:.0} requests. The server kept slow and failed ones first, so shares lean to them"
                ),
            ));
        }
        if let Some(note) = note {
            out.push(Line::of(Tone::Alarm, format!(" {note}")).fill(width, Tone::Alarm));
        }
        out.push(Line::default());
        if rows.is_empty() {
            out.push(Line::of(Tone::Dim, " no requests in this time"));
            return out;
        }

        let wide = width >= WIDE;
        // Одинаковое во всех строках места не занимает.
        let several = |name: fn(&Key) -> &str| {
            let names: BTreeSet<&str> = rows.iter().map(|(k, _)| name(k)).filter(|n| !n.is_empty()).collect();
            (names.len() > 1).then(|| names.iter().map(|n| n.chars().count()).max().unwrap_or(0))
        };
        let programs = several(|k| &k.program).filter(|_| wide).map(|size| size.clamp(7, PROGRAM));
        let domains = several(|k| &k.domain).is_some();
        let head = |name: &str, sort: Option<Sort>, size: usize| {
            let tone = if sort == Some(self.sort) { Tone::Sorted } else { Tone::Head };
            (tone, format!("{name:>size$} "))
        };
        let mut title = vec![head("REQ/S", Some(Sort::Rate), 7), head("ERR", Some(Sort::Errors), 4)];
        if wide {
            title.push(head("4XX", None, 4));
            title.push(head("P50", None, 8));
        }
        title.push(head("P95", Some(Sort::P95), 8));
        if wide {
            title.push(head("MAX", None, 8));
        }
        title.push(head("TIME", Some(Sort::Time), 4));
        title.push((Tone::Head, format!(" {:<21} ", "GOES TO")));
        if let Some(size) = programs {
            title.push((Tone::Head, format!("{:<size$} ", "PROGRAM")));
        }
        title.push((Tone::Head, "PATH".into()));
        out.push(Line(title).fill(width, Tone::Head));

        let ports: BTreeSet<u16> = rows.iter().map(|(k, _)| k.port).filter(|p| *p != 0).collect();
        let room = height.saturating_sub(out.len()).max(1);
        let shown = if rows.len() > room { room - 1 } else { rows.len() };
        for (key, g) in &rows[..shown] {
            let p95 = g.quantile(0.95);
            let mut line = Line::default()
                .add(Tone::Plain, format!("{:>7} ", rate(g.requests)))
                .add(
                    if g.errors > 0.0 { Tone::Bad } else { Tone::Dim },
                    format!("{:>4} ", percent(g.errors, g.requests)),
                );
            if wide {
                line = line
                    .add(Tone::Dim, format!("{:>4} ", percent(g.refused, g.requests)))
                    .add(Tone::Plain, format!("{:>8} ", ms(g.quantile(0.5))));
            }
            line = line.add(tone(p95), format!("{:>8} ", ms(p95)));
            if wide {
                line = line.add(tone(g.max_us), format!("{:>8} ", ms(g.max_us)));
            }
            let place = match key.port {
                _ if domains && !key.domain.is_empty() => key.domain.clone(),
                0 => String::new(),
                port if domains || ports.len() > 1 => format!(":{port}"),
                _ => String::new(),
            };
            let method = if key.method == "-" { String::new() } else { format!("{} ", key.method) };
            // `(not found)` — не путь: от домена его отделяет пробел.
            let gap = if key.path.starts_with('(') && !place.is_empty() { " " } else { "" };
            line = line
                .add(Tone::Plain, format!("{:>4} ", percent(g.total_us, all.total_us)))
                .add(tone(p95), format!(" {:<21} ", cause(g)));
            if let Some(size) = programs {
                let name: String = key.program.chars().take(size).collect();
                line = line.add(Tone::Plain, format!("{name:<size$} "));
            }
            out.push(line.add(Tone::Plain, format!("{method}{place}{gap}{}", key.path)));
        }
        if shown < rows.len() {
            out.push(Line::of(Tone::Dim, format!("{} more", rows.len() - shown)));
        }
        out
    }
}

pub fn requests(host: &str, o: &Options) -> Result<(), String> {
    crate::screen::run(host, &mut Requests::new(o.sort), o.seconds, o.once)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::{paint, screen};

    /// Путь, у которого `n` запросов по `us` мкс, `app_us` из них — программа.
    fn path(name: &str, n: u64, errors: u64, us: u64, app_us: u64) -> String {
        format!(
            r#"{{"method":"GET","port":80,"path":"{name}","requests":{n},"errors":{errors},"refused":0,"hits":0,"total_us":{},"max_us":{us},"phases_us":{{"queue":{},"app":{}}},"latency_us":[[{},{n}]]}}"#,
            n * us,
            n * (us - app_us),
            n * app_us,
            us + 9,
        )
    }

    fn line(uptime_s: u64, span_s: u64, requests: u64, counted: u64, paths: &[String]) -> String {
        format!(
            r#"{{"schema":1,"uptime_us":{},"span_us":{},"requests":{requests},"counted":{counted},"paths":[{}]}}"#,
            uptime_s * 1_000_000,
            span_s * 1_000_000,
            paths.join(",")
        )
    }

    fn plain(view: &Requests, width: usize) -> String {
        paint(&view.frame("box", None, width, usize::MAX), false, false)
    }

    #[test]
    fn the_slow_path_and_its_phase_come_first() {
        let mut view = Requests::new(Sort::P95);
        let two = [path("/", 1000, 0, 1000, 900), path("/report", 10, 1, 800_000, 40_000)];
        view.add(&line(100, 2, 1010, 1010, &two), true).unwrap();
        let shown = plain(&view, 100);
        let report = shown.find("GET /report").expect("the path");
        assert!(report < shown.find("GET /\n").unwrap(), "{shown}");
        let row = shown.lines().find(|l| l.contains("/report")).unwrap();
        for word in ["5.0 ", " 10% ", "800 ms", "queue 95%"] {
            assert!(row.contains(word), "{word}: {row}");
        }
        assert!(shown.contains("505 req/s"), "{shown}");
        view.sort = Sort::Rate;
        let shown = plain(&view, 100);
        assert!(shown.find("GET /report").unwrap() > shown.find("GET /\n").unwrap());
    }

    #[test]
    fn the_window_is_a_minute_and_history_leaves_first() {
        let mut view = Requests::new(Sort::P95);
        view.add(&line(5000, 4000, 7, 7, &[path("/old", 7, 0, 100, 1)]), true).unwrap();
        // Пока другого нет, история и показана.
        assert!(plain(&view, 100).contains("/old"));
        for i in 1..=60 {
            view.add(&line(5000 + 2 * i, 2, 2, 2, &[path("/new", 2, 0, 100, 1)]), false).unwrap();
        }
        assert_eq!(view.ticks.len(), 30);
        let shown = plain(&view, 100);
        assert!(!shown.contains("/old") && shown.contains("last 0:01:00"), "{shown}");
        // Новый сеанс повторяет то, что сервер помнит.
        view.add(&line(5200, 9, 1, 1, &[path("/again", 1, 0, 100, 1)]), true).unwrap();
        assert_eq!(view.ticks.len(), 1);
    }

    #[test]
    fn the_page_remembers_every_request_in_one_sum() {
        let mut view = Requests::lasting();
        view.take(&line(5000, 4000, 7, 7, &[path("/old", 7, 1, 100, 1)]), true).unwrap();
        for i in 1..=600 {
            view.take(&line(5000 + 3 * i, 3, 2, 2, &[path("/new", 2, 0, 300, 1)]), false).unwrap();
        }
        assert_eq!(view.ticks.len(), 1);
        let mut j = Json::object();
        view.json(j.key("sum"));
        let all = Value::parse(&j.end()).unwrap();
        let sum = all.get("sum");
        assert_eq!((num(sum.get("seconds")), num(sum.get("asked"))), (5800.0, 1207.0));
        assert_eq!((num(sum.get("all").get("errors")), num(sum.get("all").get("max_us"))), (1.0, 300.0));
        assert_eq!(sum.get("paths").items().len(), 2);
    }

    #[test]
    fn domains_and_programs_are_named_when_there_are_several() {
        let of = |domain: &str, program: &str, name: &str| {
            let names = format!(r#""domain":"{domain}","program":"{program}","path""#);
            path(name, 5, 0, 100, 1).replace(r#""path""#, &names)
        };
        let mut view = Requests::new(Sort::P95);
        let one = [of("a.example", "shop", "/"), of("a.example", "shop", "/x")];
        view.add(&line(100, 2, 10, 10, &one), true).unwrap();
        let shown = plain(&view, 120);
        assert!(!shown.contains("a.example") && !shown.contains("PROGRAM"), "{shown}");

        let many = [
            of("a.example", "shop", "/"),
            of("*.b.example", "blog", "/"),
            of("a.example", "", "(refused)"),
            of("", "", "(not found)"),
        ];
        view.add(&line(100, 2, 20, 20, &many), true).unwrap();
        let shown = plain(&view, 120);
        for row in ["shop    GET a.example/", "blog    GET *.b.example/", "GET a.example (refused)", "GET :80 (not found)"] {
            assert!(shown.contains(row), "{row}: {shown}");
        }
        // В узком окне программы нет, а домен нужен: без него пути одинаковы.
        let shown = plain(&view, 80);
        assert!(!shown.contains("PROGRAM") && shown.contains("GET a.example/"), "{shown}");
    }

    #[test]
    fn a_quantile_is_a_step_and_never_above_the_longest() {
        let g = Group {
            max_us: 990.0,
            latency: [(100, 90.0), (500, 9.0), (1000, 1.0)].into(),
            ..Group::default()
        };
        assert_eq!([g.quantile(0.5), g.quantile(0.95), g.quantile(1.0)], [100.0, 500.0, 990.0]);
        assert_eq!(Group::default().quantile(0.95), 0.0);
    }

    #[test]
    fn lost_requests_and_silence_are_told() {
        let mut view = Requests::new(Sort::Time);
        view.add(&line(9, 2, 5000, 2100, &[path("/", 2100, 0, 100, 1)]), true).unwrap();
        assert!(plain(&view, 100).contains("2100 of 5000 requests"));
        view.add(&line(9, 2, 0, 0, &[]), true).unwrap();
        assert!(plain(&view, 100).contains("no requests in this time"));
    }

    #[test]
    fn a_frame_fits_the_window() {
        let mut view = Requests::new(Sort::Errors);
        let many: Vec<String> = (0..40)
            .map(|i| path(&format!("/some/long/path/of/the/site/number/{i}"), 3, 1, 2_000_000, 5))
            .collect();
        view.add(&line(9, 2, 120, 120, &many), true).unwrap();
        for (width, height) in [(1, 1), (40, 8), (80, 24), (200, 50)] {
            let lines = screen(Requests::KEYS, width, height, |w, h| view.frame("box", Some("x"), w, h));
            assert_eq!(lines.len(), height.saturating_sub(2) + 1, "{width}x{height}");
            assert!(lines.iter().all(|l| l.width() < width), "{width}x{height}");
        }
        // В обычном окне видно и путь, и причину.
        let lines = view.frame("box", None, 79, 22);
        assert!(lines.iter().any(|l| l.plain().contains("queue 100%") && l.plain().contains("GET /some/long")));
        assert!(lines.last().unwrap().plain().ends_with(" more"));
    }

    #[test]
    fn server_text_does_not_control_the_terminal() {
        let mut view = Requests::new(Sort::P95);
        view.add(&line(9, 2, 1, 1, &[path(r"/a\u001b[2Jb", 1, 0, 100, 1)]), true).unwrap();
        assert!(!plain(&view, 100).contains('\x1b'));
    }

    #[test]
    fn refusals_are_explained() {
        let refuse = |code: &str| {
            let line = format!(r#"{{"schema":1,"ok":false,"error":{{"code":"{code}","text":"why"}}}}"#);
            Requests::new(Sort::P95).add(&line, true).unwrap_err()
        };
        for code in ["unknown-command", "no-json", "usage"] {
            assert!(refuse(code).contains("no `trace watch`"), "{code}");
        }
        assert!(refuse("denied").contains("group diag"));
        assert_eq!(refuse("busy"), "why");
        assert!(Requests::new(Sort::P95).add(r#"{"schema":1}"#, true).is_err());
    }
}
