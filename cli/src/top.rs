//! `wsos top HOST`: живой экран состояния машины.
//!
//! Сервер по одному сеансу SSH отдаёт поток `watch --json` (ответы `status`,
//! `ps` и `metrics` раз в период), а считает доли и рисует этот компьютер.
//! Хватает ключа с группой `status`; только просмотр.
//!
//! Экран не переключается на запасной и клавиш не читает: Ctrl-C оставляет
//! последний кадр в терминале, и восстанавливать после него нечего. Вывод не
//! в терминал — те же кадры подряд, без знаков управления.

use crate::console::{Console, Refusal};
use crate::json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader, IsTerminal as _, Read as _, Write as _};
use std::process::{Child, ChildStdout};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::Duration;

/// Доли предела, с которых строка выделяется.
const WARN_PCT: f64 = 80.0;
const BAD_PCT: f64 = 95.0;
/// Сколько ждать строку сверх периода: связь оборвалась молча.
const SILENCE: Duration = Duration::from_secs(15);
/// Пауза перед новым соединением: растёт вдвое, пока сервер не ответит.
const RETRY: Duration = Duration::from_secs(2);
const RETRY_MAX: Duration = Duration::from_secs(30);
/// Наибольшая строка ответа: сервер не займёт память этого компьютера.
const MAX_LINE: u64 = 8 << 20;

pub struct Options {
    pub seconds: u32,
    /// Один кадр (две строки потока: доли — разница между ними) и выход.
    pub once: bool,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Tone {
    Plain,
    Head,
    Warn,
    Bad,
}

type Line = (Tone, String);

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

fn num(v: &Value) -> f64 {
    match v {
        Value::Num(n) => n.parse().unwrap_or(0.0),
        _ => 0.0,
    }
}

fn items(v: &Value) -> &[Value] {
    match v {
        Value::Arr(a) => a,
        _ => &[],
    }
}

/// Строка ответа для терминала: взломанный сервер не пошлёт в него команд.
fn text(v: &Value) -> String {
    v.str()
        .unwrap_or("")
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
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

    fn tone(&self) -> Tone {
        let pct = self.near.as_ref().map_or(0.0, |(p, _)| *p);
        match self.state.as_str() {
            "job-failed" | "quarantine" | "not-ready" | "partial" => Tone::Bad,
            _ if pct >= BAD_PCT => Tone::Bad,
            _ if pct >= WARN_PCT => Tone::Warn,
            _ => Tone::Plain,
        }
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

fn or_dash(v: Option<f64>, f: impl Fn(f64) -> String) -> String {
    v.map_or_else(|| "-".into(), f)
}

/// Число до трёх значащих цифр: `0.4`, `12`, `1840`.
fn short(v: f64) -> String {
    if v > 0.0 && v < 9.95 {
        format!("{v:.1}")
    } else {
        format!("{v:.0}")
    }
}

fn ms(us: f64) -> String {
    format!("{} ms", short(us / 1000.0))
}

fn duration(seconds: f64) -> String {
    let s = seconds as u64;
    let (d, h, m) = (s / 86_400, s / 3600 % 24, s / 60 % 60);
    match d {
        0 => format!("{h}:{m:02}:{:02}", s % 60),
        _ => format!("{d}d {h}:{m:02}"),
    }
}

/// Кадр целиком. `note` — о связи; строк — не больше `height`.
fn frame(host: &str, span: &Span, note: Option<&str>, height: usize) -> Vec<Line> {
    let now = span.now;
    let status = now.raw.get("status");
    let health = text(status.get("health"));
    let release = status.get("release");
    let mut top: Vec<Line> = vec![(
        if health == "ok" { Tone::Head } else { Tone::Bad },
        format!(
            "{host}  up {}  health {health}  {}{}",
            duration(now.uptime_us / 1e6),
            release
                .get("running")
                .str()
                .map_or("release of the image".into(), |s| format!("release {s}")),
            if release.get("trial").is_true() { " (trial)" } else { "" },
        ),
    )];
    if let Some(note) = note {
        top.push((Tone::Bad, note.to_string()));
    }

    let programs: Option<f64> = span
        .us()
        .map(|_| now.cpu.keys().filter_map(|n| span.cpu(n, |c| c.used_us)).sum::<f64>() * 100.0);
    let observed = span.grown("bsp_observed_us");
    let kernel_cpu = if observed > 0.0 {
        span.grown("bsp_busy_us") * 100.0 / observed
    } else {
        100.0 - now.metric("cpu_idle_pct")
    };
    let (total, free) = now.memory_kib;
    let used = (total - free).max(0.0);
    let memory_pct = if total > 0.0 { used * 100.0 / total } else { 0.0 };
    top.push((
        if memory_pct >= BAD_PCT { Tone::Bad } else { Tone::Plain },
        format!(
            "cpu      programs {} of {:.0}%   CPU 0 (network, kernel) busy {:.0}%   memory {:.0} of {:.0} MiB ({memory_pct:.0}%)",
            or_dash(programs, |p| format!("{}%", short(p))),
            now.cpus * 100.0,
            kernel_cpu.clamp(0.0, 100.0),
            used / 1024.0,
            total / 1024.0,
        ),
    ));

    let errors = span.rate("gw_responses_5xx");
    let cached = span.grown("gw_cache_hits");
    let asked = cached + span.grown("gw_cache_misses");
    top.push((
        if errors.is_some_and(|e| e > 0.0) { Tone::Warn } else { Tone::Plain },
        format!(
            "http     {} req/s to programs   5xx {}/s   in work {:.0}   queued {:.0}   connections {:.0}{}",
            or_dash(span.rate("gw_requests"), short),
            or_dash(errors, short),
            now.metric("gw_inflight"),
            now.metric("gw_queued"),
            now.metric("gw_active"),
            if asked > 0.0 {
                format!("   cache {:.0}%", cached * 100.0 / asked)
            } else {
                String::new()
            },
        ),
    ));
    let quiet = now.metric("gw_window_requests") == 0.0;
    let time = |name: &str| if quiet { "-".into() } else { ms(now.metric(name)) };
    top.push((
        Tone::Plain,
        format!(
            "latency  p50 {}   p95 {}   p99 {}   (last closed 10 s window)",
            time("gw_window_p50_us"),
            time("gw_window_p95_us"),
            time("gw_window_p99_us"),
        ),
    ));

    let counters = [
        ("breaches", "breaches"),
        ("denied calls", "user_syscall_denied"),
        ("denied outbound", "user_outbound_denied"),
        ("quarantined", "programs_quarantined"),
        ("restarts", "user_restarts"),
    ];
    let fresh = counters.iter().any(|(_, name)| span.grown(name) > 0.0);
    let list: Vec<String> = counters
        .iter()
        .map(|(word, name)| {
            let new = span.grown(name);
            let new = if new > 0.0 { format!(" (+{new:.0})") } else { String::new() };
            format!("{word} {:.0}{new}", now.metric(name))
        })
        .collect();
    top.push((
        if fresh { Tone::Bad } else { Tone::Plain },
        format!("safety   {}   (since boot)", list.join("   ")),
    ));

    let mut bottom: Vec<Line> = Vec::new();
    for p in items(status.get("problems")) {
        let program = match p.get("program").str() {
            Some(_) => format!("{}: ", text(p.get("program"))),
            None => String::new(),
        };
        bottom.push((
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
        bottom.push((Tone::Bad, format!("! {more} more: ssh {host} status")));
    }
    if !bottom.is_empty() {
        bottom.insert(0, (Tone::Plain, String::new()));
    }

    let rows = rows(span);
    let width = rows.iter().map(|r| r.name.chars().count()).max().unwrap_or(0).clamp(7, 24);
    top.push((Tone::Plain, String::new()));
    top.push((
        Tone::Head,
        format!(
            "{:<width$} {:<10} {:>5} {:>6} {:>6} {:>9} {:>8} {:>7}  CLOSEST LIMIT",
            "PROGRAM", "STATE", "RUN", "CPU%", "LIMIT", "WAIT ms/s", "MEM MiB", "THREADS"
        ),
    ));
    let room = height.saturating_sub(top.len() + bottom.len()).max(1);
    let shown = if rows.len() > room { room - 1 } else { rows.len() };
    for r in &rows[..shown] {
        let name: String = r.name.chars().take(width).collect();
        let dash = |s: &str| if s.is_empty() { "-".to_string() } else { s.to_string() };
        top.push((
            r.tone(),
            format!(
                "{name:<width$} {:<10} {:>5} {:>6} {:>6} {:>9} {:>8.0} {:>7.0}  {}",
                dash(&r.state),
                dash(&r.run),
                or_dash(r.cpu, short),
                if r.cpu_limit > 0.0 { format!("{:.0}", r.cpu_limit) } else { "-".into() },
                or_dash(r.held, short),
                r.memory_mib,
                r.threads,
                r.near
                    .as_ref()
                    .map_or("-".into(), |(pct, budget)| format!("{budget} {pct:.0}%")),
            ),
        ));
    }
    if shown < rows.len() {
        top.push((Tone::Plain, format!("{} more", rows.len() - shown)));
    }
    top.append(&mut bottom);
    top
}

/// Кадр — строкой: для терминала — с места прежнего и с цветом.
fn paint(lines: &[Line], screen: Option<(usize, bool)>) -> String {
    let mut out = String::new();
    let Some((width, colour)) = screen else {
        for (_, line) in lines {
            out.push_str(line.trim_end());
            out.push('\n');
        }
        return out;
    };
    out.push_str("\x1b[H");
    for (tone, line) in lines {
        // Перенос длинной строки сдвинул бы весь кадр.
        let line: String = line.chars().take(width.saturating_sub(1)).collect();
        let code = match tone {
            _ if !colour => "",
            Tone::Plain => "",
            Tone::Head => "\x1b[1m",
            Tone::Warn => "\x1b[33m",
            Tone::Bad => "\x1b[31m",
        };
        out.push_str(code);
        out.push_str(&line);
        if !code.is_empty() {
            out.push_str("\x1b[0m");
        }
        out.push_str("\x1b[K\r\n");
    }
    // Остаток прежнего, более длинного кадра.
    out.push_str("\x1b[J");
    out
}

/// Поток строк `watch` из `ssh`: процесс кончается вместе с ним.
struct Stream {
    child: Child,
    lines: Receiver<String>,
}

impl Drop for Stream {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn read_lines(stdout: ChildStdout) -> Receiver<String> {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let mut stdout = BufReader::new(stdout);
        loop {
            let mut line = Vec::new();
            match (&mut stdout).take(MAX_LINE).read_until(b'\n', &mut line) {
                Ok(n) if n > 0 && line.ends_with(b"\n") => {}
                // Конец, обрыв посреди строки или строка без конца.
                _ => return,
            }
            let line = String::from_utf8_lossy(&line).trim().to_string();
            if !line.is_empty() && tx.send(line).is_err() {
                return;
            }
        }
    });
    rx
}

impl Stream {
    fn open(console: &Console, seconds: u32) -> Result<Stream, String> {
        let mut child = console.stream(&["watch", &seconds.to_string(), "--json"])?;
        let lines = read_lines(child.stdout.take().expect("stdout piped"));
        Ok(Stream { child, lines })
    }

    /// Следующая строка; `Err` — поток кончился, со словами `ssh`.
    fn next(&mut self, seconds: u32) -> Result<String, String> {
        let wait = Duration::from_secs(seconds.into()) + SILENCE;
        match self.lines.recv_timeout(wait) {
            Ok(line) => Ok(line),
            Err(RecvTimeoutError::Timeout) => Err("the server is silent".into()),
            Err(RecvTimeoutError::Disconnected) => {
                // Вывод закрыт — кончился и `ssh`; живому не дать висеть.
                let _ = self.child.kill();
                let mut said = String::new();
                if let Some(e) = self.child.stderr.take() {
                    let _ = e.take(4096).read_to_string(&mut said);
                }
                let said: String = said
                    .trim()
                    .chars()
                    .map(|c| if c.is_control() { ' ' } else { c })
                    .collect();
                Err(if said.is_empty() { "the connection is closed".into() } else { said })
            }
        }
    }
}

/// Отказ сервера словами для человека.
fn explain(e: &Refusal) -> String {
    if e.is("unknown-command") {
        return "the kernel of this server has no `watch` command yet: update it, or use wsos status".into();
    }
    e.to_string()
}

pub fn top(host: &str, o: &Options) -> Result<(), String> {
    let console = Console::new(host);
    let mut stdout = std::io::stdout();
    let live = !o.once && stdout.is_terminal() && terminal::prepare();
    let colour = std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty());
    if live {
        print_all(&mut stdout, "\x1b[2J")?;
    }
    let mut last: Option<Sample> = None;
    let mut before: Option<Sample> = None;
    let mut pause = RETRY;
    loop {
        let mut stream = Stream::open(&console, o.seconds)?;
        let lost = loop {
            let line = match stream.next(o.seconds) {
                Ok(line) => line,
                Err(why) => break why,
            };
            let sample = Sample::parse(&line).map_err(|e| explain(&e))?;
            pause = RETRY;
            before = last.replace(sample);
            // Первая строка — без долей: одному кадру нужна вторая.
            if o.once && before.is_none() {
                continue;
            }
            show(&mut stdout, host, before.as_ref(), last.as_ref(), None, live, colour)?;
            if o.once {
                return Ok(());
            }
        };
        drop(stream);
        // Не соединились ни разу или вывод читает программа — ошибка. Ключ не
        // принят — тоже: за повторные входы сервер закрыл бы этот адрес.
        if last.is_none() || !live || lost.contains("Permission denied") {
            return Err(lost);
        }
        let note = format!("no connection: {lost}; trying again. The numbers are old.");
        show(&mut stdout, host, before.as_ref(), last.as_ref(), Some(&note), live, colour)?;
        std::thread::sleep(pause);
        pause = (pause * 2).min(RETRY_MAX);
    }
}

fn print_all(stdout: &mut std::io::Stdout, text: &str) -> Result<(), String> {
    stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|e| format!("output: {e}"))
}

fn show(
    stdout: &mut std::io::Stdout,
    host: &str,
    before: Option<&Sample>,
    now: Option<&Sample>,
    note: Option<&str>,
    live: bool,
    colour: bool,
) -> Result<(), String> {
    let Some(now) = now else { return Ok(()) };
    let span = Span::new(before, now);
    if !live {
        let text = paint(&frame(host, &span, note, usize::MAX), None);
        return print_all(stdout, &format!("{text}\n"));
    }
    // Размер — каждый раз: окно меняют на ходу. Последняя строка — курсору.
    let (width, height) = terminal::size().unwrap_or((80, 24));
    let mut lines = frame(host, &span, note, height.saturating_sub(2));
    lines.truncate(height.saturating_sub(2));
    lines.push((Tone::Plain, "Ctrl-C to quit. CPU% 100 is one processor".into()));
    print_all(stdout, &paint(&lines, Some((width, colour))))
}

#[cfg(unix)]
mod terminal {
    /// Терминалы Unix понимают знаки управления сами.
    pub fn prepare() -> bool {
        true
    }

    /// Столбцов и строк.
    pub fn size() -> Option<(usize, usize)> {
        let mut w = libc::winsize {
            ws_row: 0,
            ws_col: 0,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: TIOCGWINSZ пишет `winsize` по указателю на живую переменную.
        let done = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &raw mut w) };
        (done == 0 && w.ws_col > 0 && w.ws_row > 0).then(|| (w.ws_col.into(), w.ws_row.into()))
    }
}

#[cfg(windows)]
use crate::windows::terminal;

#[cfg(test)]
mod tests {
    use super::*;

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
        paint(&frame("box", &Span::new(before, now), None, height), None)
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
        assert!(text.contains("programs 120% of 200%"), "{text}");
        assert!(text.contains("100 req/s"), "{text}");
        assert!(text.contains("breaches 210 (+200)"), "{text}");
        assert!(text.contains("p95 8.4 ms"), "{text}");
        assert!(text.contains("memory 512 of 1024 MiB (50%)"), "{text}");
        assert!(text.contains("release A (trial)"), "{text}");
        assert!(text.contains("idle    stopped      0/1"), "{text}");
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
            assert!(text.contains("programs - of 200%"), "{text}");
            assert!(text.contains("http     - req/s"), "{text}");
            assert!(!text.contains("(+"), "{text}");
        }
    }

    #[test]
    fn server_text_does_not_control_the_terminal() {
        let now = sample("x", 1, 0, 0);
        let lines = frame("box", &Span::new(None, &now), None, 50);
        assert!(lines.iter().all(|(_, l)| !l.contains('\x1b')));
        assert!(lines.iter().any(|(_, l)| l.contains("! app: it  [2Jcrashed (crashed), next: log")));
    }

    #[test]
    fn a_frame_fits_the_screen() {
        let now = sample("x", 1, 0, 0);
        for height in 10..14 {
            let lines = frame("box", &Span::new(None, &now), Some("note"), height);
            assert!(lines.len() <= height.max(12), "{height}: {}", lines.len());
        }
        let text = plain(None, &now, 11);
        assert!(text.contains("2 more"), "{text}");
        let screen = paint(&[(Tone::Bad, "x".repeat(200))], Some((40, true)));
        assert!(screen.contains(&format!("\x1b[31m{}\x1b[0m\x1b[K", "x".repeat(39))), "{screen:?}");
        assert!(!paint(&[(Tone::Bad, "x".into())], Some((40, false))).contains("[31m"));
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
