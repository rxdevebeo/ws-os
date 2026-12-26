//! Серверы на странице `wsos ui`: состояние, лог и `/data` — только чтение.
//!
//! Список — файл `servers` в каталоге настроек wsos, строка на сервер:
//! `[USER@]HOST[:PORT]`, `#` — комментарий. Он перечитывается при каждом
//! запросе, поэтому правка руками видна сразу.
//!
//! За каждым сервером следит один `watch` — один вход и одна запись в его
//! журнале. Он живёт, пока страница спрашивает; его замеры за час лежат здесь.
//! Второе соединение — одно на всё остальное: подробный поток открытой
//! вкладки ([`Side`]) или вопрос. С одного адреса сервер держит лишь три, и
//! третье остаётся терминалу. Замки берутся в порядке `ask`, `side`, `live`.
//!
//! Из запроса страницы берутся только имя сервера из списка и слова команд
//! чтения ([`Panel::ask`]); ответ сервера — данные, разметкой он не станет.

use super::{Answer, bad, replace, text};
use crate::console::{Console, Pick, console_word, log_command};
use crate::data::{self, Look};
use crate::json::Value;
use crate::requests::Requests;
use crate::screen::Stream;
use crate::top::Top;
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use wsos_manifest::json::Json;

/// Период `watch`, с.
const EVERY: u32 = 5;
/// Страница молчит дольше — соединения закрываются. Вкладку на заднем плане
/// браузер будит раз в минуту.
const IDLE: Duration = Duration::from_secs(150);
const RETRY: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(60);
const MAX_SERVERS: usize = 32;
const MAX_LINES: u64 = 1000;
/// Точек графиков: час.
const POINTS: usize = 720;
const EVENTS: usize = 200;
/// Точек в значке списка серверов.
const SPARK: usize = 40;
/// Подробный поток, который страница не читает, закрывается.
const SIDE_IDLE: Duration = Duration::from_secs(20);
/// Строк живого лога в запасе.
const LOG_LINES: usize = 2000;
/// Ответы, которые сервер даёт только текстом.
const TEXTS: &[(&str, &[&str])] = &[
    ("breaches", &["breaches"]),
    ("scanners", &["scanners"]),
    ("bans", &["bans"]),
    ("tls", &["tls"]),
    ("jobs", &["jobs"]),
    ("slow", &["trace", "slow", "20"]),
    ("errors", &["trace", "errors", "20"]),
];
/// Файл с сервера проходит через память этой программы и браузера.
const MAX_FILE: u64 = 64 << 20;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct Live {
    polled: Instant,
    /// Поток, который следит за сервером, работает.
    running: bool,
    /// Повторять без спроса нельзя: ключ не принят или у него нет прав. За
    /// повторные входы сервер закрыл бы этот адрес.
    refused: bool,
    error: Option<String>,
    at: Option<Instant>,
    top: Top,
    /// Номер следующей точки или события.
    next: u64,
    points: VecDeque<(u64, String)>,
    events: VecDeque<(u64, String)>,
    spark: VecDeque<Option<f64>>,
    /// Программы самой WS-OS в работающем выпуске и что они делают.
    system: BTreeMap<String, &'static str>,
    /// Манифест прочитан: иначе своих и чужих программ не различить.
    roles: bool,
    /// Выпуск, для которого `system` спрошен.
    known: Option<String>,
}

fn unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

impl Live {
    fn new() -> Live {
        Live {
            polled: Instant::now(),
            running: false,
            refused: false,
            error: None,
            at: None,
            top: Top::default(),
            next: 1,
            points: VecDeque::new(),
            events: VecDeque::new(),
            spark: VecDeque::new(),
            system: BTreeMap::new(),
            roles: false,
            known: None,
        }
    }

    fn point(&mut self, point: String) {
        self.points.push_back((self.next, point));
        self.next += 1;
        if self.points.len() > POINTS {
            self.points.pop_front();
        }
    }

    fn event(&mut self, tone: &str, words: &str) {
        let mut j = Json::object();
        j.key("t").num(unix_ms()).key("tone").str(tone).key("text").str(words);
        self.events.push_back((self.next, j.end().trim_end().into()));
        self.next += 1;
        if self.events.len() > EVENTS {
            self.events.pop_front();
        }
    }

    /// Замер принят: точка графиков и события.
    fn measured(&mut self) {
        let t = unix_ms();
        if let Some(point) = self.top.point(t, &self.system) {
            let v = Value::parse(&point).unwrap_or_default();
            let part = |key: &str| match v.get(key) {
                Value::Num(n) => n.parse::<f64>().ok(),
                _ => None,
            };
            self.spark.push_back(part("cpu").zip(part("cpu_os")).map(|(a, b)| a + b));
            if self.spark.len() > SPARK {
                self.spark.pop_front();
            }
            self.point(point);
        }
        for (tone, words) in self.top.events() {
            self.event(tone, &words);
        }
    }
}

/// Подробный поток открытой вкладки.
struct Side {
    key: String,
    id: u64,
    polled: Instant,
    stream: Stream,
    feed: Feed,
    /// Поток кончился — почему.
    ended: Option<String>,
}

enum Feed {
    /// `all` — и то, что сервер помнил до вопроса; `recent` — только новое.
    Requests { recent: Requests, all: Requests, first: bool },
    Log { next: u64, lines: VecDeque<(u64, String)> },
}

impl Side {
    /// Забрать всё, что уже пришло.
    fn drain(&mut self) {
        while self.ended.is_none() {
            let line = match self.stream.ready() {
                Ok(Some(line)) => line,
                Ok(None) => return,
                Err(why) => {
                    self.ended = Some(why);
                    return;
                }
            };
            let taken = match &mut self.feed {
                Feed::Requests { recent, all, first } => {
                    let old = std::mem::take(first);
                    let new = if old { Ok(()) } else { recent.take(&line, false) };
                    new.and_then(|()| all.take(&line, old))
                }
                Feed::Log { next, lines } => match Value::parse(&line) {
                    Ok(v) if matches!(v.get("error"), Value::Obj(_)) => Err(reason(&line)),
                    Ok(_) => {
                        lines.push_back((*next, line));
                        *next += 1;
                        if lines.len() > LOG_LINES {
                            lines.pop_front();
                        }
                        Ok(())
                    }
                    Err(_) => Err(line),
                },
            };
            self.ended = taken.err();
        }
    }
}

struct Server {
    live: Mutex<Live>,
    side: Mutex<Option<Side>>,
    /// Один вопрос за раз.
    ask: Mutex<()>,
    /// Убран из списка.
    gone: AtomicBool,
}

pub struct Panel {
    file: Option<PathBuf>,
    servers: Mutex<BTreeMap<String, Arc<Server>>>,
}

/// `[USER@]HOST[:PORT]` — в имя для `ssh` и порт, если он назван.
fn address(word: &str) -> Option<(String, Option<u16>)> {
    let (user, rest) = match word.split_once('@') {
        Some((user, rest)) => (Some(user), rest),
        None => (None, word),
    };
    let plain = |c: char| c.is_ascii_alphanumeric() || "._-".contains(c);
    if user.is_some_and(|u| !u.starts_with(|c: char| c.is_ascii_alphanumeric()) || !u.chars().all(plain)) {
        return None;
    }
    let (host, port) = crate::fleet::address(rest)?;
    let named = !rest.ends_with(']') && rest.contains(':');
    let host = user.map_or(host.clone(), |u| format!("{u}@{host}"));
    Some((host, named.then_some(port)))
}

fn console(name: &str) -> Result<Console, String> {
    let (host, port) = address(name).ok_or_else(|| format!("{name}: expected HOST, USER@HOST or HOST:PORT"))?;
    Ok(Console::unattended(&host, port))
}

/// Имя сервера в строке списка.
fn named(line: &str) -> Option<&str> {
    line.split('#').next()?.split_whitespace().next()
}

/// Что делают программы WS-OS: их узнают по файлу, а не по имени.
fn system(manifest: &wsos_manifest::Manifest) -> BTreeMap<String, &'static str> {
    let role = |file: &str| {
        Some(match file {
            "/bin/wsos-tls" => "HTTPS of the sites",
            "/bin/wsos-acme" => "issues certificates",
            "/bin/wsos-out" => "gateway for outgoing requests",
            _ if file.starts_with("/bin/wsos-") => "part of the system",
            _ => return None,
        })
    };
    let all = manifest.programs.iter().map(|p| &p.process);
    all.filter_map(|p| Some((p.name.clone(), role(p.command.first()?)?))).collect()
}

/// Минуты до первого замера — из истории сервера. `CSV` — его ответ `history`.
fn past(csv: &str, uptime_ms: f64, now: u64) -> Vec<String> {
    let mut out = Vec::new();
    for line in csv.lines().skip(1) {
        let cells: Vec<Option<f64>> = line.split(',').map(|c| c.parse().ok().filter(|v: &f64| v.is_finite())).collect();
        let [_, Some(at), Some(rps), Some(p50), Some(p95), Some(p99), ..] = cells[..] else { continue };
        let ago = uptime_ms - at;
        // Последнее окно могло закрыться уже после первого замера.
        if !(0.0..=3_600_000.0).contains(&ago) {
            continue;
        }
        let mut j = Json::object();
        j.key("t").num(now.saturating_sub(ago as u64)).key("rps").num(rps);
        for (key, v) in [("p50", p50), ("p95", p95), ("p99", p99)] {
            j.key(key);
            if rps > 0.0 { j.num(v) } else { j.null() };
        }
        out.push(j.end().trim_end().to_string());
    }
    out
}

/// Чего нет в `watch`: прошлые минуты и какие программы — самой WS-OS.
/// У ключа может не быть на это прав: тогда просто меньше на экране.
fn learn(server: &Server, console: &Console) {
    let (uptime_ms, release, fresh) = {
        let live = lock(&server.live);
        let Some((uptime_ms, release)) = live.top.release() else { return };
        if live.known.as_ref() == Some(&release) {
            return;
        }
        (uptime_ms, release, live.known.is_none())
    };
    let now = unix_ms();
    let _one = lock(&server.ask);
    *lock(&server.side) = None;
    let names = crate::console::running_manifest(console).map(|m| system(&m));
    let old = if fresh { console.output(&["history", "360"]).ok() } else { None };
    let mut live = lock(&server.live);
    live.known = Some(release);
    if let Some(names) = names {
        live.system = names;
        live.roles = true;
    }
    for point in old.iter().flat_map(|csv| past(csv, uptime_ms, now)) {
        live.point(point);
    }
}

fn follow(server: &Server, console: &Console) {
    let unwanted = || server.gone.load(Ordering::SeqCst) || lock(&server.live).polled.elapsed() > IDLE;
    let mut pause = RETRY;
    loop {
        let (why, refused) = match Stream::open(console, &["watch"], EVERY) {
            Err(e) => (e, false),
            Ok(mut stream) => loop {
                let line = match stream.next(EVERY) {
                    Ok(line) => line,
                    Err(e) => {
                        let refused = e.contains("Permission denied") || e.contains("Host key verification failed");
                        break (e, refused);
                    }
                };
                if unwanted() {
                    return;
                }
                if let Err(e) = lock(&server.live).top.take(&line) {
                    break (e, true);
                }
                // Прошлое — раньше первой точки, роли — раньше долей.
                learn(server, console);
                let mut live = lock(&server.live);
                if live.error.take().is_some() && live.at.is_some() {
                    live.event("good", "connected again");
                }
                live.at = Some(Instant::now());
                live.measured();
                pause = RETRY;
            },
        };
        {
            let mut live = lock(&server.live);
            if live.error.is_none() && live.at.is_some() {
                live.event("bad", &format!("connection lost: {why}"));
            }
            live.error = Some(why);
            live.refused = refused;
            if refused {
                return;
            }
        }
        let until = Instant::now() + pause;
        while Instant::now() < until {
            if unwanted() {
                return;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        pause = (pause * 2).min(RETRY_MAX);
    }
}

/// Следить за сервером, если ещё не следят.
fn watch(server: &Arc<Server>, name: &str) {
    let mut live = lock(&server.live);
    live.polled = Instant::now();
    if live.running || live.refused {
        return;
    }
    let console = match console(name) {
        Ok(c) => c,
        Err(e) => {
            live.error = Some(e);
            return;
        }
    };
    live.running = true;
    let server = server.clone();
    std::thread::spawn(move || {
        struct Done(Arc<Server>);
        impl Drop for Done {
            fn drop(&mut self) {
                lock(&self.0.live).running = false;
            }
        }
        let done = Done(server);
        follow(&done.0, &console);
    });
}

impl Panel {
    pub fn new(file: Option<PathBuf>) -> Panel {
        Panel { file, servers: Mutex::default() }
    }

    fn file(&self) -> Result<&PathBuf, String> {
        self.file.as_ref().ok_or_else(|| "no directory for settings: set HOME or XDG_CONFIG_HOME".into())
    }

    fn list(&self) -> Result<String, String> {
        let path = self.file()?;
        match fs::read_to_string(path) {
            Ok(text) => Ok(text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    fn names(&self) -> Result<Vec<String>, String> {
        let mut names: Vec<String> = Vec::new();
        for name in self.list()?.lines().filter_map(named) {
            if !names.iter().any(|n| n == name) {
                names.push(name.into());
            }
        }
        names.truncate(MAX_SERVERS);
        Ok(names)
    }

    /// Серверы списка; ушедших из него больше не спрашивают.
    fn servers(&self) -> Result<Vec<(String, Arc<Server>)>, String> {
        let names = self.names()?;
        let mut all = lock(&self.servers);
        all.retain(|name, server| {
            let stays = names.contains(name);
            server.gone.store(!stays, Ordering::SeqCst);
            stays
        });
        Ok(names
            .into_iter()
            .map(|name| {
                let new = || {
                    Arc::new(Server {
                        live: Mutex::new(Live::new()),
                        side: Mutex::new(None),
                        ask: Mutex::new(()),
                        gone: AtomicBool::new(false),
                    })
                };
                let server = all.entry(name.clone()).or_insert_with(new).clone();
                (name, server)
            })
            .collect())
    }

    /// Что известно о серверах; первый вопрос начинает за ними следить.
    pub fn state(&self) -> Answer {
        let servers = self.servers().map_err(bad)?;
        let mut j = Json::object();
        j.key("file").opt(self.file.as_ref().map(|f| f.display().to_string()).as_deref());
        j.key("servers").arr(|j| {
            for (name, server) in &servers {
                watch(server, name);
                let live = lock(&server.live);
                j.obj(|j| {
                    j.key("name").str(name).key("error").opt(live.error.as_deref());
                    j.key("refused").bool(live.refused).key("age_s");
                    match live.at {
                        Some(at) => j.num(at.elapsed().as_secs()),
                        None => j.null(),
                    };
                    j.key("now");
                    live.top.json(j, &live.system);
                    j.key("roles").bool(live.roles);
                    j.key("spark").arr(|j| {
                        for v in &live.spark {
                            match v {
                                Some(v) => j.num(v),
                                None => j.null(),
                            };
                        }
                    });
                });
            }
        });
        Ok(j.end())
    }

    /// Правка списка: добавить, убрать, соединиться снова.
    pub fn change(&self, v: &Value) -> Answer {
        let name = text(v, "name").ok_or_else(|| bad("which server? HOST, USER@HOST or HOST:PORT"))?;
        let mut list = self.list().map_err(bad)?;
        let known = list.lines().filter_map(named).any(|n| n == name);
        match text(v, "op").unwrap_or_default() {
            "add" => {
                console(name).map_err(bad)?;
                if known {
                    return Err(bad(format!("{name} is in the list already")));
                }
                if self.names().map_err(bad)?.len() >= MAX_SERVERS {
                    return Err(bad(format!("at most {MAX_SERVERS} servers")));
                }
                if !list.is_empty() && !list.ends_with('\n') {
                    list.push('\n');
                }
                list.push_str(name);
                list.push('\n');
            }
            "remove" => list = list.split_inclusive('\n').filter(|l| named(l) != Some(name)).collect(),
            "retry" => {
                if let Some(server) = lock(&self.servers).get(name) {
                    lock(&server.live).refused = false;
                }
                return Ok("{}\n".into());
            }
            other => return Err(bad(format!("{other:?}: no such change"))),
        }
        let path = self.file().map_err(bad)?;
        let made = path.parent().map_or(Ok(()), fs::create_dir_all);
        made.map_err(|e| (500, format!("{}: {e}", path.display())))?;
        replace(path, &list).map_err(|e| (500, e))?;
        Ok("{}\n".into())
    }

    /// Точки графиков и события с номера `from`.
    pub fn history(&self, v: &Value) -> Answer {
        let (server, _) = self.find(v)?;
        let from = number(v, "from");
        let live = lock(&server.live);
        let mut j = Json::object();
        j.key("next").num(live.next);
        for (key, all) in [("points", &live.points), ("events", &live.events)] {
            j.key(key).arr(|j| {
                for (_, item) in all.iter().filter(|(n, _)| *n >= from) {
                    j.num(item);
                }
            });
        }
        Ok(j.end())
    }

    /// Подробный поток: первый вопрос его открывает, другой — заменяет.
    pub fn live(&self, v: &Value) -> Answer {
        static ID: AtomicU64 = AtomicU64::new(1);
        let (args, log) = feed(v).map_err(bad)?;
        let key = args.join(" ");
        let (server, console) = self.find(v)?;
        let again = v.get("again").is_true();
        let fits = |s: &Option<Side>| s.as_ref().is_some_and(|s| s.key == key && !again);
        if !fits(&lock(&server.side)) {
            let _one = lock(&server.ask);
            let mut side = lock(&server.side);
            // Прежнее соединение закрывается раньше, чем открывается новое.
            *side = None;
            let words: Vec<&str> = args.iter().map(String::as_str).collect();
            let stream = Stream::start(&console, &words).map_err(bad)?;
            let id = ID.fetch_add(1, Ordering::SeqCst);
            let feed = if log {
                Feed::Log { next: 0, lines: VecDeque::new() }
            } else {
                Feed::Requests { recent: Requests::lasting(), all: Requests::lasting(), first: true }
            };
            *side = Some(Side { key, id, polled: Instant::now(), stream, feed, ended: None });
            let server = server.clone();
            std::thread::spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_secs(2));
                    let mut side = lock(&server.side);
                    match &*side {
                        Some(s) if s.id != id => return,
                        Some(s) if s.polled.elapsed() < SIDE_IDLE && !server.gone.load(Ordering::SeqCst) => {}
                        _ => {
                            *side = None;
                            return;
                        }
                    }
                }
            });
        }
        let mut side = lock(&server.side);
        let side = side.as_mut().ok_or_else(|| (409, "closed by another question, ask again".to_string()))?;
        side.polled = Instant::now();
        side.drain();
        let mut j = Json::object();
        j.key("id").num(side.id).key("ended").opt(side.ended.as_deref());
        match &side.feed {
            Feed::Requests { recent, all, first } => {
                j.key("ready").bool(!first).key("recent");
                recent.json(&mut j);
                j.key("all");
                all.json(&mut j);
            }
            Feed::Log { next, lines } => {
                // Номера прежнего потока новому не указ.
                let from = if number(v, "id") == side.id { number(v, "from") } else { 0 };
                j.key("next").num(next).key("lines").arr(|j| {
                    for (_, line) in lines.iter().filter(|(n, _)| *n >= from) {
                        j.num(line);
                    }
                });
            }
        }
        Ok(j.end())
    }

    /// Консоль сервера из списка. Имя не из списка — отказ.
    fn find(&self, v: &Value) -> Result<(Arc<Server>, Console), (u16, String)> {
        let name = text(v, "name").unwrap_or_default();
        let servers = self.servers().map_err(bad)?;
        let (name, server) = servers.into_iter().find(|(n, _)| n == name).ok_or_else(|| bad("no such server in the list"))?;
        Ok((server, console(&name).map_err(bad)?))
    }

    /// Вопрос к серверу. Набор закрыт, все — чтение.
    pub fn ask(&self, v: &Value) -> Answer {
        let line = question(v).map_err(bad)?;
        let (server, console) = self.find(v)?;
        let _one = lock(&server.ask);
        *lock(&server.side) = None;
        let mut j = Json::object();
        match line {
            Question::Log(line) => {
                let said = console.output(&[&line]).map_err(|e| bad(reason(&e)))?;
                j.key("lines").arr(|j| {
                    for line in said.lines().filter(|l| Value::parse(l).is_ok()) {
                        // Разобрана — значит, верный JSON.
                        j.num(line);
                    }
                });
            }
            Question::Text(words) => {
                j.key("text").str(&data::seen(&console.output(words).map_err(|e| bad(reason(&e)))?, true));
            }
            Question::Programs => {
                j.key("programs").strs(data::programs(&console).map_err(bad)?);
            }
            Question::Look { program, path, table } => {
                match data::look(&console, program, path, table, MAX_FILE).map_err(bad)? {
                    Look::List(entries) => j.key("list").arr(|j| {
                        for (what, name) in &entries {
                            j.obj(|j| {
                                j.key("what").str(what).key("name").str(name);
                            });
                        }
                    }),
                    Look::Tables(tables) => j.key("tables").arr(|j| {
                        for t in &tables {
                            j.obj(|j| {
                                j.key("name").str(&t.name).key("rows").opt(t.rows.as_deref());
                                j.key("columns").strs(&t.columns);
                            });
                        }
                    }),
                    Look::Rows(rows) => j.key("rows").str(&rows),
                    Look::Text(text) => j.key("text").str(&text),
                    Look::Binary(size) => j.key("binary").num(size),
                };
            }
        }
        Ok(j.end())
    }

    /// Файл программы байт в байт.
    pub fn file_bytes(&self, v: &Value) -> Result<Vec<u8>, (u16, String)> {
        let (program, path) = place(v).map_err(bad)?;
        let (server, console) = self.find(v)?;
        let _one = lock(&server.ask);
        *lock(&server.side) = None;
        data::bytes(&console, program, path, MAX_FILE).map_err(bad)
    }
}

/// Слова отказа: ответ с `--json` — объект.
fn reason(answer: &str) -> String {
    match Value::parse(answer) {
        Ok(v) => crate::console::Refusal::answer(&v, answer).text,
        Err(_) => answer.into(),
    }
}

#[derive(Debug, PartialEq)]
enum Question<'a> {
    Log(String),
    Text(&'static [&'static str]),
    Programs,
    Look { program: &'a str, path: &'a str, table: Option<&'a str> },
}

fn number(v: &Value, key: &str) -> u64 {
    match v.get(key) {
        Value::Num(n) => n.parse().unwrap_or(0),
        _ => 0,
    }
}

/// Команда подробного потока и лог ли это.
fn feed(v: &Value) -> Result<(Vec<String>, bool), String> {
    match text(v, "what").unwrap_or_default() {
        "requests" => Ok((["trace", "watch", "3", "--json"].map(String::from).into(), false)),
        "log" => {
            let pick = Pick { program: text(v, "program"), grep: text(v, "grep"), json: true, ..Pick::default() };
            Ok((vec![log_command(&["200", "-f"], &pick)?], true))
        }
        other => Err(format!("{other:?}: no such stream")),
    }
}

fn place(v: &Value) -> Result<(&str, &str), String> {
    let program = console_word("program", text(v, "program").unwrap_or_default())?;
    if program.contains('/') || program.starts_with('.') {
        return Err(format!("{program}: not a program"));
    }
    let path = v.get("path").str().unwrap_or_default();
    if path.split('/').any(|p| p == "..") {
        return Err(format!("{path}: a path inside /data"));
    }
    Ok((program, path))
}

fn question(v: &Value) -> Result<Question<'_>, String> {
    Ok(match text(v, "what").unwrap_or_default() {
        what @ ("log" | "requests") => {
            let lines = match v.get("lines") {
                Value::Num(n) => n.parse().ok().filter(|n| (1..=MAX_LINES).contains(n)),
                _ => None,
            };
            let lines = lines.ok_or_else(|| format!("lines: 1 to {MAX_LINES}"))?.to_string();
            let pick = Pick {
                program: text(v, "program"),
                since: text(v, "since"),
                grep: text(v, "grep"),
                json: true,
                requests: what == "requests",
            };
            Question::Log(log_command(&[&lines], &pick)?)
        }
        "text" => {
            let name = text(v, "text").unwrap_or_default();
            let found = TEXTS.iter().find(|(n, _)| *n == name);
            Question::Text(found.ok_or_else(|| format!("{name:?}: no such answer"))?.1)
        }
        "programs" => Question::Programs,
        "data" => {
            let (program, path) = place(v)?;
            Question::Look { program, path, table: text(v, "table") }
        }
        other => return Err(format!("{other:?}: no such question")),
    })
}

#[cfg(test)]
#[path = "panel_tests.rs"]
mod tests;
