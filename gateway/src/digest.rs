//! Свод законченных запросов по путям (`trace watch` в консоли): сколько, как
//! долго и в какой фазе. Наружу уходит только он, не сами запросы.
//!
//! Путь пишет посетитель: в нём бывают номера, адреса почты и ключи из писем.
//! Поэтому часть пути, непохожая на слово, показывается как `*`, а путь, на
//! который программа ответила 404 или до которой запрос не дошёл, — не
//! показывается вовсе. Имя из одних букв (`/user/ivan`) от слова не отличить.

use crate::Phase;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use wsos_http1::Method;

/// Отметок фаз ([`Phase`]).
pub const MARKS: usize = 7;
/// Имена фаз; `reply` — от заголовка ответа до его конца.
pub const PHASES: [&str; 7] = ["route", "cache", "queue", "connect", "send", "app", "reply"];
const REPLY: usize = 6;
/// Фаза, которая кончается отметкой с этим номером.
const ENDS: [usize; MARKS] = [0, 1, 1, 2, 3, 4, 5];

/// Самая длинная часть пути, похожая на слово.
const WORD: usize = 24;
/// Разных имён в одном каталоге; дальше — `*`.
const CHILDREN: usize = 50;
/// Имён на весь поток: память ограничена, что бы ни присылали посетители.
const NAMES: usize = 1024;
/// Путей в одном своде: столько самых затратных и столько самых медленных.
const TOP: usize = 32;

/// Путь, на который программа ответила 404.
pub const NOT_FOUND: &str = "(not found)";
/// Запрос отклонён раньше программы.
pub const REFUSED: &str = "(refused)";
/// Остальные пути свода.
pub const OTHER: &str = "(other)";

/// Законченный запрос. Отметка — мкс от начала, 0 — не было.
#[derive(Clone, Copy)]
pub struct Finished<'a> {
    pub method: Method,
    pub port: u16,
    /// Имя сервера из манифеста; пусто — доменов нет или `Host` чужой.
    pub domain: &'a str,
    /// Программа; пусто — ответила сама входная точка.
    pub program: &'a str,
    /// 0 — ответа не было.
    pub status: u16,
    pub completed: bool,
    pub total_us: u32,
    pub marks: [u32; MARKS],
    pub path: &'a [u8],
    /// Конец пути не сохранился.
    pub cut: bool,
}

/// Сбой: 5xx или обрыв без отказа клиенту.
pub fn failed(status: u16, completed: bool) -> bool {
    status >= 500 || (!completed && !(400..500).contains(&status))
}

/// Фаза, на которую ушло время после последней отметки. Программа, не
/// ответившая в срок, отметки «ответила» не оставляет, и её время — не
/// `reply`.
pub fn last_phase(marks: &[u32; MARKS], failed: bool) -> usize {
    let has = |p: Phase| marks[p as usize] != 0;
    if !failed || has(Phase::Answered) || has(Phase::Hit) {
        REPLY
    } else if has(Phase::Sent) {
        5
    } else if has(Phase::Connected) {
        4
    } else if has(Phase::Admitted) {
        3
    } else if has(Phase::Routed) || has(Phase::Missed) {
        2
    } else {
        REPLY
    }
}

/// Имена каталогов, которые свод уже показал: их число ограничено.
#[derive(Default)]
pub struct Names {
    seen: BTreeMap<String, BTreeSet<String>>,
    count: usize,
}

/// Похожа ли часть пути на слово, а не на номер, ключ или адрес почты.
fn word(part: &str) -> bool {
    let digits = part.bytes().filter(u8::is_ascii_digit).count();
    let upper = part.bytes().filter(u8::is_ascii_uppercase).count();
    let letters = part.trim_end_matches(|c: char| c.is_ascii_digit());
    let numbered = digits == part.len() - letters.len()
        && !letters.is_empty()
        && (digits <= 1 || (letters == "v" && digits == 2));
    part.len() <= WORD
        && part.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.~".contains(&b))
        && numbered
        && (part.len() <= 8 || upper * 4 <= part.len())
}

/// `*`, а у файла — с расширением: `/app.3f2a1b.js` — `/*.js`.
fn masked(part: &str) -> String {
    let mut out = String::from("*");
    if let Some((_, ext)) = part.rsplit_once('.')
        && (1..=5).contains(&ext.len())
        && ext.bytes().all(|b| b.is_ascii_lowercase())
    {
        out.push('.');
        out.push_str(ext);
    }
    out
}

impl Names {
    /// Путь, который можно показать.
    pub fn pattern(&mut self, path: &[u8], cut: bool) -> String {
        let Some(rest) = path.strip_prefix(b"/") else {
            return "*".into();
        };
        let mut out = String::new();
        let mut parts = rest.split(|&b| b == b'/').peekable();
        while let Some(part) = parts.next() {
            let last = parts.peek().is_none();
            if last && cut {
                out.push_str("/...");
                break;
            }
            let shown = match core::str::from_utf8(part) {
                Ok("") => String::new(),
                Ok(p) if word(p) && self.known(&out, p) => p.into(),
                Ok(p) => masked(p),
                Err(_) => "*".into(),
            };
            out.push('/');
            out.push_str(&shown);
        }
        out
    }

    /// Помнит `name` в каталоге `dir`; `false` — имён там уже слишком много.
    fn known(&mut self, dir: &str, name: &str) -> bool {
        if let Some(names) = self.seen.get(dir) {
            if names.contains(name) {
                return true;
            }
            if names.len() >= CHILDREN {
                return false;
            }
        }
        if self.count >= NAMES {
            return false;
        }
        self.count += 1;
        self.seen.entry(dir.into()).or_default().insert(name.into());
        true
    }
}

/// Номер ступени длительности: четыре на удвоение, ошибка — до четверти.
fn step(us: u32) -> u8 {
    let us = us.max(4);
    let power = us.ilog2();
    (power * 4 + ((us >> (power - 2)) & 3)) as u8
}

/// Наибольшая длительность ступени, мкс.
fn step_top(step: u8) -> u64 {
    let power = u32::from(step / 4);
    ((u64::from(step % 4) + 5) << (power - 2)) - 1
}

/// Запросы одного пути.
#[derive(Default, Debug)]
pub struct Group {
    pub requests: u32,
    /// Сбои ([`failed`]).
    pub errors: u32,
    /// Ответы 4xx.
    pub refused: u32,
    /// Ответы из кэша.
    pub hits: u32,
    pub total_us: u64,
    pub max_us: u32,
    pub phases_us: [u64; 7],
    steps: BTreeMap<u8, u32>,
}

impl Group {
    fn add(&mut self, r: &Finished) {
        let bad = failed(r.status, r.completed);
        self.requests += 1;
        self.errors += u32::from(bad);
        self.refused += u32::from((400..500).contains(&r.status));
        self.hits += u32::from(r.marks[Phase::Hit as usize] != 0);
        self.total_us += u64::from(r.total_us);
        self.max_us = self.max_us.max(r.total_us);
        *self.steps.entry(step(r.total_us)).or_default() += 1;
        let mut from = 0;
        for (phase, end) in ENDS.into_iter().zip(r.marks) {
            if end > from {
                self.phases_us[phase] += u64::from(end - from);
                from = end;
            }
        }
        self.phases_us[last_phase(&r.marks, bad)] += u64::from(r.total_us.saturating_sub(from));
    }

    fn merge(&mut self, other: Group) {
        self.requests += other.requests;
        self.errors += other.errors;
        self.refused += other.refused;
        self.hits += other.hits;
        self.total_us += other.total_us;
        self.max_us = self.max_us.max(other.max_us);
        for (sum, us) in self.phases_us.iter_mut().zip(other.phases_us) {
            *sum += us;
        }
        for (step, n) in other.steps {
            *self.steps.entry(step).or_default() += n;
        }
    }

    /// Длительности: не дольше стольких мкс — столько запросов.
    pub fn latency(&self) -> impl Iterator<Item = (u64, u32)> + '_ {
        self.steps.iter().map(|(&s, &n)| (step_top(s), n))
    }
}

/// Строка свода.
#[derive(PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Key {
    /// `-` — разные ([`OTHER`], [`NOT_FOUND`], [`REFUSED`]).
    pub method: String,
    pub port: u16,
    pub domain: String,
    pub program: String,
    pub path: String,
}

/// Свод за один промежуток.
#[derive(Default)]
pub struct Digest(BTreeMap<Key, Group>);

impl Digest {
    pub fn add(&mut self, names: &mut Names, r: &Finished) {
        let reached = [Phase::Connected, Phase::Sent, Phase::Answered, Phase::Hit]
            .iter()
            .any(|&p| r.marks[p as usize] != 0);
        let hidden = match r.status {
            404 => Some(NOT_FOUND),
            400..500 if !reached => Some(REFUSED),
            _ => None,
        };
        let (method, path) = match hidden {
            Some(name) => ("-".into(), name.into()),
            None => (
                alloc::format!("{:?}", r.method).to_ascii_uppercase(),
                names.pattern(r.path, r.cut),
            ),
        };
        let key = Key {
            method,
            port: r.port,
            domain: r.domain.into(),
            program: r.program.into(),
            path,
        };
        self.0.entry(key).or_default().add(r);
    }

    /// Самые затратные пути, затем самые медленные; прочие — одной строкой.
    pub fn top(self) -> Vec<(Key, Group)> {
        let mut all: Vec<_> = self.0.into_iter().collect();
        all.sort_by_key(|(_, g)| core::cmp::Reverse(g.total_us));
        if all.len() > TOP {
            all[TOP..].sort_by_key(|(_, g)| core::cmp::Reverse(g.max_us));
        }
        if all.len() > TOP * 2 {
            let mut rest = Group::default();
            for (_, g) in all.drain(TOP * 2..) {
                rest.merge(g);
            }
            let key = Key {
                method: "-".into(),
                port: 0,
                domain: String::new(),
                program: String::new(),
                path: OTHER.into(),
            };
            all.push((key, rest));
        }
        all
    }
}

/// С какого времени память помнит все запросы, если `start_us` и `total_us` —
/// её самый ранний запрос. Записи идут по окончанию: когда прежние вытеснены
/// (`pushed_out`), долгий запрос начался раньше, чем помнятся остальные, и
/// отрезок от его начала занизил бы частоту.
pub fn since(pushed_out: bool, start_us: u64, total_us: u64) -> u64 {
    if pushed_out { start_us.saturating_add(total_us) } else { start_us }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_request_does_not_stretch_the_time() {
        // 2000 запросов по 1 мс за 0,4 с и один в 600 мс, законченный с ними.
        let all = (0..2000u64).map(|i| (1_000_000 + i * 200, 1_000)).chain([(500_000, 600_000)]);
        let first = |pushed_out| all.clone().map(|(start, total)| since(pushed_out, start, total)).min();
        assert_eq!(first(true), Some(1_001_000));
        assert_eq!(first(false), Some(500_000));
    }
    use alloc::format;

    fn done(path: &str, status: u16, marks: [u32; MARKS], total_us: u32) -> Finished<'_> {
        Finished {
            method: Method::Get,
            port: 80,
            domain: "",
            program: "app",
            status,
            completed: true,
            total_us,
            marks,
            path: path.as_bytes(),
            cut: false,
        }
    }

    #[test]
    fn only_words_of_a_path_are_shown() {
        let mut names = Names::default();
        for (path, shown) in [
            ("/", "/"),
            ("/orders", "/orders"),
            ("/api/v1/orders/1234/items", "/api/v1/orders/*/items"),
            ("/v12/oauth2/callback", "/v12/oauth2/callback"),
            ("/u/ivan42", "/u/*"),
            ("/u/a@b.example", "/u/*"),
            ("/u/%D0%98", "/u/*"),
            ("/reset/3fa85f64-5717-4562-b3fc-2c963f66afa6", "/reset/*"),
            ("/reset/QmFzZUxldHRlcnNPbmx5", "/reset/*"),
            ("/reset/averylongtokenwithoutanydigits", "/reset/*"),
            ("/assets/index-5f3d9c1a.js", "/assets/*.js"),
            ("/assets/jquery.min.js", "/assets/jquery.min.js"),
            ("/2026/12/24/", "/*/*/*/"),
            ("//a", "//a"),
            ("http://other.example/secret", "*"),
            ("*", "*"),
        ] {
            assert_eq!(names.pattern(path.as_bytes(), false), shown, "{path}");
        }
        assert_eq!(names.pattern(b"/u/\xff\x1b[2J", false), "/u/*");
        assert_eq!(names.pattern(b"/files/half-of-a-na", true), "/files/...");
    }

    #[test]
    fn names_are_limited() {
        let mut names = Names::default();
        let word = |i: usize| -> String {
            [i / 676, i / 26 % 26, i % 26].iter().map(|&d| (b'a' + d as u8) as char).collect()
        };
        for i in 0..CHILDREN {
            assert_eq!(names.pattern(format!("/user/{}", word(i)).as_bytes(), false), format!("/user/{}", word(i)));
        }
        assert_eq!(names.pattern(b"/user/zzz", false), "/user/*");
        assert_eq!(names.pattern(b"/user/aaa", false), "/user/aaa");
        for i in 0..5000 {
            names.pattern(format!("/{}/{}", word(i % 40), word(i)).as_bytes(), false);
        }
        assert!(names.count <= NAMES);
        assert_eq!(names.count, names.seen.values().map(BTreeSet::len).sum::<usize>());
    }

    #[test]
    fn time_goes_to_the_phase_that_took_it() {
        let mut g = Group::default();
        g.add(&done("/", 200, [10, 20, 0, 120, 130, 140, 900], 1000));
        assert_eq!(g.phases_us, [10, 10, 100, 10, 10, 760, 100]);
        // Программа не ответила в срок: ждали её, а не ответ клиенту.
        let mut g = Group::default();
        g.add(&done("/", 504, [10, 0, 0, 20, 30, 40, 0], 1_000_000));
        assert_eq!(g.phases_us[5], 999_960);
        assert_eq!((g.errors, g.phases_us[REPLY]), (1, 0));
        // Очередь не дождалась места.
        let mut g = Group::default();
        g.add(&done("/", 503, [10, 0, 0, 0, 0, 0, 0], 5000));
        assert_eq!(g.phases_us, [10, 0, 4990, 0, 0, 0, 0]);
        // Файл с диска: фаз нет, время — отдача.
        let mut g = Group::default();
        g.add(&done("/", 200, [0; MARKS], 70));
        assert_eq!(g.phases_us[REPLY], 70);
    }

    #[test]
    fn steps_cover_every_duration() {
        for us in [0, 1, 4, 5, 7, 8, 99, 1000, 250_000, 4_000_000, u32::MAX] {
            let top = step_top(step(us));
            assert!(top >= u64::from(us), "{us}: {top}");
            assert!(us < 4 || top as f64 <= f64::from(us) * 1.25, "{us}: {top}");
        }
    }

    #[test]
    fn paths_nobody_serves_are_not_shown() {
        let (mut names, mut d) = (Names::default(), Digest::default());
        d.add(&mut names, &done("/secret-one", 404, [1, 0, 0, 2, 3, 4, 5], 6));
        d.add(&mut names, &done("/secret-two", 429, [1, 0, 0, 0, 0, 0, 0], 6));
        d.add(&mut names, &done("/login", 401, [1, 0, 0, 2, 3, 4, 5], 6));
        let paths: Vec<String> = d.top().into_iter().map(|(key, _)| key.path).collect();
        assert_eq!(paths.len(), 3);
        for p in [NOT_FOUND, REFUSED, "/login"] {
            assert!(paths.iter().any(|x| x == p), "{p}: {paths:?}");
        }
        assert_eq!(names.count, 1);
    }

    #[test]
    fn domains_and_programs_are_told_apart() {
        let (mut names, mut d) = (Names::default(), Digest::default());
        for (domain, program) in [("a.example", "app"), ("b.example", "app"), ("b.example", "api"), ("a.example", "app")] {
            d.add(&mut names, &Finished { domain, program, ..done("/", 200, [0; MARKS], 5) });
        }
        let mut seen: Vec<_> = d.top().into_iter().map(|(k, g)| (k.domain, k.program, g.requests)).collect();
        seen.sort();
        let want = [("a.example", "app", 2), ("b.example", "api", 1), ("b.example", "app", 1)];
        assert_eq!(seen, want.map(|(d, p, n)| (d.into(), p.into(), n)));
    }

    #[test]
    fn a_rare_slow_path_stays_in_the_top() {
        let (mut names, mut d) = (Names::default(), Digest::default());
        for i in 0..200usize {
            let dir = (b'a' + (i / 26) as u8) as char;
            let name = (b'a' + (i % 26) as u8) as char;
            let path = format!("/{dir}/{name}");
            for _ in 0..100 {
                d.add(&mut names, &done(&path, 200, [0; MARKS], 1000));
            }
        }
        d.add(&mut names, &done("/report", 200, [0; MARKS], 90_000));
        let top = d.top();
        assert_eq!(top.len(), TOP * 2 + 1);
        assert!(top.iter().any(|(key, _)| key.path == "/report"));
        assert_eq!(top.last().unwrap().0.path, OTHER);
        assert_eq!(top.iter().map(|(_, g)| g.requests).sum::<u32>(), 20_001);
        assert_eq!(top.iter().flat_map(|(_, g)| g.latency()).map(|(_, n)| n).sum::<u32>(), 20_001);
    }
}
