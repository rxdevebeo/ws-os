//! Канал `merge` для алертов: одинаковые сообщения (с точностью до чисел)
//! уходят одним, с числом; сообщений в час — не больше предела. Сверх него
//! ничего не теряется: сообщения ждут и продолжают склеиваться.
//!
//! У каждого источника — ядра и каждой программы — своя таблица и свой
//! предел: поток ошибок приложения не вытесняет предупреждения ядра.

use super::policy::Kind;
use super::quota::HOUR;
use super::sink::{Sent, Sink};
use super::{Core, json, unix};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Сообщения копятся столько до отправки: сбой — это обычно несколько строк.
const GATHER: Duration = Duration::from_secs(5);
/// Разных сообщений в таблице источника.
const MAX_GROUPS: usize = 1000;
/// Байт в таблице источника: [`MAX_GROUPS`] длинных записей с образцами заняли
/// бы больше половины памяти шлюза.
const MAX_BYTES: usize = 1 << 20;
/// Одинаковых целиком, дальше — число.
const SAMPLES: usize = 3;
/// Разных сообщений в одном.
const MAX_EVENTS: usize = 20;
/// Знаков текста без последних строк об ожидающих и пропущенных ([`length`]):
/// с ними — меньше 2000. Длиннее Discord не принимает, а отказ 400 —
/// окончательный: алерты пропали бы.
const MAX_TEXT: usize = 1800;
const MAX_LINE: usize = 400;
const MAX_KEY: usize = 200;

struct Sample {
    text: String,
    /// Запись целиком.
    json: String,
}

impl Sample {
    fn bytes(&self) -> usize {
        self.text.len() + self.json.len()
    }
}

/// Одинаковые сообщения.
struct Group {
    samples: Vec<Sample>,
    /// Ещё не сообщено.
    fresh: u64,
    /// О таких уже сообщали.
    told: Option<Instant>,
    /// Порядок появления.
    order: u64,
    /// Место в логе ядра, с которого читать заново, если не отправлено.
    from: Option<u64>,
}

impl Group {
    fn bytes(&self) -> usize {
        self.samples.iter().map(Sample::bytes).sum()
    }

    fn is_due(&self, now: Instant, repeat: Duration) -> bool {
        self.fresh > 0 && self.told.is_none_or(|t| now.duration_since(t) >= repeat)
    }

    /// Строки сообщения: `shown` образцов и число.
    fn lines(&self, who: &str, shown: usize) -> String {
        let mut text = String::new();
        for s in self.samples.iter().take(shown) {
            let _ = write!(text, "\n{who}{}", s.text);
        }
        if self.told.is_some() {
            let _ = write!(text, " ({} more since the last message)", self.fresh);
        } else if self.fresh > shown as u64 {
            let _ = write!(text, " ({} times)", self.fresh);
        }
        text
    }
}

pub struct Feed {
    /// Программа; `None` — ядро.
    source: Option<String>,
    groups: HashMap<String, Group>,
    /// Сумма [`Group::bytes`].
    bytes: usize,
    /// Не поместилось в таблицу.
    skipped: u64,
    order: u64,
    gather_until: Instant,
}

/// Сообщение и что в него вошло: ключ, число, образцов.
struct Message {
    parts: Vec<(String, u64, usize)>,
    skipped: u64,
    body: String,
}

impl Feed {
    fn new(source: Option<String>) -> Feed {
        Feed {
            source,
            groups: HashMap::new(),
            bytes: 0,
            skipped: 0,
            order: 0,
            gather_until: Instant::now(),
        }
    }

    pub fn push(&mut self, now: Instant, from: Option<u64>, text: &str, json: String) {
        let text = one_line(text);
        let key = key(&text);
        if !self.groups.contains_key(&key) {
            // Первое новое после затишья: подождать остальных.
            if self.groups.values().all(|g| g.fresh == 0) {
                self.gather_until = now + GATHER;
            }
            if self.groups.len() >= MAX_GROUPS && !self.evict() {
                self.skipped += 1;
                return;
            }
        }
        let sample = Sample { text, json };
        let has_room = self.bytes + sample.bytes() <= MAX_BYTES;
        // Без единого образца сообщать было бы нечего; без второго остаётся число.
        if !has_room && self.groups.get(&key).is_none_or(|g| g.samples.is_empty()) {
            self.skipped += 1;
            return;
        }
        self.order += 1;
        let order = self.order;
        let g = self.groups.entry(key).or_insert_with(|| Group {
            samples: Vec::new(),
            fresh: 0,
            told: None,
            order,
            from,
        });
        g.fresh += 1;
        if has_room && g.samples.len() < SAMPLES {
            self.bytes += sample.bytes();
            g.samples.push(sample);
        }
    }

    /// Освобождает место за счёт того, о чём уже сообщили.
    fn evict(&mut self) -> bool {
        let old = self
            .groups
            .iter()
            .filter(|(_, g)| g.fresh == 0)
            .min_by_key(|(_, g)| g.told)
            .map(|(k, _)| k.clone());
        old.is_some_and(|k| self.groups.remove(&k).is_some())
    }

    /// Начало лога, который ещё понадобится: первое неотправленное сообщение.
    pub fn oldest(&self) -> Option<u64> {
        self.groups.values().filter_map(|g| g.from).min()
    }

    fn due(&self, now: Instant, repeat: Duration) -> bool {
        now >= self.gather_until && self.groups.values().any(|g| g.is_due(now, repeat))
    }

    fn compose(&self, now: Instant, repeat: Duration, host: &str) -> Message {
        let mut due: Vec<(&String, &Group)> = self
            .groups
            .iter()
            .filter(|(_, g)| g.is_due(now, repeat))
            .collect();
        due.sort_by_key(|(_, g)| g.order);
        let mut text = format!("WS-OS {host}");
        if let Some(program) = &self.source {
            let _ = write!(text, ", program {program}");
        }
        // Строка начинается с имени программы: её слова не выдать за слова
        // ядра и внутри сообщения.
        let who = self
            .source
            .as_ref()
            .map_or(String::new(), |p| format!("[{p}] "));
        let (mut parts, mut events, mut groups) = (Vec::new(), Vec::new(), Vec::new());
        for (key, g) in &due {
            if parts.len() >= MAX_EVENTS {
                break;
            }
            // Не помещаются все образцы — меньше: числа в них и так разные, а
            // слова одни.
            let most = if g.told.is_some() { 1 } else { g.samples.len() };
            let room = MAX_TEXT.saturating_sub(length(&text));
            let mut lines = g.lines(&who, most);
            for shown in (1..most).rev() {
                if length(&lines) <= room {
                    break;
                }
                lines = g.lines(&who, shown);
            }
            // Один образец помещается в пустое сообщение всегда.
            if length(&lines) > room && !parts.is_empty() {
                break;
            }
            text.push_str(&lines);
            events.extend(g.samples.iter().map(|s| s.json.as_str()));
            groups.push(format!(
                "{{\"text\":{},\"count\":{}}}",
                json(g.samples.first().map_or("", |s| &s.text)),
                g.fresh
            ));
            parts.push(((*key).clone(), g.fresh, g.samples.len()));
        }
        if due.len() > parts.len() {
            let _ = write!(text, "\n({} other messages wait)", due.len() - parts.len());
        }
        if self.skipped > 0 {
            let _ = write!(
                text,
                "\n({} skipped: too many different ones)",
                self.skipped
            );
        }
        let text = json(&text);
        let source = match &self.source {
            Some(p) => format!("\"source\":\"program\",\"program\":{}", json(p)),
            None => "\"source\":\"kernel\"".into(),
        };
        let body = format!(
            "{{\"text\":{text},\"content\":{text},\"host\":{},{source},\"groups\":[{}],\"skipped\":{},\"events\":[{}]}}",
            json(host),
            groups.join(","),
            self.skipped,
            events.join(",")
        );
        Message {
            parts,
            skipped: self.skipped,
            body,
        }
    }

    /// Сообщение принято. Пришедшее, пока оно отправлялось, остаётся.
    fn commit(&mut self, m: &Message, now: Instant, repeat: Duration) {
        for (key, count, samples) in &m.parts {
            if let Some(g) = self.groups.get_mut(key) {
                g.fresh -= count;
                self.bytes -= g.samples.drain(..samples).map(|s| s.bytes()).sum::<usize>();
                g.told = Some(now);
                g.from = None;
            }
        }
        self.skipped -= m.skipped;
        self.groups
            .retain(|_, g| g.fresh > 0 || g.told.is_some_and(|t| now.duration_since(t) < repeat));
    }
}

/// Текст одной строкой: новая строка внутри выглядела бы в сообщении
/// отдельной записью.
fn one_line(text: &str) -> String {
    let clean = text
        .trim()
        .chars()
        .map(|c| if is_hidden(c) { ' ' } else { c });
    clean.take(MAX_LINE).collect()
}

/// Длина, как её считает самый строгий получатель: знак вне основной
/// плоскости Unicode — за два.
fn length(text: &str) -> usize {
    text.encode_utf16().count()
}

/// Управляющие и невидимые знаки: разрывы строк, смена направления письма.
fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}'
                | '\u{feff}'
                | '\u{e0000}'..='\u{e007f}'
        )
}

/// Сообщение без чисел: каждое число — `#`.
fn key(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars().take(MAX_KEY) {
        match c {
            '0'..='9' if out.ends_with('#') => {}
            '0'..='9' => out.push('#'),
            c => out.push(c),
        }
    }
    out
}

/// Канал: источники и их предел.
pub struct Merge {
    /// Номер канала в правилах.
    pub channel: usize,
    /// Ядро, если оно пишет в канал, — первым.
    feeds: Vec<Mutex<Feed>>,
}

impl Merge {
    pub fn new(core: &Core, channel: usize) -> Merge {
        let kernel = matches!(
            core.policy.channels[channel].kind,
            Kind::Merge { kernel: true, .. }
        );
        let programs = core
            .policy
            .apps
            .iter()
            .filter(|a| a.channels.contains(&channel))
            .map(|a| Some(a.name.clone()));
        Merge {
            channel,
            feeds: kernel
                .then_some(None)
                .into_iter()
                .chain(programs)
                .map(|source| Mutex::new(Feed::new(source)))
                .collect(),
        }
    }

    /// Источник канала: программа или ядро (`None`).
    pub fn with<T>(&self, source: Option<&str>, f: impl FnOnce(&mut Feed) -> T) -> Option<T> {
        self.feeds
            .iter()
            .find_map(|feed| {
                let feed = feed.lock().unwrap_or_else(|e| e.into_inner());
                (feed.source.as_deref() == source).then_some(feed)
            })
            .map(|mut feed| f(&mut feed))
    }

    /// Один проход: отправить всё, что пора и можно.
    pub fn step(&self, core: &Core, sink: &mut Sink, now: Instant) {
        let channel = &core.policy.channels[self.channel];
        let Kind::Merge {
            to,
            per_hour,
            repeat_s,
            ..
        } = &channel.kind
        else {
            return;
        };
        let repeat = Duration::from_secs(*repeat_s);
        for feed in &self.feeds {
            if !sink.ready() {
                return;
            }
            let lock = || feed.lock().unwrap_or_else(|e| e.into_inner());
            let (message, key) = {
                let feed = lock();
                let key = quota_key(&channel.name, feed.source.as_deref());
                if !feed.due(now, repeat) || core.store.with(|q| q.hour(&key, unix())) >= *per_hour
                {
                    continue;
                }
                (feed.compose(now, repeat, &core.host()), key)
            };
            let sent = sink.send(
                core,
                channel,
                to,
                "application/json",
                message.body.as_bytes(),
            );
            if sent != Sent::Later {
                core.store.sent_now(&key);
                lock().commit(&message, now, repeat);
            }
        }
    }

    /// Строки для команды `out`.
    pub fn status(&self, core: &Core, out: &mut String) {
        let channel = &core.policy.channels[self.channel];
        let Kind::Merge { per_hour, .. } = &channel.kind else {
            return;
        };
        for feed in &self.feeds {
            let feed = feed.lock().unwrap_or_else(|e| e.into_inner());
            let source = feed.source.as_deref();
            let key = quota_key(&channel.name, source);
            let sent = core.store.with(|q| q.hour(&key, unix()));
            let waiting: u64 = feed.groups.values().map(|g| g.fresh).sum();
            let _ = writeln!(
                out,
                "{}: from {}: {sent} of {per_hour} messages in the last {} min, {waiting} alerts wait",
                channel.name,
                source.unwrap_or("the kernel"),
                HOUR / 60
            );
        }
    }
}

/// `@` в имени программы быть не может: программа `kernel` — не ядро.
fn quota_key(channel: &str, source: Option<&str>) -> String {
    format!("{channel}/{}", source.unwrap_or("@kernel"))
}

#[cfg(test)]
mod tests {
    use super::super::server::tests::receiver;
    use super::super::{scratch, test_core};
    use super::*;

    const RULES: &str = r#"
[app.shop]
listen = 7001
channels = ["alerts"]

[app.kernel]
listen = 7002
channels = ["alerts"]

[channel.alerts]
to = "secret:url"
overflow = "merge"
from = "kernel"
per_hour = 3
repeat = "10m"
"#;

    /// Сумма `count` у групп, текст которых начинается с `text`.
    fn count(bodies: &[String], text: &str) -> u64 {
        bodies
            .iter()
            .flat_map(|b| b.split("{\"text\":\"").skip(2))
            .filter(|g| g.starts_with(text))
            .filter_map(|g| {
                g.split_once("\"count\":")?
                    .1
                    .split('}')
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
            .sum()
    }

    fn push(m: &Merge, source: Option<&str>, at: Instant, text: &str) {
        m.with(source, |f| f.push(at, None, text, "{}".into()))
            .expect("a source of the channel");
    }

    /// 50 тысяч одинаковых ошибок за минуту: сообщений не больше предела,
    /// число верное, предупреждение ядра доходит.
    #[test]
    fn a_burst_becomes_a_few_messages_with_the_right_count() {
        let dir = scratch("burst");
        let core = test_core(&dir, RULES);
        let server = receiver(vec![204; 3]);
        std::fs::write(dir.join("secrets/url"), format!("{}/hook", server.url)).unwrap();
        let m = Merge::new(&core, 0);
        let mut sink = Sink::new("alerts");
        let start = Instant::now();
        for i in 0..50_000u64 {
            let at = start + Duration::from_micros(i * 1200);
            push(
                &m,
                Some("shop"),
                at,
                &format!("order {i} failed: no database"),
            );
            if i == 30_000 {
                push(&m, None, at, "volume: 80% full");
            }
            if i % 500 == 0 {
                m.step(&core, &mut sink, at);
            }
        }
        // О повторах — не чаще `repeat`, но и без новых событий.
        for later in [120, 700, 1400] {
            m.step(&core, &mut sink, start + Duration::from_secs(later));
        }
        let bodies = server.bodies();
        assert_eq!(count(&bodies, "order "), 50_000);
        assert_eq!(count(&bodies, "volume: 80"), 1);
        assert!(bodies[0].contains("WS-OS edge, program shop\\u000a[shop] order 0 failed"));
        assert!(bodies[1].contains("\"source\":\"kernel\"") && !bodies[1].contains("[shop]"));
        assert!(bodies[2].contains("more since the last message)"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_limit_holds_per_source_and_nothing_is_lost_over_it() {
        let dir = scratch("limit");
        let core = test_core(&dir, RULES);
        let server = receiver(vec![204; 5]);
        std::fs::write(dir.join("secrets/url"), format!("{}/hook", server.url)).unwrap();
        let m = Merge::new(&core, 0);
        let mut sink = Sink::new("alerts");
        let mut at = Instant::now();
        // Каждый раз новое сообщение: склеивать нечего.
        for word in ["alpha", "beta", "gamma", "delta", "epsilon"] {
            at += Duration::from_secs(10);
            push(&m, Some("shop"), at, word);
            at += Duration::from_secs(10);
            m.step(&core, &mut sink, at);
        }
        let waiting = m.with(Some("shop"), |f| {
            f.groups.values().filter(|g| g.fresh > 0).count()
        });
        assert_eq!(waiting, Some(2), "over the limit messages wait");
        // Программа с именем kernel и ядро считаются отдельно.
        push(&m, None, at, "from the kernel");
        push(&m, Some("kernel"), at, "from a program");
        m.step(&core, &mut sink, at + Duration::from_secs(10));
        let bodies = server.bodies();
        assert!(bodies[3].contains("\"source\":\"kernel\""));
        assert!(bodies[4].contains("\"program\":\"kernel\""));
        let mut status = String::new();
        m.status(&core, &mut status);
        assert!(
            status.contains("alerts: from shop: 3 of 3 messages"),
            "{status}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_failed_message_is_kept_and_sent_again() {
        let dir = scratch("kept");
        let core = test_core(&dir, RULES);
        let server = receiver(vec![503, 204]);
        std::fs::write(dir.join("secrets/url"), format!("{}/hook", server.url)).unwrap();
        let m = Merge::new(&core, 0);
        let mut sink = Sink::new("alerts");
        let at = Instant::now();
        for (from, text) in [(7, "disk 10"), (8, "disk 200")] {
            m.with(None, |f| {
                f.push(at, Some(from), text, format!("{{\"id\":{from}}}"));
            });
        }
        let later = at + Duration::from_secs(6);
        m.step(&core, &mut sink, later);
        assert_eq!(m.with(None, |f| f.oldest()), Some(Some(7)));
        sink.retry_now();
        m.step(&core, &mut sink, later);
        assert_eq!(m.with(None, |f| f.oldest()), Some(None));
        let bodies = server.bodies();
        assert_eq!(bodies[0], bodies[1]);
        assert!(bodies[1].contains("\"events\":[{\"id\":7},{\"id\":8}]"));
        assert_eq!(count(&bodies[1..], "disk"), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_table_is_bounded_and_long_messages_are_split() {
        let now = Instant::now();
        let hour = Duration::from_secs(3600);
        let mut f = Feed::new(Some("shop".into()));
        let name = |i: usize| -> String {
            (0..3)
                .map(|p| char::from(b'a' + (i / 26usize.pow(p) % 26) as u8))
                .collect()
        };
        for i in 0..MAX_GROUPS + 5 {
            f.push(now, None, &name(i), "{}".into());
        }
        assert_eq!((f.groups.len(), f.skipped), (MAX_GROUPS, 5));
        let m = f.compose(now, hour, "edge");
        assert_eq!(m.parts.len(), MAX_EVENTS);
        assert!(m.body.contains("(980 other messages wait)"));
        assert!(m.body.contains("(5 skipped: too many different ones)"));
        f.commit(&m, now, hour);
        assert_eq!(f.skipped, 0);
        // Место освобождает то, о чём уже сообщили.
        f.push(now, None, "one more", "{}".into());
        assert_eq!((f.groups.len(), f.skipped), (MAX_GROUPS, 0));

        // Длинные записи: предел — по байтам, а отправленное место возвращает.
        let mut f = Feed::new(Some("shop".into()));
        for i in 0..200 {
            f.push(now, None, &name(i), "x".repeat(16 << 10));
        }
        assert!(f.bytes <= MAX_BYTES && f.groups.len() == 63 && f.skipped == 137);
        f.push(now, None, &name(0), "x".repeat(16 << 10));
        assert_eq!((f.groups[&name(0)].fresh, f.groups[&name(0)].samples.len()), (2, 1));
        while f.groups.values().any(|g| g.fresh > 0) {
            let m = f.compose(now, hour, "edge");
            f.commit(&m, now, hour);
        }
        assert_eq!(f.bytes, 0);

        let mut f = Feed::new(None);
        for i in 0..10 {
            let text = format!("{} {}", name(i), "x".repeat(900));
            f.push(now, None, &text, "{}".into());
        }
        let m = f.compose(now, hour, "edge");
        assert_eq!(m.parts.len(), 4, "400 characters a line, 1800 in all");
    }

    /// Текст готового сообщения.
    fn text(m: &Message) -> String {
        let v = m.body.strip_prefix("{\"text\":").unwrap();
        let end = v.find(",\"content\":").unwrap();
        let (mut out, mut rest) = (String::new(), v[1..end - 1].chars());
        while let Some(c) = rest.next() {
            match c {
                '\\' => match rest.next() {
                    Some('u') => {
                        let code: String = rest.by_ref().take(4).collect();
                        let code = u32::from_str_radix(&code, 16).unwrap();
                        out.push(char::from_u32(code).unwrap());
                    }
                    c => out.extend(c),
                },
                c => out.push(c),
            }
        }
        out
    }

    /// Discord отвечает на текст длиннее 2000 знаков 400, и алерты пропали бы.
    #[test]
    fn a_message_never_exceeds_what_the_receiver_takes() {
        let now = Instant::now();
        let hour = Duration::from_secs(3600);
        let host = "h".repeat(63);
        for fill in ["x", "ж", "\u{1f525}"] {
            for repeats in 1..=4u64 {
                let mut f = Feed::new(Some("p".repeat(32)));
                f.skipped = u64::MAX / 2;
                for i in 0..12 {
                    let word = char::from(b'a' + i);
                    for n in 0..repeats {
                        let text = format!("{word} {n} {}", fill.repeat(150 + 60 * usize::from(i)));
                        f.push(now, None, &text, "{}".into());
                    }
                }
                let mut told = 0;
                while f.groups.values().any(|g| g.fresh > 0) {
                    let m = f.compose(now, hour, &host);
                    let text = text(&m);
                    assert!(length(&text) < 2000, "{} of {fill}, {repeats}", length(&text));
                    assert!(!m.parts.is_empty());
                    told += m.parts.iter().map(|p| p.1).sum::<u64>();
                    f.commit(&m, now, hour);
                }
                assert_eq!(told, 12 * repeats, "nothing is lost");
            }
        }
    }

    #[test]
    fn program_text_stays_one_line() {
        assert_eq!(one_line(" a\nWS-OS edge\r\n\u{202e}b "), "a WS-OS edge   b");
        assert_eq!(key("order 15 of 7: 0x1f"), "order # of #: #x#f");
        assert_eq!(key("order 9 of 12345: 0x9f"), "order # of #: #x#f");
    }
}
