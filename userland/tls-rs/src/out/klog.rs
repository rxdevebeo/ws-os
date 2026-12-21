//! Лог ядра (`/run/wsos/log`, `kernel/src/notify.rs`): предупреждения — в
//! каналы алертов, записи и вывод программ — в каналы лога. Читает его
//! только программа с `notify = true`.
//!
//! Никого не ждёт: пока приёмник недоступен, попытки идут с растущей паузой,
//! а непрочитанное ядро вытесняет из своего кольца — потеря видна строкой в
//! отправленном логе и метрикой `notify_lost_bytes`. Доставка — «хотя бы
//! раз»: после перезапуска последняя пачка может повториться.

use super::merge::Merge;
use super::policy::Kind;
use super::quota::{Charge, DAY, Spend};
use super::sink::{Sent, Sink};
use super::{Core, json, unix};
use crate::https::Res;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::time::Instant;
use wsos_logrec::{Format, Level, Record, segment};

pub const LOG: &str = "/run/wsos/log";
/// Заголовок чтения: позиция, потеряно, начало загрузки, адрес.
const HEADER: usize = 32;
/// Пачек лога за один просмотр (`Watch::scan`).
const MAX_SCAN_BATCHES: usize = 64;

/// Пачка записей от ядра.
struct Batch {
    next: u64,
    lost: u64,
    address: String,
    data: Vec<u8>,
}

fn read_at(log: &str, from: Option<u64>) -> Res<Batch> {
    let path = from.map_or_else(|| log.to_string(), |p| format!("{log}.{p}"));
    let mut data = std::fs::read(&path).map_err(|e| format!("{path}: {e}"))?;
    let word = |i: usize| {
        data.get(i * 8..i * 8 + 8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
            .ok_or_else(|| format!("{path}: no header"))
    };
    let (next, lost, address) = (word(0)?, word(1)?, word(3)?);
    data.drain(..HEADER);
    Ok(Batch {
        next,
        lost,
        address: std::net::Ipv4Addr::from(address as u32).to_string(),
        data,
    })
}

/// Кто докуда дочитал: ядро узнаёт позицию, до которой не нужно уже никому,
/// — с неё начнёт перезапущенный шлюз.
pub struct Cursor {
    log: String,
    state: Mutex<State>,
}

struct State {
    readers: Vec<Option<u64>>,
    told: u64,
    /// Байты потерь, ещё не переданные ядру.
    lost: u64,
}

impl Cursor {
    pub fn new(log: &str, readers: usize) -> Cursor {
        Cursor {
            log: log.into(),
            state: Mutex::new(State {
                readers: vec![None; readers],
                told: 0,
                lost: 0,
            }),
        }
    }

    fn at(&self, reader: usize, pos: Option<u64>, lost: u64) -> Res<()> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.readers[reader] = pos;
        s.lost += lost;
        let done = s.readers.iter().copied().reduce(|a, b| Some(a?.min(b?)));
        if let Some(pos) = done.flatten().filter(|&p| p > s.told || s.lost > 0) {
            std::fs::write(&self.log, format!("sent {pos} {}", s.lost))
                .map_err(|e| format!("{}: {e}", self.log))?;
            s.told = pos;
            s.lost = 0;
        }
        Ok(())
    }
}

/// Предупреждения и ошибки ядра — в каналы алертов.
pub struct Watch {
    reader: usize,
    /// Просмотрено до этой позиции.
    pos: Option<u64>,
    /// Потери считает отправка всего лога, если она есть.
    count_lost: bool,
}

impl Watch {
    pub fn new(reader: usize, count_lost: bool) -> Watch {
        Watch {
            reader,
            pos: None,
            count_lost,
        }
    }

    /// Выбирает из новых записей предупреждения ядра.
    ///
    /// Не больше `MAX_SCAN_BATCHES` пачек за раз: при потоке записей быстрее
    /// чтения отправка накопленного не ждёт конца лога.
    pub fn scan(&mut self, core: &Core, cursor: &Cursor, channels: &[&Merge]) -> Res<()> {
        let mut missed = 0;
        for _ in 0..MAX_SCAN_BATCHES {
            let batch = read_at(&cursor.log, self.pos)?;
            core.set_address(&batch.address);
            if batch.lost > 0 {
                let text = format!("out: {} bytes of the log were not examined", batch.lost);
                self.push(channels, &text, "null");
                missed += batch.lost;
            }
            let host = core.host();
            for r in segment::records(&batch.data) {
                // Вывод программ уровня не имеет: предупреждение ядра
                // программа не подделает.
                if r.level >= Level::Warning && r.output_of().is_none() {
                    let (mut text, mut json) = (String::new(), String::new());
                    let _ = r.write_text(&mut text);
                    line(&r, Format::Json, &host, &mut json);
                    self.push(channels, &text, json.trim_end());
                }
            }
            self.pos = Some(batch.next);
            if batch.data.is_empty() {
                break;
            }
        }
        let oldest = channels
            .iter()
            .filter_map(|m| m.with(None, |f| f.oldest()).flatten())
            .min();
        let missed = if self.count_lost { missed } else { 0 };
        cursor.at(self.reader, oldest.or(self.pos), missed)
    }

    fn push(&self, channels: &[&Merge], text: &str, json: &str) {
        for m in channels {
            // Позиции ещё нет только у первого чтения: ядро отдало его с
            // неотправленного места, и ноль этого места не сдвинет.
            let from = Some(self.pos.unwrap_or(0));
            m.with(None, |f| f.push(Instant::now(), from, text, json.into()));
        }
    }
}

/// Доля суточного предела лога, доступная выводу программ (три четверти): их
/// поток не вытесняет записи ядра.
fn output_share(limit: u64) -> u64 {
    limit / 4 * 3
}

/// Отправка лога строками.
pub struct Export {
    reader: usize,
    channel: usize,
    sink: Sink,
    /// Принято приёмником до этой позиции.
    pos: Option<u64>,
    /// Записей не отправлено: сверх суточного предела.
    skipped: u64,
}

impl Export {
    pub fn new(core: &Core, channel: usize, reader: usize) -> Export {
        Export {
            reader,
            channel,
            sink: Sink::new(&core.policy.channels[channel].name),
            pos: None,
            skipped: 0,
        }
    }

    /// Одна пачка. `true` — может быть ещё.
    pub fn step(&mut self, core: &Core, cursor: &Cursor) -> Res<bool> {
        if !self.sink.ready() {
            return Ok(false);
        }
        let batch = read_at(&cursor.log, self.pos)?;
        core.set_address(&batch.address);
        let (more, lost) = self.deliver(core, &batch);
        cursor.at(self.reader, self.pos, lost)?;
        Ok(more)
    }

    fn deliver(&mut self, core: &Core, batch: &Batch) -> (bool, u64) {
        let channel = &core.policy.channels[self.channel];
        let Kind::Lines {
            to,
            output_only,
            programs,
            logfmt,
            bytes_per_day,
        } = &channel.kind
        else {
            return (false, 0);
        };
        let format = if *logfmt {
            Format::Logfmt
        } else {
            Format::Json
        };
        let host = core.host();
        let key = format!("{}/bytes", channel.name);
        // Осталось на сегодня: всего и для вывода программ.
        let mut left = bytes_per_day.map(|limit| {
            let spent = core.store.with(|q| q.spent(&key, unix() / DAY));
            (
                limit.saturating_sub(spent),
                output_share(limit).saturating_sub(spent),
            )
        });
        let (mut lines, mut skipped) = (String::new(), self.skipped);
        for r in segment::records(&batch.data) {
            let program = r.output_of().map(|(name, _)| name);
            let wanted = match program {
                None => !output_only,
                Some(name) => programs.is_empty() || programs.iter().any(|p| is_of(name, p)),
            };
            if !wanted {
                continue;
            }
            let start = lines.len();
            line(&r, format, &host, &mut lines);
            let size = (lines.len() - start) as u64;
            if let Some((all, output)) = &mut left {
                if size > if program.is_some() { *output } else { *all } {
                    lines.truncate(start);
                    skipped += 1;
                    continue;
                }
                *all -= size;
                *output = output.saturating_sub(size);
            }
        }
        // Место пропуска видно и в самом логе приёмника.
        let mut body = String::new();
        if batch.lost > 0 {
            let text = format!("{} bytes of the log were lost here", batch.lost);
            note(&mut body, format, &host, &text);
        }
        if skipped > 0 && !lines.is_empty() {
            let text = format!("{skipped} records were skipped: over the daily limit");
            note(&mut body, format, &host, &text);
        }
        body.push_str(&lines);
        if body.is_empty() {
            self.pos = Some(batch.next);
            self.skipped = skipped;
            return (!batch.data.is_empty(), 0);
        }
        let kind = match format {
            Format::Json => "application/x-ndjson",
            _ => "text/plain; charset=utf-8",
        };
        let dropped = match self.sink.send(core, channel, to, kind, body.as_bytes()) {
            Sent::Yes => 0,
            Sent::Refused => batch.data.len() as u64,
            Sent::Later => return (false, 0),
        };
        if bytes_per_day.is_some() && !lines.is_empty() {
            // Уже отправлено: предел проверен выше, здесь только счёт.
            let spend = Spend {
                key,
                add: lines.len() as u64,
                limit: u64::MAX,
                over: String::new(),
            };
            let _ = core.store.take(&Charge {
                day: vec![spend],
                minute: None,
            });
        }
        self.skipped = if lines.is_empty() { skipped } else { 0 };
        self.pos = Some(batch.next);
        (true, batch.lost + dropped)
    }
}

/// Вывод программы `program` или её экземпляра: `app` и `app.0`.
fn is_of(name: &str, program: &str) -> bool {
    name.strip_prefix(program)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
}

/// Строка самого шлюза.
fn note(out: &mut String, format: Format, host: &str, text: &str) {
    let (host, text) = (json(host), json(text));
    let _ = match format {
        Format::Json => writeln!(
            out,
            "{{\"host\":{host},\"level\":\"warning\",\"subsystem\":\"out\",\"msg\":{text}}}"
        ),
        _ => writeln!(out, "host={host} level=warning subsystem=out msg={text}"),
    };
}

/// Запись NDJSON или logfmt с именем машины первым полем.
fn line(record: &Record, format: Format, host: &str, out: &mut String) {
    let mut text = String::new();
    let _ = record.write(format, &mut text);
    let _ = match format {
        Format::Json => write!(out, "{{\"host\":{},{}", json(host), &text[1..]),
        _ => write!(out, "host={} {text}", json(host)),
    };
}

#[cfg(test)]
mod tests {
    use super::super::server::tests::receiver;
    use super::super::{scratch, test_core};
    use super::*;
    use std::net::Ipv4Addr;
    use std::path::Path;
    use std::time::Duration;
    use wsos_logrec::Value;

    fn record(level: Level, subsystem: &str, message: &str, program: Option<&str>) -> Vec<u8> {
        let mut buf = [0u8; wsos_logrec::MAX_RECORD];
        let meta = wsos_logrec::Meta {
            level: Some(level),
            uptime_us: 1_500,
            unix_us: 2_500,
            subsystem,
        };
        let fields: Vec<(&str, Value<'_>)> = match program {
            Some(p) => vec![
                ("program", Value::Str(p)),
                ("pid", Value::U64(7)),
                ("stream", Value::Str("out")),
            ],
            None => Vec::new(),
        };
        let n = wsos_logrec::encode(&mut buf, &meta, format_args!("{message}"), &fields);
        buf[..n].to_vec()
    }

    /// Файл, как его отдаёт ядро.
    fn snapshot(path: &Path, next: u64, lost: u64, data: &[u8]) {
        let address = u64::from(u32::from(Ipv4Addr::new(10, 0, 0, 5)));
        let mut bytes: Vec<u8> = [next, lost, 0, address]
            .into_iter()
            .flat_map(u64::to_le_bytes)
            .collect();
        bytes.extend_from_slice(data);
        std::fs::write(path, bytes).unwrap();
    }

    fn rules(extra: &str) -> String {
        format!("[channel.c]\nto = \"secret:url\"\noverflow = \"merge\"\n{extra}\n")
    }

    #[test]
    fn warnings_of_the_kernel_reach_the_channel_and_output_does_not() {
        let dir = scratch("watch");
        let core = test_core(&dir, &rules("from = \"kernel\""));
        let log = dir.join("log");
        let data = [
            record(Level::Warning, "kernel", "disk full", None),
            record(Level::Info, "kernel", "boot ok", None),
            record(Level::Error, "kernel", "WARNING: evil", Some("evil")),
        ]
        .concat();
        snapshot(&log, 42, 7, &data);
        snapshot(&dir.join("log.42"), 42, 0, b"");
        let server = receiver(vec![204]);
        std::fs::write(dir.join("secrets/url"), format!("{}/hook", server.url)).unwrap();
        let m = Merge::new(&core, 0);
        let cursor = Cursor::new(log.to_str().unwrap(), 1);
        let mut watch = Watch::new(0, true);
        watch.scan(&core, &cursor, &[&m]).unwrap();
        // Ничего не отправлено: ядро узнаёт только о потере.
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "sent 0 7");
        assert_eq!(core.host(), "10.0.0.5");
        let later = Instant::now() + Duration::from_secs(6);
        m.step(&core, &mut Sink::new("c"), later);
        watch.scan(&core, &cursor, &[&m]).unwrap();
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "sent 42 0");
        let body = server.bodies().remove(0);
        assert!(body.contains("\"text\":\"WS-OS 10.0.0.5"), "{body}");
        assert!(body.contains("kernel: disk full"), "{body}");
        assert!(
            body.contains("7 bytes of the log were not examined"),
            "{body}"
        );
        assert!(
            !body.contains("evil") && !body.contains("boot ok"),
            "{body}"
        );

        std::fs::write(&log, b"short").unwrap();
        let error = Watch::new(0, true).scan(&core, &cursor, &[&m]).unwrap_err();
        assert!(error.contains("no header"), "{error}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Доставляет пачки по очереди; что получил сборщик.
    fn ship(name: &str, extra: &str, answers: usize, batches: &[(u64, Vec<u8>)]) -> Vec<String> {
        let dir = scratch(name);
        let core = test_core(&dir, &rules(extra));
        let server = receiver(vec![204; answers]);
        std::fs::write(dir.join("secrets/url"), format!("{}/in", server.url)).unwrap();
        let mut export = Export::new(&core, 0, 0);
        for (lost, data) in batches {
            let batch = Batch {
                next: 9,
                lost: *lost,
                address: String::new(),
                data: data.clone(),
            };
            export.deliver(&core, &batch);
        }
        let bodies = server.bodies();
        std::fs::remove_dir_all(&dir).unwrap();
        bodies
    }

    #[test]
    fn exports_json_and_logfmt_with_the_lost_marker() {
        let data = record(Level::Warning, "kernel", "disk full", None);
        let got = ship("json", "from = \"log\"", 1, &[(12, data.clone())]);
        let rows: Vec<_> = got[0].lines().collect();
        assert_eq!(
            rows[0],
            "{\"host\":\"edge\",\"level\":\"warning\",\"subsystem\":\"out\",\"msg\":\"12 bytes of the log were lost here\"}"
        );
        assert!(
            rows[1].starts_with("{\"host\":\"edge\",\"time\":"),
            "{}",
            rows[1]
        );
        assert!(rows[1].contains("\"msg\":\"disk full\""));
        let extra = "from = \"log\"\nformat = \"logfmt\"";
        let got = ship("logfmt", extra, 1, &[(3, data)]);
        let rows: Vec<_> = got[0].lines().collect();
        assert_eq!(
            rows[0],
            "host=\"edge\" level=warning subsystem=out msg=\"3 bytes of the log were lost here\""
        );
        assert!(rows[1].starts_with("host=\"edge\" time="), "{}", rows[1]);
        assert!(rows[1].contains("msg=\"disk full\""));
    }

    #[test]
    fn output_of_named_programs_only() {
        let data = [
            record(Level::Info, "kernel", "boot ok", None),
            record(Level::Info, "app", "mine", Some("shop")),
            record(Level::Info, "app", "instance", Some("shop.1")),
            record(Level::Info, "app", "other", Some("shopping")),
        ]
        .concat();
        let extra = "from = \"output\"\nprograms = [\"shop\"]";
        let got = ship("output", extra, 1, &[(0, data)]);
        assert_eq!(got[0].lines().count(), 2, "{}", got[0]);
        assert!(got[0].contains("mine") && got[0].contains("instance"));
    }

    #[test]
    fn over_the_daily_limit_output_gives_way_to_the_kernel() {
        let long = "x".repeat(1000);
        let flood: Vec<u8> = (0..1200)
            .flat_map(|_| record(Level::Info, "app", &long, Some("shop")))
            .collect();
        let records = segment::records(&flood).count();
        let kernel = record(Level::Warning, "kernel", "disk full", None);
        let extra = "from = \"log\"\nmib_per_day = 1";
        let batches = [(0, flood.clone()), (0, flood), (0, kernel)];
        let got = ship("daily", extra, 2, &batches);
        // Записи сверх предела посчитаны уже в первой пачке.
        let sent = got[0].lines().count() - 1;
        assert!((400..786).contains(&sent), "3/4 of a MiB: {sent}");
        assert!(got[0].len() < (1 << 20) * 3 / 4 + 200);
        let first = format!("{} records were skipped", records - sent);
        assert!(got[0].starts_with(&note_of(&first)), "{first}");
        let second = format!("{records} records were skipped");
        assert!(got[1].starts_with(&note_of(&second)), "{}", got[1]);
        assert!(got[1].contains("disk full"));
    }

    fn note_of(text: &str) -> String {
        let mut out = String::new();
        let text = format!("{text}: over the daily limit");
        note(&mut out, Format::Json, "edge", &text);
        out
    }

    #[test]
    fn the_position_moves_only_after_the_collector_took_everything() {
        let dir = scratch("cursor");
        let core = test_core(&dir, &rules("from = \"log\""));
        let log = dir.join("log");
        let data = record(Level::Error, "kernel", "panic", None);
        snapshot(&log, 5, 0, &data);
        let server = receiver(vec![503, 400]);
        std::fs::write(dir.join("secrets/url"), format!("{}/in", server.url)).unwrap();
        let cursor = Cursor::new(log.to_str().unwrap(), 2);
        let mut export = Export::new(&core, 0, 0);
        assert!(!export.step(&core, &cursor).unwrap());
        assert_eq!(export.pos, None);
        assert!(
            !export.step(&core, &cursor).unwrap(),
            "waits after a failure"
        );
        export.sink.retry_now();
        assert!(export.step(&core, &cursor).unwrap());
        assert_eq!(export.pos, Some(5));
        // Второй читатель ещё ничего не отправил: ядро не узнаёт ничего.
        assert!(!std::fs::read(&log).unwrap().starts_with(b"sent"));
        cursor.at(1, Some(3), 0).unwrap();
        let told = std::fs::read_to_string(&log).unwrap();
        assert_eq!(told, format!("sent 3 {}", data.len()), "refused is lost");
        let bodies = server.bodies();
        assert_eq!(bodies[0], bodies[1]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
