//! Квоты каналов и их файл на томе. Суточное — по дням UTC, часовое — за
//! последние 60 минут: оба переживают перезапуск. Минутное — запас, который
//! пополняется равномерно.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Mutex;
use std::time::Instant;

pub const HOUR: u64 = 3600;
pub const DAY: u64 = 24 * HOUR;

/// Отказ программе: код, причина, через сколько секунд повторить.
#[derive(Debug, PartialEq, Eq)]
pub struct Denied {
    pub status: u16,
    pub why: String,
    pub retry_after: Option<u64>,
}

impl Denied {
    pub fn new(status: u16, why: impl Into<String>) -> Denied {
        Denied {
            status,
            why: why.into(),
            retry_after: None,
        }
    }

    pub fn retry(self, seconds: u64) -> Denied {
        Denied {
            retry_after: Some(seconds),
            ..self
        }
    }
}

/// Трата за сутки.
#[derive(Debug)]
pub struct Spend {
    pub key: String,
    pub add: u64,
    pub limit: u64,
    /// Причина отказа.
    pub over: String,
}

/// Всё, что тратит один запрос: либо целиком, либо ничего.
#[derive(Debug, Default)]
pub struct Charge {
    pub day: Vec<Spend>,
    /// Ключ и предел в минуту.
    pub minute: Option<(String, u64)>,
}

impl Charge {
    /// Трата программы `app` в канале, куда пишут `writers` программ: у каждой
    /// равная доля пределов, чужую она не займёт. Общий счёт суток остаётся:
    /// число программ меняется с выпуском, а предел канала — нет. Доля в
    /// минуту — без общего счёта: доли вместе не больше предела.
    pub fn of_app(self, app: &str, writers: usize) -> Charge {
        if writers < 2 {
            return self;
        }
        let share = |limit: u64| limit / writers as u64;
        // Ключ — `КАНАЛ/…`; `@` в именах не бывает.
        let own = |key: &str| {
            let (channel, rest) = key.split_once('/').unwrap_or((key, ""));
            format!("{channel}@{app}/{rest}")
        };
        let mine = self.day.iter().map(|s| Spend {
            key: own(&s.key),
            add: s.add,
            limit: share(s.limit),
            over: format!("{} (the share of {app})", s.over),
        });
        let mut day: Vec<Spend> = mine.collect();
        day.extend(self.day);
        Charge {
            day,
            minute: self.minute.map(|(key, n)| (own(&key), share(n))),
        }
    }
}

#[derive(Debug, Default)]
pub struct Quotas {
    day: u64,
    /// `канал/что` → потрачено за `day`.
    spent: BTreeMap<String, u64>,
    /// `канал/источник` → когда отправлено, секунды Unix, за последний час.
    hours: BTreeMap<String, VecDeque<u64>>,
    minute: HashMap<String, (f64, Instant)>,
    dirty: bool,
}

impl Quotas {
    /// Часы, переведённые назад, не возвращают потраченное.
    fn roll(&mut self, day: u64) {
        if day > self.day {
            self.day = day;
            self.spent.clear();
        }
    }

    pub fn spent(&mut self, key: &str, day: u64) -> u64 {
        self.roll(day);
        self.spent.get(key).copied().unwrap_or(0)
    }

    pub fn take(&mut self, charge: &Charge, day: u64, now: Instant) -> Result<(), Denied> {
        let mut add: Vec<(String, u64)> = Vec::new();
        for s in &charge.day {
            let sum = self
                .spent(&s.key, day)
                .checked_add(s.add)
                .filter(|sum| *sum <= s.limit)
                .ok_or_else(|| Denied::new(429, s.over.clone()).retry(HOUR))?;
            add.push((s.key.clone(), sum));
        }
        if let Some((key, per_minute)) = &charge.minute {
            let rate = *per_minute as f64;
            let (left, at) = self.minute.get(key).copied().unwrap_or((rate, now));
            let gained = now.saturating_duration_since(at).as_secs_f64() * rate / 60.0;
            let left = (left + gained).min(rate);
            if left < 1.0 {
                return Err(Denied::new(429, "too many requests per minute")
                    .retry(60u64.div_ceil((*per_minute).max(1))));
            }
            self.minute.insert(key.clone(), (left - 1.0, now));
        }
        self.dirty |= !add.is_empty();
        self.spent.extend(add);
        Ok(())
    }

    /// Поправляет трату дня `day` до настоящей. Настоящая бывает и больше
    /// списанной, и предела тоже: тогда не пройдёт следующий запрос.
    pub fn correct(&mut self, spend: &Spend, actual: u64, day: u64) {
        self.roll(day);
        // Сутки сменились — списанного на счёте уже нет.
        if day != self.day {
            return;
        }
        if let Some(sum) = self.spent.get_mut(&spend.key) {
            *sum = sum.saturating_sub(spend.add).saturating_add(actual);
            self.dirty = true;
        }
    }

    /// Сколько отправлено за последний час.
    pub fn hour(&mut self, key: &str, unix: u64) -> u64 {
        let Some(sent) = self.hours.get_mut(key) else {
            return 0;
        };
        for t in sent.iter_mut() {
            // Часы перевели назад: отметка из будущего считается свежей.
            *t = (*t).min(unix);
        }
        while sent.front().is_some_and(|t| unix - t >= HOUR) {
            sent.pop_front();
        }
        sent.len() as u64
    }

    pub fn sent_now(&mut self, key: &str, unix: u64) {
        self.hours.entry(key.into()).or_default().push_back(unix);
        self.dirty = true;
    }

    fn text(&self) -> String {
        let mut t = format!("day {}\n", self.day);
        for (k, v) in &self.spent {
            t.push_str(&format!("{k} {v}\n"));
        }
        for (k, sent) in self.hours.iter().filter(|(_, s)| !s.is_empty()) {
            t.push_str(&format!("hour {k}"));
            for at in sent {
                t.push_str(&format!(" {at}"));
            }
            t.push('\n');
        }
        t
    }

    fn parse(text: &str) -> Result<Quotas, String> {
        let mut q = Quotas::default();
        let mut day = false;
        for (i, line) in text.lines().enumerate() {
            let damaged = || format!("line {}: damaged", i + 1);
            if let Some(rest) = line.strip_prefix("hour ").filter(|_| i > 0) {
                let (key, times) = rest.split_once(' ').ok_or_else(damaged)?;
                let times: Result<_, _> = times.split(' ').map(str::parse).collect();
                q.hours.insert(key.into(), times.map_err(|_| damaged())?);
                continue;
            }
            let (key, value) = line
                .rsplit_once(' ')
                .and_then(|(k, v)| Some((k, v.parse::<u64>().ok()?)))
                .filter(|(k, _)| (*k == "day") == (i == 0))
                .ok_or_else(damaged)?;
            if i == 0 {
                q.day = value;
                day = true;
            } else {
                q.spent.insert(key.into(), value);
            }
        }
        // Пустой файл — не «ничего не потрачено».
        day.then_some(q).ok_or_else(|| "empty".into())
    }
}

/// Квоты и файл, где они лежат.
pub struct Store {
    quotas: Mutex<Quotas>,
    path: String,
    /// Файл не прочитан: потраченное неизвестно. Алерты уходят и так, а всё,
    /// у чего есть суточная квота, — отказ.
    pub broken: Option<String>,
}

impl Store {
    pub fn open(path: String) -> Store {
        let (quotas, broken) = match std::fs::read_to_string(&path) {
            Ok(text) => match Quotas::parse(&text) {
                Ok(q) => (q, None),
                Err(e) => (Quotas::default(), Some(format!("{path}: {e}"))),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Quotas::default(), None),
            Err(e) => (Quotas::default(), Some(format!("{path}: {e}"))),
        };
        Store {
            quotas: Mutex::new(quotas),
            path,
            broken,
        }
    }

    pub fn with<T>(&self, f: impl FnOnce(&mut Quotas) -> T) -> T {
        f(&mut self.quotas.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Тратит и записывает под одной блокировкой: два запроса не делят
    /// последнее место, а несохранённая трата — отказ.
    pub fn take(&self, charge: &Charge) -> Result<(), Denied> {
        if charge.day.is_empty() && charge.minute.is_none() {
            return Ok(());
        }
        if self.broken.is_some() && !charge.day.is_empty() {
            return Err(Denied::new(503, "quotas cannot be read"));
        }
        self.with(|q| {
            q.take(charge, super::unix() / DAY, Instant::now())?;
            self.save(q).map_err(|e| {
                say!("ERROR: {}: {e}: nothing is sent", self.path);
                Denied::new(503, "quotas cannot be saved")
            })
        })
    }

    /// Поправляет траты, списанные в день `day`. Не записалось — счёт в
    /// памяти, а в файле остаётся большее.
    pub fn correct(&self, told: &[(&Spend, u64)], day: u64) {
        if told.is_empty() || super::unix() / DAY != day {
            return;
        }
        self.with(|q| {
            for (spend, actual) in told {
                q.correct(spend, *actual, day);
            }
            if let Err(e) = self.save(q) {
                say!("ERROR: {}: {e}", self.path);
            }
        });
    }

    /// Отмечает отправленный алерт. Не записалось — счёт в памяти.
    pub fn sent_now(&self, key: &str) {
        self.with(|q| {
            q.sent_now(key, super::unix());
            if self.broken.is_none()
                && let Err(e) = self.save(q)
            {
                say!("ERROR: {}: {e}", self.path);
            }
        });
    }

    /// После неудачи отметка `dirty` остаётся: следующий запрос пишет снова.
    fn save(&self, q: &mut Quotas) -> std::io::Result<()> {
        if q.dirty {
            save(&self.path, q.text().as_bytes())?;
            q.dirty = false;
        }
        Ok(())
    }
}

/// Записывает файл так, что после сбоя питания он прежний или новый. Читает его
/// только владелец: в нём бывают ключи и письма. После неудачи `.new` не
/// остаётся: на полном томе он занимал бы место, которого и так нет.
pub fn save(path: &str, data: &[u8]) -> std::io::Result<()> {
    let new = format!("{path}.new");
    let done = replace(path, &new, data);
    if done.is_err() {
        let _ = std::fs::remove_file(&new);
    }
    done
}

fn replace(path: &str, new: &str, data: &[u8]) -> std::io::Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(new)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(new, path)?;
    match std::path::Path::new(path).parent() {
        Some(dir) if !dir.as_os_str().is_empty() => std::fs::File::open(dir)?.sync_all(),
        _ => Ok(()),
    }
}

#[cfg(test)]
impl Quotas {
    pub fn reopened(&self) -> Quotas {
        Quotas::parse(&self.text()).unwrap()
    }

    pub fn is_dirty(&mut self) -> bool {
        std::mem::take(&mut self.dirty)
    }

    pub fn damaged(text: &str) -> bool {
        Quotas::parse(text).is_err()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_save_leaves_no_part() {
        let dir = super::super::scratch("save");
        let path = dir.join("busy");
        // Каталог на месте файла: запись проходит, подмена — нет.
        std::fs::create_dir_all(path.join("inside")).unwrap();
        assert!(save(&path.display().to_string(), b"data").is_err());
        assert!(!dir.join("busy.new").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_hour_slides_and_survives_restarts_and_the_clock() {
        let mut q = Quotas::default();
        assert_eq!(q.hour("alerts/kernel", 10_000), 0);
        for t in [10_000, 10_100, 10_200] {
            q.sent_now("alerts/kernel", t);
        }
        q = q.reopened();
        assert_eq!(q.hour("alerts/kernel", 10_200), 3);
        assert_eq!(q.hour("alerts/shop", 10_200), 0);
        assert_eq!(q.hour("alerts/kernel", 13_599), 3);
        assert_eq!(q.hour("alerts/kernel", 13_600), 2);
        // Часы назад: отправленное не забыто, но и не вечно.
        assert_eq!(q.hour("alerts/kernel", 5_000), 2);
        assert_eq!(q.hour("alerts/kernel", 5_000 + HOUR), 0);
    }

    #[test]
    fn a_spend_is_corrected_within_its_day() {
        let mut q = Quotas::default();
        let spend = |add| Spend {
            key: "llm/ask/max_tokens".into(),
            add,
            limit: 100,
            over: "over".into(),
        };
        let charge = |add| Charge {
            day: vec![spend(add)],
            minute: None,
        };
        let now = Instant::now();
        q.take(&charge(80), 5, now).unwrap();
        assert!(q.take(&charge(80), 5, now).is_err());
        q.correct(&spend(80), 10, 5);
        assert_eq!(q.spent("llm/ask/max_tokens", 5), 10);
        q.take(&charge(80), 5, now).unwrap();
        // Настоящее больше обещанного: дальше — отказ.
        q.correct(&spend(80), 95, 5);
        assert_eq!(q.spent("llm/ask/max_tokens", 5), 105);
        assert!(q.take(&charge(1), 5, now).is_err());
        // Ответ пришёл на следующий день.
        q.take(&charge(30), 6, now).unwrap();
        q.correct(&spend(80), 0, 5);
        assert_eq!(q.spent("llm/ask/max_tokens", 6), 30);
    }

    #[test]
    fn apps_of_one_channel_spend_equal_shares() {
        let mut q = Quotas::default();
        let charge = |app: &str, writers| {
            Charge {
                day: vec![Spend {
                    key: "pay/create".into(),
                    add: 1,
                    limit: 5,
                    over: "over".into(),
                }],
                minute: Some(("pay/create".into(), 4)),
            }
            .of_app(app, writers)
        };
        let now = Instant::now();
        let mut take = |app: &str, writers| q.take(&charge(app, writers), 5, now);
        // Взломанная выбирает своё — и в минуту, и за сутки.
        take("blog", 2).unwrap();
        take("blog", 2).unwrap();
        assert!(take("blog", 2).is_err());
        take("shop", 2).unwrap();
        take("shop", 2).unwrap();
        // Выпуск оставил одну программу: потраченное в канале не забыто.
        take("shop", 1).unwrap();
        assert!(take("shop", 1).is_err());
        assert_eq!(q.spent("pay@blog/create", 5), 2);
        assert_eq!(q.spent("pay/create", 5), 5);
        q = q.reopened();
        assert_eq!(q.spent("pay@blog/create", 5), 2);
    }

    #[test]
    fn a_damaged_file_stops_daily_quotas_only() {
        let dir = super::super::scratch("quota");
        let path = dir.join("quotas").display().to_string();
        let charge = Charge {
            day: vec![Spend {
                key: "pay/refund".into(),
                add: 1,
                limit: 1,
                over: "used up".into(),
            }],
            minute: None,
        };
        let s = Store::open(path.clone());
        s.take(&charge).unwrap();
        assert_eq!(s.take(&charge).unwrap_err().status, 429);
        assert_eq!(
            Store::open(path.clone()).take(&charge).unwrap_err().status,
            429
        );
        std::fs::write(&path, "").unwrap();
        let s = Store::open(path.clone());
        assert!(s.broken.is_some());
        assert_eq!(s.take(&charge).unwrap_err().status, 503);
        s.sent_now("alerts/kernel");
        assert_eq!(s.with(|q| q.hour("alerts/kernel", super::super::unix())), 1);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "", "left as it is");
        let s = Store::open(dir.join("none/quotas").display().to_string());
        assert_eq!(s.take(&charge).unwrap_err().why, "quotas cannot be saved");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
