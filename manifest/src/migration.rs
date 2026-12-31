//! Запись о снимке миграции (`.wsos/migrate` на томе) и её судьба при загрузке.
//!
//! Снимок возвращают, только когда доказано, что проба брошена: действующий
//! выпуск — тот же, что до неё. «Работает другой выпуск» этого не доказывает:
//! запись могла пережить подтверждение (сброс или отказ диска между
//! заголовком выпусков и томом), и возврат стёр бы всё, что записано с тех пор.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Вместо SHA-256 действующего выпуска: работает образ.
pub const IMAGE: &str = "image";
/// Вместо действующего до пробы: выпуск записи был подтверждён, а потом его слот
/// не прошёл проверку. Остаётся на томе и тогда, когда слот уже занят другим.
pub const LOST: &str = "lost";

/// Снимок миграции: что и когда закреплено.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Record {
    pub snapshot: String,
    pub exclusive: bool,
    /// `data_format` на томе до миграции (`None` — не был записан).
    pub format: Option<u32>,
    /// Выпуск, чья миграция (`sha_short`).
    pub release: String,
    /// Действующий выпуск до пробы ([`IMAGE`] — образ, [`LOST`]); `None` — запись
    /// прежнего ядра.
    pub previous: Option<String>,
    /// Время снимка, с Unix.
    pub created: u64,
    /// Поколение тома при снимке.
    pub generation: u64,
    /// Задания миграции с правом на `/files`, через запятую: их записи там снимок
    /// не вернёт. У записи прежнего ядра — и с правом на `/db`.
    pub outside: String,
    /// Снимок с тем же именем есть и в `/db`.
    pub db: bool,
    /// Проба кончилась, дальше писал прежний выпуск: следующей пробе того же
    /// выпуска нужен новый снимок.
    pub over: bool,
    /// Снимок больше не нужен, осталось его удалить.
    pub done: bool,
}

/// Что стало с пробой, перед которой сделан снимок.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    /// Идёт.
    Trial,
    /// Выпуск подтверждён: возвращать нечего.
    Confirmed,
    /// Не подтверждена, действует прежний выпуск.
    Abandoned,
    /// Выпуск был подтверждён, но на диске выпусков его больше нет: решает
    /// владелец.
    Lost,
    /// Неизвестно: решает владелец.
    Unclear,
}

impl Record {
    /// Судьба пробы. `trial` — выпуск на пробе этой загрузки, `active` —
    /// действующий по заголовку диска выпусков (`None` — диска нет), `lost` —
    /// подтверждённые, чьи слоты не прошли проверку.
    pub fn fate(&self, trial: Option<&str>, active: Option<&str>, lost: &[String]) -> Fate {
        // Раньше действующего: тот же контейнер могли залить второй раз.
        if trial == Some(self.release.as_str()) {
            return Fate::Trial;
        }
        match (active, self.previous.as_deref()) {
            (None, _) => Fate::Unclear,
            (Some(a), _) if a == self.release => Fate::Confirmed,
            (_, Some(LOST)) => Fate::Lost,
            _ if lost.contains(&self.release) => Fate::Lost,
            (Some(_), None) => Fate::Abandoned,
            (Some(a), Some(p)) if a == p => Fate::Abandoned,
            _ => Fate::Unclear,
        }
    }

    /// Снимок — состояние до первой попытки этой же пробы выпуска `release`:
    /// переснимать нельзя.
    pub fn continues(&self, release: &str, active: Option<&str>) -> bool {
        self.release == release
            && !self.over
            && !self.done
            && self.previous.as_deref().is_none_or(|p| Some(p) == active)
    }

    pub fn render(&self) -> Vec<u8> {
        let mut t = format!(
            "snapshot {}\nmode {}\nrelease {}\ncreated {}\ngeneration {}\n",
            self.snapshot,
            // Прежнее ядро строки `done` не знает: ненужный ему монопольный
            // снимок оно вернуло бы.
            if self.done { "compatible" } else { self.mode() },
            self.release,
            self.created,
            self.generation
        );
        if let Some(p) = &self.previous {
            t.push_str(&format!("previous {p}\n"));
        }
        if let Some(f) = self.format {
            t.push_str(&format!("format {f}\n"));
        }
        if !self.outside.is_empty() {
            t.push_str(&format!("outside {}\n", self.outside));
        }
        for (on, line) in [(self.db, "db 1\n"), (self.over, "over 1\n"), (self.done, "done 1\n")] {
            if on {
                t.push_str(line);
            }
        }
        t.into_bytes()
    }

    pub fn parse(text: &[u8]) -> Option<Self> {
        let mut r = Self::default();
        for line in core::str::from_utf8(text).ok()?.lines() {
            let (key, value) = line.split_once(' ')?;
            match key {
                "snapshot" => r.snapshot = String::from(value),
                "mode" => r.exclusive = value == "exclusive",
                "release" => r.release = String::from(value),
                "previous" => r.previous = Some(String::from(value)),
                "created" => r.created = value.parse().ok()?,
                "generation" => r.generation = value.parse().ok()?,
                "format" => r.format = Some(value.parse().ok()?),
                "outside" => r.outside = String::from(value),
                "db" => r.db = value == "1",
                "over" => r.over = value == "1",
                "done" => r.done = value == "1",
                _ => {}
            }
        }
        (!r.snapshot.is_empty()).then_some(r)
    }

    pub fn mode(&self) -> &'static str {
        if self.exclusive {
            "exclusive"
        } else {
            "compatible"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b_after_a() -> Record {
        Record {
            snapshot: String::from("migrate-b"),
            exclusive: true,
            format: Some(1),
            release: String::from("b"),
            previous: Some(String::from("a")),
            created: 7,
            generation: 9,
            ..Record::default()
        }
    }

    #[test]
    fn round_trip() {
        let mut r = b_after_a();
        r.outside = String::from("x, y");
        (r.over, r.db) = (true, true);
        assert_eq!(Record::parse(&r.render()), Some(r));
        assert_eq!(Record::parse(b""), None);
    }

    #[test]
    fn older_kernel_does_not_return_a_done_snapshot() {
        let mut r = b_after_a();
        r.done = true;
        let read = Record::parse(&r.render()).unwrap();
        assert!(read.done && !read.exclusive);
    }

    #[test]
    fn fate_by_release_in_effect() {
        let r = b_after_a();
        assert_eq!(r.fate(Some("b"), Some("a"), &[]), Fate::Trial);
        assert_eq!(r.fate(None, Some("a"), &[]), Fate::Abandoned);
        assert_eq!(r.fate(Some("c"), Some("a"), &[]), Fate::Abandoned);
        // Подтверждён, а запись осталась: проба следующего выпуска данных
        // не возвращает.
        assert_eq!(r.fate(None, Some("b"), &[]), Fate::Confirmed);
        assert_eq!(r.fate(Some("c"), Some("b"), &[]), Fate::Confirmed);
        // И после подтверждения следующего.
        assert_eq!(r.fate(None, Some("c"), &[]), Fate::Unclear);
        // Действующий слот не прочитан или диска выпусков нет.
        assert_eq!(r.fate(None, Some(IMAGE), &[]), Fate::Unclear);
        assert_eq!(r.fate(None, None, &[]), Fate::Unclear);
    }

    #[test]
    fn fate_after_the_image() {
        let mut r = b_after_a();
        r.previous = Some(String::from(IMAGE));
        assert_eq!(r.fate(None, Some(IMAGE), &[]), Fate::Abandoned);
        assert_eq!(r.fate(None, Some("b"), &[]), Fate::Confirmed);
    }

    #[test]
    fn fate_of_a_record_without_previous() {
        let mut r = b_after_a();
        r.previous = None;
        assert_eq!(r.fate(None, Some("a"), &[]), Fate::Abandoned);
        assert_eq!(r.fate(Some("c"), Some("b"), &[]), Fate::Confirmed);
        assert_eq!(r.fate(None, None, &[]), Fate::Unclear);
    }

    #[test]
    fn a_confirmed_release_that_is_gone_keeps_its_data() {
        use crate::release::{Header, sha_short};
        // Первый выпуск после образа: подтверждён, и его слот испорчен.
        let mut h = Header::default();
        h.stored(0, 100, "b", [2; 32]);
        assert!(h.confirm(0));
        h.fail(0);
        let lost: Vec<String> = h.lost().map(sha_short).collect();
        let mut r = b_after_a();
        r.release = sha_short(&[2; 32]);
        r.previous = Some(String::from(IMAGE));
        assert_eq!(r.fate(None, Some(IMAGE), &lost), Fate::Lost);
        // Отметка на томе переживает новый выпуск в том же слоте.
        r.previous = Some(String::from(LOST));
        let r = Record::parse(&r.render()).unwrap();
        assert_eq!(r.fate(None, Some(IMAGE), &[]), Fate::Lost);
        assert_eq!(r.fate(None, Some("a"), &[]), Fate::Lost);
        // Тот же выпуск записали и подтвердили снова.
        assert_eq!(r.fate(Some(&lost[0]), Some(IMAGE), &[]), Fate::Trial);
        assert_eq!(r.fate(None, Some(&lost[0]), &[]), Fate::Confirmed);
        // Неподтверждённый следа не оставляет.
        let mut h = Header::default();
        h.stored(0, 100, "b", [2; 32]);
        h.fail(0);
        assert_eq!(h.lost().count(), 0);
    }

    #[test]
    fn same_container_stored_twice() {
        assert_eq!(b_after_a().fate(Some("b"), Some("b"), &[]), Fate::Trial);
    }

    #[test]
    fn snapshot_is_kept_only_within_one_trial() {
        let mut r = b_after_a();
        assert!(r.continues("b", Some("a")));
        assert!(!r.continues("c", Some("a")));
        assert!(!r.continues("b", Some("c")));
        r.over = true;
        assert!(!r.continues("b", Some("a")));
        r.over = false;
        r.done = true;
        assert!(!r.continues("b", Some("a")));
    }
}
