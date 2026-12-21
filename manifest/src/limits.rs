//! Пределы частоты ограниченных ключей: сколько раз в час ключ меняет
//! сервер. Ошибшийся агент или CI упирается в предел, а не перезапускает
//! всё по кругу. Администратору предел не мешает.

use crate::commands::{Command, Effect, Id};
use alloc::vec::Vec;

/// Окно счёта, с.
pub const WINDOW_S: i64 = 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Записать или включить выпуск.
    Release,
    /// Отменить пробу, откатить.
    Rollback,
    Reboot,
    /// Предложение или план.
    Propose,
    /// Прочие изменения: перезапуск, правила, настройки.
    Change,
}

impl Class {
    /// `None` — команда ничего не меняет или её считают по тому, что она
    /// выполнит (`approve`).
    pub fn of(command: &Command) -> Option<Class> {
        Some(match command.id {
            Id::ReleaseSet | Id::ReleaseLive => Class::Release,
            // Ждать, пока проба станет здоровой, можно повторами: отказ
            // ничего не меняет, а сама проба уже засчитана записью.
            Id::ReleaseConfirm => return None,
            Id::ReleaseCancel | Id::ReleaseRollback | Id::ReleaseRollbackData => Class::Rollback,
            Id::Reboot => Class::Reboot,
            Id::Propose | Id::PlanPropose => Class::Propose,
            Id::Approve => return None,
            _ if command.effect == Effect::Read => return None,
            _ => Class::Change,
        })
    }

    /// Раз в час.
    pub fn limit(self) -> usize {
        match self {
            Class::Release => 20,
            Class::Rollback => 10,
            Class::Reboot => 6,
            Class::Propose => 20,
            Class::Change => 60,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Class::Release => "releases",
            Class::Rollback => "rollbacks",
            Class::Reboot => "reboots",
            Class::Propose => "proposals",
            Class::Change => "changes",
        }
    }
}

/// Счёт по ключам. Время — любое монотонное, с; до загрузки — отрицательное.
#[derive(Debug, Default)]
pub struct Limits(Vec<([u8; 32], Class, i64)>);

impl Limits {
    pub const fn new() -> Limits {
        Limits(Vec::new())
    }

    /// Засчитывает попытку; `Err` — предел, через сколько секунд повторить.
    pub fn take(&mut self, key: &[u8; 32], class: Class, now: i64) -> Result<(), u64> {
        self.0.retain(|x| now - x.2 < WINDOW_S);
        let mut used = self.0.iter().filter(|x| x.0 == *key && x.1 == class);
        // Записи — по порядку времени: самая старая освободится первой.
        let oldest = used.clone().next().map_or(now, |x| x.2);
        if used.by_ref().count() >= class.limit() {
            return Err((oldest + WINDOW_S - now).max(1).unsigned_abs());
        }
        self.0.push((*key, class, now));
        Ok(())
    }

    /// Засчитанное прежде (перезагрузки переживают загрузку).
    pub fn add(&mut self, key: [u8; 32], class: Class, at: i64) {
        let i = self.0.partition_point(|x| x.2 <= at);
        self.0.insert(i, (key, class, at));
    }

    /// Моменты засчитанного в классе.
    pub fn of(&self, class: Class) -> impl Iterator<Item = (&[u8; 32], i64)> {
        self.0
            .iter()
            .filter(move |x| x.1 == class)
            .map(|x| (&x.0, x.2))
    }
}
