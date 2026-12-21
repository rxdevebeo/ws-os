//! Билеты сессий TLS: клиент возобновляет сессию и после
//! перезапуска терминатора. Ключи держит ядро, только в памяти, и отдаёт
//! файлом TLS_TICKETS (`/run/wsos/tls-tickets`, `wsos_manifest::tls::tickets`):
//! первым — текущий, за ним — прежний. Терминатор перечитывает файл раз в
//! несколько минут и по `SIGHUP`.
//!
//! Билет — имя ключа, случайный nonce и состояние сессии под
//! ChaCha20-Poly1305 (как у `rustls::crypto::ring::Ticketer`, у которого ключи
//! свои и переживать перезапуск не могут). Без файла или ключей билеты не
//! выдаются: сессии — в памяти терминатора, до перезапуска.

use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::server::ProducesTickets;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use wsos_manifest::tls::tickets::{NAME, ROTATE_S, parse};

/// Как часто перечитывать ключи.
pub const REFRESH: Duration = Duration::from_secs(300);
/// Состояние сессии — сотни байт (с SNI и цепочкой клиента, которой нет).
const MAX_TICKET: usize = 4096;
const TAG: usize = 16;

struct Key {
    name: [u8; NAME],
    aead: LessSafeKey,
}

pub struct Tickets {
    path: Option<PathBuf>,
    keys: RwLock<Vec<Key>>,
}

impl std::fmt::Debug for Tickets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Tickets")
    }
}

impl Tickets {
    pub fn new(path: Option<PathBuf>) -> Arc<Tickets> {
        let t = Arc::new(Tickets {
            path,
            keys: RwLock::new(Vec::new()),
        });
        t.refresh();
        t
    }

    /// Ключи из файла ядра. Файла нет или он испорчен — без билетов; не
    /// прочитался (кончились дескрипторы) — остаются прежние ключи.
    pub fn refresh(&self) {
        let Some(path) = &self.path else { return };
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(_) => return,
        };
        let keys = parse(&text)
            .into_iter()
            .filter_map(|k| {
                let (name, secret) = k.split_at(NAME);
                Some(Key {
                    name: name.try_into().ok()?,
                    aead: LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, secret).ok()?),
                })
            })
            .collect();
        if let Ok(mut k) = self.keys.write() {
            *k = keys;
        }
    }
}

impl ProducesTickets for Tickets {
    fn enabled(&self) -> bool {
        self.keys.read().is_ok_and(|k| !k.is_empty())
    }

    /// Билет, выданный перед самой сменой ключа, открывается ещё срок
    /// прежнего ключа без интервала перечитывания.
    fn lifetime(&self) -> u32 {
        (ROTATE_S - 2 * REFRESH.as_secs()) as u32
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        let keys = self.keys.read().ok()?;
        let key = keys.first()?;
        let mut nonce = [0u8; NONCE_LEN];
        SystemRandom::new().fill(&mut nonce).ok()?;
        let mut out = Vec::with_capacity(NAME + NONCE_LEN + plain.len() + TAG);
        out.extend_from_slice(&key.name);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(plain);
        let tag = key
            .aead
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(key.name),
                &mut out[NAME + NONCE_LEN..],
            )
            .ok()?;
        out.extend_from_slice(tag.as_ref());
        (out.len() <= MAX_TICKET).then_some(out)
    }

    fn decrypt(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        if ticket.len() > MAX_TICKET {
            return None;
        }
        let (name, rest) = ticket.split_at_checked(NAME)?;
        let (nonce, sealed) = rest.split_at_checked(NONCE_LEN)?;
        let keys = self.keys.read().ok()?;
        let key = keys.iter().find(|k| k.name == name)?;
        let mut buf = sealed.to_vec();
        let nonce = Nonce::assume_unique_for_key(nonce.try_into().ok()?);
        let len = key
            .aead
            .open_in_place(nonce, Aad::from(key.name), &mut buf)
            .ok()?
            .len();
        buf.truncate(len);
        Some(buf)
    }
}

/// Когда перечитывать ключи в следующий раз.
pub struct Timer(Instant);

impl Timer {
    pub fn new() -> Timer {
        Timer(Instant::now())
    }

    pub fn due(&mut self) -> bool {
        let due = self.0.elapsed() >= REFRESH;
        if due {
            self.0 = Instant::now();
        }
        due
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wsos_manifest::tls::tickets::{KEY, render};

    fn file(keys: &[[u8; KEY]]) -> PathBuf {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("wsos-tickets-{}-{n}", std::process::id()));
        std::fs::write(&path, render(keys)).unwrap();
        path
    }

    #[test]
    fn survives_a_restart_and_one_rotation() {
        let path = file(&[[1; KEY]]);
        let t = Tickets::new(Some(path.clone()));
        assert!(t.enabled());
        let ticket = t.encrypt(b"state").unwrap();
        assert_ne!(ticket, t.encrypt(b"state").unwrap());
        assert_eq!(t.decrypt(&ticket).unwrap(), b"state");

        let after = Tickets::new(Some(path.clone()));
        assert_eq!(after.decrypt(&ticket).unwrap(), b"state");
        std::fs::write(&path, render(&[[2; KEY], [1; KEY]])).unwrap();
        after.refresh();
        assert_eq!(after.decrypt(&ticket).unwrap(), b"state");
        assert_eq!(after.encrypt(b"x").unwrap()[..NAME], [2; NAME]);
        std::fs::write(&path, render(&[[3; KEY], [2; KEY]])).unwrap();
        after.refresh();
        assert_eq!(after.decrypt(&ticket), None);
        std::fs::remove_file(&path).unwrap();
        after.refresh();
        assert!(!after.enabled());
        assert_eq!(after.encrypt(b"x"), None);
    }

    #[test]
    fn refuses_changed_and_foreign_tickets() {
        let path = file(&[[1; KEY]]);
        let t = Tickets::new(Some(path.clone()));
        let ticket = t.encrypt(b"state").unwrap();
        for i in 0..ticket.len() {
            let mut bad = ticket.clone();
            bad[i] ^= 1;
            assert_eq!(t.decrypt(&bad), None, "byte {i}");
            assert_eq!(t.decrypt(&ticket[..i]), None, "cut at {i}");
        }
        assert_eq!(t.decrypt(&vec![1; MAX_TICKET + 1]), None);
        assert!(!Tickets::new(None).enabled());
        std::fs::remove_file(&path).unwrap();
    }
}
