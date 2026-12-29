//! Защищённый журнал (этап 5, по желанию владельца): `audit = true` в
//! манифесте и ключ в секретах развёртывания (`audit/key`, 64
//! шестнадцатеричных знака). Без них журнал выключен и [`record`] ничего не
//! делает.
//!
//! Запись — строка лога ядра (уходит с машины тем же путём, что и лог:
//! последовательный порт, `log` в консоли SSH):
//!
//! ```text
//! audit SEQ UNIX_MS EPOCH KIND TEXT TAG
//! ```
//!
//! `TAG = HMAC-SHA256(ключ эпохи, TAG предыдущей записи || "SEQ UNIX_MS EPOCH KIND TEXT")`,
//! первая запись цепляется к 32 нулевым байтам. Ключ меняется вперёд: каждые
//! [`EPOCH_ENTRIES`] записей или [`EPOCH_S`] секунд `ключ = SHA-256("wsos-audit-evolve" || ключ)`,
//! старый стирается (как Forward Secure Sealing в journald). Взломавший ядро
//! получает только ключ текущей эпохи: записи прошлых эпох он не переподпишет,
//! а цепочка не даёт вставить, убрать или переставить запись незаметно.
//! Пульс (`heartbeat`) каждые [`HEARTBEAT_S`] секунд — тишина и обрезанный
//! хвост видны получателю. Проверка — `tools/audit-verify.py` с начальным
//! ключом (он остаётся у владельца).
//!
//! Адреса посетителей в журнал не пишутся: только [`ip`] — HMAC с солью от
//! ключа (сравнивать можно, восстановить адрес нельзя без ключа).
//!
//! Журнал подделку не предотвращает, а делает заметной — и только для уже
//! отправленного с машины.
//!
//! Смена ключа без развёртывания (начальный ключ утёк — например, вместе с
//! секретами образа): `ssh HOST audit rekey < ключ.hex`. Запись
//! `audit-rekey` с идентификатором нового ключа ([`key_id`]) замыкает
//! старую цепочку, следующая запись — эпоха 0 нового ключа (номера и
//! цепочка тегов продолжаются), соль адресов — от нового ключа. Служебный
//! файл тома `.wsos/audit-key` хранит не начальный ключ, а ключ текущей
//! эпохи с её номером (новый пишется через секунды после смены, [`keep_key`]),
//! и после перезагрузки цепочка идёт с эпохи следующей;
//! новая метка `rules_reset` его отбрасывает. На томе он зашифрован
//! (ChaCha20-Poly1305, ключ от секрета развёртывания `vault/key`, как у
//! `vault.rs`): без `vault/key` новый ключ действует до перезагрузки.
//!
//! **Когда прошлое не переподписать.** Только после `audit rekey`: начального
//! ключа тогда на машине нет. Ключ из секретов образа лежит на диске и в
//! памяти весь срок работы, и захвативший машину вычислит из него ключ любой
//! эпохи (аудит 21 декабря 2026, У-5).

use crate::sync::IrqMutex;
use alloc::string::String;
use core::fmt::Write as _;
use core::net::IpAddr;
use sha2::{Digest, Sha256};

/// Записей в эпохе.
pub const EPOCH_ENTRIES: u64 = 64;
/// Длительность эпохи, с.
pub const EPOCH_S: u64 = 600;
/// Период пульса, с.
pub const HEARTBEAT_S: u64 = 60;
/// Лимиты записей Vault одной программы за секунду для отказов, прочих ошибок
/// и успешных операций: частый читатель своего секрета не вытесняет чужих
/// записей (аудит 2026-12-21, У-7).
const VAULT_LIMITS: [u8; 3] = [8, 4, 16];

/// Доступ программы к секретам за одну секунду.
#[derive(Default)]
struct Accesses {
    second: u64,
    count: [u8; VAULT_LIMITS.len()],
    /// Секреты, чтение которых уже записано.
    read: alloc::vec::Vec<String>,
}

#[derive(Default)]
struct State {
    key: [u8; 32],
    /// Идентификатор начального ключа ([`key_id`]).
    id: String,
    /// Ключ — с консоли: том хранит его текущую эпоху ([`save_key`]).
    on_volume: bool,
    /// Соль хеша адресов — от начального ключа, постоянная.
    salt: [u8; 32],
    epoch: u64,
    epoch_entries: u64,
    epoch_start_us: u64,
    /// Задача [`keep_key`]: ключ эпохи сменился.
    keeper: Option<core::task::Waker>,
    seq: u64,
    prev: [u8; 32],
    /// Записи Vault по программам: секунда и число по видам. Имён — не больше,
    /// чем программ в манифестах.
    vault: alloc::collections::BTreeMap<String, Accesses>,
}

static STATE: IrqMutex<Option<State>> = IrqMutex::new("audit", None);

pub(crate) fn hmac(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    // Ключ прежней эпохи не остаётся на стеке: по нему подделали бы её записи.
    let mut pad = wsos_vault::Zeroizing::new([0x36u8; 64]);
    for (p, k) in pad.iter_mut().zip(key) {
        *p ^= k;
    }
    let mut inner = Sha256::new();
    inner.update(&pad[..]);
    for p in parts {
        inner.update(p);
    }
    let mut outer = Sha256::new();
    pad.iter_mut().for_each(|p| *p ^= 0x36 ^ 0x5c);
    outer.update(&pad[..]);
    outer.update(inner.finalize());
    outer.finalize().into()
}

fn evolve(key: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"wsos-audit-evolve");
    h.update(key);
    h.finalize().into()
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn unhex(s: &[u8]) -> Option<[u8; 32]> {
    let s = s.trim_ascii();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in s.chunks(2).enumerate() {
        let d = |c: u8| (c as char).to_digit(16);
        out[i] = (d(pair[0])? * 16 + d(pair[1])?) as u8;
    }
    Some(out)
}

/// Файл ключа на томе (`audit rekey`).
pub const FILE: &str = "audit-key";

/// Идентификатор ключа: по нему проверяющий выбирает ключ, восстановить
/// ключ по нему нельзя.
pub fn key_id(key: &[u8; 32]) -> String {
    hex(&hmac(key, &[b"wsos-audit-id"])[..8])
}

/// Ключ шифрования файла ключа на томе: от ключа хранилища.
fn file_key() -> Option<wsos_vault::Zeroizing<[u8; 32]>> {
    // Копии ключей на стеке и в куче затираются (проход 3, L2).
    let master = crate::vaultkey::master()?;
    Some(wsos_vault::Zeroizing::new(hmac(&master, &[b"wsos-audit-key-file"])))
}

/// Ключ эпохи на томе.
struct Saved {
    key: wsos_vault::Zeroizing<[u8; 32]>,
    epoch: u64,
    salt: [u8; 32],
    id: String,
}

/// Ключ с тома (`audit rekey`), если метка сброса та же.
fn volume_key() -> Option<Saved> {
    let data = crate::volume::kernel_file(FILE)?;
    let plain = match file_key().map(|k| wsos_vault::open_file(&k, &data)) {
        Some(Ok(p)) => p,
        // Открытого ключа на томе не бывает: `audit rekey` пишет его только
        // зашифрованным ключом хранилища. Открытый текст — подмена с диска
        // (ключ, известный записавшему), даже без `vault/key` в секретах
        // (аудит 2026-12-17, проход 3, H1).
        None if data.starts_with(b"# WS-OS") => {
            log!(
                "audit",
                "WARNING: the journal key on the volume is not encrypted: ignored (audit rekey writes it only encrypted with vault/key)"
            );
            return None;
        }
        Some(Err(e)) => {
            log!("audit", "key on the volume: {e}: ignored");
            return None;
        }
        None => {
            log!(
                "audit",
                "key on the volume is encrypted, but secrets have no vault/key: ignored"
            );
            return None;
        }
    };
    let text = core::str::from_utf8(&plain).ok()?;
    let saved_reset = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("# reset "))
        .map(str::trim);
    let reset = crate::apps::get().and_then(|m| m.rules_reset.as_deref());
    if reset.is_some() && saved_reset != reset {
        log!(
            "audit",
            "key on the volume dropped: rules_reset of the manifest is new"
        );
        return None;
    }
    let field = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
            .map(str::trim)
    };
    Some(Saved {
        key: wsos_vault::Zeroizing::new(unhex(field("key")?.as_bytes())?),
        epoch: field("epoch")?.parse().ok()?,
        salt: unhex(field("salt")?.as_bytes())?,
        id: String::from(field("id")?),
    })
}

/// Записывает ключ текущей эпохи на том.
async fn save_key() -> Result<(), &'static str> {
    if !crate::volume::mounted() {
        return Err("no data volume: after reboot the previous key is in effect again");
    }
    let mut nonce = [0u8; 12];
    let fk = file_key()
        .filter(|_| crate::rng::fill(&mut nonce).is_ok())
        .ok_or("not saved: no vault/key in secrets to encrypt it on the volume: after reboot the previous key is in effect again")?;
    let render = || {
        let mut file = String::with_capacity(512);
        file.push_str("# WS-OS: audit key of the current epoch (audit rekey)\n");
        if let Some(r) = crate::apps::get().and_then(|m| m.rules_reset.as_deref()) {
            let _ = writeln!(file, "# reset {r}");
        }
        if let Some(s) = STATE.lock().as_ref() {
            let _ = writeln!(file, "id {}\nepoch {}\nsalt {}", s.id, s.epoch, hex(&s.salt));
            let _ = writeln!(file, "key {}", *wsos_vault::Zeroizing::new(hex(&s.key)));
        }
        let sealed = wsos_vault::seal_file(&fk, &nonce, file.as_bytes());
        // Открытый текст ключа не остаётся в куче.
        wsos_vault::Zeroize::zeroize(&mut file);
        sealed
    };
    crate::volume::write_kernel_file(FILE, render)
        .await
        .map_err(|_| "not saved on the volume: after reboot the previous key is in effect again")
}

/// Включает журнал (манифест с `audit = true`). Без ключа в секретах — не
/// включается: проверить такой журнал было бы нечем.
pub fn enable() {
    let (key, epoch, salt, id, from) = match volume_key() {
        // Эпоха — следующая: записанной уже подписывала прошлая загрузка.
        Some(s) => (
            wsos_vault::Zeroizing::new(evolve(&s.key)),
            s.epoch + 1,
            s.salt,
            s.id,
            "the volume (audit rekey)",
        ),
        None => match crate::secrets::get("audit/key").and_then(unhex) {
            Some(k) => {
                let k = wsos_vault::Zeroizing::new(k);
                let (salt, id) = (hmac(&k, &[b"wsos-audit-salt"]), key_id(&k));
                (k, 0, salt, id, "secrets")
            }
            None => {
                log!(
                    "audit",
                    "audit = true, but there is no key: journal off until ssh HOST audit rekey < KEY (or audit/key in the image secrets)"
                );
                return;
            }
        },
    };
    log!("audit", "key {id} from {from}");
    begin(State {
        key: *key,
        id,
        on_volume: from != "secrets",
        salt,
        epoch,
        ..State::default()
    });
}

/// Включён ли журнал.
pub fn on() -> bool {
    STATE.lock().is_some()
}

/// Первая запись журнала и его часы.
fn begin(mut initial: State) {
    initial.epoch_start_us = crate::time::uptime_us();
    log!(
        "audit",
        "journal on: epoch {EPOCH_ENTRIES} entries or {EPOCH_S} s, heartbeat {HEARTBEAT_S} s"
    );
    let boot_id = crate::status::boot_id();
    let boot = alloc::format!("boot_id={boot_id} image_id={}", crate::boot::image_id());
    {
        let mut guard = STATE.lock();
        record_locked(&mut initial, "boot", &boot);
        // Перемещение оставило бы ключ на стеке, где его никто не затрёт.
        let key = wsos_vault::Zeroizing::new(core::mem::take(&mut initial.key));
        guard.insert(initial).key = *key;
    }
    crate::executor::spawn(heartbeat());
    crate::executor::spawn(keep_key());
}

/// Не чаще ключ эпохи на том не пишется, мс: эпоху сменяют и записи о
/// программах, а каждая запись ключа — фиксация тома.
const KEEP_KEY_MS: u64 = 5_000;

/// Держит на томе ключ нынешней эпохи: прежний подписал бы и её записи, и всё,
/// что записано после его сохранения.
async fn keep_key() {
    let mut saved = None;
    loop {
        let epoch = core::future::poll_fn(|cx| {
            let mut guard = STATE.lock();
            let Some(s) = guard.as_mut() else {
                return core::task::Poll::Pending;
            };
            let now = s.on_volume.then(|| (s.id.clone(), s.epoch));
            if now.is_some() && now != saved {
                return core::task::Poll::Ready(now);
            }
            s.keeper = Some(cx.waker().clone());
            core::task::Poll::Pending
        })
        .await;
        match save_key().await {
            Ok(()) => saved = epoch,
            Err(why) => {
                log!("audit", "WARNING: key of the epoch: {why}");
                crate::timer::sleep_ms(HEARTBEAT_S * 1000).await;
            }
        }
        crate::timer::sleep_ms(KEEP_KEY_MS).await;
    }
}

async fn heartbeat() {
    loop {
        crate::timer::sleep_ms(HEARTBEAT_S * 1000).await;
        record(
            "heartbeat",
            &alloc::format!(
                "vault_suppressed={} audit_dropped={}",
                crate::metrics::VAULT_AUDIT_SUPPRESSED.get(),
                crate::metrics::AUDIT_LOG_DROPPED.get(),
            ),
        );
    }
}

/// `audit rekey`: новый начальный ключ (64 шестнадцатеричных знака).
/// Отдельной задачей: обрыв сеанса SSH не прерывает запись на том после
/// того, как ключ уже сменился в памяти.
pub async fn rekey(text: &str) -> Result<String, String> {
    let text = wsos_vault::Zeroizing::new(String::from(text));
    crate::executor::detached(async move { rekey_now(&text).await }).await
}

async fn rekey_now(text: &str) -> Result<String, String> {
    let key = wsos_vault::Zeroizing::new(
        unhex(text.trim().as_bytes())
            .ok_or("key: 64 hex digits (for example: openssl rand -hex 32)")?,
    );
    if *key == [0; 32] {
        return Err(String::from("key: not all zeros"));
    }
    let id = key_id(&key);
    {
        let mut guard = STATE.lock();
        let Some(s) = guard.as_mut() else {
            drop(guard);
            return first_key(&key, id).await;
        };
        // Между последней записью старым ключом и его сменой другие записи не вклинятся.
        record_locked(s, "audit-rekey", &alloc::format!("next key {id}"));
        wsos_vault::Zeroize::zeroize(&mut s.key);
        s.key = *key;
        s.id = id.clone();
        s.on_volume = true;
        s.salt = hmac(&key, &[b"wsos-audit-salt"]);
        s.epoch = 0;
        s.epoch_entries = 0;
        s.epoch_start_us = crate::time::uptime_us();
    }
    log!("audit", "key {id} from the console (audit rekey)");
    let saved = match save_key().await {
        Ok(()) => "saved on the data volume (encrypted): in effect after reboot too",
        Err(why) => {
            if let Some(s) = STATE.lock().as_mut() {
                s.on_volume = false;
            }
            why
        }
    };
    record("audit-key", &alloc::format!("key {id}"));
    Ok(alloc::format!(
        "journal key {id}\n{saved}\nsnapshots of the volume and archives with --system made before still hold the previous key\nverify: tools/audit-verify.py OLD_KEY,NEW_KEY LOG\n"
    ))
}

/// Журнал ждал ключа (его нет в секретах, `vaultkey.rs`): включается с ним.
async fn first_key(key: &[u8; 32], id: String) -> Result<String, String> {
    if !crate::apps::get().is_some_and(|m| m.audit) {
        return Err(String::from(
            "the journal is off (audit = true in the manifest)",
        ));
    }
    log!("audit", "key {id} from the console (audit rekey)");
    begin(State {
        key: *key,
        id: id.clone(),
        on_volume: true,
        salt: hmac(key, &[b"wsos-audit-salt"]),
        ..State::default()
    });
    let saved = match save_key().await {
        Ok(()) => "saved on the data volume (encrypted): in effect after reboot too",
        Err(why) => why,
    };
    record("audit-key", &alloc::format!("key {id}"));
    Ok(alloc::format!(
        "journal on, key {id}\n{saved}\nverify: tools/audit-verify.py KEY LOG\n"
    ))
}

/// Хеш адреса для журнала: 16 знаков, одинаковый для одного адреса. У IPv6 —
/// хеш сети /64: решения фильтра — по ней.
pub fn ip(addr: IpAddr) -> String {
    let v4;
    let v6;
    let bytes: &[u8] = match wsos_web::admission::client_net(addr) {
        IpAddr::V4(a) => {
            v4 = a.octets();
            &v4
        }
        IpAddr::V6(a) => {
            v6 = a.octets();
            &v6
        }
    };
    match STATE.lock().as_ref() {
        Some(s) => hex(&hmac(&s.salt, &[bytes])[..8]),
        None => String::from("-"),
    }
}

/// Запись `kind` (слово) с текстом (одна строка; управляющие знаки
/// заменяются).
pub fn record(kind: &str, text: &str) {
    crate::status::recorded(kind);
    let mut guard = STATE.lock();
    let Some(s) = guard.as_mut() else { return };
    record_locked(s, kind, text);
}

pub fn process(proc: &crate::user::Process, code: Option<i32>) {
    // Процессы SSH — по одному на соединение анонима: журнал ведёт входы.
    if proc.policy.name.is_empty() || proc.policy.is_ssh() {
        return;
    }
    let mut guard = STATE.lock();
    let Some(s) = guard.as_mut() else { return };
    let identity = alloc::format!(
        "program={} pid={} start_us={}",
        proc.policy.name,
        proc.pid,
        proc.started_us
    );
    match code {
        Some(code) => record_locked(s, "process-exit", &alloc::format!("{identity} code={code}")),
        None => record_locked(s, "process-start", &identity),
    }
}

/// Секрет указывается только для объявленного в манифесте имени.
pub fn vault_access(proc: &crate::user::Process, op: &str, result: &str, secret: Option<&str>) {
    let mut guard = STATE.lock();
    let Some(s) = guard.as_mut() else { return };
    let second = crate::time::uptime_us() / 1_000_000;
    let program = if proc.policy.name.is_empty() {
        "-"
    } else {
        &proc.policy.name
    };
    let class = match result {
        "denied" => 0,
        "ok" => 2,
        _ => 1,
    };
    if !s.vault.contains_key(program) {
        s.vault.insert(String::from(program), Accesses::default());
    }
    let seen = s.vault.get_mut(program).expect("inserted above");
    if seen.second != second {
        *seen = Accesses { second, ..Accesses::default() };
    }
    // Первое за секунду чтение каждого секрета записывается всегда: иначе
    // программа исчерпала бы предел своими секретами и прочла бы приманку
    // без следа. Секретов в манифесте — конечное число.
    let first = matches!(op, "read" | "map")
        && class == 2
        && secret.is_some_and(|name| {
            let is_new = !seen.read.iter().any(|n| n == name);
            if is_new {
                seen.read.push(String::from(name));
            }
            is_new
        });
    if !first && seen.count[class] >= VAULT_LIMITS[class] {
        crate::metrics::VAULT_AUDIT_SUPPRESSED.inc();
        return;
    }
    seen.count[class] = seen.count[class].saturating_add(1);
    record_locked(
        s,
        "vault-access",
        &alloc::format!(
            "op={op} result={result} program={program} pid={} start_us={} secret={}",
            proc.pid,
            proc.started_us,
            secret.unwrap_or(""),
        ),
    );
}

/// Байт текста в записи, не больше: журнал обрезает строку с конца, а там
/// тег, без которого цепочка выглядит подделанной.
const TEXT_MOST: usize = 6 * 1024;
const _: () = assert!(TEXT_MOST + 512 <= wsos_logrec::MAX_MESSAGE);

fn record_locked(s: &mut State, kind: &str, text: &str) {
    let now = crate::time::uptime_us();
    if s.epoch_entries >= EPOCH_ENTRIES
        || now.saturating_sub(s.epoch_start_us) >= EPOCH_S * 1_000_000
    {
        let next = wsos_vault::Zeroizing::new(evolve(&s.key));
        s.key = *next;
        s.epoch += 1;
        s.epoch_entries = 0;
        s.epoch_start_us = now;
        if s.on_volume
            && let Some(keeper) = s.keeper.take()
        {
            keeper.wake();
        }
    }
    let text: String = text
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    let text = if text.is_empty() {
        String::from("-")
    } else if text.len() > TEXT_MOST {
        let start = wsos_logrec::cut(&text, TEXT_MOST);
        alloc::format!("{start}... (cut, {} bytes)", text.len())
    } else {
        text
    };
    let kind: String = kind
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let body = alloc::format!(
        "{} {} {} {kind} {text}",
        s.seq,
        crate::clock::now_unix_us() / 1000,
        s.epoch
    );
    let tag = hmac(&s.key, &[&s.prev, body.as_bytes()]);
    s.prev = tag;
    s.seq += 1;
    s.epoch_entries += 1;
    // Номер, тег и постановка строки в очередь упорядочены одним замком.
    log!("audit", "{body} {}", hex(&tag));
}
