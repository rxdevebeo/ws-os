//! Ключи входа SSH во время работы: ключи образа и изменения с консоли
//! (`keys`, `key add`, `key del`). Логика изменений и их файла —
//! `wsos_manifest::keys` (тесты на хосте); здесь — действующий список,
//! файл тома `.wsos/keys` и команды консоли.
//!
//! - Список строится до того, как SSH начнёт принимать соединения
//!   (`ssh::spawn`): отозванный ключ не пускается и в первые секунды после
//!   загрузки.
//! - Сеанс SSH помнит ключ входа и раз в секунду сверяет его со списком:
//!   отзыв и конец срока обрывают открытые сеансы с этим ключом.
//! - Ключ со сроком принимается, только если часам можно верить ([`now`]):
//!   не раньше последнего изменения ключей. Иначе севшая батарейка CMOS
//!   продлила бы истёкший ключ.
//! - Каждое изменение — запись `keys` в защищённом журнале; вход —
//!   запись `ssh-login` с отпечатком ключа.
//! - Без ключей в образе основа списка — ключи первой загрузки
//!   (`firstboot.rs`).
//! - Без тома изменения действуют до перезагрузки.

use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::IpAddr;
use sha2::{Digest, Sha256};
use wsos_manifest::commands::{Code, Refusal};
use wsos_manifest::hardware::{self, Kind, Stamp};
use wsos_manifest::json::Json;
use wsos_manifest::keys::{self, Change, Deny, Key, Keys, Rights, Role};

/// Файл изменений на томе.
pub const FILE: &str = "keys";

struct State {
    /// Ключи образа: от них уплотняется файл изменений.
    image: Keys,
    keys: Keys,
    /// Изменения по порядку (то, что в файле).
    changes: Vec<Change>,
    /// Метка `rules_reset` манифеста (пишется в файл).
    reset: Option<String>,
    /// Изменения с тома отброшены новой меткой: запись в журнал, когда он
    /// включится (`record_boot`).
    dropped: usize,
    /// Когда ключи меняли в последний раз: раньше — часы неверны.
    written: u64,
    /// Изменения с консоли, которых на томе ещё нет (ключ хранилища заперт
    /// или запись не удалась), по одному на ключ, с номером. Чтение файла
    /// заново их не отменяет: отозванный ключ не должен ожить.
    unsaved: Vec<(u64, Change)>,
    /// Ключи, о сроке которых уже предупреждали, и стадия предупреждения.
    warned: Vec<([u8; 32], Warned)>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd)]
enum Warned {
    Soon,
    Expired,
}

/// Как часто сверять сроки ключей, мс.
const WATCH_MS: u64 = 60_000;
/// Не чаще — строка лога об отказе известному ключу, мкс.
const REFUSED_LOG_US: u64 = 10_000_000;

static STATE: IrqMutex<Option<State>> = IrqMutex::new("keys", None);
/// Номер последнего изменения с консоли.
static CHANGE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Ключи образа (без них — первой загрузки, `firstboot.rs`) и изменения с
/// тома. Зовётся из `ssh::spawn`, после монтирования тома, и ещё раз — когда
/// пришли ключи первой загрузки.
pub fn init(image: Keys) {
    let reset = crate::apps::get().and_then(|m| m.rules_reset.clone());
    let mut list = image.clone();
    let mut changes = Vec::new();
    let mut dropped = 0;
    let mut written = 0;
    if let Some(text) = crate::volume::kernel_file(FILE) {
        let text = String::from_utf8_lossy(&text);
        let (applied, skipped) = list.replay(&text, reset.as_deref());
        written = keys::written_at(&text);
        if applied.is_empty() && reset.is_some() {
            dropped = skipped.len();
        }
        for (line, why) in &skipped {
            log!("keys", "skipped \"{}\": {why}", short(line));
        }
        log!(
            "keys",
            "{} changes over the image keys from the volume, {} skipped",
            applied.len(),
            skipped.len()
        );
        changes = applied;
    }
    // Из файла запертой машины выше взяты только отзывы (`vaultkey::unverified`).
    // Требование PIN — тоже запрет, но записано добавлением.
    if crate::vaultkey::locked()
        && let Some(text) = crate::volume::kernel_unchecked(FILE)
    {
        for c in keys::pinned(&list, &String::from_utf8_lossy(&text), reset.as_deref()) {
            if list.apply(&c).is_ok() {
                changes.push(c);
            }
        }
    }
    for k in image.keys.iter().chain(changes.iter().map(|c| &c.key)) {
        remember(k);
    }
    let mut st = STATE.lock();
    let mut unsaved = Vec::new();
    if let Some(old) = st.take() {
        unsaved = old.unsaved;
        if !unsaved.is_empty() {
            written = written.max(old.written);
        }
    }
    for (_, c) in &unsaved {
        let steps = list.steps(c.clone());
        match list.apply(c) {
            Ok(()) => changes.extend(steps),
            // На томе то же самое уже есть.
            Err(e) => log!("keys", "{} {}: {e}", if c.add { "add" } else { "del" }, fingerprint(&c.key.key)),
        }
    }
    if changes.len() > keys::MAX_CHANGES
        && let Some(short) = keys::compact(&image, &list)
    {
        changes = short;
    }
    *st = Some(State {
        image,
        keys: list,
        changes,
        reset,
        dropped,
        written,
        unsaved,
        warned: Vec::new(),
    });
}

/// Файл изменений и номер последнего из них ([`saved`]).
pub fn file() -> (Vec<u8>, u64) {
    let st = STATE.lock();
    let last = CHANGE.load(core::sync::atomic::Ordering::Relaxed);
    let text = st.as_ref().map_or_else(String::new, |st| {
        keys::render(st.reset.as_deref(), st.written, &st.changes)
    });
    (text.into_bytes(), last)
}

/// Изменения по номер `last` — на томе.
pub fn saved(last: u64) {
    if let Some(st) = STATE.lock().as_mut() {
        st.unsaved.retain(|(n, _)| *n > last);
    }
}

/// Файл изменений после загрузки архива (`volume import --system`) и строки о
/// том, что в списке ключей сменится: `archive` — текст файла из архива,
/// `first` — ключи первой загрузки из него, `take` — взять ключи архива
/// ([`keys::imported`]).
pub fn import(
    archive: &str,
    first: Option<Keys>,
    take: bool,
) -> Result<(Vec<u8>, Vec<String>), String> {
    let st = STATE.lock();
    let st = st.as_ref().ok_or("SSH is off: no keys")?;
    let reset = st.reset.as_deref();
    let base = first.as_ref().unwrap_or(&st.image);
    let theirs = keys::changes(archive, reset);
    let (new, changes) = keys::imported(base, &st.changes, &theirs, take)
        .map_err(|e| alloc::format!("login keys of the archive: {e}"))?;
    let mut report = Vec::new();
    for k in new.keys.iter().filter(|k| !st.keys.keys.contains(k)) {
        remember(k);
        let line = alloc::format!("{k}");
        let options = line.split(k.kind.algorithm()).next().unwrap_or("");
        report.push(alloc::format!("add {options}{} {}", fingerprint(&k.key), k.comment));
    }
    for k in st.keys.keys.iter().filter(|k| !new.contains(&k.key)) {
        report.push(alloc::format!("del {} {}", fingerprint(&k.key), k.comment));
    }
    let written = st.written.max(match take {
        true => keys::written_at(archive),
        false => 0,
    });
    Ok((keys::render(reset, written, &changes).into_bytes(), report))
}

/// Оставляет из ключей образа один — `key`, остальные отзывает: файл изменений
/// пропал, и кого в нём отозвали, неизвестно. `key` доказал, что он владельца:
/// ввёл запасной ключ хранилища.
pub fn only(key: &[u8; 32]) {
    let mut st = STATE.lock();
    let Some(st) = st.as_mut() else { return };
    let gone: Vec<Key> = st.keys.keys.iter().filter(|k| k.key != *key).cloned().collect();
    for k in gone {
        let c = Change { add: false, key: k };
        if st.keys.apply(&c).is_err() {
            continue;
        }
        let n = CHANGE.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
        log!("keys", "key del {}: the list of revoked keys is lost", fingerprint(&c.key.key));
        crate::audit::record("keys", &alloc::format!("key del {}: the list is lost", fingerprint(&c.key.key)));
        st.changes.push(c.clone());
        st.unsaved.push((n, c));
    }
}

/// Есть ли изменения, которых нет на томе.
pub fn unsaved() -> bool {
    STATE.lock().as_ref().is_some_and(|st| !st.unsaved.is_empty())
}

/// Записать изменения на том.
pub async fn save() -> Result<(), i64> {
    let mut last = 0;
    crate::volume::write_kernel_file(FILE, || {
        let (text, n) = file();
        last = n;
        text
    })
    .await?;
    saved(last);
    Ok(())
}

/// Те же ключи образа, изменения — с тома заново.
pub fn reload() {
    let image = STATE.lock().as_ref().map(|s| s.image.clone());
    if let Some(image) = image {
        init(image);
    }
}

/// Запись в журнал о сброшенных при загрузке изменениях (журнал включается
/// позже `init`).
pub fn record_boot() {
    let dropped = STATE
        .lock()
        .as_mut()
        .map_or(0, |s| core::mem::take(&mut s.dropped));
    if dropped > 0 {
        crate::audit::record(
            "keys",
            &alloc::format!("{dropped} changes dropped: rules_reset of the manifest is new"),
        );
    }
}

/// Время для сроков ключей, с от 1970-01-01; `None` — часам верить нельзя.
fn now(written: u64) -> Option<u64> {
    let now = crate::clock::now_unix_us() / 1_000_000;
    (now >= written.max(crate::clock::KNOWN_PAST)).then_some(now)
}

/// Время для правки ключей. Отметка `written` из будущего (ключ меняли, когда
/// часы спешили) отвергала бы все ключи со сроком навсегда: правка с
/// подтверждёнными часами ставит верную. Сами по себе часы её не сдвигают:
/// перевод назад вернул бы ключи, чей срок вышел.
fn now_for_change(written: u64) -> Option<u64> {
    now(written).or_else(|| crate::clock::confirmed().then(|| now(0)).flatten())
}

/// Принимается ли ключ с адреса `peer` сейчас и его права: при входе и раз в
/// секунду у открытого сеанса.
pub fn admit(key: &[u8; 32], peer: Option<IpAddr>) -> Result<Rights, Deny> {
    let st = STATE.lock();
    let st = st.as_ref().ok_or(Deny::Unknown)?;
    st.keys.admit(key, peer, now(st.written)).map(|k| k.rights)
}

/// Разрешён ли вход с ключом. Клиенту OpenSSH причину не показать, поэтому
/// отказ известному ключу — в логе.
pub fn authorized(key: &[u8; 32], peer: Option<IpAddr>) -> bool {
    use core::sync::atomic::{AtomicU64, Ordering};
    static LOGGED: AtomicU64 = AtomicU64::new(0);
    match admit(key, peer) {
        Ok(_) => true,
        Err(Deny::Unknown) => false,
        Err(why) => {
            let up = crate::time::uptime_us();
            if up.saturating_sub(LOGGED.load(Ordering::Relaxed)) >= REFUSED_LOG_US {
                LOGGED.store(up, Ordering::Relaxed);
                log!("ssh", "WARNING: login refused with {}: {why}", fingerprint(key));
            }
            false
        }
    }
}

/// Права ключа сеанса на строку консоли: отзыв, срок и смена прав действуют
/// со следующей команды.
pub fn decide(key: &[u8; 32], peer: Option<IpAddr>, line: &str) -> Result<Rights, Deny> {
    let st = STATE.lock();
    let st = st.as_ref().ok_or(Deny::Unknown)?;
    st.keys.decide(key, peer, now(st.written), line)
}

/// Предупреждает о сроках: за неделю и когда срок вышел.
pub async fn watch() {
    loop {
        let mut lines = Vec::new();
        if let Some(st) = STATE.lock().as_mut()
            && let Some(now) = now(st.written)
        {
            st.warned.retain(|(k, _)| st.keys.contains(k));
            for k in &st.keys.keys {
                let Some(at) = k.expires else { continue };
                let stage = match at.checked_sub(now) {
                    None | Some(0) => Warned::Expired,
                    Some(left) if left <= keys::EXPIRES_SOON_S => Warned::Soon,
                    _ => continue,
                };
                if st.warned.iter().any(|(w, s)| *w == k.key && *s >= stage) {
                    continue;
                }
                st.warned.retain(|(w, _)| *w != k.key);
                st.warned.push((k.key, stage));
                let what = match stage {
                    Warned::Soon => alloc::format!(
                        "expires {}, {}",
                        keys::moment(at),
                        keys::remains(at, now)
                    ),
                    Warned::Expired => {
                        alloc::format!("expired {}: no longer accepted", keys::moment(at))
                    }
                };
                lines.push(alloc::format!("{} {} {what}", fingerprint(&k.key), k.comment));
            }
        }
        for line in &lines {
            log!("keys", "WARNING: key {line}");
        }
        crate::timer::sleep_ms(WATCH_MS).await;
    }
}

/// Число действующих ключей.
pub fn count() -> usize {
    STATE.lock().as_ref().map_or(0, |s| s.keys.keys.len())
}

/// Аппаратные ключи, которые ядро видело с загрузки: в отпечаток входит имя
/// алгоритма, а сеансы, журнал и отзывы помнят только 32 байта.
static HARDWARE: IrqMutex<Vec<[u8; 32]>> = IrqMutex::new("keys-hardware", Vec::new());
/// Больше не помнить: уходит самый давний.
const MAX_HARDWARE: usize = 128;

/// Запоминает вид ключа для [`fingerprint`].
pub fn remember(key: &Key) {
    let mut seen = HARDWARE.lock();
    if key.kind != Kind::File && !seen.contains(&key.key) {
        if seen.len() >= MAX_HARDWARE {
            seen.remove(0);
        }
        seen.push(key.key);
    }
}

/// Вид действующего ключа: как проверять его подпись.
pub fn kind(key: &[u8; 32]) -> Kind {
    let st = STATE.lock();
    let key = st.as_ref().and_then(|s| s.keys.get(key));
    key.map_or(Kind::File, |k| k.kind)
}

/// Подпись ключа вида `kind` под `data`: для входа и для выпусков.
pub fn check(
    kind: Kind,
    key: &[u8; 32],
    data: &[u8],
    signature: &[u8; 64],
    stamp: Option<Stamp>,
) -> Result<(), &'static str> {
    let data = hardware::signed(kind, stamp, data, |d| Sha256::digest(d).into())?;
    if wsos_vault::ed25519_verify(key, &data, signature) {
        Ok(())
    } else {
        Err("bad signature")
    }
}

/// Отпечаток ключа, как у `ssh-keygen -l`: `SHA256:…`.
pub fn fingerprint(key: &[u8; 32]) -> String {
    let mut full = Key::admin(*key, "");
    if HARDWARE.lock().contains(key) {
        full.kind = Kind::Touch;
    }
    let blob = full.blob();
    alloc::format!(
        "SHA256:{}",
        keys::base64_encode(&Sha256::digest(&blob), false)
    )
}

/// Начало длинной строки для лога.
fn short(line: &str) -> &str {
    line.get(..60).unwrap_or(line)
}

/// Права, срок и адреса ключа — хвостом строки.
fn limits(k: &Key, now: Option<u64>) -> String {
    let mut t = String::new();
    if k.rights.role != Role::Admin {
        let _ = write!(t, "  [{}]", k.rights);
    }
    if let Some(at) = k.expires {
        let left = now.map_or_else(
            || String::from("the clock is not set: not accepted"),
            |now| keys::remains(at, now),
        );
        let _ = write!(t, "  until {} ({left})", keys::moment(at));
    }
    for (i, net) in k.from.iter().enumerate() {
        let _ = write!(t, "{}{net}", if i == 0 { "  from " } else { ", " });
    }
    if let Some(how) = k.kind.name() {
        let _ = write!(t, "  hardware key ({how})");
    }
    t
}

/// Опасные группы прав: имя группы и чем она опасна.
fn dangers(rights: Rights) -> impl Iterator<Item = (&'static str, &'static str)> {
    use wsos_manifest::commands::Group;
    Group::ALL
        .into_iter()
        .filter(move |g| {
            rights.can.contains(*g)
                || (rights.role == Role::Deploy && *g == Group::Log)
                || (rights.role == Role::Backup && *g == Group::Backup)
        })
        .filter_map(|g| Some((g.name(), g.danger()?)))
}

/// Действующие ключи строками `have` файла состояния: отпечаток и права.
pub fn facts() -> Vec<String> {
    let st = STATE.lock();
    st.iter()
        .flat_map(|st| &st.keys.keys)
        .map(|k| alloc::format!("have key {} {}", fingerprint(&k.key), k.rights))
        .collect()
}

/// Текст команды `keys`.
pub fn text(session: Option<[u8; 32]>) -> String {
    let mut t = String::new();
    let st = STATE.lock();
    let Some(st) = st.as_ref() else {
        return String::from("SSH is off: no keys\n");
    };
    let now = now(st.written);
    if let Some((public, origin)) = crate::ssh::host_key() {
        let _ = writeln!(t, "host key {}  ({origin})", fingerprint(&public));
    }
    for k in &st.keys.keys {
        let this = if Some(k.key) == session {
            "  (this session)"
        } else {
            ""
        };
        let limits = limits(k, now);
        let _ = writeln!(t, "{}  {}{limits}{this}", fingerprint(&k.key), k.comment);
        for (group, danger) in dangers(k.rights) {
            let _ = writeln!(t, "  ! {group}: {danger}");
        }
    }
    if st.changes.is_empty() {
        let _ = writeln!(t, "no changes over the image keys");
    } else {
        let _ = writeln!(t, "changes over the image keys ({}):", st.changes.len());
        for c in &st.changes {
            let rights = if c.key.rights.role == Role::Admin {
                String::new()
            } else {
                alloc::format!(" [{}]", c.key.rights)
            };
            let _ = writeln!(
                t,
                "  {} {}  {}{rights}",
                if c.add { "add" } else { "del" },
                fingerprint(&c.key.key),
                c.key.comment
            );
        }
    }
    if now.is_none() {
        let _ = writeln!(
            t,
            "the clock is not set (see time): keys with a term are not accepted"
        );
    }
    if !crate::volume::mounted() {
        let _ = writeln!(t, "no data volume: changes last until reboot");
    }
    t
}

/// `keys --json`.
pub fn json(session: Option<[u8; 32]>) -> String {
    let mut j = Json::answer();
    let host = crate::ssh::host_key().map(|(public, _)| fingerprint(&public));
    let st = STATE.lock();
    let now = st.as_ref().and_then(|st| now(st.written));
    let key = |j: &mut Json, k: &Key| {
        j.key("fingerprint").str(&fingerprint(&k.key));
        j.key("role").str(k.rights.role.name());
        j.key("can").arr(|j| {
            for g in k.rights.can.iter() {
                j.str(g.name());
            }
        });
        j.key("expires").opt(k.expires.map(keys::moment).as_deref());
        j.key("from").arr(|j| {
            for net in &k.from {
                j.str(&alloc::format!("{net}"));
            }
        });
        j.key("hardware").opt(k.kind.name());
        j.key("comment").str(&k.comment);
    };
    j.key("host_key").opt(host.as_deref());
    j.key("clock_ok").bool(now.is_some());
    j.key("keys").arr(|j| {
        for k in st.iter().flat_map(|st| &st.keys.keys) {
            j.obj(|j| {
                key(j, k);
                j.key("expired").bool(now.is_some_and(|now| k.expired(now)));
                j.key("session").bool(Some(k.key) == session);
            });
        }
    });
    j.key("changes").arr(|j| {
        for c in st.iter().flat_map(|st| &st.changes) {
            j.obj(|j| {
                j.key("op").str(if c.add { "add" } else { "del" });
                key(j, &c.key);
            });
        }
    });
    j.key("kept").bool(crate::volume::mounted());
    j.end()
}

/// Команда консоли `key add КЛЮЧ` или `key del КЛЮЧ|ОТПЕЧАТОК`; `session` —
/// ключ этого сеанса.
pub async fn command(line: &str, session: Option<[u8; 32]>) -> Result<String, Refusal> {
    let rest = line
        .trim()
        .strip_prefix("key")
        .map(str::trim_start)
        .unwrap_or("");
    let (op, arg) = rest.split_once(' ').ok_or(
        "usage: key add [role=deploy|backup|agent] [can=GROUP,...] [expires=30d|DATE|never] [from=NET,...] [pin=required] ssh-ed25519|sk-ssh-ed25519@openssh.com AAAA... [comment], key del SHA256:...|KEY",
    )?;
    let arg = arg.trim();
    // На запертой машине отзывы с тома не проверены, а ключи первой загрузки
    // спрошены заново: вошедший мог быть кем угодно. Добавленный им ключ
    // остался бы, когда владелец введёт запасной ключ хранилища.
    if op == "add" {
        crate::vaultkey::ready()?;
    }
    let (keys, changes, change, written) = {
        let st = STATE.lock();
        let st = st.as_ref().ok_or("SSH is off: no keys")?;
        let now = now_for_change(st.written);
        let change = match op {
            "add" => Change {
                add: true,
                key: Key::parse_new(arg, now).map_err(|e| Code::Usage.with(e))?,
            },
            "del" => {
                let key = if arg.starts_with("SHA256:") {
                    st.keys
                        .keys
                        .iter()
                        .find(|k| fingerprint(&k.key) == arg)
                        .ok_or_else(|| Code::NotFound.with("no key with this fingerprint"))?
                        .key
                } else {
                    Key::parse(arg)?.key
                };
                // Комментарий и права — те, что в списке: в файле видно, кто это был.
                let key = st.keys.get(&key).cloned();
                Change {
                    add: false,
                    key: key.ok_or_else(|| Code::NotFound.with("no such key"))?,
                }
            }
            _ => return Err(Code::Usage.with("key add or key del")),
        };
        let mut keys = st.keys.clone();
        let mut changes = st.changes.clone();
        // Мест нет, а ключи с вышедшим сроком их держат: уходит самый давний.
        if change.add
            && keys.get(&change.key.key).is_none()
            && keys.keys.len() >= keys::MAX_KEYS
            && let Some(now) = now
            && let Some(old) = keys
                .keys
                .iter()
                .filter(|k| k.expired(now))
                .min_by_key(|k| k.expires)
                .cloned()
        {
            let gone = Change {
                add: false,
                key: old,
            };
            keys.apply(&gone)?;
            log!("keys", "expired key {} removed", fingerprint(&gone.key.key));
            changes.push(gone);
        }
        let steps = keys.steps(change.clone());
        keys.apply(&change)?;
        changes.extend(steps);
        // Журнал полон (FAILURES В7): кратчайший путь от ключей образа;
        // история — в защищённом журнале.
        if changes.len() > keys::MAX_CHANGES {
            changes = keys::compact(&st.image, &keys)
                .ok_or("too many changes and they do not compact: put the keys into the image")?;
            log!(
                "keys",
                "changes compacted to {} over the image keys",
                changes.len()
            );
        }
        let written = now.unwrap_or(st.written);
        (keys, changes, change, written)
    };
    {
        let mut st = STATE.lock();
        let st = st.as_mut().ok_or("SSH is off: no keys")?;
        st.keys = keys;
        st.changes = changes;
        st.written = written;
        let n = CHANGE.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
        st.unsaved.retain(|(_, c)| c.key.key != change.key.key);
        st.unsaved.push((n, change.clone()));
        st.warned.retain(|(k, _)| *k != change.key.key);
    }
    remember(&change.key);
    let fp = fingerprint(&change.key.key);
    // Права и пределы — как в строке ключа, без него самого.
    let line = alloc::format!("{}", change.key);
    let options = line.split(change.key.kind.algorithm()).next().unwrap_or("");
    let summary = alloc::format!(
        "key {} {options}{fp} {}",
        if change.add { "add" } else { "del" },
        change.key.comment
    );
    let summary = summary.trim_end();
    crate::audit::record("keys", summary);
    log!("keys", "{summary}");
    let mut out = alloc::format!("{summary}\n");
    for (group, danger) in dangers(change.key.rights).filter(|_| change.add) {
        let _ = writeln!(out, "note: {group} {danger}");
    }
    if !change.add {
        out.push_str("sessions with this key are closed within a second\n");
        if session == Some(change.key.key) {
            out.push_str("this session uses this key: it is closed too\n");
        }
    }
    if crate::volume::mounted() {
        match save().await {
            Ok(()) => out.push_str("saved on the data volume\n"),
            Err(e) => {
                let _ = writeln!(
                    out,
                    "in effect, but not saved on the volume (error {e}): lasts until reboot"
                );
            }
        }
    } else {
        out.push_str("in effect until reboot: no data volume\n");
    }
    Ok(out)
}

/// Ключ в служебных файлах тома: 64 шестнадцатеричных знака.
pub fn hex(key: &[u8; 32]) -> String {
    key.iter().map(|b| alloc::format!("{b:02x}")).collect()
}

pub fn unhex(text: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}
