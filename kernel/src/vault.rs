//! Хранилище секретов программ (`wsos-vault`): программа объявляет имена в
//! манифесте (`secrets`, `secret_env`) и получает значения от ядра —
//! файлами `/run/secrets/ИМЯ` (только свои, только чтение) и переменными
//! окружения при запуске.
//!
//! - Значения образа — секреты развёртывания `program/ПРОГРАММА/ИМЯ`.
//! - Значения с консоли — `secret set ПРОГРАММА ИМЯ < файл` (одна
//!   завершающая `\n` отбрасывается), `secret del`; хранятся в служебном
//!   файле тома `.wsos/vault` под ChaCha20-Poly1305, ключ — от секрета
//!   развёртывания `vault/key`. Без тома — до перезагрузки.
//! - Имя, которое объявил только записанный выпуск, `secret set` тоже берёт:
//!   `release live` ждёт значений и без них отказывает.
//! - Новый образ, поменявший значение сам, побеждает значение с консоли;
//!   новая метка `rules_reset` отбрасывает все значения с консоли.
//! - Файл `/run/secrets/ИМЯ` читается заново при каждом открытии: новое
//!   значение программа видит сразу; переменные окружения — после
//!   перезапуска (`restart ПРОГРАММА`).
//! - Значения не попадают ни в лог, ни в журнал, ни в вывод консоли:
//!   только имя, источник и длина.

use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};
use wsos_manifest::commands::Code;
use wsos_vault::{Entry, MAX_ENTRIES, MAX_VALUE};

pub const FILE: &str = "vault";

struct State {
    /// Ключ файла тома (от `vault/key`).
    key: Option<[u8; 32]>,
    entries: Vec<Entry>,
}

static STATE: IrqMutex<State> = IrqMutex::new(
    "vault",
    State {
        key: None,
        entries: Vec::new(),
    },
);

/// Значения программы с консоли до первого изменения, не проверенного
/// перезапуском (FAILURES В8): `restart` программы, у которой новый
/// экземпляр не стал готов, возвращает их ([`revert`]); удачный — забывает
/// ([`settle`]).
static BEFORE: IrqMutex<Vec<(String, Vec<Entry>)>> = IrqMutex::new("vault before", Vec::new());

fn remember(entries: &[Entry], program: &str) {
    let mut b = BEFORE.lock();
    if !b.iter().any(|(p, _)| p == program) {
        b.push((
            String::from(program),
            entries
                .iter()
                .filter(|e| e.program == program)
                .cloned()
                .collect(),
        ));
    }
}

/// Перезапуск программы прошёл: значения с консоли проверены.
pub fn settle(program: &str) {
    BEFORE.lock().retain(|(p, _)| p != program);
}

/// Перезапуск не прошёл: значения программы с консоли — как до первого
/// непроверенного изменения. `false` — изменений не было.
pub async fn revert(program: &str) -> bool {
    let before = {
        let mut b = BEFORE.lock();
        let Some(i) = b.iter().position(|(p, _)| p == program) else {
            return false;
        };
        b.swap_remove(i).1
    };
    {
        let mut st = STATE.lock();
        st.entries.retain(|e| e.program != program);
        st.entries.extend(before);
    }
    crate::audit::record("secret", &alloc::format!("revert {program}"));
    log!(
        "vault",
        "WARNING: {program}: secrets from the console reverted to the values before the failed restart"
    );
    let saved = save().await;
    log!("vault", "{program}: {saved}");
    true
}

fn now() -> u64 {
    crate::clock::now_unix_us() / 1_000_000
}

/// Процесс манифеста (программа или задание) по имени.
fn process(name: &str) -> Option<&'static wsos_manifest::Process> {
    let m = crate::apps::get()?;
    m.programs
        .iter()
        .map(|p| &p.process)
        .chain(m.jobs.iter().map(|j| &j.process))
        .find(|p| p.name == name)
}

pub fn declared(program: &str, name: &str) -> bool {
    process(program).is_some_and(|p| p.secrets.iter().any(|s| s == name))
}

/// Есть ли секрет с таким именем у какой-нибудь программы манифеста.
pub fn declared_by_anyone(name: &str) -> bool {
    crate::apps::get().is_some_and(|m| m.programs.iter().any(|p| p.process.secrets.iter().any(|s| s == name)))
}

fn image_value(program: &str, name: &str) -> Option<&'static [u8]> {
    crate::secrets::get(&alloc::format!("program/{program}/{name}"))
}

/// Значение для программы. `echo пароль >файл` добавляет `\n`: у значения
/// образа он отбрасывается, как у `secret set`. Только на выдаче: отпечаток,
/// по которому новый образ вытесняет значение с консоли, — по файлу целиком.
fn current<'a>(
    image: Option<&'a [u8]>,
    console: Option<&'a wsos_vault::Entry>,
) -> Option<&'a [u8]> {
    let value = wsos_vault::resolve(image, console)?;
    match image {
        Some(i) if core::ptr::eq(i, value) => Some(value.strip_suffix(b"\n").unwrap_or(value)),
        _ => Some(value),
    }
}

/// Ключ и значения с тома; зовётся до запуска программ.
pub fn init(m: &wsos_manifest::Manifest) {
    let declared = m
        .programs
        .iter()
        .map(|p| &p.process)
        .chain(m.jobs.iter().map(|j| &j.process))
        .map(|p| p.secrets.len())
        .sum::<usize>();
    if declared == 0 {
        return;
    }
    let key = crate::vaultkey::master().map(|k| wsos_vault::file_key(&k));
    if key.is_none() && crate::secrets::get("vault/key").is_some() {
        log!(
            "vault",
            "WARNING: secrets vault/key is not 64 hex digits: values from the console are not kept on the volume"
        );
    }
    let mut entries = Vec::new();
    if let Some(data) = crate::volume::kernel_file(FILE).filter(|d| !d.is_empty()) {
        match key.as_ref().map(|k| wsos_vault::open_file(k, &data)) {
            None => log!(
                "vault",
                "WARNING: the volume has console values, but secrets have no vault/key: they are not used"
            ),
            Some(Err(e)) => log!("vault", "WARNING: {e}: console values are not used"),
            Some(Ok(text)) => {
                let (list, reset) = wsos_vault::decode(&String::from_utf8_lossy(&text));
                if m.rules_reset.is_some() && reset != m.rules_reset {
                    log!(
                        "vault",
                        "{} console values dropped: rules_reset of the manifest is new",
                        list.len()
                    );
                    crate::audit::record(
                        "vault",
                        &alloc::format!(
                            "{} console values dropped: rules_reset of the manifest is new",
                            list.len()
                        ),
                    );
                } else {
                    entries = list;
                }
            }
        }
    }
    let mut stale = 0;
    for e in &entries {
        if wsos_vault::resolve(image_value(&e.program, &e.name), Some(e)).map(|v| v.as_ptr())
            != Some(e.value.as_ptr())
        {
            stale += 1;
            log!(
                "vault",
                "{}/{}: the image changed this value since it was set from the console: the image one is in effect",
                e.program,
                e.name
            );
        }
    }
    log!(
        "vault",
        "{declared} secrets declared, {} values from the console{}{}",
        entries.len(),
        if stale > 0 {
            alloc::format!(" ({stale} superseded by the image)")
        } else {
            String::new()
        },
        if key.is_some() {
            ", volume file encrypted"
        } else {
            ""
        }
    );
    *STATE.lock() = State { key, entries };
    READY.store(true, Ordering::Release);
}

/// Прочитан ли файл тома: до первого объявленного секрета он не нужен.
static READY: AtomicBool = AtomicBool::new(false);

/// Перед запуском поколения с другим манифестом: секреты могли появиться в
/// нём впервые.
pub fn prepare(m: &wsos_manifest::Manifest) {
    if !READY.load(Ordering::Acquire) {
        init(m);
    }
}

/// Действующее значение секрета `name` для процесса `p` (только
/// объявленного в его манифесте).
pub fn get(p: &wsos_manifest::Process, name: &str) -> Option<Vec<u8>> {
    if !p.secrets.iter().any(|s| s == name) {
        return None;
    }
    let program = p.name.as_str();
    let st = STATE.lock();
    let console = st
        .entries
        .iter()
        .find(|e| e.program == program && e.name == name);
    current(image_value(program, name), console).map(<[u8]>::to_vec)
}

/// Есть ли значение у секрета — без копии значения в кучу (аудит
/// 2026-12-16, M12: проверка здоровья по каждому `/.wsos/healthz`
/// копировала все секреты и освобождала копии незатёртыми).
pub fn has(p: &wsos_manifest::Process, name: &str) -> bool {
    if !p.secrets.iter().any(|s| s == name) {
        return false;
    }
    let program = p.name.as_str();
    let st = STATE.lock();
    let console = st
        .entries
        .iter()
        .find(|e| e.program == program && e.name == name);
    wsos_vault::resolve(image_value(program, name), console).is_some()
}

/// Каких секретов процесса нет, если их ещё должны доставить: они живут на
/// томе, и свежая машина ждёт `secret set`. Секреты образа
/// уже все — их не ждут.
pub fn awaited(p: &wsos_manifest::Process) -> Vec<&str> {
    if !crate::vaultkey::enforced() {
        return Vec::new();
    }
    let names = p.secrets.iter().map(String::as_str);
    names.filter(|n| !has(p, n)).collect()
}

pub struct EnvAccess<'a> {
    pub secret: &'a str,
    pub result: &'static str,
}

/// Значения для окружения и результаты подготовки. События записывает
/// загрузчик процесса после успешной подготовки адресного пространства.
pub fn env_for(p: &wsos_manifest::Process) -> (Vec<String>, Vec<EnvAccess<'_>>) {
    let mut out = Vec::new();
    let mut accesses = Vec::new();
    for (var, name) in &p.secret_env {
        // Промежуточные копии значения затираются (аудит 2026-12-14,
        // п. 3.5); строку окружения затирает `apps::start` после запуска.
        let result = match get(p, name).map(String::from_utf8) {
            Some(Ok(v)) if !v.contains('\0') => {
                let v = wsos_vault::Zeroizing::new(v);
                let mut line = String::new();
                if line.try_reserve_exact(var.len() + 1 + v.len()).is_ok() {
                    line.push_str(var);
                    line.push('=');
                    line.push_str(&v);
                    out.push(line);
                }
                "ok"
            }
            Some(Err(e)) => {
                drop(wsos_vault::Zeroizing::new(e.into_bytes()));
                log!(
                    "vault",
                    "{}: secret {name} is not text: {var} not set",
                    p.name
                );
                "invalid"
            }
            Some(Ok(v)) => {
                // Текст с нулём — тоже секрет: затереть (проход 3, L2).
                drop(wsos_vault::Zeroizing::new(v));
                log!(
                    "vault",
                    "{}: secret {name} is not text: {var} not set",
                    p.name
                );
                "invalid"
            }
            None => {
                log!(
                    "vault",
                    "{}: secret {name} has no value: {var} not set",
                    p.name
                );
                "missing"
            }
        };
        accesses.push(EnvAccess {
            secret: name,
            result,
        });
    }
    (out, accesses)
}

/// Секреты манифеста, у которых есть значение, строками `have` файла
/// состояния: только имена.
pub fn facts(m: &wsos_manifest::Manifest) -> Vec<String> {
    let st = STATE.lock();
    let mut out = Vec::new();
    for p in m.processes() {
        for name in &p.secrets {
            let mut console = st.entries.iter();
            let console = console.find(|e| e.program == p.name && e.name == *name);
            if current(image_value(&p.name, name), console).is_some() {
                out.push(alloc::format!("have secret {} {name}", p.name));
            }
        }
    }
    out
}

/// Текст команды `secrets`: имена, источник, длина — без значений.
pub fn text() -> String {
    let Some(m) = crate::apps::get() else {
        return String::from("no manifest: no secrets\n");
    };
    let st = STATE.lock();
    let mut t = String::from("program        secret               source   bytes  env\n");
    let mut any = false;
    for p in m
        .programs
        .iter()
        .map(|p| &p.process)
        .chain(m.jobs.iter().map(|j| &j.process))
    {
        for name in &p.secrets {
            any = true;
            let image = image_value(&p.name, name);
            let console = st
                .entries
                .iter()
                .find(|e| e.program == p.name && e.name == *name);
            let value = current(image, console);
            let source = match (console, value) {
                (_, None) => "none",
                (Some(c), Some(v)) if v.as_ptr() == c.value.as_ptr() => "console",
                (Some(_), Some(_)) => "image*",
                (None, Some(_)) => "image",
            };
            let env: Vec<&str> = p
                .secret_env
                .iter()
                .filter(|(_, n)| n == name)
                .map(|(v, _)| v.as_str())
                .collect();
            let _ = writeln!(
                t,
                "{:<14} {:<20} {:<8} {:>5}  {}",
                p.name,
                name,
                source,
                value.map_or(0, <[u8]>::len),
                env.join(" ")
            );
        }
    }
    if !any {
        return String::from(
            "no secrets declared in the manifest (secrets = [...] of a program or job)\n",
        );
    }
    if t.contains("image* ") {
        t.push_str("image*: set from the console, but the image changed the value since: the image one is in effect\n");
    }
    if !crate::volume::mounted() {
        t.push_str("no data volume: console values last until reboot\n");
    } else if crate::vaultkey::locked() {
        t.push_str("the vault key is locked: console values are not available (see vault)\n");
    } else if st.key.is_none() {
        t.push_str("no vault/key in deployment secrets: console values last until reboot\n");
    }
    t
}

/// Сохраняет значения с консоли на томе (зашифрованными). Строка ответа.
/// Шифруется состояние на момент записи (`STATE`), а не снимок команды:
/// две команды подряд не запишут старые значения поверх новых.
pub async fn save() -> &'static str {
    if !crate::volume::mounted() {
        return "in effect until reboot: no data volume";
    }
    let Some(key) = STATE.lock().key else {
        return "in effect until reboot: no vault/key in deployment secrets to encrypt the volume file";
    };
    let mut nonce = [0u8; 12];
    if crate::rng::fill(&mut nonce).is_err() {
        return "in effect until reboot: no random numbers for the encryption";
    }
    let reset = crate::apps::get().and_then(|m| m.rules_reset.as_deref());
    let render = || {
        let plain = wsos_vault::encode(reset, &STATE.lock().entries);
        wsos_vault::seal_file(&key, &nonce, plain.as_bytes())
    };
    match crate::volume::write_kernel_file(FILE, render).await {
        Ok(()) => "saved on the data volume (encrypted)",
        Err(_) => "in effect, but not saved on the volume: lasts until reboot",
    }
}

/// `secret set ПРОГРАММА ИМЯ` со значением из stdin.
pub async fn set(program: &str, name: &str, mut value: Vec<u8>) -> Result<String, String> {
    let now_declared = declared(program, name);
    if !now_declared {
        let (p, n) = (String::from(program), String::from(name));
        // Чтение выпуска доходит до конца и без сеанса: память за ним вернёт оно.
        let next = crate::executor::detached(async move { crate::release::awaits_secret(&p, &n).await }).await;
        if !matches!(next, Ok(true)) {
            // Отказ — тоже значение секрета в куче (проход 3, L2).
            wsos_vault::Zeroize::zeroize(&mut value);
            let stored = match next {
                Err(e) if e.code != Code::NoTrial && e.code != Code::NoRelease => {
                    alloc::format!("; the stored release was not looked at: {e}")
                }
                _ => String::new(),
            };
            return Err(alloc::format!(
                "{program} does not declare secret {name} in the manifest (secrets = [...]){stored}"
            ));
        }
    }
    // Одна завершающая строка от echo или редактора.
    if value.ends_with(b"\r\n") {
        value.truncate(value.len() - 2);
    } else if value.ends_with(b"\n") {
        value.pop();
    }
    if value.is_empty() || value.len() > MAX_VALUE {
        wsos_vault::Zeroize::zeroize(&mut value);
        return Err(String::from("value: 1..16384 bytes from stdin"));
    }
    let len = value.len();
    let entry = Entry {
        program: String::from(program),
        name: String::from(name),
        value,
        base: wsos_vault::digest(image_value(program, name)),
        set_unix: now(),
    };
    {
        let mut st = STATE.lock();
        let others = st
            .entries
            .iter()
            .filter(|e| !(e.program == program && e.name == name))
            .count();
        if others >= MAX_ENTRIES {
            return Err(String::from("too many console values (64)"));
        }
        if now_declared {
            remember(&st.entries, program);
        } else if let Some((_, before)) = BEFORE.lock().iter_mut().find(|(p, _)| p == program) {
            // Перезапуск нынешнего выпуска этого значения не проверяет и не
            // отменяет.
            before.retain(|e| e.name != name);
            before.push(entry.clone());
        }
        st.entries
            .retain(|e| !(e.program == program && e.name == name));
        st.entries.push(entry);
    }
    crate::audit::record(
        "secret",
        &alloc::format!("set {program} {name} {len} bytes"),
    );
    log!(
        "vault",
        "{program}/{name}: set from the console ({len} bytes)"
    );
    let saved = save().await;
    if !now_declared {
        return Ok(alloc::format!(
            "{program}/{name}: {len} bytes\n{saved}\nfor the stored release: ssh HOST release live\n"
        ));
    }
    Ok(alloc::format!(
        "{program}/{name}: {len} bytes\n{saved}\n/run/secrets/{name} has it now; variables: after restart {program}\n(if its first restarted instance does not get ready, the console values of {program} go back to those before)\n"
    ))
}

/// `secret del ПРОГРАММА ИМЯ`: снова значение образа (если есть).
pub async fn del(program: &str, name: &str) -> Result<String, String> {
    {
        let mut st = STATE.lock();
        let before = st.entries.len();
        if st
            .entries
            .iter()
            .any(|e| e.program == program && e.name == name)
        {
            remember(&st.entries, program);
        }
        st.entries
            .retain(|e| !(e.program == program && e.name == name));
        if st.entries.len() == before {
            return Err(alloc::format!(
                "{program}/{name}: no value from the console"
            ));
        }
    }
    crate::audit::record("secret", &alloc::format!("del {program} {name}"));
    log!("vault", "{program}/{name}: console value deleted");
    let saved = save().await;
    let now = if image_value(program, name).is_some() {
        "the image value is in effect"
    } else {
        "no value now"
    };
    Ok(alloc::format!("{program}/{name}: {now}\n{saved}\n"))
}
