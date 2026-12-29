//! Первая загрузка образа без ключей SSH (`ssh_keys` манифеста): ключи входа
//! — от службы метаданных облака или с диска, ключ хоста машина делает
//! сама. Такой образ один на всех: ключей в нём нет. Разбор ответов —
//! `wsos_manifest::firstboot` (тесты на хосте).
//!
//! - Найденные ключи записываются на том (`.wsos/ssh-first`), и больше
//!   источники не спрашиваются: кто позже подменит ответ службы метаданных,
//!   входа не получит. Отзыв такого ключа (`key del`) действует и дальше.
//! - Новая метка `rules_reset` — первая загрузка заново: и ключи входа, и
//!   ключ хоста (том мог прочитать тот, от кого сбрасывают).
//! - Без тома всё это — при каждой загрузке.
//! - Ключ хоста (`.wsos/ssh-host`) на томе зашифрован, если есть ключ
//!   хранилища (`vaultkey.rs`); если он заперт, ключ хоста — временный. Его
//!   отпечаток — в последовательной консоли: там его сверяют перед первым
//!   входом.
//! - Программам служба метаданных по-прежнему не видна (`outbound`).

use crate::sync::IrqMutex;
use crate::time::uptime_us;
use crate::{netdiag, rng};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::{IpAddr, SocketAddr};
use embassy_futures::select::{Either, select};
use sha2::{Digest, Sha256};
use wsos_manifest::firstboot::{self, Found, Source};
use wsos_manifest::keys::{Key, Keys};
use wsos_vault::Zeroizing;
use wsos_store::{BLOCK, Disk};

/// Ключи входа первой загрузки на томе.
pub const KEYS_FILE: &str = "ssh-first";
/// Ключ хоста, сделанный этой машиной.
const HOST_FILE: &str = "ssh-host";

const ANSWER_MS: u64 = 5_000;
/// Сколько ждать службу метаданных: дальше — до перезагрузки. Без предела
/// машина, попавшая в чужую сеть, ждала бы любого, кто ответит.
const GIVE_UP_US: u64 = 15 * 60 * 1_000_000;
const MAX_PAUSE_MS: u64 = 60_000;

/// Ключи с диска и имя диска.
static DISK: IrqMutex<Option<(String, Found)>> = IrqMutex::new("ssh key disk", None);

fn reset() -> Option<&'static str> {
    crate::apps::get().and_then(|m| m.rules_reset.as_deref())
}

/// Ищет диск с ключами. Зовётся до монтирования тома.
pub fn read_disk() {
    if !crate::apps::get().is_some_and(|m| m.ssh_keys.contains(&Source::Disk)) {
        return;
    }
    let mut disks = crate::blk::disks();
    let mut block = [0u8; BLOCK];
    for d in &mut disks {
        if d.disk.blocks() == 0 || d.disk.read(0, &mut block).is_err() {
            continue;
        }
        if let Some(found) = firstboot::disk(&block) {
            log!("ssh", "{}: {} login keys", d.name, found.keys.len());
            *DISK.lock() = Some((d.name.clone(), found));
            break;
        }
    }
    crate::blk::give_back(disks);
}

/// Ключи первой загрузки с тома.
pub fn saved_keys() -> Option<Keys> {
    let text = crate::volume::kernel_file(KEYS_FILE)?;
    let Some(keys) = firstboot::saved(&String::from_utf8_lossy(&text), reset()) else {
        log!(
            "ssh",
            "login keys of the first boot dropped: rules_reset of the manifest is new"
        );
        return None;
    };
    (!keys.is_empty()).then_some(Keys { keys })
}

/// Ключи из файла [`KEYS_FILE`]; `None` — их нет или они сброшены.
pub fn keys_of(text: &str) -> Option<Keys> {
    let keys = firstboot::saved(text, reset())?;
    (!keys.is_empty()).then_some(Keys { keys })
}

/// Ключ шифрования файла ключа хоста: от ключа хранилища.
fn file_key() -> Option<[u8; 32]> {
    let master = crate::vaultkey::master()?;
    let mut h = Sha256::new();
    h.update(b"wsos-ssh-host-file");
    h.update(&master[..]);
    Some(h.finalize().into())
}

/// Ключ хоста с тома.
pub fn saved_host() -> Option<([u8; 32], &'static str)> {
    let data = crate::volume::kernel_file(HOST_FILE)?;
    // С ключом хранилища — только зашифрованный: открытый текст на томе
    // подложил бы тот, кто пишет диск тома или `volume import --system`, и
    // сервер принял бы его ключ хоста (аудит 2026-12-16, H13). Открытый —
    // только без ключа хранилища, как его и пишет `make_host`.
    let plain = match (file_key(), data.starts_with(b"# WS-OS")) {
        (None, true) => Zeroizing::new(data),
        (Some(k), _) => match wsos_vault::open_file(&k, &data) {
            Ok(p) => p,
            Err(e) => {
                log!("ssh", "WARNING: host key on the volume: {e}: a new one");
                return None;
            }
        },
        (None, false) => {
            log!(
                "ssh",
                "WARNING: host key on the volume is encrypted, but secrets have no vault/key: a new one"
            );
            return None;
        }
    };
    let text = core::str::from_utf8(&plain).ok()?;
    if !firstboot::current(text, reset()) {
        log!(
            "ssh",
            "host key on the volume dropped: rules_reset of the manifest is new"
        );
        return None;
    }
    let seed = text
        .lines()
        .find(|l| !l.starts_with('#'))
        .and_then(crate::ssh::hex32)?;
    Some((seed, "made on this machine"))
}

/// Добывает недостающие ключи и запускает SSH.
pub async fn run(sources: &'static [Source], host: Option<([u8; 32], &'static str)>) {
    if crate::keys::count() == 0 {
        let Some((keys, from)) = find(sources).await else {
            return;
        };
        for k in &keys {
            crate::keys::remember(k);
            let line = alloc::format!(
                "first boot: {} {}",
                crate::keys::fingerprint(&k.key),
                k.comment
            );
            log!("keys", "{line}");
            crate::audit::record("keys", &line);
        }
        let text = firstboot::render(reset(), &keys);
        crate::keys::init(Keys { keys });
        save(KEYS_FILE, text.into_bytes(), &from).await;
    }
    let (seed, origin) = match host {
        Some(h) => h,
        None => match make_host().await {
            Some(seed) => (seed, "made on this machine"),
            None => return,
        },
    };
    crate::ssh::start(&seed, origin);
}

async fn save(file: &str, data: Vec<u8>, what: &str) {
    match crate::volume::write_kernel_file(file, || data).await {
        Ok(()) => log!("ssh", "{what}: saved on the data volume"),
        Err(-19) => log!("ssh", "{what}: until reboot, no data volume"),
        Err(crate::volume::LOCKED) => log!(
            "ssh",
            "WARNING: {what}: until reboot, the vault key is locked"
        ),
        Err(e) => log!(
            "ssh",
            "WARNING: {what}: not saved (error {e}), until reboot"
        ),
    }
}

async fn make_host() -> Option<[u8; 32]> {
    let mut seed = [0u8; 32];
    if rng::fill(&mut seed).is_err() {
        log!("ssh", "disabled: no entropy source for the host key");
        return None;
    }
    let mut text = Zeroizing::new(String::with_capacity(256));
    text.push_str("# WS-OS: SSH host key made on this machine\n");
    if let Some(r) = reset() {
        let _ = writeln!(text, "# reset {r}");
    }
    for b in seed {
        let _ = write!(text, "{b:02x}");
    }
    text.push('\n');
    let mut nonce = [0u8; 12];
    let data = match file_key() {
        Some(k) => {
            // Без случайного nonce — не сохранять: открытый текст при ключе
            // хранилища следующая загрузка всё равно отвергнет.
            if rng::fill(&mut nonce).is_err() {
                log!(
                    "ssh",
                    "WARNING: no randomness for the host key file: not saved"
                );
                return Some(seed);
            }
            wsos_vault::seal_file(&k, &nonce, text.as_bytes())
        }
        None => text.as_bytes().to_vec(),
    };
    save(HOST_FILE, data, "new host key").await;
    Some(seed)
}

/// Ключи из первого источника, где они есть.
async fn find(sources: &[Source]) -> Option<(Vec<Key>, String)> {
    let started = uptime_us();
    let mut pause = 2_000;
    let mut last = String::new();
    loop {
        for s in sources {
            let (found, from) = match s {
                Source::Disk => match DISK.lock().take() {
                    Some((name, found)) => (found, alloc::format!("disk {name}")),
                    None => continue,
                },
                Source::Metadata => match metadata().await {
                    Ok((found, name)) => (found, alloc::format!("metadata {name}")),
                    Err(why) => {
                        if why != last {
                            log!("ssh", "no login keys yet: {why}");
                            last = why;
                        }
                        continue;
                    }
                },
            };
            if found.skipped > 0 {
                log!(
                    "ssh",
                    "{from}: {} keys not taken: only plain ssh-ed25519 ones are",
                    found.skipped
                );
            }
            if !found.keys.is_empty() {
                let what = alloc::format!("login keys from {from}");
                return Some((found.named(&from), what));
            }
        }
        if !sources.contains(&Source::Metadata) {
            log!("ssh", "disabled: no disk with login keys");
            return None;
        }
        if uptime_us() - started > GIVE_UP_US {
            log!(
                "ssh",
                "WARNING: disabled: no login keys in {} min, reboot to ask again",
                GIVE_UP_US / 60_000_000
            );
            return None;
        }
        crate::timer::sleep_ms(pause).await;
        pause = (pause * 2).min(MAX_PAUSE_MS);
    }
}

/// Ключи от службы метаданных и чья она.
async fn metadata() -> Result<(Found, &'static str), String> {
    let mut refused = None;
    for p in firstboot::PROVIDERS {
        let mut found = Found::default();
        for path in p.paths {
            if let Some(body) = request("GET", path, p.header).await? {
                found.add(&body, p.users);
            }
        }
        if !found.keys.is_empty() {
            return Ok((found, p.name));
        }
        if found.skipped > 0 {
            refused = Some((found, p.name));
        }
    }
    // EC2: с жетоном (IMDSv2), а где его не дают — без него.
    let header = request("PUT", firstboot::EC2_TOKEN, firstboot::EC2_TOKEN_HEADER)
        .await?
        .and_then(|t| firstboot::ec2_header(&t))
        .unwrap_or_default();
    let mut found = Found::default();
    if let Some(list) = request("GET", firstboot::EC2_KEYS, &header).await? {
        for path in firstboot::ec2_paths(&list) {
            if let Some(body) = request("GET", &path, &header).await? {
                found.add(&body, false);
            }
        }
    }
    if !found.keys.is_empty() || found.skipped > 0 {
        return Ok((found, "ec2"));
    }
    // Ключи не того типа: сказать об этом один раз, а не «ключей нет».
    match refused {
        Some((found, name)) => Err(alloc::format!(
            "metadata {name}: {} keys, none is a plain ssh-ed25519 one",
            found.skipped
        )),
        None => Err(String::from("the metadata service has none")),
    }
}

/// Запрос к службе метаданных: тело ответа 200, `None` — другой код.
/// Отказ самой службы (5xx) и обрыв — ошибка: спросить позже.
async fn request(method: &str, path: &str, header: &str) -> Result<Option<Vec<u8>>, String> {
    let to = SocketAddr::new(IpAddr::from(firstboot::ADDRESS), 80);
    let (status, body) = cloud_request(to, "metadata service", method, path, header, b"").await?;
    match status {
        200 => Ok(Some(body)),
        500.. => Err(alloc::format!("metadata service: {path}: status {status}")),
        _ => Ok(None),
    }
}

/// Запрос HTTP к службе облака `to` (`what` — её имя в ошибках): код и тело
/// ответа. В тестовой сборке вместо `to` — `WSOS_CLOUD_TEST`
/// ([`crate::config::cloud_test`]).
pub(crate) async fn cloud_request(
    to: SocketAddr,
    what: &str,
    method: &str,
    path: &str,
    header: &str,
    body: &[u8],
) -> Result<(u16, Vec<u8>), String> {
    let host = to.ip();
    let to = crate::config::cloud_test().unwrap_or(to);
    let at = |why: &str| alloc::format!("{what}: {why}");
    if crate::net::source_for(to.ip()).is_none() {
        return Err(at("no route"));
    }
    let socket = netdiag::connect(to).await.map_err(|e| at(&e))?;
    // HTTP/1.0: ответ не приходит кусками и кончается закрытием соединения.
    let mut text = alloc::format!(
        "{method} {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: wsos\r\n{header}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    text.extend_from_slice(body);
    let work = netdiag::exchange(&socket, &text, firstboot::MAX_ANSWER, firstboot::complete);
    let raw = match select(work, crate::timer::sleep_ms(ANSWER_MS)).await {
        Either::First(raw) => raw,
        Either::Second(()) => return Err(at("no answer")),
    };
    let a = firstboot::answer(&raw).map_err(at)?;
    Ok((a.status, a.body.to_vec()))
}
