//! Годится ли подписанный выпуск этому серверу. Подпись доказывает издателя,
//! но не то, что он вправе менять и для какого сервера собирал. Диск выпусков
//! может переписать и тот, у кого входа на сервер нет, поэтому одни и те же
//! правила действуют и в `release set`, и при загрузке слота, и в `release
//! live`, и при выборе ядер, которым открывается ключ хранилища:
//!
//! - выпуск назначен этому серверу (`release_target`);
//! - `profile = "unrestricted"` приносит только образ;
//! - ключ только для кода (`release/code.pub`) не меняет прав, ядра и файлов
//!   программ WS-OS — `wsos-out`, `wsos-tls`, `wsos-acme` ([`gateway_change`]);
//! - ядро выпуска не старее записанной на томе эпохи безопасности;
//! - ядро выпуска не подписано ключом, отозванным на томе ([`REVOKED_FILE`]).
//!
//! С чем сравнивать выпуск ключа кода, при загрузке уже неизвестно: прежний
//! манифест лежит на том же диске. Поэтому принятое `release set` записано на
//! томе ([`ACCEPTED_FILE`]), а на машине с TPM — и в нём ([`IN_TPM`]). Без
//! записи годится лишь то, что повторяет образ: его манифест и его ядро.
//!
//! До монтирования тома и на запертой машине подпись файла не проверить, а
//! вписать в него строку может тот, кто пишет диск. Поэтому там решает только
//! запись в TPM. Без TPM остаётся файл: ключ его подписи лежит в образе, и
//! верить больше нечему.
//!
//! Ядро выпуска запускается до монтирования тома, поэтому том перед этим
//! читается отдельно, без записи ([`crate::volume::early`]). Подпись служебных
//! файлов тогда ещё не проверить: ключ бывает запечатан. Окончательно решает
//! [`refusal`] перед запуском программ, по проверенным файлам. Выпуск без тома
//! (`volume = false`) их не увидит никогда: его отзыв и эпоху решает только
//! чтение до монтирования.

use super::{REVOKED_FILE, RUNNING_PARTS, STATE, epoch_of, hashes_text, parse_hashes};
use crate::apps::{EPOCH_FILE, OS_EPOCH_FILE};
use crate::nvme::Selection;
use crate::sync::IrqMutex;
use crate::volume::Early;
use alloc::string::String;
use alloc::vec::Vec;
use sha2::Digest as _;
use wsos_manifest::commands::{Code, Refusal};
use wsos_manifest::configs::{self, Sha};
use wsos_manifest::{Manifest, gateway};

/// SHA-256 принятых выпусков, подписанных ключом только для кода, по одному в
/// строке. Остаются записи о том, что лежит в слотах.
pub const ACCEPTED_FILE: &str = "release-accepted";

/// Слот не годится этому серверу; причина уже в логе.
pub(super) const REFUSED: &str = "the release is not for this server";

/// Манифест загрузочного образа.
static IMAGE: IrqMutex<Option<&'static [u8]>> = IrqMutex::new("release image manifest", None);

/// Том, найденный до монтирования, не прочитался: список принятого неизвестен.
static UNKNOWN: IrqMutex<bool> = IrqMutex::new("release volume unread", false);

pub(super) fn set_image(manifest: Option<&'static [u8]>) {
    *IMAGE.lock() = manifest;
}

/// Принятые выпуски из TPM; `None` — записи нет или машина без TPM. Читается до
/// выбора слота, если понадобилась, и после открытия ключа ([`settle`]).
static IN_TPM: IrqMutex<Option<Vec<[u8; 32]>>> = IrqMutex::new("release accepted tpm", None);

/// Больше не бывает: два слота и выпуск, который записывают.
const IN_TPM_MAX: usize = wsos_tpm::RECORD_LEN / 32;

fn in_tpm(sha256: &[u8; 32]) -> bool {
    IN_TPM.lock().as_ref().is_some_and(|l| l.contains(sha256))
}

async fn read_tpm() -> Result<(), String> {
    let record = crate::tpm::record().await?;
    *IN_TPM.lock() = record.map(|r| {
        let (all, _) = r.as_chunks::<32>();
        all.iter().filter(|h| **h != [0; 32]).copied().collect()
    });
    Ok(())
}

async fn write_tpm(all: &[[u8; 32]]) -> Result<(), String> {
    let mut data = [0u8; wsos_tpm::RECORD_LEN];
    let last = &all[all.len().saturating_sub(IN_TPM_MAX)..];
    data[..last.len() * 32].copy_from_slice(last.as_flattened());
    crate::tpm::set_record(&data).await?;
    *IN_TPM.lock() = Some(last.to_vec());
    Ok(())
}

/// Запись в TPM следует за проверенным файлом на томе: её может не быть у
/// сервера с прежним ядром или на другой машине. Если ключ из TPM не открыт,
/// файлу верить нельзя, и запись только читается.
/// `reset` — ключ новый, прежнее согласие не действует.
pub async fn settle(reset: bool) {
    if crate::tpm::measured().is_err() {
        return;
    }
    let done = async {
        read_tpm().await?;
        let have = IN_TPM.lock().clone();
        if reset {
            return if have.is_some_and(|l| !l.is_empty()) { write_tpm(&[]).await } else { Ok(()) };
        }
        let open = crate::vaultkey::follows_kernels();
        let all = if open { in_slots(file()) } else { Vec::new() };
        let have = in_slots(have.unwrap_or_default());
        if all.iter().all(|h| have.contains(h)) {
            return Ok(());
        }
        let mut both = have;
        both.retain(|h| !all.contains(h));
        both.extend(all);
        write_tpm(&both).await
    };
    if let Err(why) = done.await {
        log!("release", "WARNING: the list of accepted code-only releases in the TPM: {why}");
    }
}

fn file() -> Vec<[u8; 32]> {
    crate::volume::kernel_file(ACCEPTED_FILE).map(|t| parse_hashes(&t)).unwrap_or_default()
}

/// Только то, что лежит в слотах.
fn in_slots(mut all: Vec<[u8; 32]>) -> Vec<[u8; 32]> {
    let g = STATE.lock();
    all.retain(|h| {
        g.as_ref().is_some_and(|st| st.header.slots.iter().any(|s| s.len != 0 && s.sha256 == Some(*h)))
    });
    all
}

fn parse(text: Option<&[u8]>) -> Option<Manifest> {
    Manifest::parse(core::str::from_utf8(text?).ok()?).ok()
}

/// Почему выпуск с манифестом `m` не для этого сервера, каким бы полным
/// ключом он ни был подписан.
pub(super) fn foreign(m: &Manifest) -> Option<String> {
    // Имя — из секретов образа, выпуск его не меняет.
    let own = crate::secrets::get("release/target").and_then(|t| core::str::from_utf8(t).ok());
    if let Some(why) = wsos_manifest::target_refusal(own, &m.release_target) {
        return Some(why);
    }
    // Программа без фильтра вызовов — для стендов: её приносит образ, а не
    // выпуск (аудит 2026-12-21, П-7).
    let name = unrestricted(m)?;
    let image = parse(*IMAGE.lock());
    image.as_ref().and_then(unrestricted).is_none().then(|| {
        alloc::format!("{name}: profile unrestricted is for test images only")
    })
}

/// Программа или задание без фильтра вызовов.
fn unrestricted(m: &Manifest) -> Option<&str> {
    let programs = m.programs.iter().map(|p| &p.process);
    let jobs = m.jobs.iter().map(|j| &j.process);
    let mut all = programs.chain(jobs);
    all.find(|p| p.profile.is_unrestricted()).map(|p| p.name.as_str())
}

/// Повторяет ли выпуск образ: тот же манифест и ядро образа. Выпуск с
/// программами WS-OS может отличаться их файлами: о нём решает `release set`.
pub(super) fn as_image(m: &Manifest, own_kernel: bool) -> bool {
    !own_kernel && gateway::paths(m).is_empty() && wsos_manifest::rights::code_only(*IMAGE.lock(), m).is_ok()
}

/// Выпуск, прочитанный из слота.
pub(super) struct Candidate<'a> {
    pub manifest: Option<&'a [u8]>,
    pub needs: Option<&'a [u8]>,
    pub own_kernel: bool,
    pub sha256: [u8; 32],
    /// Ключ подписи.
    pub key: [u8; 32],
    /// Подписан ключом только для кода.
    pub only_code: bool,
}

impl Candidate<'_> {
    /// `accepted` — принимал ли этот выпуск `release set`; спрашивается, только
    /// если это важно.
    fn refusal(&self, accepted: impl FnOnce() -> bool) -> Option<String> {
        let Some(m) = parse(self.manifest) else {
            return Some(String::from("no readable manifest in the release"));
        };
        if let Some(why) = foreign(&m) {
            return Some(why);
        }
        (self.only_code && !as_image(&m, self.own_kernel) && !accepted()).then(|| {
            String::from(
                "signed by the code-only key (release/code.pub), but release set of this server did not accept it",
            )
        })
    }

    /// То же на работающей машине, по служебным файлам тома.
    pub fn refusal_now(&self) -> Option<String> {
        self.refusal(|| accepted(&self.sha256))
    }
}

/// Том до монтирования: читается один раз и только если понадобился.
pub(super) struct Volume<'a> {
    pub data: &'a Selection,
    pub mirror: &'a Selection,
    seen: Option<Early>,
}

impl<'a> Volume<'a> {
    pub fn new(data: &'a Selection, mirror: &'a Selection) -> Self {
        Self { data, mirror, seen: None }
    }

    fn read(&mut self) -> &Early {
        self.seen.get_or_insert_with(|| {
            let names = [ACCEPTED_FILE, OS_EPOCH_FILE, REVOKED_FILE, EPOCH_FILE];
            let seen = crate::volume::early(self.data, self.mirror, &names);
            *UNKNOWN.lock() = matches!(seen, Early::Unread);
            seen
        })
    }
}

/// Проверка слота при загрузке, до запуска его ядра. Ядро выпуска её не
/// повторяет: оно запущено после неё, а отказ отправил бы машину по кругу.
pub(super) fn at_boot(c: &Candidate, volume: &mut Volume) -> Result<(), &'static str> {
    if crate::chain::chosen().is_some() {
        return Ok(());
    }
    let listed = |volume: &mut Volume| match volume.read() {
        _ if crate::tpm::image_measured() => {
            if let Err(why) = crate::tpm::block_on(read_tpm()) {
                log!("release", "WARNING: the list of accepted code-only releases in the TPM: {why}");
            }
            in_tpm(&c.sha256)
        }
        Early::Absent => false,
        // Том новее этого ядра или сбоит: решит проверка после монтирования.
        // Но её делает работающее ядро, а своё ядро выпуска о себе не спросит.
        Early::Unread => {
            if c.own_kernel {
                log!(
                    "release",
                    "WARNING: the volume that lists the accepted releases of the code-only key cannot be read: the kernel of such a release is not started"
                );
            }
            !c.own_kernel
        }
        Early::Files(files) => files[0].as_ref().is_some_and(|t| parse_hashes(t).contains(&c.sha256)),
    };
    let why = c.refusal(|| listed(volume)).or_else(|| {
        let bare = parse(c.manifest).filter(|m| !m.volume);
        if !c.own_kernel && bare.is_none() {
            return None;
        }
        let files = match volume.read() {
            Early::Files(files) => files,
            // Прочитать отзывы позже будет некому. Серверу, у которого тома нет
            // и в образе, терять нечего.
            Early::Unread if bare.is_some() && parse(*IMAGE.lock()).is_some_and(|m| m.volume) => {
                return Some(String::from(
                    "it runs without the volume, and the revoked keys and epochs on the volume cannot be read",
                ));
            }
            Early::Absent | Early::Unread => return None,
        };
        // Заголовок диска выпусков мог потерять отзыв. Проверка перед запуском
        // программ (`revoked_refusal`) опоздала бы: ядро уже работает.
        if files[2].as_ref().is_some_and(|t| parse_hashes(t).contains(&c.key)) {
            return Some(alloc::format!(
                "it {} and is signed by the key {} revoked on the volume",
                if c.own_kernel { "brings its own kernel" } else { "runs without the volume" },
                crate::keys::fingerprint(&c.key)
            ));
        }
        let number = |text: &Option<Vec<u8>>| -> Option<u32> {
            core::str::from_utf8(text.as_ref()?).ok()?.trim().parse().ok()
        };
        let epoch = epoch_of(c.needs);
        if let Some(have) = number(&files[1]).filter(|&have| c.own_kernel && epoch < have) {
            return Some(alloc::format!(
                "security epoch {epoch} of its kernel is below {have} recorded on the volume"
            ));
        }
        let epoch = bare?.release_epoch.unwrap_or(0);
        number(&files[3]).filter(|&have| epoch < have).map(|have| {
            alloc::format!("release_epoch {epoch} of its manifest is below {have} recorded on the volume")
        })
    });
    let Some(why) = why else { return Ok(()) };
    log!("release", "ERROR: {why}");
    Err(REFUSED)
}

/// Принимал ли `release set` выпуск ключа кода с таким хешем.
pub(super) fn accepted(sha256: &[u8; 32]) -> bool {
    // Запертой машине [`crate::volume::kernel_file`] непроверенный файл не даёт.
    in_tpm(sha256) || file().contains(sha256)
}

/// Записывает на том, что `release set` принял выпуск ключа кода. Зовётся до
/// заголовка: слот без записи не загрузился бы.
pub(super) async fn accept(sha256: [u8; 32]) -> Result<(), String> {
    let with = |old: Vec<[u8; 32]>| {
        let mut all = in_slots(old);
        all.retain(|h| *h != sha256);
        all.push(sha256);
        all
    };
    crate::volume::write_kernel_file(ACCEPTED_FILE, || hashes_text(&with(file())))
        .await
        .map_err(|e| alloc::format!("the volume: error {e}"))?;
    if crate::tpm::measured().is_ok() {
        let mut old = file();
        old.extend(IN_TPM.lock().iter().flatten());
        old.sort_unstable();
        old.dedup();
        write_tpm(&with(old)).await?;
    }
    Ok(())
}

/// Раздел `gateway` выпуска, с которым ядро загрузилось.
static GATEWAY: IrqMutex<Option<&'static [u8]>> = IrqMutex::new("release gateway", None);

pub fn set_running_gateway(section: Option<&'static [u8]>) {
    *GATEWAY.lock() = section;
}

/// Сколько байт файла хешируется под замком дерева: доли миллисекунды.
const SLICE: usize = 128 * 1024;

/// Кусок файла выпуска под хеш; `false` — дальше ничего. Файлом выпуска не
/// считается то, чего в нём нет: том, секреты, созданное программой.
fn hash_slice(generation: u32, path: &str, at: &mut usize, h: &mut sha2::Sha256) -> Option<bool> {
    // Срез живёт, пока поколение в дереве: наружу он не выходит.
    crate::fs::with(generation, |t| match t.lookup("/", path, true) {
        Ok((_, node)) => match node.kind {
            wsos_tmpfs::Kind::File(data) => {
                let end = data.len().min(*at + SLICE);
                h.update(data.get(*at..end)?);
                *at = end;
                Some(end < data.len())
            }
            _ => None,
        },
        Err(_) => None,
    })
    .ok()
    .flatten()
}

/// Суммы файлов шлюза ([`gateway::paths`]) в поколении.
pub(super) async fn gateway_files(generation: u32, m: &Manifest) -> Vec<(String, Sha)> {
    let mut out = Vec::new();
    for path in gateway::paths(m) {
        let (mut at, mut h) = (0, sha2::Sha256::new());
        let sha = loop {
            match hash_slice(generation, path, &mut at, &mut h) {
                Some(true) => crate::user::yield_now().await,
                Some(false) => break h.finalize().into(),
                None => break configs::GONE,
            }
        };
        out.push((String::from(path), sha));
    }
    out
}

/// Оставляет в `have` только то, что назвал раздел: выпуск, принятый прежним
/// ядром, перечисляет лишь файлы `wsos-out`. Нового `release set` такой не
/// пройдёт ([`gateway_change`]).
fn named_only(section: Option<&[u8]>, have: &mut Vec<(String, Sha)>) {
    if let Some(named) = section.and_then(configs::parse_section) {
        have.retain(|(p, _)| named.iter().any(|(n, _)| n == p));
    }
}

/// Чем файлы принятого раньше выпуска расходятся с его разделом.
pub(super) fn not_as_listed(section: Option<&[u8]>, mut have: Vec<(String, Sha)>) -> Option<String> {
    named_only(section, &mut have);
    gateway_differs(section, &have)
}

/// Чем раздел выпуска расходится с файлами `have`. Без шлюза раздел не нужен.
pub(super) fn gateway_differs(section: Option<&[u8]>, have: &[(String, Sha)]) -> Option<String> {
    if have.is_empty() {
        return None;
    }
    let Some(named) = section.and_then(configs::parse_section) else {
        return Some(String::from(
            "the release does not list the files of the WS-OS programs: build it with a newer wsos",
        ));
    };
    let changed = gateway::changed(have, &named);
    (!changed.is_empty()).then(|| {
        alloc::format!("files of the WS-OS programs change: {}", changed.join(", "))
    })
}

/// Меняет ли записываемый выпуск с манифестом `m` файлы шлюза против
/// работающих. С другим манифестом сравниваются пути обоих.
pub(super) async fn gateway_change(m: Option<&Manifest>, section: Option<&[u8]>) -> Result<(), String> {
    let running = crate::apps::get();
    let mut have = match running {
        Some(r) => gateway_files(crate::apps::live(), r).await,
        None => Vec::new(),
    };
    // Шлюз появился или исчез: это видно по манифесту.
    if have.is_empty() || m.is_none_or(|m| gateway::paths(m).is_empty()) {
        have.clear();
    }
    gateway_differs(section, &have).map_or(Ok(()), Err)
}

/// `release gateway [ПУТЬ]`: суммы файлов работающего шлюза или один из них.
pub async fn gateway_text(path: Option<&str>) -> Result<String, Refusal> {
    let m = crate::apps::get().ok_or_else(|| Code::NotFound.with("there is no manifest"))?;
    let Some(path) = path else {
        return Ok(configs::section(&gateway_files(crate::apps::live(), m).await));
    };
    // Только правила: сама программа — не текст.
    if !gateway::rules(m).contains(&path) {
        return Err(Code::NotFound.with("not a rules file of wsos-out: release gateway lists them"));
    }
    crate::fs::with(crate::apps::live(), |t| match t.lookup("/", path, true) {
        Ok((_, node)) => match node.kind {
            wsos_tmpfs::Kind::File(data) if data.len() <= MAX_RULES => {
                Some(String::from_utf8_lossy(data).into_owned())
            }
            _ => None,
        },
        Err(_) => None,
    })
    .ok()
    .flatten()
    .ok_or_else(|| Code::NotFound.with("the file is not in the release or is too long to show"))
}

/// Наибольшие правила, которые показывает консоль.
const MAX_RULES: usize = 256 * 1024;

/// Файлы шлюза в загруженном выпуске ключа кода — те, что назвал его раздел.
/// Считается один раз: файлы выпуска не меняются. Раздела нет — выпуск принят
/// ядром, которое его ещё не требовало.
fn gateway_refusal_at_boot() -> Option<String> {
    static DONE: IrqMutex<Option<Option<String>>> = IrqMutex::new("release gateway checked", None);
    if let Some(done) = DONE.lock().clone() {
        return done;
    }
    let section = (*GATEWAY.lock())?;
    let m = parse(RUNNING_PARTS.lock().0)?;
    let mut have = Vec::new();
    for path in gateway::paths(&m) {
        let (mut at, mut h) = (0, sha2::Sha256::new());
        let sha = loop {
            match hash_slice(0, path, &mut at, &mut h) {
                Some(true) => {}
                Some(false) => break h.finalize().into(),
                None => break configs::GONE,
            }
        };
        have.push((String::from(path), sha));
    }
    let why = not_as_listed(Some(section), have);
    *DONE.lock() = Some(why.clone());
    why
}

/// Почему программам работающего выпуска нельзя запускаться: последняя
/// проверка, том уже смонтирован и ключ его файлов известен.
pub fn refusal() -> Option<String> {
    let (key, only_code, sha256) = {
        let g = STATE.lock();
        let st = g.as_ref()?;
        st.running?;
        let key = st.boot_key?;
        (key, st.keys.only_code(&key), st.running_sha256?)
    };
    let c = Candidate {
        manifest: RUNNING_PARTS.lock().0,
        needs: None,
        own_kernel: crate::chain::chosen().is_some(),
        sha256,
        key,
        only_code,
    };
    c.refusal(|| {
        if crate::volume::mounted() || in_tpm(&sha256) {
            return accepted(&sha256);
        }
        // Том не смонтирован: ядро образа уже решило по тому, что прочитало.
        // Непрочитанный список — не согласие: том портит и тот, кто подложил
        // выпуск.
        if *UNKNOWN.lock() {
            log!(
                "release",
                "ERROR: the release is signed by the code-only key, and the volume that lists the accepted ones cannot be read: not started"
            );
            return false;
        }
        crate::chain::chosen().is_some()
    })
    .or_else(|| only_code.then(gateway_refusal_at_boot).flatten())
}
