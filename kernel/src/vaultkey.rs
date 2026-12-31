//! Ключ хранилища `vault/key`, запечатанный в TPM. Под ним —
//! секреты программ, ключ журнала, TLS, ключ хоста SSH и подпись служебных
//! файлов тома.
//!
//! - Есть TPM, загрузка измерена и смонтирован том — ключ делает сама машина
//!   при первой загрузке, а закрытые секреты образа не читаются
//!   ([`enforced`]). Иначе всё по-прежнему: ключ и секреты — из образа.
//! - На томе (`.wsos/vault-key`, формат — `wsos_vault::copies`) — копия на
//!   каждое ядро, которому можно открыть ключ: ядро образа, действующий выпуск
//!   и проба. Порядок записей проверен моделью (docs/technical/models/Seal.tla): копия
//!   для нового ядра и все недостающие — до заголовка диска выпусков
//!   ([`prepare`]), лишние стираются после него ([`changed`]).
//! - При обычной загрузке копии только стираются. Заголовок диска выпусков не
//!   подписан: копия под ядро, на которое он указывает, дала бы ключ старому
//!   подписанному выпуску, подложенному на диск.
//! - Прежние ядра запечатывали ключ, не называя драйверов UEFI. Ядру, которое
//!   иначе не умеет, копия делается по-прежнему ([`policy`]): без неё возврат к
//!   нему запер бы машину. Копию по-прежнему для себя ядро открывает один раз
//!   и заменяет ([`Settle::Upgrade`]).
//! - Ни одна копия не подошла — машина заперта ([`locked`]): работает без
//!   секретов и ждёт запасной ключ владельца ([`recover`]). Служебные файлы
//!   тома тогда не проверить, и ядро берёт из них только запреты
//!   ([`unverified`]).

use crate::status::Problem;
use crate::sync::{AsyncGuard, AsyncLock, IrqMutex};
use crate::{executor, release, rng, tpm, volume};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};
use wsos_manifest::commands::{Code, Refusal};
use wsos_manifest::json::Json;
use wsos_vault::Zeroizing;
use wsos_vault::copies::{self, Copy, KeyFile};

/// Файл копий на томе: не подписан, подпись — от этого же ключа.
pub const FILE: &str = "vault-key";
/// Столько раз пробовать открыть копию при загрузке: сбой обмена с TPM не
/// должен запирать машину.
const TRIES: usize = 3;

pub type Key = Zeroizing<[u8; 32]>;

#[derive(Clone, core::marker::Copy, PartialEq, Eq)]
enum Mode {
    /// Не запечатан: ключ и секреты — из образа.
    Image,
    Open,
    Locked,
}

struct State {
    mode: Mode,
    /// Ключ, если он открыт.
    key: Option<Key>,
    /// Следующая загрузка откроет его сама.
    sealed: bool,
    /// Копии нет у ядра выпуска, слот которого не прочитался: с ним ключ не
    /// откроется.
    partial: bool,
    /// Копия для ядра этой загрузки есть. Нет — ядро уже не запустится само
    /// (отменённая проба), и ключ запечатан только следующим.
    current: bool,
    /// Запасной ключ у владельца.
    spare: bool,
    /// Почему не запечатан или заперт.
    why: String,
}

static STATE: IrqMutex<State> = IrqMutex::new(
    "vault key",
    State {
        mode: Mode::Image,
        key: None,
        sealed: false,
        partial: false,
        current: true,
        spare: false,
        why: String::new(),
    },
);

/// Изменения файла копий — по одному; держится и от записи копии до записи
/// заголовка выпусков ([`Prepared`]).
static OP: AsyncLock = AsyncLock::new("vault key operation");

fn mode() -> Mode {
    STATE.lock().mode
}

/// Действующий ключ; `None` — его нет или машина заперта.
pub fn master() -> Option<Key> {
    let st = STATE.lock();
    match st.mode {
        Mode::Image => {
            drop(st);
            let text = core::str::from_utf8(crate::secrets::get("vault/key")?).ok()?;
            crate::ssh::hex32(text).map(Zeroizing::new)
        }
        Mode::Open => st.key.clone(),
        Mode::Locked => None,
    }
}

/// Ключ, который сделала сама машина: ключом из образа диски не шифруются.
pub fn own() -> Option<Key> {
    let st = STATE.lock();
    st.key.clone().filter(|_| st.mode == Mode::Open)
}

/// Секреты живут на томе: закрытые секреты образа не читаются.
pub fn enforced() -> bool {
    mode() != Mode::Image
}

pub fn locked() -> bool {
    mode() == Mode::Locked
}

/// Закрытый ли это секрет образа: при [`enforced`] его не читают.
pub fn private(name: &str) -> bool {
    wsos_manifest::bundle::private_secret(name)
}

/// Почему программам нельзя работать: `tpm = "required"`, а ключ не открыт
/// или не запечатан; `encrypt = true`, а диски не шифрованы, не открыты или у
/// владельца нет запасного ключа.
pub fn refusal() -> Option<String> {
    refused().map(|(_, why)| why)
}

fn refused() -> Option<(&'static str, String)> {
    let m = crate::apps::get();
    {
        let st = STATE.lock();
        if m.is_some_and(|m| m.tpm_required) && (st.mode != Mode::Open || !st.sealed) {
            return Some(("tpm-required", alloc::format!("tpm = \"required\", but {}", state_text(&st))));
        }
    }
    if let Some(why) = crate::storage::refusal() {
        return Some(("disk-encryption", why));
    }
    // Новый образ или другой TPM запер бы машину вместе с данными.
    (m.is_some_and(|m| m.encrypt) && !STATE.lock().spare).then(|| {
        let why = "encrypt = true, but the spare key is not taken: without it a new image or another TPM loses all data (ssh HOST vault spare)";
        ("disk-encryption", String::from(why))
    })
}

fn set(mode: Mode, key: Option<Key>, why: impl Into<String>) {
    let mut st = STATE.lock();
    st.mode = mode;
    st.sealed = key.is_some() && mode == Mode::Open;
    st.key = key;
    st.why = why.into();
}

/// Ядра выпусков, которые знают политику с драйверами UEFI.
static DRIVERS: IrqMutex<Vec<[u8; 32]>> = IrqMutex::new("vault key kernels", Vec::new());

/// Ядро выпуска `kernel` открывает ключ, запечатанный и под драйверы UEFI.
pub fn knows_drivers(kernel: [u8; 32]) {
    const MAX: usize = 16;
    let mut known = DRIVERS.lock();
    known.retain(|k| *k != kernel);
    if known.len() >= MAX {
        known.remove(0);
    }
    known.push(kernel);
}

/// Ядро, которое работает: `None` — ядро образа.
fn running() -> Option<[u8; 32]> {
    crate::chain::chosen().map(|c| c.kernel)
}

/// Политика ядра `kernel` (`None` — ядро образа) в этой загрузке. О ядре
/// ничего не известно — прежняя: её открывает любое.
fn policy(values: &[[u8; 32]; 5], kernel: Option<[u8; 32]>) -> [u8; 32] {
    let mut values = *values;
    values[4] = tpm::release_pcr(kernel.as_ref());
    let drivers = kernel == running()
        || match kernel {
            Some(k) => DRIVERS.lock().contains(&k),
            None => crate::chain::chosen().is_none_or(|c| c.image_drivers),
        };
    if drivers {
        wsos_tpm::policy(&values)
    } else {
        wsos_tpm::old_policy(&values)
    }
}

/// Файл копий с тома; `None` — файла нет, `Err` — он испорчен.
fn file() -> Option<Result<KeyFile, &'static str>> {
    let data = volume::kernel_raw(FILE)?;
    let file = data.and_then(|d| KeyFile::decode(&d));
    Some(file.ok_or("the file with the copies of the key is damaged"))
}

/// Открывает ключ или делает его при первой загрузке. Зовётся после
/// монтирования тома и до всех, кому нужны секреты.
pub fn init() {
    let fresh = file().is_none();
    start();
    volume::check_listed(fresh);
    tpm::block_on(release::policy::settle(false));
}

fn start() {
    if !volume::mounted() {
        return image("no data volume");
    }
    let measured = tpm::measured();
    match (file(), measured) {
        (None, Err(why)) => image(why),
        // Файлы подписаны ключом, которого больше нет: новый ключ снял бы и
        // запреты из них.
        (None, Ok(_)) if volume::sealed_by_another() => {
            lock("the file with its copies is lost (only vault reset helps)");
        }
        // Стёртый или чужой том на машине, где ключ уже был: новый ключ сделал
        // бы вид, что так и надо.
        (None, Ok(_)) if matches!(volume::read_count(), Ok(Some(_))) => {
            lock("this TPM has kept a vault key before, and the volume has none: it was erased or replaced (only vault reset helps)");
        }
        (None, Ok(values)) => match create(&values) {
            Ok(()) => {}
            Err(e) => image(alloc::format!("the TPM cannot be used: {e}")),
        },
        (Some(Err(why)), _) => lock(why),
        (Some(Ok(file)), measured) => {
            STATE.lock().spare = file.spare.is_some();
            match measured.map_err(String::from).and_then(|v| open(&file, &v)) {
                Ok((key, settling)) => {
                    set(Mode::Open, Some(key), "");
                    if let Err(why) = volume::check_fresh() {
                        lock(alloc::format!("its system files are not the last ones: {why}"));
                        return;
                    }
                    log!("vault", "the vault key is unsealed by the TPM");
                    executor::spawn(settle(settling));
                }
                Err(why) => {
                    let _ = volume::read_count();
                    lock(why);
                }
            }
        }
    }
    if enforced() {
        let ignored: Vec<&str> = crate::secrets::names().filter(|n| private(n)).collect();
        if !ignored.is_empty() {
            log!(
                "vault",
                "WARNING: secrets of the image are not used, this machine keeps its own on the volume: {} (build the image with SEAL=1)",
                ignored.join(", ")
            );
        }
        if !STATE.lock().spare {
            log!(
                "vault",
                "WARNING: the spare key is not taken: after a new image or without this TPM the secrets are lost (ssh HOST vault spare)"
            );
        }
    }
}

fn image(why: impl Into<String>) {
    set(Mode::Image, None, why);
    log!("vault", "the vault key is not sealed: {}", STATE.lock().why);
}

fn lock(why: impl Into<String>) {
    set(Mode::Locked, None, why);
    log!(
        "vault",
        "ERROR: the vault key does not open: {}: the machine works without secrets until the spare key is entered (ssh HOST vault recover < KEY)",
        STATE.lock().why
    );
}

fn as_key(data: &[u8]) -> Result<Key, String> {
    let key = data.try_into().map_err(|_| "bad sealed key")?;
    Ok(Zeroizing::new(key))
}

/// Ключ и что сделать с копиями после загрузки.
fn open(file: &KeyFile, values: &[[u8; 32]; 5]) -> Result<(Key, Settle), String> {
    // По самим регистрам: неизмеренное ядро выпуска копии не получит.
    let own = file.copy(&wsos_tpm::policy(values));
    let old = || file.copy(&wsos_tpm::old_policy(values));
    let (copy, pcrs, settling) = own
        .map(|c| (c, &wsos_tpm::PCRS[..], Settle::Boot))
        .or_else(|| old().map(|c| (c, &wsos_tpm::OLD_PCRS[..], Settle::Upgrade)))
        .ok_or("no copy of the key for this boot (another image, kernel, boot loader, UEFI driver or Secure Boot keys)")?;
    let mut last = String::new();
    for _ in 0..TRIES {
        match tpm::block_on(unseal(&copy.blob, pcrs)) {
            Ok(key) => return Ok((key, settling)),
            Err(e) => last = e,
        }
    }
    Err(last)
}

async fn unseal(blob: &[u8], pcrs: &[u8]) -> Result<Key, String> {
    let bus = tpm::bus().await?;
    as_key(&wsos_tpm::unseal(&bus, blob, pcrs).await?)
}

/// Новые копии ключа под политики `wanted`.
async fn seal(key: &Key, wanted: &[[u8; 32]]) -> Result<Vec<Copy>, String> {
    let bus = tpm::bus().await?;
    let blobs = wsos_tpm::seal(&bus, &key[..], wanted).await?;
    let copies = wanted.iter().zip(blobs);
    Ok(copies
        .map(|(policy, blob)| Copy {
            policy: *policy,
            blob,
        })
        .collect())
}

fn random() -> Result<Key, String> {
    let mut key = Zeroizing::new([0; 32]);
    rng::fill(&mut key[..]).map_err(|()| "no random numbers")?;
    Ok(key)
}

/// Новый ключ и его копии: для ядра образа и работающего. Ключ идёт в дело,
/// только если TPM его тут же открыл: иначе подписанное им пропало бы со
/// следующей загрузкой.
async fn fresh(values: &[[u8; 32]; 5]) -> Result<(Key, KeyFile), String> {
    let key = random()?;
    let mut wanted = alloc::vec![policy(values, None)];
    let current = wsos_tpm::policy(values);
    if !wanted.contains(&current) {
        wanted.push(current);
    }
    let copies = seal(&key, &wanted).await?;
    let file = KeyFile {
        copies,
        spare: None,
    };
    let own = file.copy(&current).ok_or("no copy for this boot")?;
    if unseal(&own.blob, &wsos_tpm::PCRS).await? != key {
        return Err("it returned another key".into());
    }
    Ok((key, file))
}

/// Первая загрузка. Файл копий ставится в память сразу: любая фиксация тома,
/// в которой есть подписанное ключом, несёт и копии.
fn create(values: &[[u8; 32]; 5]) -> Result<(), String> {
    let (key, file) = tpm::block_on(fresh(values))?;
    volume::place_kernel_file(FILE, &file.encode()).map_err(|_| "no memory")?;
    set(Mode::Open, Some(key), "");
    // В той же фиксации, что и ключ: дальше список обязан быть.
    volume::place_listing().map_err(|_| "no memory")?;
    log!(
        "vault",
        "first boot: a new vault key is made and sealed in the TPM"
    );
    if cfg!(feature = "seal-cut-test") {
        // Стоя: с первой же фиксацией тома (ключ хоста SSH) ключ будет на диске.
        log!("vault", "test: a new key, not on the volume");
        crate::serial::flush();
        let end = crate::time::uptime_us() + CUT_MS * 1000;
        while crate::time::uptime_us() < end {
            core::hint::spin_loop();
        }
    }
    executor::spawn(async {
        if let Err(e) = volume::sync().await {
            log!(
                "vault",
                "WARNING: the sealed key is not on the volume yet (error {e})"
            );
        }
        settle(Settle::Fill).await;
    });
    Ok(())
}

async fn save(file: &KeyFile) -> Result<(), String> {
    volume::write_kernel_file(FILE, || file.encode())
        .await
        .map_err(|e| {
            alloc::format!("the copies of the vault key are not written to the volume (error {e})")
        })
}

/// Дописывает недостающие копии для ядер `kernels`; `renew` — все заново:
/// прежние мог сделать другой TPM, и они не откроются. `check` — открыть
/// новую копию для этой загрузки до записи.
async fn add(needed: &release::Needed, renew: bool, check: bool) -> Result<(), String> {
    let kernels = &needed.kernels;
    let values = tpm::measured()?;
    let key = STATE.lock().key.clone().ok_or("the vault key is locked")?;
    let mut file = file().ok_or("no file with the copies of the key")??;
    let wanted: Vec<_> = kernels.iter().map(|k| policy(&values, *k)).collect();
    if renew {
        file.forget(&wanted);
    }
    let missing = file.missing(&wanted);
    if !missing.is_empty() {
        file.add(seal(&key, &missing).await?, &wanted);
        // «Запечатан» — только если TPM копию для этой загрузки открывает.
        if check
            && let Some(own) = file.copy(&wsos_tpm::policy(&values))
            && unseal(&own.blob, &wsos_tpm::PCRS).await? != key
        {
            return Err("the TPM returned another key".into());
        }
        save(&file).await?;
        log!(
            "vault",
            "{} sealed copies of the vault key added",
            missing.len()
        );
    }
    let current = file.copy(&wsos_tpm::policy(&values)).is_some();
    {
        let mut st = STATE.lock();
        st.sealed = true;
        st.current = current;
        st.partial = needed.unread;
    }
    if needed.unread {
        complete_later();
    }
    Ok(())
}

/// Через сколько снова читать слот, который не прочитался, мс.
const REREAD_MS: u64 = 60_000;

/// Дописывает копии, когда слоты прочитаются.
fn complete_later() {
    static WAITING: AtomicBool = AtomicBool::new(false);
    if WAITING.swap(true, Ordering::AcqRel) {
        return;
    }
    log!(
        "vault",
        "WARNING: a release slot did not read: the vault key has no copy for its kernel, trying again every {} s",
        REREAD_MS / 1000
    );
    executor::spawn(async {
        while STATE.lock().partial {
            crate::timer::sleep_ms(REREAD_MS).await;
            settle(Settle::Fill).await;
        }
        WAITING.store(false, Ordering::Release);
        log!("vault", "every release slot is read: the copies of the vault key are complete");
    });
}

/// Копии для нового ядра на томе; до записи заголовка выпусков их никто не
/// сотрёт. Заголовок записан или не записался — лишние стираются.
pub struct Prepared(Option<AsyncGuard<'static>>);

impl Drop for Prepared {
    fn drop(&mut self) {
        if self.0.take().is_some() {
            changed();
        }
    }
}

/// Ключ открылся, а список ключей входа — ещё от запертой машины.
static OPENING: AtomicBool = AtomicBool::new(false);

/// Отказ командам, которым нужен открытый ключ: запертая машина не запечатает
/// его ядру нового выпуска и не сохранит секрет.
pub fn ready() -> Result<(), Refusal> {
    if OPENING.load(Ordering::Acquire) {
        return Err(Code::Failed.with("the vault key is being opened: try again"));
    }
    if locked() {
        return Err(Code::Failed.with("the vault key is locked: vault recover first (see vault)"));
    }
    Ok(())
}

/// Копии ключа следуют за ядрами выпусков: есть что и чем запечатывать.
pub fn follows_kernels() -> bool {
    mode() == Mode::Open && tpm::measured().is_ok()
}

/// Перед заголовком диска выпусков: копия для ядра `kernel` (`None` — ядро
/// образа) и все недостающие.
pub async fn prepare(kernel: Option<[u8; 32]>) -> Result<Prepared, Refusal> {
    ready()?;
    if !follows_kernels() {
        return Ok(Prepared(None));
    }
    let turn = OP.lock().await;
    executor::detached(async move {
        let mut needed = release::needed().await;
        needed.kernels.push(kernel);
        add(&needed, false, false).await?;
        cut("copies written, the release header is not").await;
        Ok(Prepared(Some(turn)))
    })
    .await
    .map_err(|e: String| Code::Failed.with(e))
}

/// Сколько длится пауза, в которой тест обрывает питание, мс.
const CUT_MS: u64 = 6_000;

/// Место, где тест обрывает питание (tools/test-sealing.sh).
pub async fn cut(at: &str) {
    if cfg!(feature = "seal-cut-test") {
        log!("vault", "test: {at}");
        crate::timer::sleep_ms(CUT_MS).await;
    }
}

/// Заголовок диска выпусков изменился: стереть копии ядер, которые больше не
/// запустятся.
pub fn changed() {
    if mode() == Mode::Open {
        executor::spawn(settle(Settle::Changed));
    }
}

#[derive(Clone, core::marker::Copy, PartialEq, Eq)]
enum Settle {
    /// Обычная загрузка: только стереть лишние.
    Boot,
    /// Ключ открыт прежней копией: сделать этому ядру новую, прежнюю стереть.
    Upgrade,
    Changed,
    /// Ключ новый: дописать недостающие.
    Fill,
    /// Введён запасной ключ: записать все заново.
    Renew,
}

async fn settle(when: Settle) {
    let _turn = OP.lock().await;
    settle_held(when).await;
}

/// То же под взятым [`OP`].
async fn settle_held(when: Settle) {
    if mode() != Mode::Open {
        return;
    }
    let (Ok(values), Some(Ok(file))) = (tpm::measured(), file()) else {
        return;
    };
    let own = [policy(&values, None), wsos_tpm::policy(&values)];
    // Лишних нет: слоты незачем читать.
    if when == Settle::Boot && file.copies.iter().all(|c| own.contains(&c.policy)) {
        return;
    }
    let needed = release::needed().await;
    let renew = when == Settle::Renew;
    let added = match when {
        Settle::Fill | Settle::Renew => add(&needed, renew, renew).await,
        // Только себе: заголовок диска выпусков не подписан.
        Settle::Upgrade => {
            let kernels = alloc::vec![running()];
            let own = release::Needed { kernels, complete: false, unread: false };
            add(&own, false, true).await
        }
        Settle::Boot | Settle::Changed => Ok(()),
    };
    if let Err(e) = added {
        log!("vault", "WARNING: {e}");
        return;
    }
    // Какое ядро в слоте, узнать не вышло: лишняя копия лучше, чем запертое
    // действующее ядро.
    let Some(Ok(mut file)) = self::file().filter(|_| needed.complete) else {
        return;
    };
    let wanted: Vec<_> = needed.kernels.iter().map(|k| policy(&values, *k)).collect();
    let extra = file.keep(&wanted);
    if extra > 0 {
        if when == Settle::Changed {
            cut("the release header is written, old copies are not erased").await;
        }
        match save(&file).await {
            Ok(()) => log!(
                "vault",
                "{extra} sealed copies of the vault key for old kernels erased"
            ),
            Err(e) => log!("vault", "WARNING: {e}: old copies stay until the next boot"),
        }
    }
}

/// `vault spare`: запасной ключ — один раз; `again` — новый вместо прежнего.
pub async fn spare(again: bool) -> Result<String, Refusal> {
    // Вошедший на запертую машину не получит запасной ключ вслед за владельцем,
    // который её открывает.
    if OPENING.load(Ordering::Acquire) {
        ready()?;
    }
    match mode() {
        Mode::Open => {}
        Mode::Locked => {
            return Err(Code::Failed.with("the vault key is locked: vault recover first"));
        }
        Mode::Image => {
            return Err(Code::Failed.with(alloc::format!(
                "the vault key is not sealed ({}): there is nothing to keep a spare for",
                STATE.lock().why
            )));
        }
    }
    let turn = OP.lock().await;
    executor::detached(async move {
        let _turn = turn;
        let mut file = file().ok_or("no file with the copies of the key")??;
        if file.spare.is_some() && !again {
            return Err(Code::Already.with(
                "the spare key is already taken and is shown once; vault spare new makes another one, and the old one stops working",
            ));
        }
        let key = STATE.lock().key.clone().ok_or("the vault key is locked")?;
        let spare = random()?;
        let mut nonce = [0; 12];
        rng::fill(&mut nonce).map_err(|()| "no random numbers")?;
        file.set_spare(&spare, &nonce, &key);
        save(&file).await?;
        STATE.lock().spare = true;
        crate::audit::record("vault-key", if again { "new spare key given" } else { "spare key given" });
        log!("vault", "the spare key is given to the administrator");
        let old = match again {
            true => "snapshots of the volume made before still open with the old spare key\n",
            false => "",
        };
        Ok(alloc::format!(
            "{}\n{old}keep it off this machine: it opens the secrets after a new image, on another machine and without the TPM\nit is not shown again; to use it: ssh HOST vault recover < KEY\n",
            *copies::spare_text(&spare)
        ))
    })
    .await
}

/// `vault recover`: открыть ключ запасным и запечатать его заново. `session` —
/// ключ сеанса.
pub async fn recover(text: &str, session: Option<[u8; 32]>) -> Result<String, Refusal> {
    let spare = copies::parse_spare(text).ok_or_else(|| {
        Code::BadInput.with("the spare key is 64 hex digits (dashes do not matter)")
    })?;
    let turn = OP.lock().await;
    executor::detached(async move {
        let _turn = turn;
        if mode() != Mode::Locked {
            return Err(Code::Already.with("the vault key is not locked"));
        }
        let file = file()
            .ok_or("no file with the copies of the key")?
            .map_err(|e| Code::Failed.with(alloc::format!("{e}: only vault reset is left")))?;
        if file.spare.is_none() {
            return Err(Code::Failed.with("the spare key was never taken: only vault reset is left"));
        }
        let Some(key) = file.open_spare(&spare) else {
            log!("vault", "WARNING: vault recover: a wrong key");
            return Err(Code::Denied.with("this is not the spare key of this volume"));
        };
        OPENING.store(true, Ordering::Release);
        volume::opened(|| {
            let mut st = STATE.lock();
            st.mode = Mode::Open;
            st.key = Some(key);
            st.sealed = false;
        })
        .await;
        settle_held(Settle::Renew).await;
        let (sealed, gap) = {
            let st = STATE.lock();
            (st.sealed, gap(&st))
        };
        activate(session).await;
        release::policy::settle(false).await;
        crate::audit::record("vault-key", "opened with the spare key");
        // Данные откроет только загрузка: том монтируется до программ.
        if volume::closed() {
            return Ok(if sealed {
                reboot_soon();
                String::from("the vault key is open and sealed again; rebooting to open the encrypted data\n")
            } else {
                let why = tpm::measured().err().unwrap_or("the reason is in the log");
                alloc::format!("the vault key is open until the reboot: it is not sealed ({why}), and the encrypted data does not open on this machine\n")
            });
        }
        let look = "check who may log in and what is forbidden: ssh HOST keys, quarantine, release\n";
        log!("vault", "the vault key is opened with the spare key");
        Ok(if let Some(gap) = gap.filter(|_| sealed) {
            alloc::format!("the vault key is open and sealed again, but {gap}\nthe secrets are in effect; the host key of SSH comes back with the next reboot\n{look}")
        } else if sealed {
            alloc::format!("the vault key is open and sealed again for this image and its releases\nthe secrets are in effect; the host key of SSH comes back with the next reboot\n{look}")
        } else {
            let why = tpm::measured().err().unwrap_or("the reason is in the log");
            alloc::format!("the vault key is open until the reboot: it is not sealed ({why})\nthe secrets are in effect\n{look}")
        })
    })
    .await
}

/// `vault reset`: запасного ключа нет — начать с новым. Секреты и служебные
/// файлы под прежним пропадают, запреты остаются.
pub async fn reset(confirmed: bool) -> Result<String, Refusal> {
    if mode() != Mode::Locked {
        return Err(Code::Already.with("the vault key is not locked: there is nothing to reset"));
    }
    if !confirmed && volume::keeps_data() {
        return Ok(String::from(
            "vault reset starts with a new vault key. The data disk is encrypted with the old one: ALL DATA OF THE PROGRAMS IS LOST FOR GOOD, and so are secrets, TLS certificates, the journal key, the host key of SSH, keys and rules set from the console. With the spare key use vault recover instead.\nconfirm: vault reset confirm\n",
        ));
    }
    if !confirmed {
        return Ok(String::from(
            "vault reset starts with a new vault key. Lost for good: secrets, TLS certificates, the journal key, the host key of SSH, keys and rules set from the console. Data of the programs stays.\nconfirm: vault reset confirm\n",
        ));
    }
    let turn = OP.lock().await;
    executor::detached(async move {
        let _turn = turn;
        let mut kept: Vec<(&str, Vec<u8>)> = RESTRICTIVE
            .into_iter()
            .filter_map(|n| Some((n, volume::kernel_file(n)?)))
            .collect();
        // Список принятых выпусков ключа кода не переносится: подпись не
        // проверена, и новый ключ заверил бы строку, которую вписал тот, кто
        // пишет диск. Такие выпуски администратор ставит заново.
        let accepted = volume::kernel_unchecked(crate::release::policy::ACCEPTED_FILE);
        let accepted = accepted.is_some_and(|data| !data.is_empty());
        // Ключи входа — действующие: отзывы с тома ([`unverified`]) и сделанное
        // с консоли, пока машина заперта. Отозванный ключ образа не должен
        // заработать снова.
        let (keys, last) = crate::keys::file();
        kept.push((crate::keys::FILE, keys));
        let spare = STATE.lock().spare;
        let why = String::from(STATE.lock().why.as_str());
        let new = match tpm::measured() {
            Ok(values) => Some(fresh(&values).await?),
            // Запечатать нечем: машина возвращается к секретам образа.
            Err(_) => None,
        };
        let copies = new.as_ref().map(|(_, file)| file.encode());
        match new {
            Some((key, _)) => set(Mode::Open, Some(key), ""),
            None => set(Mode::Image, None, tpm::measured().err().unwrap_or("no TPM 2.0")),
        }
        STATE.lock().spare = false;
        if volume::keeps_data() {
            volume::erase();
        }
        if let Err(e) = volume::restart_kernel_files(kept, copies).await {
            set(Mode::Locked, None, why);
            STATE.lock().spare = spare;
            return Err(Code::Failed.with(alloc::format!("the volume is not written (error {e}): nothing changed")));
        }
        crate::keys::saved(last);
        activate(None).await;
        release::policy::settle(true).await;
        settle_held(Settle::Fill).await;
        crate::audit::record("vault-key", "reset: a new key");
        log!("vault", "WARNING: vault reset: a new vault key, the old secrets are gone");
        let mut text = String::from(if enforced() {
            "a new vault key is made and sealed: take its spare key (vault spare), then set the secrets again\nreboot to get a permanent host key of SSH\n"
        } else {
            "the vault key is not sealed any more: secrets come from the image after a reboot\n"
        });
        if volume::closed() {
            text.push_str("rebooting to start with an empty encrypted volume\n");
            reboot_soon();
        }
        if accepted {
            text.push_str("releases signed by the code-only key are not accepted any more: store them again (release set)\n");
        }
        Ok(text)
    })
    .await
}

/// Перезагрузка, когда ответ на команду уже ушёл.
fn reboot_soon() {
    executor::spawn(async {
        crate::timer::sleep_ms(1_000).await;
        crate::boot::leave();
        crate::boot::reboot_clean().await
    });
}

/// Служебные файлы, которые действуют и без проверки подписи: они только
/// запрещают. Подложить их значит остановить машину, а это тот, кто пишет её
/// диск, может и так.
const RESTRICTIVE: [&str; 6] = [
    "release-revoked",
    "epoch",
    crate::apps::OS_EPOCH_FILE,
    "format",
    crate::quarantine::FILE,
    "boot",
];

/// Что взять из непроверенного файла запертой машине: запреты целиком, из
/// изменений ключей входа — отзывы.
pub fn unverified(name: &str, data: Vec<u8>) -> Option<Vec<u8>> {
    if RESTRICTIVE.contains(&name) {
        return Some(data);
    }
    if name != crate::keys::FILE {
        return None;
    }
    let mut out = String::new();
    for line in String::from_utf8_lossy(&data).lines() {
        if line.starts_with('#') || line.starts_with("del ") {
            let _ = writeln!(out, "{line}");
        }
    }
    Some(out.into_bytes())
}

/// Ключ открылся во время работы: всё, что лежит под ним, читается заново.
/// Программы, ждущие секретов, запускаются сами. Сделанное с консоли, пока
/// машина была заперта, остаётся и пишется на том.
async fn activate(owner: Option<[u8; 32]>) {
    // Владелец открыл ключ сам: том принят таким, какой он есть.
    volume::number(true).await;
    crate::ssh::reload_keys(owner);
    OPENING.store(false, Ordering::Release);
    if crate::keys::unsaved()
        && let Err(e) = crate::keys::save().await
    {
        log!("vault", "WARNING: changes of the login keys are not saved on the volume (error {e})");
    }
    let Some(m) = crate::apps::get() else { return };
    if m.audit && !crate::audit::on() {
        crate::audit::enable();
    }
    let mut carried = crate::rules::init(m);
    crate::tls::reload(m);
    carried |= crate::signals::init(m);
    crate::vault::init(m);
    carried |= crate::envset::init(m);
    crate::configs::init(m);
    // Запертая машина читает список целиком ([`RESTRICTIVE`]): изменённый с
    // консоли новее того, что на томе.
    if !volume::unsaved(crate::quarantine::FILE) {
        crate::quarantine::init();
    }
    if carried
        && let Err(e) = crate::state::save().await
    {
        log!("vault", "WARNING: changes made while the vault key was locked are not saved on the volume (error {e})");
    }
    crate::state::save_unsaved().await;
    // Счётчик загрузок запертая машина писала без подписи.
    executor::spawn(async {
        let _ = crate::boot::save().await;
    });
}

/// Чего не хватает запечатанному ключу.
fn gap(st: &State) -> Option<&'static str> {
    if st.partial {
        Some("not for every release: a slot does not read, and a boot from it would need the spare key (tried again every minute)")
    } else if !st.current {
        Some("not for the running kernel: the next boot starts another one")
    } else {
        None
    }
}

fn state_text(st: &State) -> String {
    match st.mode {
        Mode::Image => alloc::format!("the vault key is not sealed: {}", st.why),
        Mode::Locked => alloc::format!("the vault key is locked: {}", st.why),
        Mode::Open if st.sealed => match gap(st) {
            Some(gap) => alloc::format!("the vault key is sealed in the TPM, but {gap}"),
            None => String::from("the vault key is sealed in the TPM"),
        },
        Mode::Open => String::from("the vault key is open only until the reboot, it is not sealed"),
    }
}

/// Строка `status`.
pub fn summary() -> String {
    let st = STATE.lock();
    let mut t = state_text(&st);
    if st.mode != Mode::Image && !st.spare {
        t.push_str("; WARNING: the spare key is not taken (vault spare)");
    }
    t
}

/// Почему машина нездорова: заперта или манифест требует TPM.
pub fn problem() -> Option<Problem> {
    if locked() {
        let text = alloc::format!(
            "{}: no secrets, TLS and settings of the console until vault recover",
            state_text(&STATE.lock())
        );
        return Some(Problem::new("vault-locked", text));
    }
    let (code, why) = refused()?;
    Some(Problem::new(code, alloc::format!("{why}: no programs started")))
}

/// Поля `status --json`.
pub fn json(j: &mut Json) {
    let st = STATE.lock();
    j.key("state").str(match st.mode {
        Mode::Image => "image",
        Mode::Locked => "locked",
        Mode::Open if st.sealed => "sealed",
        Mode::Open => "until-reboot",
    });
    j.key("spare_taken").bool(st.spare);
    let encrypted = crate::storage::mounts().into_iter().filter(|(_, on)| *on);
    j.key("encrypted").strs(encrypted.map(|(mount, _)| mount));
    let gap = gap(&st).filter(|_| st.mode == Mode::Open && st.sealed);
    j.key("reason")
        .opt(gap.or((!st.why.is_empty()).then_some(st.why.as_str())));
}

/// `vault`: состояние, копии и что делать.
pub fn text() -> String {
    let mut t = summary();
    t.push('\n');
    if mode() == Mode::Image {
        t.push_str("secrets come from the image\n");
        return t;
    }
    match (file(), tpm::measured()) {
        (Some(Ok(file)), Ok(values)) => {
            let image = policy(&values, None);
            let current = wsos_tpm::policy(&values);
            for c in &file.copies {
                let what = match c.policy {
                    p if p == current => "the running kernel",
                    p if p == image => "the kernel of the image",
                    _ => "another boot (a release in a slot, or an older image)",
                };
                let id: String = c.policy[..8]
                    .iter()
                    .map(|b| alloc::format!("{b:02x}"))
                    .collect();
                let _ = writeln!(t, "copy {id}: {what}");
            }
        }
        (Some(Err(e)), _) => {
            let _ = writeln!(t, "{e}");
        }
        _ => {}
    }
    if mode() == Mode::Open {
        t.push_str(&volume::count_text());
    }
    for (mount, encrypted) in crate::storage::mounts() {
        let _ = writeln!(t, "disk of {mount}: {}", if encrypted { "encrypted" } else { "not encrypted" });
    }
    if locked() {
        t.push_str(
            "vault recover < KEY opens it with the spare key; vault reset starts with a new key\n",
        );
    }
    t
}
