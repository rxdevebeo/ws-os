//! Выпуски на отдельном диске: два слота ramdisk-контейнера с подписью,
//! выбор слота при загрузке и откат (разметка и логика выбора —
//! `wsos_manifest::release`, тесты на хосте).
//!
//! - Включаются доверенным ключом `release/ed25519.pub` в секретах образа
//!   (строка `ssh-ed25519 AAAA…`). Ключ берётся только из образа: выпуск не
//!   может сменить ключ, которым его проверяют. Секреты — тоже только из
//!   образа (раздел `secrets` выпуска не читается).
//! - Диск: уже размеченный (`WSOSREL1`) или последний пустой, если остаётся
//!   диск для тома (размеченный том или ещё один пустой).
//! - Загрузка ([`choose`], до манифеста): новый выпуск пробуется не больше
//!   двух загрузок; подтверждение — `boot.rs` ([`confirm`], 5 минут без
//!   сбоя) или `release confirm` с консоли. Не подтверждён — снова
//!   действующий слот, без него — контейнер образа. Подпись проверяется при
//!   каждой загрузке (диск мог измениться): не прошла — слот забыт.
//! - Новый выпуск — `cat выпуск.img.sig выпуск.img | ssh HOST release set`
//!   ([`set`]): поток пишется в недействующий слот, подпись проверяется по
//!   ходу; принят — пробуется со следующей загрузки (`reboot`).
//! - Память: выпуск загружается в непрерывные кадры (не освобождаются, как
//!   ramdisk загрузчика); контейнер образа тоже остаётся в памяти — для
//!   выпусков лучше образ без rootfs.
//! - Диск: при загрузке слот читается пачками прямо в эти кадры
//!   ([`blk::Device::sync_batch`]); `release set` пишет пачками по
//!   [`WRITE_BATCH`] блоков асинхронно ([`blk::run_on`]): пока диск пишет,
//!   ядро обслуживает сеть и программы. Очередь у тома и выпусков на одном
//!   контроллере SCSI общая (`blk.rs`).
//!
//! - Ключей два (PLAN, блок В, п. 7): рабочий `release/ed25519.pub` и запасной
//!   `release/spare.pub`, закрытая часть которого хранится офлайн. Утёк или
//!   потерян рабочий — `release key revoke` с ключа администратора: отзыв
//!   записан в заголовке диска выпусков, подписанное рабочим больше не
//!   записывается и не загружается, выпуски — запасным. Новый рабочий
//!   ключ — новым образом; отзыв переживает и его, если ключ тот же.
//! - Третий, необязательный, — `release/code.pub`: им подписывают только код.
//!   [`set`] принимает такой выпуск, лишь когда его манифест и ядро те же, что
//!   у работающего. При загрузке он годится, если `set` его принимал
//!   (`release/policy.rs`).
//!
//! - Слой базы (этап 15, `wsos_manifest::bundle`): выпуск со ссылкой
//!   `base` несёт архив базы за контейнером. Подпись — по контейнеру, база —
//!   по SHA-256 из ссылки. Если в потоке `release set` базы нет, а у
//!   работающего выпуска (или образа) она та же — ядро дописывает её в слот
//!   из памяти: заливается только слой приложения. На диске база — в конце
//!   слота (`rel::base_at`), заголовок помнит, какая (`Header::bases`): если
//!   там уже та же, она не пишется вовсе — пишется только контейнер.
//! - `release rollback` ([`rollback`]): прежний выпуск из другого слота
//!   пробуется со следующей загрузки, как новый.
//!
//! Ядро так не обновляется: загрузчик берёт одно ядро с диска образа.

use crate::blk::{self, Found};
use crate::executor::detached;
use crate::sync::IrqMutex;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::ops::Range;
use sha2::Digest as _;
use wsos_manifest::hardware::Kind as KeyKind;
use wsos_manifest::bundle::{self as bnd, BaseRef};
use wsos_manifest::release::{self as rel, Choice, Hash, Header, SshSig, slot_name};
use wsos_store::{BLOCK, BlockBuf as _, Disk as _, Probe, Store};
use wsos_manifest::commands::{Code, Refusal};

mod mirror;
pub mod policy;

// Подпись пишется в один блок слота. Граница считается в `split_signature`.
const _: () = assert!(rel::MAX_SIGNATURE <= BLOCK);

struct State {
    disk: Found,
    header: Header,
    keys: Keys,
    /// Блоков на слот (первый — подпись).
    slot_blocks: u64,
    /// Что загружено: слот и пробный ли он; `None` — контейнер образа.
    running: Option<(u8, bool)>,
    /// SHA-256 контейнера, который работает (посчитан по прочитанным
    /// байтам): подтверждается только он (аудит 9 декабря 2026, А6).
    running_sha256: Option<[u8; 32]>,
    /// Заголовок в памяти на диск не записался, и там может быть другой: с
    /// пробой, которую отменили или не приняли ([`cancel`] запишет его снова).
    unwritten: bool,
    /// Копия заголовка в последнем блоке не записалась: там прежний, и
    /// загрузка взяла бы его, не прочитав блок 0.
    copy_owed: bool,
    /// Ключ подписи последнего загруженного при старте слота: после
    /// монтирования тома сверяется с отзывами на томе ([`revoked_refusal`]).
    boot_key: Option<[u8; 32]>,
}

/// Отозванные ключи выпусков на томе (`.wsos/release-revoked`, по ключу
/// в hex на строку). Заголовок диска выпусков защищён только контрольной
/// суммой: кто может писать на этот диск, стёр бы отзыв в нём; копия на
/// томе данных держит отзыв и тогда (аудит 2026-12-14, п. 3.2).
pub const REVOKED_FILE: &str = "release-revoked";

/// Текст служебного файла из ключей или хешей: по одному в hex на строку.
fn hashes_text(keys: &[[u8; 32]]) -> Vec<u8> {
    let mut text = String::new();
    for k in keys {
        for b in k {
            let _ = write!(text, "{b:02x}");
        }
        text.push('\n');
    }
    text.into_bytes()
}

/// Отзывы из архива (`volume import --system`) не заменяют нынешние, а
/// добавляются к ним: старая копия тома иначе снимала бы отзыв ключа
/// выпусков (аудит 16.12, H11).
pub fn merged_revoked(archive: &[u8]) -> Vec<u8> {
    let mut all = volume_revoked();
    for k in parse_hashes(archive) {
        if !all.contains(&k) {
            all.push(k);
        }
    }
    hashes_text(&all)
}

fn volume_revoked() -> Vec<[u8; 32]> {
    crate::volume::kernel_file(REVOKED_FILE).map_or_else(Vec::new, |t| parse_hashes(&t))
}

fn parse_hashes(text: &[u8]) -> Vec<[u8; 32]> {
    let hex = |s: &str| -> Option<[u8; 32]> {
        let mut k = [0u8; 32];
        if s.len() != 64 {
            return None;
        }
        for (i, b) in k.iter_mut().enumerate() {
            *b = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
        }
        Some(k)
    };
    core::str::from_utf8(text)
        .unwrap_or("")
        .lines()
        .filter_map(|l| hex(l.trim()))
        .collect()
}

static STATE: IrqMutex<Option<State>> = IrqMutex::new("releases", None);

/// Что известно о контейнере, чья подпись проверена в эту загрузку: заголовку
/// и слоту диска выпусков самим по себе верить нельзя.
#[derive(Clone, Copy)]
struct Facts {
    sha256: [u8; 32],
    /// Ключ подписи: его могли отозвать позже.
    key: [u8; 32],
    /// Ядро, с которым выпуск загрузится; `None` — ядро образа.
    kernel: Option<[u8; 32]>,
    floors: rel::Floors,
    fit: Fit,
}

/// Годится ли выпуск этому серверу (`policy.rs`).
#[derive(Clone, Copy)]
struct Fit {
    /// Не назначен другому и без `unrestricted`, чужого образу.
    ours: bool,
    /// Те же манифест и ядро, что у образа.
    as_image: bool,
}

impl Fit {
    fn of(m: Option<&wsos_manifest::Manifest>, own_kernel: bool) -> Fit {
        Fit {
            ours: m.is_some_and(|m| policy::foreign(m).is_none()),
            as_image: m.is_some_and(|m| policy::as_image(m, own_kernel)),
        }
    }
}

static FACTS: IrqMutex<alloc::vec::Vec<Facts>> =
    IrqMutex::new("release facts", alloc::vec::Vec::new());

fn learn(
    sha256: [u8; 32],
    key: [u8; 32],
    kernel: Option<[u8; 32]>,
    floors: rel::Floors,
    fit: Fit,
) -> Facts {
    const MAX: usize = 8;
    let new = Facts {
        sha256,
        key,
        kernel,
        floors,
        fit,
    };
    let mut all = FACTS.lock();
    all.retain(|f| f.sha256 != sha256);
    if all.len() >= MAX {
        all.remove(0);
    }
    all.push(new);
    new
}

/// То же по разделам проверенного контейнера.
fn learn_from(r: &crate::bundle::Ramdisk, sha256: [u8; 32], key: [u8; 32]) -> Facts {
    let manifest = r
        .manifest
        .and_then(|t| core::str::from_utf8(t).ok())
        .and_then(|t| wsos_manifest::Manifest::parse(t).ok());
    let kernel = kernel_change(r.kernel_ref).unwrap_or(None);
    note_drivers(kernel, r.needs);
    let floors = floors_of(manifest.as_ref(), kernel.map(|_| epoch_of(r.needs)));
    let fit = Fit::of(manifest.as_ref(), r.kernel_ref.is_some());
    learn(sha256, key, kernel, floors, fit)
}

fn floors_of(m: Option<&wsos_manifest::Manifest>, os_epoch: Option<u32>) -> rel::Floors {
    rel::Floors {
        data_format: m.and_then(|m| m.data_format).unwrap_or(0),
        release_epoch: m.and_then(|m| m.release_epoch).unwrap_or(0),
        os_epoch,
    }
}

/// Говорит [`crate::vaultkey`], под какую политику запечатывать ключ ядру
/// `kernel`; `needs` — раздел выпуска, подпись которого проверена.
fn note_drivers(kernel: Option<[u8; 32]>, needs: Option<&[u8]>) {
    let needs = needs.and_then(wsos_manifest::needs::Needs::parse);
    if let Some(kernel) = kernel
        && needs.is_some_and(|n| n.seals_drivers)
    {
        crate::vaultkey::knows_drivers(kernel);
    }
}

/// Эпоха безопасности ядра, которое несёт выпуск, по разделу `needs`.
/// Не названа — 0: ниже любой записанной.
fn epoch_of(needs: Option<&[u8]>) -> u32 {
    needs
        .and_then(wsos_manifest::needs::Needs::parse)
        .and_then(|n| n.epoch)
        .unwrap_or(0)
}

/// Отказ ядру, с которым загрузится выпуск, по эпохе на томе: `epoch` — эпоха
/// ядра в нём, `None` — загрузится ядро образа. Образ может о своей эпохе не
/// говорить: тогда решает он сам при загрузке.
fn kernel_epoch_refusal(epoch: Option<u32>) -> Option<(&'static str, String)> {
    let epoch = match (epoch, crate::chain::chosen()) {
        (Some(epoch), _) => epoch,
        (None, None) => crate::about::EPOCH,
        (None, Some(c)) => c.image_epoch?,
    };
    crate::apps::os_epoch_refusal(epoch)
}

/// Ядра, которые может запустить следующая загрузка (`vaultkey.rs`): образа,
/// действующего выпуска и пробы.
pub struct Needed {
    pub kernels: alloc::vec::Vec<Option<[u8; 32]>>,
    /// Прочитаны все слоты: остальных ядер точно не будет.
    pub complete: bool,
    /// Слот выпуска не прочитался сейчас, но следующая загрузка может его
    /// запустить.
    pub unread: bool,
}

pub async fn needed() -> Needed {
    let mut out = Needed {
        kernels: alloc::vec![None],
        complete: true,
        unread: false,
    };
    let slots = {
        let g = STATE.lock();
        // Диска выпусков в эту загрузку нет: что на нём, неизвестно.
        let Some(st) = g.as_ref() else {
            out.complete = false;
            return out;
        };
        [st.header.active, st.header.trial]
    };
    for slot in slots.into_iter().flatten() {
        match slot_kernel(slot).await {
            Ok(k) => out.kernels.push(k),
            Err(e) if transient(e) => {
                log!("release", "WARNING: slot {}: {e}", slot_name(slot));
                out.complete = false;
                out.unread = true;
            }
            // Такой слот и загрузка не примет.
            Err(REVOKED | OLDER | policy::REFUSED) => {}
            // Порча могла быть в одном чтении: на зеркале у загрузки есть и
            // вторая копия. Ключ для такого ядра не стирается.
            Err(e) => {
                log!("release", "WARNING: slot {}: {e}", slot_name(slot));
                out.complete = false;
            }
        }
    }
    out
}

const REVOKED: &str = "signed by a revoked key";
const OLDER: &str = "the release is older than the data on the volume";

/// Ядро выпуска в слоте; подпись проверена.
async fn slot_kernel(slot: u8) -> Result<Option<[u8; 32]>, &'static str> {
    let (start, trust, len, mut dev, want) = {
        let g = STATE.lock();
        let st = g.as_ref().ok_or("releases are off")?;
        let s = &st.header.slots[usize::from(slot)];
        if s.len == 0 || s.len.div_ceil(BLOCK as u64) + 1 > st.slot_blocks {
            return Err("bad length");
        }
        let dev = st.disk.disk.clone();
        (slot_start(st, slot), st.trust(), s.len, dev, s.sha256)
    };
    let known = FACTS
        .lock()
        .iter()
        .find(|f| Some(f.sha256) == want)
        .copied();
    let facts = match known {
        Some(f) => f,
        None => {
            let (sig, app_len) = slot_head(&mut dev, start, &trust, len).await?;
            let pages = app_len.div_ceil(BLOCK as u64);
            let base = crate::memory::map_scattered(pages).ok_or("no memory for the release")?;
            let read = read_container(&mut dev, &sig, start, base, pages, app_len).await;
            let facts = read.and_then(|(_, sha256)| {
                if want.is_some_and(|w| w != sha256) {
                    return Err("container SHA-256 does not match the disk header");
                }
                let r = crate::bundle::sections(base, app_len);
                Ok(learn_from(&r, sha256, sig.0.key))
            });
            crate::memory::unmap_scattered(base, pages);
            facts?
        }
    };
    if trust.revoked.contains(&facts.key) || trust.keys.kind(&facts.key).is_none() {
        return Err(REVOKED);
    }
    // Ядру чужого выпуска ключ хранилища не открывают.
    let code = trust.keys.only_code(&facts.key);
    if !facts.fit.ours || (code && !facts.fit.as_image && !policy::accepted(&facts.sha256)) {
        return Err(policy::REFUSED);
    }
    let f = facts.floors;
    if crate::apps::floor_refusal(f.data_format, f.release_epoch)
        .or_else(|| kernel_epoch_refusal(f.os_epoch))
        .is_some()
    {
        return Err(OLDER);
    }
    Ok(facts.kernel)
}

/// Подпись слота и длина его контейнера.
async fn slot_head(
    dev: &mut blk::Device,
    start: u64,
    trust: &Trust,
    len: u64,
) -> Result<((SshSig, KeyKind), u64), &'static str> {
    let b = read_block(dev, start).await?;
    let end = b.iter().position(|&x| x == 0).unwrap_or(BLOCK);
    let text = core::str::from_utf8(&b[..end]).map_err(|_| "signature is not text")?;
    let sig = signature(text, trust)?;
    let b = read_block(dev, start + 1).await?;
    let app_len = bnd::bundle_len(&b[..]).ok_or("not a WS-OS bundle")?;
    if app_len > len {
        return Err("bundle cut short");
    }
    Ok((sig, app_len))
}

/// База работающего выпуска или образа (проверена при загрузке): её
/// дописывает в слот `release set`, если выпуск ссылается на неё, но не несёт.
static RUNNING_BASE: IrqMutex<Option<(&'static [u8], BaseRef)>> =
    IrqMutex::new("release base", None);

/// База того, что загружено (`main`, после [`choose`]).
pub fn set_running_base(base: Option<(&'static [u8], BaseRef)>) {
    *RUNNING_BASE.lock() = base;
}

/// Манифест и образ сайта того, что работает: подмена на ходу ([`stage`])
/// требует тех же.
/// (манифест, образ сайта).
type Parts = (Option<&'static [u8]>, Option<&'static [u8]>);
static RUNNING_PARTS: IrqMutex<Parts> = IrqMutex::new("release parts", (None, None));

/// Сайт загрузочного образа: его берёт выпуск без своего ([`choose`]), и при
/// подмене на ходу сравнивать надо с ним, а не с «сайта нет».
static IMAGE_SITE: IrqMutex<Option<&'static [u8]>> = IrqMutex::new("release image site", None);

/// Сайт загрузочного образа (`main`, до [`choose`]).
pub fn set_image_site(site: Option<(u64, u64)>) {
    *IMAGE_SITE.lock() = site_bytes(site);
}

fn site_bytes(site: Option<(u64, u64)>) -> Option<&'static [u8]> {
    // SAFETY: образ сайта — раздел ramdisk или выпуска в памяти, она не
    // освобождается, пока на него есть ссылка.
    site.map(|(addr, len)| unsafe { core::slice::from_raw_parts(addr as *const u8, len as usize) })
}

/// Тот же ли сайт; тот же участок памяти не перечитывается.
fn same_site(a: Option<&[u8]>, b: Option<&[u8]>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => core::ptr::eq(a, b) || a == b,
        (None, None) => true,
        _ => false,
    }
}

/// Что загружено (`main`, после [`choose`]).
pub fn set_running_parts(manifest: Option<&'static [u8]>, site: Option<(u64, u64)>) {
    *RUNNING_PARTS.lock() = (manifest, site_bytes(site));
}

/// Состав того, что загружено (`main`); у подменённого на ходу — свой
/// ([`Staged::components`]).
static COMPONENTS: IrqMutex<Option<&'static [u8]>> = IrqMutex::new("release components", None);

pub fn set_running_components(text: Option<&'static [u8]>) {
    *COMPONENTS.lock() = text;
}

/// `release components`: состав работающего выпуска, как его записала сборка.
pub fn components_text() -> Result<String, Refusal> {
    let staged = crate::swap::components();
    let boot = *COMPONENTS.lock();
    let text = match &staged {
        Some(own) => own.as_deref(),
        None => boot,
    };
    let text = text.ok_or_else(|| {
        Code::NotFound.with("the release does not list its components: build and deploy it with a newer wsos")
    })?;
    if text.len() as u64 > wsos_manifest::components::MAX_SECTION {
        return Err(Code::NotFound.with("the list of components is too long"));
    }
    Ok(String::from_utf8_lossy(text).into_owned())
}

/// Сменился манифест в работе (подмена на ходу).
pub fn set_running_manifest(text: &'static [u8]) {
    RUNNING_PARTS.lock().0 = Some(text);
}

/// Блоков в пачке записи `release set` (256 КиБ в кадрах памяти).
const WRITE_BATCH: usize = 64;
/// Контейнер до проверки подписи держится в памяти, а слот не трогается, если
/// он не больше такой доли свободной памяти и [`STAGE_MAX`].
const STAGE_SHARE: u64 = 4;
const STAGE_MAX: u64 = 256 << 20;
/// Блоков в пачке чтения слота при загрузке.
const READ_BATCH: usize = 256;

/// Блок в памяти выпуска (окно `memory::map_scattered`, `load`): буфер
/// чтения слота.
struct Mem(*mut [u8; BLOCK]);

// SAFETY: страница кадров выпуска, ничья больше (см. `bytes`); пачка
// `stage` читается в задаче исполнителя.
unsafe impl Send for Mem {}

impl wsos_store::BlockBuf for Mem {
    fn bytes(&mut self) -> &mut [u8; BLOCK] {
        // SAFETY: страница окна, выделенного `load` под выпуск, — ничья больше.
        unsafe { &mut *self.0 }
    }
}
/// `release set` и `release live` (`swap.rs`) — по одной и не вместе:
/// иначе подмена могла бы включить выпуск, записанный в тот же слот другим
/// сеансом за время её запуска (обзор ядра 8 декабря 2026, находка 4).
static OP: crate::sync::AsyncLock = crate::sync::AsyncLock::new("release set");

/// Право на `release set` или `release live` ([`set_held`], `swap::apply_held`).
pub fn begin() -> Result<crate::sync::AsyncGuard<'static>, Refusal> {
    OP.try_lock()
        .ok_or_else(|| Code::Busy.with("another release set or release live is in progress"))
}

/// Ключи выпусков из секретов образа: рабочий, запасной и только для кода.
#[derive(Clone, Copy)]
struct Keys {
    work: Option<[u8; 32]>,
    spare: Option<[u8; 32]>,
    /// Вид каждого: файл или устройство FIDO2.
    work_kind: KeyKind,
    spare_kind: KeyKind,
    /// `release/code.pub`: выпуски без изменения манифеста и ядра.
    code: Option<([u8; 32], KeyKind)>,
}

impl Keys {
    /// Вид доверенного ключа; `None` — ключ чужой.
    fn kind(&self, key: &[u8; 32]) -> Option<KeyKind> {
        if self.work == Some(*key) {
            Some(self.work_kind)
        } else if self.spare == Some(*key) {
            Some(self.spare_kind)
        } else {
            self.code.filter(|c| c.0 == *key).map(|c| c.1)
        }
    }

    /// Ключ только для кода. Тот же ключ и в другой роли — полный.
    fn only_code(&self, key: &[u8; 32]) -> bool {
        self.work != Some(*key)
            && self.spare != Some(*key)
            && self.code.is_some_and(|c| c.0 == *key)
    }
}

/// Чем проверяется подпись: ключи образа и отозванные (заголовок и том).
#[derive(Clone)]
struct Trust {
    keys: Keys,
    revoked: Vec<[u8; 32]>,
}

impl State {
    /// Отзывы из заголовка и с тома — все, без предела: заголовок
    /// защищён только контрольной суммой, и четыре его места, занятые
    /// чужими ключами, раньше вытесняли отзывы с тома (аудит 16.12, H11).
    fn revoked(&self) -> Vec<[u8; 32]> {
        let mut all = volume_revoked();
        for k in self.header.revoked.iter().flatten() {
            if !all.contains(k) {
                all.push(*k);
            }
        }
        all
    }

    fn is_revoked(&self, key: &[u8; 32]) -> bool {
        self.header.is_revoked(key) || volume_revoked().contains(key)
    }

    fn trust(&self) -> Trust {
        Trust {
            keys: self.keys,
            revoked: self.revoked(),
        }
    }
}

fn image_key(name: &str) -> Option<wsos_manifest::keys::Key> {
    let text = core::str::from_utf8(crate::secrets::get(name)?).ok()?;
    match wsos_manifest::keys::Key::parse(text) {
        Ok(k) => {
            crate::keys::remember(&k);
            Some(k)
        }
        Err(e) => {
            log!("release", "{name}: {e}: the key is ignored");
            None
        }
    }
}

/// Доверенные ключи выпусков из секретов образа; нет ни одного — выпуски
/// выключены.
fn trusted_keys() -> Option<Keys> {
    let work = image_key("release/ed25519.pub");
    let spare = image_key("release/spare.pub");
    let kind = |k: &Option<wsos_manifest::keys::Key>| k.as_ref().map_or(KeyKind::File, |k| k.kind);
    let keys = Keys {
        work: work.as_ref().map(|k| k.key),
        spare: spare.as_ref().map(|k| k.key),
        work_kind: kind(&work),
        spare_kind: kind(&spare),
        code: image_key("release/code.pub").map(|k| (k.key, k.kind)),
    };
    (keys.work.is_some() || keys.spare.is_some()).then_some(keys)
}

enum Kind {
    /// Заголовок; `true` — из копии, а блок 0 не читается.
    Releases(Box<Header>, bool),
    Volume,
    Blank,
    Other,
}

/// Блок второй копии заголовка (FAILURES О8): последний блок диска, если
/// слоты его не занимают (`slot_blocks` = (блоков − 1) / 2 — при чётном
/// числе блоков последний свободен). Раскладка слотов не меняется: старые
/// диски получают копию при первой записи заголовка.
fn mirror_block(blocks: u64) -> Option<u64> {
    let slot_blocks = blocks.saturating_sub(1) / 2;
    (1 + 2 * slot_blocks < blocks).then(|| blocks - 1)
}

fn classify(disk: &mut Found) -> Kind {
    let mut b = Box::new([0u8; BLOCK]);
    let mirror = mirror_block(disk.disk.blocks());
    // Временная ошибка чтения не делает диск выпусков чужим (О6): повтор.
    let mut read = |n: u64, b: &mut [u8; BLOCK]| (0..3).any(|_| disk.disk.read(n, b).is_ok());
    let first = read(0, &mut b);
    let primary = if first { Header::decode(&b[..]) } else { None };
    // Копия: побеждает больший номер записи.
    let copy = match mirror {
        Some(m) if read(m, &mut b) => Header::decode(&b[..]),
        _ => None,
    };
    match (primary, &copy) {
        (Some(p), Some(c)) if c.seq > p.seq => return Kind::Releases(Box::new(c.clone()), false),
        (Some(p), _) => return Kind::Releases(Box::new(p), false),
        _ => {}
    }
    if !first {
        log!(
            "release",
            "WARNING: {}: block 0 unreadable after 3 attempts",
            disk.name
        );
    }
    // Том со сбитым блоком 0 — всё равно том, даже если в его последнем
    // блоке случайно лежит заголовок выпусков.
    match Store::probe(&mut disk.disk) {
        Ok(Probe::Store { role, .. }) if role == crate::storage::DATA => return Kind::Volume,
        // Разметку шифрованного тома оборвал сбой.
        Ok(Probe::Started) => return Kind::Volume,
        Ok(Probe::Store { .. } | Probe::Unfinished { .. }) => return Kind::Other,
        _ => {}
    }
    if let Some(c) = copy {
        log!(
            "release",
            "WARNING: {}: release header damaged, using its copy in the last block (seq {})",
            disk.name,
            c.seq
        );
        return Kind::Releases(Box::new(c), !first);
    }
    match Store::blank(&mut disk.disk) {
        Ok(true) => Kind::Blank,
        _ => Kind::Other,
    }
}

/// Очередь изменений заголовка: изменить, записать, при ошибке вернуть
/// прежнее — по одному. Берётся раньше `STATE` и после [`OP`] и [`VERDICT`].
static CHANGE: crate::sync::AsyncLock = crate::sync::AsyncLock::new("release header");

type Change = crate::sync::AsyncGuard<'static>;

/// Записывает заголовок после изменения; `old` — каким он был. Не записался —
/// и в памяти прежний: ошибка значит «ничего не изменилось», и команду можно
/// повторить. На диске при этом может быть и новый (запись дошла, а сброс
/// ответил ошибкой): прежний получает номер ещё больше и пишется, пока диск его
/// не примет ([`write_later`]).
async fn save_header(turn: &Change, old: Header) -> Result<(), &'static str> {
    let r = write_header_async(turn).await;
    if r.is_err()
        && let Some(st) = STATE.lock().as_mut()
    {
        let seq = st.header.seq + 1;
        st.header = Header { seq, ..old };
        st.unwritten = true;
    }
    write_later();
    r
}

/// Только при загрузке: ждёт диск на месте.
fn write_header(st: &mut State) -> Result<(), &'static str> {
    let mut b = Box::new([0u8; BLOCK]);
    b[..512].copy_from_slice(&st.header.encode());
    st.disk
        .disk
        .write(0, &b)
        .and_then(|()| st.disk.disk.flush())
        .map_err(|_| "release disk: write error")?;
    // Копия — после сброса основного: при сбое между ними основной новее.
    if let Some(m) = mirror_block(st.disk.disk.blocks())
        && st
            .disk
            .disk
            .write(m, &b)
            .and_then(|()| st.disk.disk.flush())
            .is_err()
    {
        log!(
            "release",
            "WARNING: {}: copy of the release header not written",
            st.disk.name
        );
        st.copy_owed = true;
    } else {
        st.copy_owed = false;
    }
    st.unwritten = false;
    Ok(())
}

/// Запись заголовка без лока `STATE` и без остановки исполнителя (FAILURES
/// О7): синхронная запись под `IrqMutex` держала сеть, входную точку и SSH
/// на время ответа диска. Заголовок кодируется под локом, пишется после.
async fn write_header_async(_turn: &Change) -> Result<(), &'static str> {
    let (bytes, mut dev) = {
        let g = STATE.lock();
        let st = g.as_ref().ok_or("releases are off")?;
        (st.header.encode(), st.disk.disk.clone())
    };
    let mut block = Box::new([0u8; BLOCK]);
    block[..512].copy_from_slice(&bytes);
    write_block(&mut dev, 0, &block).await?;
    // Копия (О8) — после сброса основного, ошибка не роняет запись.
    let mut owed = false;
    if let Some(m) = mirror_block(dev.blocks()) {
        owed = write_block(&mut dev, m, &block).await.is_err();
    }
    if owed {
        log!("release", "WARNING: copy of the release header not written: trying again");
    }
    if let Some(st) = STATE.lock().as_mut() {
        st.unwritten = false;
        st.copy_owed = owed;
    }
    Ok(())
}

/// Блок на диск выпусков со сбросом кэша, не занимая исполнителя.
async fn write_block(
    dev: &mut blk::Device,
    at: u64,
    block: &[u8; BLOCK],
) -> Result<(), &'static str> {
    use wsos_store::BlockBuf;
    let mut frame = blk::Frame::new().ok_or("release disk: no memory for the block")?;
    frame.bytes().copy_from_slice(block);
    blk::run_on(dev, blk::Op::Write, &mut [(at, frame)])
        .await
        .map_err(|_| "release disk: write error")?;
    blk::flush_on(dev)
        .await
        .map_err(|_| "release disk: write error")
}

/// Блок с диска выпусков, не занимая исполнителя.
async fn read_block(dev: &mut blk::Device, at: u64) -> Result<Box<[u8; BLOCK]>, &'static str> {
    use wsos_store::BlockBuf;
    let frame = blk::Frame::new().ok_or("release disk: no memory for the block")?;
    let mut items = [(at, frame)];
    blk::run_on(dev, blk::Op::Read, &mut items)
        .await
        .map_err(|_| "release disk: read error")?;
    let mut block = Box::new([0u8; BLOCK]);
    block.copy_from_slice(items[0].1.bytes());
    Ok(block)
}

fn slot_start(st: &State, slot: u8) -> u64 {
    1 + u64::from(slot) * st.slot_blocks
}

/// Диск выпусков, его заголовок и не взят ли тот из копии, потому что блок 0
/// не читается: в блоке 0 может быть более новый.
type Selected = (Found, Option<Box<Header>>, bool);

fn select(nvme: crate::nvme::Selection) -> Option<Selected> {
    if let Some(selection) = nvme {
        let (disk, format) = match selection {
            Ok(selected) => selected,
            Err(e) => {
                log!("release", "NVMe releases: {e}; image bundle");
                return None;
            }
        };
        let mut found = Found {
            name: String::from("NVMe releases"),
            disk: blk::Device::Nvme(disk),
        };
        if found.disk.blocks() < 5 {
            log!("release", "NVMe releases: disk too small; image bundle");
            return None;
        }
        return match classify(&mut found) {
            Kind::Releases(header, doubt) => Some((found, Some(header), doubt)),
            Kind::Blank if format => Some((found, None, false)),
            Kind::Blank => {
                log!(
                    "release",
                    "NVMe releases: blank disk and format not enabled; image bundle"
                );
                None
            }
            Kind::Volume | Kind::Other => {
                log!(
                    "release",
                    "NVMe releases: disk is not a WS-OS release disk; image bundle"
                );
                None
            }
        };
    }

    let mut disks = blk::disks();
    let kinds: alloc::vec::Vec<Kind> = disks.iter_mut().map(classify).collect();
    let existing = kinds.iter().position(|k| matches!(k, Kind::Releases(..)));
    let blanks: alloc::vec::Vec<usize> = (0..kinds.len())
        .filter(|&i| matches!(kinds[i], Kind::Blank))
        .collect();
    let has_volume = kinds.iter().any(|k| matches!(k, Kind::Volume));
    let pick = existing.or(match blanks.as_slice() {
        [.., last] if has_volume || blanks.len() >= 2 => Some(*last),
        _ => None,
    });
    let Some(i) = pick else {
        log!(
            "release",
            "release key present, but no release disk (WSOSREL1 or a blank disk besides the volume): image bundle"
        );
        blk::give_back(disks);
        return None;
    };
    let disk = disks.remove(i);
    blk::give_back(disks);
    Some(match kinds.into_iter().nth(i) {
        Some(Kind::Releases(header, doubt)) => (disk, Some(header), doubt),
        _ => (disk, None, false),
    })
}

/// Контейнер для загрузки: выпуск со слота или контейнер образа. Зовётся
/// после `secrets::init` и до манифеста.
pub fn choose(
    image: crate::bundle::Ramdisk,
    nvme: crate::nvme::Selection,
    secondary: crate::nvme::Selection,
    volume: (&crate::nvme::Selection, &crate::nvme::Selection),
) -> crate::bundle::Ramdisk {
    policy::set_image(image.manifest);
    let mut volume = policy::Volume::new(volume.0, volume.1);
    let Some(keys) = trusted_keys() else {
        return image;
    };
    let primary = select(nvme);
    let peer = secondary.and_then(|peer| select(Some(peer)));
    let (mut chosen, other) = match (primary, peer) {
        (Some(first), Some(second))
            if second.1.as_ref().map(|h| h.seq) > first.1.as_ref().map(|h| h.seq) =>
        {
            (second, Some(first))
        }
        (Some(first), second) => (first, second),
        (None, Some(second)) => (second, None),
        (None, None) => return image,
    };
    if let Some((mut other, other_header, other_doubt)) = other {
        // Второй диск подтверждает то, что сказала копия.
        chosen.2 &= other_doubt || chosen.1 != other_header;
        let same_size = chosen.0.disk.blocks() == other.disk.blocks();
        let conflicting =
            matches!((&chosen.1, &other_header), (Some(a), Some(b)) if a.seq == b.seq && a != b);
        if !same_size || conflicting {
            log!(
                "release",
                "WARNING: releases mirror has conflicting headers or a different size"
            );
            if conflicting {
                return image;
            }
        } else {
            let mut catch_up = |header: &Header| {
                let whole = |dev: &mut blk::Device, index| whole_slot(dev, header, index, &keys);
                let old = other_header.as_deref();
                match mirror::sync(&mut chosen.0.disk, &mut other.disk, header, old, whole) {
                    Ok(true) => log!("release", "WARNING: a damaged slot is mended from the other release disk"),
                    Ok(false) => {}
                    Err(e) => {
                        log!("release", "WARNING: the older release disk does not follow the newer one: {e:?}");
                        return false;
                    }
                }
                true
            };
            let synchronized = chosen.1 == other_header || chosen.1.as_deref().is_some_and(&mut catch_up);
            if synchronized
                && let (blk::Device::Nvme(first), blk::Device::Nvme(second)) =
                    (&chosen.0.disk, other.disk)
            {
                chosen.0.disk = blk::Device::ReleasePair(
                    first.clone(),
                    alloc::sync::Arc::new(IrqMutex::new("release peer", Some(second))),
                );
                log!("release", "NVMe releases mirror in sync");
            }
        }
    }
    let (disk, header, doubt) = chosen;
    let format = header.is_none();
    let header = header.map(|header| *header).unwrap_or_default();
    let slot_blocks = (disk.disk.blocks().saturating_sub(1)) / 2;
    let mut st = State {
        disk,
        header,
        keys,
        slot_blocks,
        running: None,
        running_sha256: None,
        unwritten: false,
        copy_owed: false,
        boot_key: None,
    };
    if format {
        match write_header(&mut st) {
            Ok(()) => log!(
                "release",
                "{}: blank disk formatted for releases, 2 slots of {} MiB",
                st.disk.name,
                (slot_blocks * BLOCK as u64) >> 20
            ),
            Err(e) => {
                log!("release", "{}: {e}", st.disk.name);
                return image;
            }
        }
    }
    let mut out = image;
    // Это ядро само из выпуска: слот выбрало и загрузку посчитало ядро
    // образа (`chain.rs`), остаётся прочитать тот же выпуск.
    let chained = crate::chain::chosen();
    for _ in 0..3 {
        let choice = if let Some(c) = &chained {
            Choice::Slot {
                slot: c.slot,
                trial: c.trial,
            }
        } else if doubt {
            if st.header.trial.is_some() {
                log!(
                    "release",
                    "WARNING: {}: the trial release is not tried on this boot: block 0 is unreadable, and it may say the trial was cancelled",
                    st.disk.name
                );
            }
            st.header.active_choice()
        } else {
            let (choice, note) = st.header.choose();
            if let Some(n) = &note {
                log!("release", "WARNING: {n}");
            }
            if let Err(e) = write_header(&mut st) {
                log!("release", "{e}: image bundle");
                break;
            }
            choice
        };
        let Choice::Slot { slot, trial } = choice else {
            log!(
                "release",
                "{}: no release in effect: image bundle",
                st.disk.name
            );
            break;
        };
        // Ошибка ввода-вывода или нехватка памяти — не повод стирать слот
        // (FAILURES О6): повтор, а если не вышло — образ только на эту
        // загрузку, слот остаётся. Стирается он за подпись и формат.
        let mut loaded = load(&mut st, slot, &mut volume);
        for _ in 0..2 {
            match &loaded {
                Err(e) if transient(e) => {
                    log!(
                        "release",
                        "WARNING: slot {}: {e}: retrying",
                        slot_name(slot)
                    );
                    loaded = load(&mut st, slot, &mut volume);
                }
                _ => break,
            }
        }
        // Ядро выпуска уже работает: слот не бракуется и другой не берётся.
        // Без программ выпуска машина перезагрузится (`main.rs`), и пару ядра
        // и программ снова выберет ядро образа; проба ограничена счётом.
        if let Some(c) = &chained {
            let refused = match &loaded {
                _ if cfg!(feature = "chain-lost-test") => Some("chain-lost-test"),
                Ok((_, sha256)) if *sha256 == c.release => None,
                Ok(_) => Some("the release changed since the image kernel read it"),
                Err(e) => Some(*e),
            };
            if let Some(e) = refused {
                log!(
                    "release",
                    "ERROR: slot {}: {e}",
                    slot_name(slot)
                );
                break;
            }
        }
        if chained.is_none()
            && let Ok((r, sha256)) = &loaded
            && let Some(refused) = start_kernel(r, slot, trial, *sha256)
        {
            loaded = Err(refused);
        }
        match loaded {
            Err(e) if transient(e) => {
                log!(
                    "release",
                    "WARNING: slot {}: {e} after 3 attempts: slot kept, image bundle for this boot",
                    slot_name(slot)
                );
                break;
            }
            // Действующий слот остаётся: причина может быть и в томе (возвращён
            // старый диск), и в образе. Пробный — забыт, как не прошедший
            // подпись: работает прежний выпуск.
            Err(policy::REFUSED) if !trial => {
                log!(
                    "release",
                    "WARNING: slot {}: slot kept, image bundle for this boot",
                    slot_name(slot)
                );
                break;
            }
            Ok((r, sha256)) => {
                let id = &st.header.slots[usize::from(slot)].id;
                log!(
                    "release",
                    "slot {}: release {}{} ({} KiB), signature ok",
                    slot_name(slot),
                    rel::short(id),
                    if trial {
                        alloc::format!(
                            ", trial boot {} of {}",
                            st.header.trial_boots,
                            rel::MAX_TRIAL_BOOTS
                        )
                    } else {
                        String::new()
                    },
                    st.header.slots[usize::from(slot)].len / 1024
                );
                if r.secrets.is_some() {
                    log!(
                        "release",
                        "the release has secrets: ignored, secrets come from the image"
                    );
                }
                out = crate::bundle::Ramdisk {
                    secrets: out.secrets,
                    site: r.site.or(out.site),
                    rootfs: r.rootfs,
                    manifest: r.manifest,
                    id: r.id,
                    base: r.base,
                    base_error: r.base_error,
                    base_times: r.base_times,
                    kernel: r.kernel,
                    kernel_ref: r.kernel_ref,
                    needs: r.needs,
                    components: r.components,
                    gateway: r.gateway,
                };
                st.running = Some((slot, trial));
                st.running_sha256 = Some(sha256);
                if let Some(key) = st.boot_key {
                    learn_from(&out, sha256, key);
                }
                crate::metrics::RELEASE_SLOT.set(u64::from(slot) + 1);
                break;
            }
            Err(e) => {
                log!(
                    "release",
                    "WARNING: slot {}: {e}: slot dropped",
                    slot_name(slot)
                );
                st.header.fail(slot);
            }
        }
    }
    *STATE.lock() = Some(st);
    write_later();
    out
}

/// Запускает ядро выпуска, если оно в нём есть. Возврат — значит, работает
/// по-прежнему ядро образа: `None` — выпуск берётся и с ним (раздела нет или
/// запускать его сейчас нельзя), `Some` — с ошибкой, за которую слот
/// бракуется.
fn start_kernel(
    release: &crate::bundle::Ramdisk,
    slot: u8,
    trial: bool,
    sha256: [u8; 32],
) -> Option<&'static str> {
    let file = release.kernel?;
    // Проба проверяет выпуск вместе с его ядром: с ядром образа она
    // подтвердила бы то, что не запускалось. От падений защищает её счёт.
    if trial && !crate::chain::allowed() {
        return Some("the image does not accept kernels from releases");
    }
    if !crate::chain::allowed() {
        log!(
            "release",
            "WARNING: the release has a kernel, but release/kernel = allow is not in the image secrets: image kernel"
        );
        return None;
    }
    if !trial && !crate::chain::fit_to_try() {
        log!(
            "release",
            "WARNING: {} boots in a row failed early: the kernel of the release is not started this time, image kernel",
            crate::crash::early_failures()
        );
        return None;
    }
    let kernel: [u8; 32] = sha2::Sha256::digest(file).into();
    match release.kernel_ref.map(crate::chain::parse_ref) {
        Some(Ok(want)) if want == kernel => {}
        Some(Err(e)) => {
            log!("release", "ERROR: {e}");
            return Some("its kernel is not for this image");
        }
        _ => return Some("kernel.ref does not match the kernel"),
    }
    let chosen = crate::chain::Chosen {
        slot,
        trial,
        release: sha256,
        kernel,
        image_epoch: Some(crate::about::EPOCH),
        image_measured: true,
        image_drivers: true,
    };
    match crate::chain::boot(file, &chosen) {
        Ok(never) => match never {},
        Err(e) => Some(e),
    }
}

/// Ядро, которое несёт выпуск, против работающего: `Err` — отказ с
/// подсказкой. `None` вместо ссылки — в выпуске ядра нет.
fn kernel_change(kernel_ref: Option<&[u8]>) -> Result<Option<[u8; 32]>, String> {
    match kernel_ref {
        None => Ok(None),
        Some(_) if !crate::chain::allowed() => Err(String::from(
            "the release has a kernel, but this image does not accept kernels from releases (secret release/kernel = allow)",
        )),
        Some(text) => crate::chain::parse_ref(text).map(Some),
    }
}

/// Длина контейнера слота, если он на диске `dev` цел: SHA-256 контейнера и базы —
/// те, что в заголовке, подпись — к этому контейнеру. Доверен ли её ключ и не
/// отозван ли, решает загрузка: выпуск, подписанный до смены ключей образа, цел.
fn whole_slot(dev: &mut blk::Device, header: &Header, index: usize, keys: &Keys) -> Option<u64> {
    let blocks = dev.blocks();
    let slot = &header.slots[index];
    let mut app = 0;
    if slot.len > 0 {
        let [Range { start, .. }, _] = mirror::parts(blocks, header, index, 0).ok()?;
        let mut b = Box::new([0; BLOCK]);
        dev.read(start, &mut b).ok()?;
        let end = b.iter().position(|&x| x == 0).unwrap_or(BLOCK);
        let sig = SshSig::parse(core::str::from_utf8(&b[..end]).ok()?).ok()?;
        dev.read(start + 1, &mut b).ok()?;
        app = bnd::bundle_len(&b[..]).filter(|n| *n <= slot.len)?;
        let [container, _] = mirror::parts(blocks, header, index, app).ok()?;
        let (mut signed, mut own) = (Hasher::new(sig.hash), sha2::Sha256::new());
        mirror::read(dev, container.start + 1..container.end, |_, data| {
            signed.update(data);
            own.update(data);
            Ok(())
        })
        .ok()?;
        let own: [u8; 32] = own.finalize().into();
        if slot.sha256.is_some_and(|want| want != own) {
            return None;
        }
        // Чужой ключ — тоже проверка: испорченный на диске не сойдётся с
        // подписью, и такой слот не заменит исправный на другом диске.
        let kind = keys.kind(&sig.key).unwrap_or(match sig.stamp {
            Some(_) => KeyKind::Touch,
            None => KeyKind::File,
        });
        verify(&(sig, kind), &signed.finish()).ok()?;
    }
    if let Some(base) = header.bases[index] {
        let [_, at] = mirror::parts(blocks, header, index, app).ok()?;
        let (mut hash, mut left) = (sha2::Sha256::new(), base.len);
        mirror::read(dev, at, |_, data| {
            let n = left.min(BLOCK as u64);
            hash.update(&data[..n as usize]);
            left -= n;
            Ok(())
        })
        .ok()?;
        if hash.finalize().as_slice() != base.sha256 {
            return None;
        }
    }
    Some(app)
}

/// Ошибки загрузки слота, за которые он не стирается: устройство или память,
/// а не содержимое слота.
fn transient(e: &str) -> bool {
    e == "read error"
        || e == crate::chain::NO_MEMORY
        || e == "no memory for the release"
        || e == "release disk: read error"
}

/// Хеш файла по алгоритму подписи.
enum Hasher {
    Sha256(sha2::Sha256),
    Sha512(sha2::Sha512),
}

impl Hasher {
    fn new(h: Hash) -> Self {
        match h {
            Hash::Sha256 => Hasher::Sha256(sha2::Sha256::new()),
            Hash::Sha512 => Hasher::Sha512(sha2::Sha512::new()),
        }
    }

    fn update(&mut self, d: &[u8]) {
        match self {
            Hasher::Sha256(h) => h.update(d),
            Hasher::Sha512(h) => h.update(d),
        }
    }

    fn finish(self) -> alloc::vec::Vec<u8> {
        match self {
            Hasher::Sha256(h) => h.finalize().to_vec(),
            Hasher::Sha512(h) => h.finalize().to_vec(),
        }
    }
}

/// Подпись выпуска: ключ (рабочий или запасной образа, не отозванный),
/// пространство имён.
fn signature(text: &str, trust: &Trust) -> Result<(SshSig, KeyKind), &'static str> {
    let sig = SshSig::parse(text)?;
    let kind = trust.keys.kind(&sig.key).ok_or(
        "signed by another key (not release/ed25519.pub, release/spare.pub or release/code.pub of the image)",
    )?;
    if trust.revoked.contains(&sig.key) {
        return Err("signed by a revoked key (release key revoke): sign with another key of the image");
    }
    if sig.namespace != rel::NAMESPACE {
        return Err("signature namespace is not wsos-release (ssh-keygen -Y sign -n wsos-release)");
    }
    Ok((sig, kind))
}

fn verify((sig, kind): &(SshSig, KeyKind), digest: &[u8]) -> Result<(), &'static str> {
    let data = sig.signed_data(digest);
    crate::keys::check(*kind, &sig.key, &data, &sig.signature, sig.stamp)
}

/// Слот в память (непрерывные кадры) с проверкой подписи.
fn load(
    st: &mut State,
    slot: u8,
    volume: &mut policy::Volume,
) -> Result<(crate::bundle::Ramdisk, [u8; 32]), &'static str> {
    let first = load_slot(st, slot, volume);
    if first.is_ok() || matches!(first, Err(policy::REFUSED)) {
        return first;
    }
    let peer = match &st.disk.disk {
        blk::Device::ReleasePair(_, peer) => peer.lock().clone(),
        _ => None,
    };
    let Some(peer) = peer else { return first };
    let original = core::mem::replace(&mut st.disk.disk, blk::Device::Nvme(peer));
    let second = load_slot(st, slot, volume);
    st.disk.disk = original;
    if second.is_ok() {
        log!(
            "release",
            "slot {}: verified the peer copy",
            slot_name(slot)
        );
    }
    if second.is_ok() || second.as_ref().is_err_and(|error| transient(error)) {
        second
    } else {
        first
    }
}

fn load_slot(
    st: &mut State,
    slot: u8,
    volume: &mut policy::Volume,
) -> Result<(crate::bundle::Ramdisk, [u8; 32]), &'static str> {
    let len = st.header.slots[usize::from(slot)].len;
    if len == 0 || len.div_ceil(BLOCK as u64) + 1 > st.slot_blocks {
        return Err("bad length");
    }
    let start = slot_start(st, slot);
    let mut b = Box::new([0u8; BLOCK]);
    st.disk.disk.read(start, &mut b).map_err(|_| "read error")?;
    let end = b.iter().position(|&x| x == 0).unwrap_or(BLOCK);
    let text = core::str::from_utf8(&b[..end]).map_err(|_| "signature is not text")?;
    let trust = st.trust();
    let sig = signature(text, &trust)?;
    st.boot_key = Some(sig.0.key);
    let pages = len.div_ceil(BLOCK as u64);
    // Кадры откуда угодно: непрерывных десятков МиБ после долгой работы
    // может не быть (аудит 17.12, хранилище).
    let base = crate::memory::map_scattered(pages).ok_or("no memory for the release")?;
    // Неудача — кадры назад: следующий слот или образ должны поместиться.
    // Ответов диска к этому времени не ждём: пачка дождалась их или
    // устройство сброшено (`blk::Queue::fail`).
    let want = st.header.slots[usize::from(slot)].sha256;
    let r = fill(st, &sig, start, base, pages, len).and_then(|(r, sha256)| {
        // Слот прочитан не тот, что записан (`release set` считает хеш по
        // тем же байтам, что проверены подписью).
        if want.is_some_and(|w| w != sha256) {
            return Err("container SHA-256 does not match the disk header");
        }
        let candidate = policy::Candidate {
            manifest: r.manifest,
            needs: r.needs,
            own_kernel: r.kernel.is_some() || r.kernel_ref.is_some(),
            sha256,
            key: sig.0.key,
            only_code: trust.keys.only_code(&sig.0.key),
        };
        policy::at_boot(&candidate, volume)?;
        Ok((r, sha256))
    });
    if r.is_err() {
        crate::memory::unmap_scattered(base, pages);
    }
    r
}

/// Чтение слота в окно `base` (`pages` страниц) и проверка подписи и
/// манифеста.
fn fill(
    st: &mut State,
    sig: &(SshSig, KeyKind),
    start: u64,
    base: u64,
    pages: u64,
    len: u64,
) -> Result<(crate::bundle::Ramdisk, [u8; 32]), &'static str> {
    // Пачками прямо в кадры выпуска: `count` блоков с блока диска `from` в
    // страницы с `page`.
    let read = |st: &mut State, from: u64, page: u64, count: u64| -> Result<(), &'static str> {
        let mut items: alloc::vec::Vec<(u64, Mem)> = alloc::vec::Vec::with_capacity(READ_BATCH);
        let mut i = 0;
        while i < count {
            items.clear();
            let n = (count - i).min(READ_BATCH as u64);
            for k in i..i + n {
                items.push((
                    from + k,
                    Mem((base + (page + k) * BLOCK as u64) as *mut [u8; BLOCK]),
                ));
            }
            st.disk
                .disk
                .sync_batch(blk::Op::Read, &mut items)
                .map_err(|_| "read error")?;
            i += n;
        }
        Ok(())
    };
    // Контейнер — с начала слота (длина — по его заголовку), база — из
    // конца слота (`rel::base_at`); в памяти — подряд, как в образе.
    read(st, start + 1, 0, 1)?;
    // SAFETY: первая страница прочитана; `pages >= 1` (`len > 0`).
    let first = unsafe { core::slice::from_raw_parts(base as *const u8, BLOCK) };
    let app_len = bnd::bundle_len(first).ok_or("not a WS-OS bundle")?;
    if app_len > len {
        return Err("bundle cut short");
    }
    let app_pages = app_len / BLOCK as u64;
    read(st, start + 2, 1, app_pages - 1)?;
    // SAFETY: `app_pages` страниц прочитаны, `app_len` не больше `len`.
    let container = unsafe { core::slice::from_raw_parts(base as *const u8, app_len as usize) };
    match bnd::base_in(container, len)? {
        Some((_, r)) => {
            let at =
                rel::base_at(st.slot_blocks - 1, r.len).ok_or("base does not fit in the slot")?;
            if app_pages + rel::base_blocks(r.len) != pages {
                return Err("data after the bundle");
            }
            read(st, start + 1 + at, app_pages, rel::base_blocks(r.len))?;
        }
        None if app_len != len => return Err("data after the bundle"),
        None => {}
    }
    // SAFETY: `pages` страниц выделены выше и прочитаны целиком; `len` не больше.
    let bytes = unsafe { core::slice::from_raw_parts(base as *const u8, len as usize) };
    // Подпись — по контейнеру; база проверяется в `bundle::split` по SHA-256
    // из подписанной ссылки.
    let mut hasher = Hasher::new(sig.0.hash);
    hasher.update(&bytes[..app_len as usize]);
    verify(sig, &hasher.finish())?;
    let sha256: [u8; 32] = sha2::Sha256::digest(&bytes[..app_len as usize]).into();
    let r = crate::bundle::split(Some((base, len)));
    if let Some(e) = r.base_error {
        return Err(e);
    }
    let base_len = r.base.map_or(0, |(_, b)| b.len);
    if app_len + base_len != len {
        return Err("data after the bundle");
    }
    if r.manifest.is_none() {
        return Err("no manifest in the release");
    }
    Ok((r, sha256))
}

/// Выпуск для подмены на ходу (`swap.rs`): слой приложения записанного
/// выпуска в памяти, база — работающая. Кадры освобождает [`Staged::free`],
/// когда процессов его поколения не осталось.
pub struct Staged {
    pub slot: u8,
    /// Архивы файлов программ: база (если есть), затем слой приложения.
    pub layers: crate::bundle::Layers,
    /// Короткий отпечаток (для лога).
    pub id: String,
    /// Подпись издателя из заголовка диска: сверка перед переключением
    /// ([`claim`]) у слота, записанного до хеша.
    pub full_id: String,
    /// SHA-256 прочитанного контейнера: им [`claim`] сверяет, что слот
    /// тот же (аудит 9 декабря 2026, А6).
    pub sha256: [u8; 32],
    /// Манифест выпуска, если он не тот, что в работе.
    pub manifest: Option<crate::apps::Parsed>,
    /// Состав выпуска: копия, чтобы ответ консоли не держал его кадры.
    pub components: Option<alloc::sync::Arc<[u8]>>,
    /// Подписан ключом только для кода.
    only_code: bool,
    /// Раздел с суммами файлов шлюза, в кадрах выпуска.
    gateway: Option<&'static [u8]>,
    base: u64,
    pages: u64,
}

impl Staged {
    /// Почему файлы поколения `generation` (этого выпуска) не те, что
    /// сверил `release set`.
    pub async fn gateway_refusal(&self, generation: u32, m: &wsos_manifest::Manifest) -> Option<String> {
        if !self.only_code {
            return None;
        }
        policy::not_as_listed(self.gateway, policy::gateway_files(generation, m).await)
    }

    /// Кадры назад. Вызывающий гарантирует, что срезов `layers` больше нет
    /// ни в дереве, ни в отображениях процессов.
    pub fn free(self) {
        crate::memory::unmap_scattered(self.base, self.pages);
    }
}

/// Записанный (`release set`) и ещё не загружавшийся выпуск — в память, для
/// подмены на ходу: подпись, те же сайт и база, что у работающего, и
/// манифест, который можно сменить без перезагрузки ([`next_manifest`]). Чтение — пачками асинхронно ([`blk::run_on`]): ядро тем
/// временем обслуживает запросы. Иное — ошибка с подсказкой (`reboot`).
pub async fn stage() -> Result<Staged, Refusal> {
    let (slot, start, key, len, mut dev, full_id, want) = {
        let g = STATE.lock();
        let st = g.as_ref().ok_or_else(|| Code::NoRelease.with("releases are off: no release/ed25519.pub in the image secrets or no release disk"))?;
        let slot = st.header.trial.ok_or_else(|| Code::NoTrial.with("no stored release to apply: cat release.img.sig release.img | ssh HOST release set"))?;
        if running_in(st) == Some(slot) {
            return Err(Code::Already.with("the stored release is already running"));
        }
        let len = st.header.slots[usize::from(slot)].len;
        if len == 0 || len.div_ceil(BLOCK as u64) + 1 > st.slot_blocks {
            return Err(Code::BadRelease.with("stored release: bad length"));
        }
        let full_id = st.header.slots[usize::from(slot)].id.clone();
        let want = st.header.slots[usize::from(slot)].sha256;
        (
            slot,
            slot_start(st, slot),
            st.trust(),
            len,
            st.disk.disk.clone(),
            full_id,
            want,
        )
    };
    let (sig, app_len) = slot_head(&mut dev, start, &key, len).await?;
    // Только контейнер: база — работающая (сверяется ниже по ссылке).
    let pages = app_len.div_ceil(BLOCK as u64);
    let base = crate::memory::map_scattered(pages).ok_or("no memory for the release")?;
    let only_code = key.keys.only_code(&sig.0.key);
    let r = stage_in(&mut dev, &sig, only_code, start, base, pages, app_len).await;
    match r {
        Ok((layers, sha256, manifest, gateway)) if want.is_none_or(|w| w == sha256) => Ok(Staged {
            slot,
            components: layers.components.map(alloc::sync::Arc::from),
            layers,
            manifest,
            only_code,
            gateway,
            id: String::from(rel::short(&full_id)),
            full_id,
            sha256,
            base,
            pages,
        }),
        Ok(_) => {
            crate::memory::unmap_scattered(base, pages);
            Err(Code::BadRelease.with(
                "stored release: container SHA-256 does not match the disk header",
            ))
        }
        Err(e) => {
            crate::memory::unmap_scattered(base, pages);
            Err(e)
        }
    }
}

/// Объявляет ли секрет `name` программы `program` записанный выпуск, который
/// ещё не работает: значение передают до `release live`. Его манифест готов
/// стать следующим — с ним открыто и хранилище секретов.
pub async fn awaits_secret(program: &str, name: &str) -> Result<bool, Refusal> {
    let _turn = begin()?;
    let staged = stage().await?;
    let next = staged.manifest.map(|p| p.manifest);
    staged.free();
    let found = next.filter(|m| {
        let mut processes = m.processes();
        processes.any(|p| p.name == program && p.secrets.iter().any(|s| s == name))
    });
    if let Some(m) = found {
        crate::vault::prepare(m);
    }
    Ok(found.is_some())
}

/// Манифест записанного выпуска, если он не тот, что в работе: разобран и
/// применим на ходу. Иначе — отказ с причинами.
fn next_manifest(text: Option<&[u8]>) -> Result<Option<crate::apps::Parsed>, Refusal> {
    let running = RUNNING_PARTS.lock().0;
    if text == running {
        return Ok(None);
    }
    let reboot = |why: String| {
        Code::NeedsReboot.with(alloc::format!(
            "this change of the manifest applies only with a reboot (ssh HOST reboot): {why}"
        ))
    };
    let (Some(text), Some(old)) = (text, crate::apps::get()) else {
        return Err(reboot(String::from("the manifest appeared or is gone")));
    };
    let next = crate::apps::parsed(text).map_err(|e| Code::BadRelease.with(e))?;
    let why = old.live_obstacles(next.manifest);
    if !why.is_empty() {
        return Err(reboot(why.join("; ")));
    }
    if let Some((_, why)) = crate::apps::format_refusal(next.manifest) {
        return Err(Code::BadRelease.with(why));
    }
    if crate::rules::unconfirmed() {
        return Err(Code::Busy.with(
            "an SSH access change awaits rules confirm: the manifest is replaced after it",
        ));
    }
    Ok(Some(next))
}

/// Контейнер слота в окно `base` пачками, не занимая исполнителя; подпись
/// проверена. Возвращает его и его SHA-256.
/// Сколько байт выпуска хешируется между уступками исполнителю: около 1 мс.
const HASH_SLICE: usize = 256 * 1024;

async fn read_container(
    dev: &mut blk::Device,
    sig: &(SshSig, KeyKind),
    start: u64,
    base: u64,
    pages: u64,
    app_len: u64,
) -> Result<(&'static [u8], [u8; 32]), &'static str> {
    let mut i = 0;
    let mut items: alloc::vec::Vec<(u64, Mem)> = alloc::vec::Vec::with_capacity(READ_BATCH);
    while i < pages {
        items.clear();
        let n = (pages - i).min(READ_BATCH as u64);
        for k in i..i + n {
            items.push((
                start + 1 + k,
                Mem((base + k * BLOCK as u64) as *mut [u8; BLOCK]),
            ));
        }
        blk::run_on(dev, blk::Op::Read, &mut items)
            .await
            .map_err(|_| "release disk: read error")?;
        i += n;
    }
    // SAFETY: `pages` страниц прочитаны; `app_len` не больше.
    let container: &'static [u8] =
        unsafe { core::slice::from_raw_parts(base as *const u8, app_len as usize) };
    // Два хеша сотен мегабайт подряд занимали исполнитель на секунды: сеть и
    // работающие программы ждали.
    let mut hasher = Hasher::new(sig.0.hash);
    let mut sha256 = sha2::Sha256::new();
    for part in container.chunks(HASH_SLICE) {
        hasher.update(part);
        sha256.update(part);
        crate::user::yield_now().await;
    }
    verify(sig, &hasher.finish())?;
    Ok((container, sha256.finalize().into()))
}

async fn stage_in(
    dev: &mut blk::Device,
    sig: &(SshSig, KeyKind),
    only_code: bool,
    start: u64,
    base: u64,
    pages: u64,
    app_len: u64,
) -> Result<
    (
        crate::bundle::Layers,
        [u8; 32],
        Option<crate::apps::Parsed>,
        Option<&'static [u8]>,
    ),
    Refusal,
> {
    let (container, sha256) = read_container(dev, sig, start, base, pages, app_len).await?;
    let r = crate::bundle::sections(base, app_len);
    let candidate = policy::Candidate {
        manifest: r.manifest,
        needs: r.needs,
        own_kernel: r.kernel_ref.is_some(),
        sha256,
        key: sig.0.key,
        only_code,
    };
    if let Some(why) = candidate.refusal_now() {
        crate::audit::record("release", &alloc::format!("refused: {why}"));
        return Err(Code::BadRelease.with(why));
    }
    if kernel_change(r.kernel_ref)? != crate::chain::chosen().map(|c| c.kernel) {
        return Err(Code::NeedsReboot.with(
            "the kernel differs from the running one: apply with a reboot (ssh HOST reboot)",
        ));
    }
    let manifest = next_manifest(r.manifest)?;
    let site = RUNNING_PARTS.lock().1;
    let new_site = site_bytes(r.site).or(*IMAGE_SITE.lock());
    if !same_site(new_site, site) {
        return Err(Code::NeedsReboot.with(
            "the site image differs from the running one: apply with a reboot (ssh HOST reboot)",
        ));
    }
    let running = *RUNNING_BASE.lock();
    let mut r = r;
    match (bnd::base_in(container, u64::MAX)?, running) {
        (None, _) => {}
        (Some((_, want)), Some(have)) if want == have.1 => r.base = Some(have),
        (Some(_), _) => {
            return Err(Code::NeedsReboot.with(
                "the base layer differs from the running one: apply with a reboot (ssh HOST reboot)",
            ));
        }
    }
    r.rootfs.ok_or("no rootfs in the release")?;
    Ok((r.layers(), sha256, manifest, r.gateway))
}

/// Выпуск из слота работает с подмены на ходу (`swap.rs`): как пробная
/// загрузка — подтверждают `boot.rs` (время без сбоя) или `release confirm`.
/// Зовётся перед переключением: слот должен быть ещё на пробе и с тем же
/// выпуском, что прочитан [`stage`] (`release cancel` или `rollback` за
/// время запуска — отказ). Переписать слот, пока он работает на пробе,
/// `release set` не даст — подтверждение относится к этому же выпуску.
pub fn claim(slot: u8, sha256: [u8; 32], full_id: &str) -> Result<(), String> {
    let mut g = STATE.lock();
    let st = g.as_mut().ok_or("releases are off")?;
    let s = &st.header.slots[usize::from(slot)];
    // Выпуск — по SHA-256 контейнера; `id` — только у слота, записанного до
    // хеша (диск прежней версии).
    let same = match s.sha256 {
        Some(sha) => sha == sha256,
        None => s.id == full_id,
    };
    if st.header.trial != Some(slot) || !same {
        return Err(String::from(
            "the stored release was cancelled or replaced while release live was starting it",
        ));
    }
    st.running = Some((slot, true));
    st.running_sha256 = Some(sha256);
    drop(g);
    crate::metrics::RELEASE_SLOT.set(u64::from(slot) + 1);
    Ok(())
}

/// Слот, в котором лежит работающий выпуск. После отмены его пробы слот могли
/// переписать: тогда выпуск работает, а на диске его нет.
fn running_in(st: &State) -> Option<u8> {
    let (slot, _) = st.running?;
    let s = &st.header.slots[usize::from(slot)];
    // Без хеша — записан прежней версией.
    (s.len != 0 && s.sha256.is_none_or(|h| Some(h) == st.running_sha256)).then_some(slot)
}

/// Что сейчас работает: слот (и проба ли) и SHA-256 контейнера — чтобы
/// вернуть их при откате подмены ([`revert_running`]).
pub type Running = (Option<(u8, bool)>, Option<[u8; 32]>);

pub fn running() -> Running {
    STATE
        .lock()
        .as_ref()
        .map_or((None, None), |st| (st.running, st.running_sha256))
}

/// Действующий выпуск по заголовку диска: первые знаки SHA-256 или
/// [`wsos_manifest::migration::IMAGE`]. `None` — диска выпусков нет.
pub fn in_effect() -> Option<String> {
    let g = STATE.lock();
    let h = &g.as_ref()?.header;
    Some(h.active.map_or_else(
        || String::from(wsos_manifest::migration::IMAGE),
        |a| {
            h.slots[usize::from(a)]
                .sha256
                .map_or_else(|| String::from("-"), |sha| rel::sha_short(&sha))
        },
    ))
}

/// Подтверждённые выпуски, чьи слоты не прошли проверку.
pub fn lost() -> Vec<String> {
    let g = STATE.lock();
    g.as_ref().map_or_else(Vec::new, |st| st.header.lost().map(rel::sha_short).collect())
}

/// Работает действующий выпуск: не проба, в том числе уже отменённая, но ещё
/// не сменённая перезагрузкой, и не образ вместо непрочитанного слота. Только
/// он поднимает границы версий на томе: иначе действующий под них не пройдёт.
pub fn running_in_effect() -> bool {
    let g = STATE.lock();
    let Some(st) = g.as_ref() else { return true };
    match (st.running, st.header.active) {
        (None, None) => true,
        (Some((slot, false)), Some(active)) => {
            let disk = st.header.slots[usize::from(active)].sha256;
            slot == active
                && (disk.is_none() || st.running_sha256.is_none() || disk == st.running_sha256)
        }
        _ => false,
    }
}

/// Подтверждение и откат подмены: что-то одно. Откат запускает прежнее
/// поколение секунды, и подтверждение за это время сделало бы действующим
/// выпуск, от которого возвращаются.
static VERDICT: crate::sync::AsyncLock = crate::sync::AsyncLock::new("release verdict");

/// Право на откат пробы; `None` — её успели подтвердить или отменить.
pub async fn reverting() -> Option<crate::sync::AsyncGuard<'static>> {
    let turn = VERDICT.lock().await;
    trial_running().then_some(turn)
}

/// Откат подмены на ходу (`swap::revert`): проба отменена (со следующей
/// загрузки — действующий выпуск), работает снова прежний выпуск `prev`.
pub async fn revert_running(prev: Running) {
    let turn = CHANGE.lock().await;
    let mut g = STATE.lock();
    let Some(st) = g.as_mut() else { return };
    let cancelled = st.header.cancel();
    (st.running, st.running_sha256) = prev;
    let slot = st.running.map_or(0, |(s, _)| u64::from(s) + 1);
    drop(g);
    if cancelled {
        cancelled_header(&turn).await;
    }
    crate::metrics::RELEASE_SLOT.set(slot);
}

/// Подмена не удалась: записанный выпуск не пробуется и со следующей
/// загрузки.
pub async fn staged_failed() {
    let turn = CHANGE.lock().await;
    let cancelled = STATE.lock().as_mut().is_some_and(|st| st.header.cancel());
    if cancelled {
        cancelled_header(&turn).await;
    }
}

/// Заголовок после отмены пробы. Не записался — со следующей загрузки проба
/// ещё возможна, и копия ключа хранилища ей остаётся.
async fn cancelled_header(turn: &Change) {
    match write_header_async(turn).await {
        Ok(()) => crate::vaultkey::changed(),
        Err(e) => {
            log!("release", "WARNING: {e}");
            if let Some(st) = STATE.lock().as_mut() {
                st.unwritten = true;
            }
        }
    }
    write_later();
}

/// Отмена пробы только в памяти: перезагрузка сейчас снова начала бы пробу.
/// Строка для ответа — пустая, если отмена на диске.
pub fn cancel_note() -> &'static str {
    if !header_unwritten() {
        return "";
    }
    "WARNING: the release disk did not save the cancellation: a reboot now may try this release again; the kernel repeats the write, release cancel does it at once\n"
}

/// Решение записал только один диск пары: загрузка с одного второго его не
/// знает. Строка для ответа — пустая, если пара цела или диск один.
pub fn lone_note() -> &'static str {
    let lone = STATE.lock().as_ref().is_some_and(|st| match &st.disk.disk {
        blk::Device::ReleasePair(_, peer) => peer.lock().is_none(),
        _ => false,
    });
    match lone {
        true => "WARNING: one of the two release disks has failed: this change is only on the other one; do not start the server from the failed disk alone, it may run a release you cancelled\n",
        false => "",
    }
}

pub fn header_unwritten() -> bool {
    STATE.lock().as_ref().is_some_and(|st| st.unwritten)
}

/// Пауза между повторами записи заголовка, мс.
const REWRITE_MS: u64 = 30_000;

/// На диске не всё: заголовок или его копия.
fn header_owed() -> bool {
    STATE.lock().as_ref().is_some_and(|st| st.unwritten || st.copy_owed)
}

/// Повторяет запись заголовка и его копии, пока диск их не примет.
fn write_later() {
    static WAITING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    use core::sync::atomic::Ordering;
    if !header_owed() || WAITING.swap(true, Ordering::AcqRel) {
        return;
    }
    crate::executor::spawn(async {
        while header_owed() {
            crate::timer::sleep_ms(REWRITE_MS).await;
            let turn = CHANGE.lock().await;
            let whole = header_unwritten();
            if !header_owed() || write_header_async(&turn).await.is_err() || header_owed() {
                continue;
            }
            log!("release", "the release disk has saved its header");
            if whole {
                crate::vaultkey::changed();
            }
        }
        WAITING.store(false, Ordering::Release);
    });
}

/// Слот, с которого загружен выпуск (`None` — контейнер образа).
pub fn running_slot() -> Option<u8> {
    STATE.lock().as_ref()?.running.map(|(slot, _)| slot)
}

/// Следующая загрузка пойдёт с другого выпуска, чем нынешняя: записан
/// пробный, проба отменена или откат. Только тогда ключу выкатки можно
/// `reboot` (FAILURES В8).
pub fn next_boot_differs() -> bool {
    let g = STATE.lock();
    let Some(st) = g.as_ref() else { return false };
    let next = st.header.trial.or(st.header.active);
    match st.running {
        None => next.is_some(),
        Some(_) => next.is_none() || next != running_in(st),
    }
}

/// Начинается ли с `id` имя или SHA-256 выпуска: работающего (`running`) или
/// того, что включит следующая загрузка.
pub fn matches(id: &str, running: bool) -> bool {
    let g = STATE.lock();
    let Some(st) = g.as_ref() else { return false };
    let slot = if running {
        running_in(st)
    } else {
        st.header.trial.or(st.header.active)
    };
    slot.is_some_and(|s| {
        let x = &st.header.slots[usize::from(s)];
        let sha = x.sha256.as_ref().is_some_and(|h| {
            let hex: String = h.iter().map(|b| alloc::format!("{b:02x}")).collect();
            hex.starts_with(id)
        });
        x.len != 0 && (sha || x.id.starts_with(id))
    })
}

/// Что значит `--hold`: ответ консоли и `release`.
pub const HOLD_NOTE: &str = "trial held: faults of the programs do not cancel it, it waits for release confirm or release cancel; without faults it is confirmed after 5 min; a third boot without either returns the previous release\n";

/// Запись журнала об удержании.
pub const HELD: &str = "trial is held: faults do not cancel it";

/// Записанный выпуск пробуется с `--hold`: программы его не отменяют
/// ([`trial_held`]). Признак — в заголовке диска: действует и после
/// перезагрузки в пробу.
pub async fn hold() -> Result<(), Refusal> {
    let turn = CHANGE.lock().await;
    let old = {
        let mut g = STATE.lock();
        let st = g.as_mut().ok_or_else(|| Code::NoRelease.with("releases are off"))?;
        if st.header.trial.is_none() {
            return Err(Code::NoTrial.with("no stored release to hold"));
        }
        let old = st.header.clone();
        st.header.trial_hold = true;
        st.header.seq += 1;
        old
    };
    save_header(&turn, old).await?;
    crate::audit::record("release", HELD);
    Ok(())
}

/// Идущую пробу отменяет только владелец ([`hold`]).
pub fn trial_held() -> bool {
    STATE
        .lock()
        .as_ref()
        .is_some_and(|st| matches!(st.running, Some((_, true))) && st.header.trial_hold)
}

/// Идёт пробная загрузка выпуска.
pub fn trial_running() -> bool {
    STATE
        .lock()
        .as_ref()
        .is_some_and(|st| matches!(st.running, Some((_, true))))
}

/// Загрузка проработала без сбоя (`boot.rs`) или владелец подтвердил её:
/// пробный выпуск становится действующим. `Ok(None)` — пробы нет; ошибка —
/// проба осталась пробой.
pub async fn confirm() -> Result<Option<String>, String> {
    // Запись заголовка идёт без лока `STATE`: `release set` другого сеанса
    // в это время в тот же слот не пишет (находка 4).
    let _turn = OP.lock().await;
    let Some(_verdict) = VERDICT.try_lock() else {
        return Err(String::from(
            "release not confirmed: the previous release is being started again",
        ));
    };
    let turn = CHANGE.lock().await;
    let mut g = STATE.lock();
    let Some(st) = g.as_mut() else {
        return Ok(None);
    };
    let Some((slot, true)) = st.running else {
        return Ok(None);
    };
    // Подтверждается то, что работает: слот с другим контейнером (его
    // переписали бы мимо `release set`) — не подтверждается.
    if let (Some(disk), Some(run)) = (st.header.slots[usize::from(slot)].sha256, st.running_sha256)
        && disk != run
    {
        return Err(alloc::format!(
            "release in slot {} not confirmed: the slot holds another container",
            slot_name(slot)
        ));
    }
    let before = st.header.clone();
    if !st.header.confirm(slot) {
        return Ok(None);
    }
    let id = String::from(rel::short(&st.header.slots[usize::from(slot)].id));
    let sha = st
        .running_sha256
        .map_or_else(|| String::from("-"), |h| rel::sha_short(&h));
    drop(g);
    // Не записалось — на диске и в памяти по-прежнему проба: `release confirm`
    // можно повторить.
    if let Err(e) = save_header(&turn, before).await {
        return Err(alloc::format!(
            "release in slot {} not confirmed: {e}",
            slot_name(slot)
        ));
    }
    // За время записи слот могли переписать (`release set` другого
    // сеанса): работающий выпуск подтверждён, только если слот — всё ещё он.
    if let Some(st) = STATE.lock().as_mut() {
        if st.header.slots[usize::from(slot)]
            .sha256
            .is_some_and(|d| Some(d) != st.running_sha256)
        {
            return Err(alloc::format!(
                "release in slot {} not confirmed: the slot was rewritten meanwhile",
                slot_name(slot)
            ));
        }
        st.running = Some((slot, false));
    }
    // Прежний действующий выпуск ключа хранилища больше не получит.
    crate::vaultkey::changed();
    crate::audit::record(
        "release",
        &alloc::format!("confirmed {id} sha256 {sha} in slot {}", slot_name(slot)),
    );
    Ok(Some(alloc::format!(
        "release {id} in slot {} confirmed: it is in effect",
        slot_name(slot)
    )))
}

/// Одной строкой, что работает (`status`).
pub fn summary() -> String {
    let g = STATE.lock();
    match g.as_ref().and_then(|st| Some((st, st.running?))) {
        Some((st, (s, _))) if running_in(st).is_none() => alloc::format!(
            "sha256 {}, no longer on the disk: slot {} holds another release",
            st.running_sha256.map_or_else(|| String::from("-"), |h| rel::sha_short(&h)),
            slot_name(s)
        ),
        Some((st, (s, trial))) => alloc::format!(
            "{} in slot {}{}",
            rel::short(&st.header.slots[usize::from(s)].id),
            slot_name(s),
            if trial {
                ", on trial: release confirm or release cancel"
            } else {
                ""
            }
        ),
        None => String::from("image bundle"),
    }
}

/// Поля `release --json`; они же — в `status --json`. Только состояние, без
/// времени: по ним считается `revision` (`status.rs`).
pub fn json(j: &mut wsos_manifest::json::Json) {
    let slot = |j: &mut wsos_manifest::json::Json, s: Option<u8>| {
        j.opt(s.map(slot_name).map(String::from).as_deref());
    };
    let kernel = crate::chain::chosen().map(|c| rel::sha_short(&c.kernel));
    let base = RUNNING_BASE.lock().as_ref().map(|(_, r)| r.short());
    let g = STATE.lock();
    let st = g.as_ref();
    let running = st.and_then(|st| st.running);
    j.key("enabled").bool(st.is_some());
    // `null` — работает контейнер образа.
    slot(j.key("running"), running.map(|(s, _)| s));
    j.key("trial").bool(running.is_some_and(|(_, trial)| trial));
    slot(
        j.key("next_boot"),
        st.and_then(|st| st.header.trial.or(st.header.active)),
    );
    j.key("kernel").opt(kernel.as_deref());
    j.key("base").opt(base.as_deref());
    j.key("slots").arr(|j| {
        for (s, st) in st.iter().flat_map(|&st| [(0u8, st), (1, st)]) {
            let x = &st.header.slots[usize::from(s)];
            j.obj(|j| {
                slot(j.key("slot"), Some(s));
                j.key("state").str(if x.len == 0 {
                    "empty"
                } else if st.header.active == Some(s) {
                    "active"
                } else if st.header.trial == Some(s) {
                    "trial"
                } else {
                    "stored"
                });
                j.key("id").opt((x.len != 0).then(|| rel::short(&x.id)));
                let sha = x.sha256.as_ref().filter(|_| x.len != 0).map(rel::sha_short);
                j.key("sha256").opt(sha.as_deref());
                j.key("kib").num(x.len / 1024);
            });
        }
    });
}

/// `release`: диск, слоты, что загружено.
pub fn text() -> String {
    let g = STATE.lock();
    let Some(st) = g.as_ref() else {
        return String::from(
            "releases are off: no release/ed25519.pub in the image secrets or no release disk\n",
        );
    };
    let h = &st.header;
    let mut t = String::new();
    let _ = writeln!(
        t,
        "disk {}: 2 slots of {} MiB",
        st.disk.name,
        (st.slot_blocks * BLOCK as u64) >> 20
    );
    let _ = writeln!(
        t,
        "running: {}",
        match st.running {
            None => String::from("image bundle"),
            Some((s, true)) => alloc::format!(
                "slot {} (trial boot {} of {}; release confirm)",
                slot_name(s),
                h.trial_boots,
                rel::MAX_TRIAL_BOOTS
            ),
            Some((s, false)) if running_in(st).is_none() => {
                alloc::format!("slot {}, rewritten since then", slot_name(s))
            }
            Some((s, false)) => alloc::format!("slot {}", slot_name(s)),
        }
    );
    let _ = match crate::chain::chosen() {
        Some(c) => writeln!(
            t,
            "kernel: {} from the release in slot {}",
            rel::sha_short(&c.kernel),
            slot_name(c.slot)
        ),
        None if crate::chain::allowed() => {
            writeln!(t, "kernel: image (a release may bring its own)")
        }
        None => writeln!(t, "kernel: image"),
    };
    if st.keys.work.is_none_or(|k| st.is_revoked(&k)) {
        let _ = writeln!(t, "signing key: spare (release key)");
    }
    for s in 0..2u8 {
        let slot = &h.slots[usize::from(s)];
        let mark = match (h.active == Some(s), h.trial == Some(s)) {
            (true, _) => " active",
            (_, true) => " trial",
            _ => "",
        };
        if slot.len == 0 {
            let _ = writeln!(t, "slot {}: empty", slot_name(s));
        } else {
            let sha = slot
                .sha256
                .map_or_else(|| String::from("-"), |h| rel::sha_short(&h));
            let _ = writeln!(
                t,
                "slot {}: {} sha256 {sha} {} KiB{mark}",
                slot_name(s),
                rel::short(&slot.id),
                slot.len / 1024
            );
        }
    }
    if st.unwritten {
        t.push_str("the release disk did not save the last change: a reboot now may try a release that was cancelled or not accepted; release cancel repeats the write\n");
    }
    // Взведённая проба (FAILURES О3): когда отменится.
    if let Some(s) = h.trial
        && st.running != Some((s, true))
    {
        let at = ARMED_AT_US.load(core::sync::atomic::Ordering::Acquire);
        let left = (at + ARMED_EXPIRY_US).saturating_sub(crate::time::uptime_us());
        if at != 0 && left > 0 {
            let _ = writeln!(
                t,
                "trial armed: slot {} is tried at the next boot; cancelled in {} min unless rebooted",
                slot_name(s),
                left / 60_000_000
            );
        } else {
            let _ = writeln!(
                t,
                "trial armed: slot {} is tried at the next boot (stored before this boot)",
                slot_name(s)
            );
        }
    }
    if h.trial.is_some() && h.trial_hold {
        t.push_str(HOLD_NOTE);
    }
    drop(g);
    t.push_str(lone_note());
    match *RUNNING_BASE.lock() {
        Some((_, r)) => {
            let _ = writeln!(
                t,
                "base {} {} KiB in memory: a release with this base may come without it",
                r.short(),
                r.len / 1024
            );
        }
        None => {
            let _ = writeln!(t, "no base layer in memory: a release must carry its base");
        }
    }
    t
}

/// Записанный и не опробованный выпуск отменяется через это время (FAILURES
/// О3): забытый `--no-reboot` не пробуется при случайной перезагрузке
/// (обслуживание хоста, паника) через недели и не подтверждается сам.
const ARMED_EXPIRY_US: u64 = 6 * 3600 * 1_000_000;
/// Номер последней записи выпуска и её время, мкс с загрузки.
static ARMED_EPOCH: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static ARMED_AT_US: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Слот последней записи.
static ARMED_SLOT: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
/// Срок уже ждёт задача: одна на все записи, иначе частые выкатки копили бы
/// ждущих на [`ARMED_EXPIRY_US`] вперёд.
static ARMED_WATCHED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Отменить пробу слота `slot` через [`ARMED_EXPIRY_US`], если её так и не
/// начали (перезагрузкой или подменой на ходу) и не записали новый выпуск.
fn arm_expiry(slot: u8) {
    use core::sync::atomic::Ordering;
    ARMED_EPOCH.fetch_add(1, Ordering::AcqRel);
    ARMED_AT_US.store(crate::time::uptime_us(), Ordering::Release);
    ARMED_SLOT.store(slot, Ordering::Release);
    if ARMED_WATCHED.swap(true, Ordering::AcqRel) {
        return;
    }
    crate::executor::spawn(async move {
        loop {
            let end = ARMED_AT_US.load(Ordering::Acquire) + ARMED_EXPIRY_US;
            let left = end.saturating_sub(crate::time::uptime_us());
            if left == 0 {
                break;
            }
            crate::timer::sleep_ms(left.div_ceil(1000)).await;
        }
        // Новая запись с этого места — с новой задачей.
        ARMED_WATCHED.store(false, Ordering::Release);
        let slot = ARMED_SLOT.load(Ordering::Acquire);
        let epoch = ARMED_EPOCH.load(Ordering::Acquire);
        let turn = CHANGE.lock().await;
        // Пока ждали очереди, могли записать новый выпуск: у него свой срок.
        if ARMED_EPOCH.load(Ordering::Acquire) != epoch {
            return;
        }
        {
            let mut g = STATE.lock();
            let Some(st) = g.as_mut() else { return };
            if st.header.trial != Some(slot)
                || st.running == Some((slot, true))
                || !st.header.cancel()
            {
                return;
            }
        }
        cancelled_header(&turn).await;
        drop(turn);
        let cancelled = !header_unwritten();
        let msg = alloc::format!(
            "trial release in slot {} was stored {} h ago and never tried: cancelled{}",
            slot_name(slot),
            ARMED_EXPIRY_US / 3_600_000_000,
            if cancelled {
                ""
            } else {
                " in memory (header write failed)"
            }
        );
        log!("release", "WARNING: {msg}");
        crate::audit::record("release", &msg);
    });
}

/// Ключ, которым подписан слот (`None` — пуст или подпись не читается).
async fn slot_key(slot: u8) -> Option<[u8; 32]> {
    let (mut dev, at) = {
        let g = STATE.lock();
        let st = g.as_ref()?;
        if st.header.slots[usize::from(slot)].len == 0 {
            return None;
        }
        (st.disk.disk.clone(), slot_start(st, slot))
    };
    let b = read_block(&mut dev, at).await.ok()?;
    let end = b.iter().position(|&x| x == 0).unwrap_or(BLOCK);
    SshSig::parse(core::str::from_utf8(&b[..end]).ok()?)
        .ok()
        .map(|s| s.key)
}

/// `release key`: ключи образа и отозванные.
pub fn keys_text() -> String {
    let g = STATE.lock();
    let Some(st) = g.as_ref() else {
        return String::from("releases are off\n");
    };
    let mut t = String::new();
    for (name, key) in [("working", st.keys.work), ("spare", st.keys.spare)] {
        match key {
            Some(k) => {
                let mark = if st.is_revoked(&k) { " (revoked)" } else { "" };
                let _ = writeln!(t, "{name}: {}{mark}", crate::keys::fingerprint(&k));
            }
            None => {
                let _ = writeln!(t, "{name}: none in the image");
            }
        }
    }
    if let Some((k, _)) = st.keys.code {
        let mark = if st.is_revoked(&k) { " (revoked)" } else { "" };
        let _ = writeln!(
            t,
            "code only: {}{mark}: the manifest and the kernel must stay the same",
            crate::keys::fingerprint(&k)
        );
    }
    for k in &st.revoked() {
        if st.keys.kind(k).is_none() {
            let _ = writeln!(t, "revoked: {}", crate::keys::fingerprint(k));
        }
    }
    t
}

/// Работающий слот подписан ключом, отозванным на томе (заголовок диска
/// выпусков отзыв потерял): программы не запускаются (`apps`).
pub fn revoked_refusal() -> Option<String> {
    let g = STATE.lock();
    let st = g.as_ref()?;
    st.running?;
    let key = st.boot_key?;
    volume_revoked().contains(&key).then(|| {
        alloc::format!(
            "the running release is signed by the key {} revoked on the volume (the release disk header lost the revocation): roll forward with a release signed by the spare key",
            crate::keys::fingerprint(&key)
        )
    })
}

/// `release key revoke [ОТПЕЧАТОК]`: отозвать рабочий ключ или ключ только для
/// кода. Без отпечатка — что изменится и как подтвердить; с отпечатком — отзыв.
pub async fn revoke(confirm: Option<&str>) -> Result<String, Refusal> {
    let _op = begin()?;
    let turn = CHANGE.lock().await;
    let keys = [slot_key(0).await, slot_key(1).await];
    let mut g = STATE.lock();
    let st = g.as_mut().ok_or_else(|| Code::NoRelease.with("releases are off"))?;
    let code = st.keys.code.map(|c| c.0).filter(|k| st.keys.only_code(k));
    let code_fp = code.as_ref().map(crate::keys::fingerprint);
    // Ключ отозван, а копии на томе нет (не было тома или запись не удалась):
    // повтор её дописывает.
    let named = match code {
        Some(code) if confirm.is_some() && confirm == code_fp.as_deref() => Some(code),
        _ => st.keys.work,
    };
    if let Some(key) = named
        && st.header.is_revoked(&key)
        && crate::volume::mounted()
        && !volume_revoked().contains(&key)
    {
        let fp = crate::keys::fingerprint(&key);
        if confirm != Some(fp.as_str()) {
            return Err(Code::Already.with(alloc::format!(
                "the key {fp} is already revoked, but only the release disk holds it: release key revoke {fp} saves it on the volume too"
            )));
        }
        let all = st.revoked();
        drop(g);
        crate::volume::write_kernel_file(REVOKED_FILE, || hashes_text(&all))
            .await
            .map_err(|e| {
                Code::Failed.with(alloc::format!(
                    "the key {fp} is already revoked, but the volume is not written (error {e}): only the release disk holds it"
                ))
            })?;
        crate::audit::record("release", &alloc::format!("revocation of {fp} saved on the volume"));
        return Ok(alloc::format!(
            "the key {fp} is already revoked; the revocation is now saved on the data volume too\n"
        ));
    }
    // Чей отзыв, его название и кто подписывает выпуски после него.
    let (work, name, after) = match code {
        Some(code) if confirm.is_some() && confirm == code_fp.as_deref() => {
            if st.is_revoked(&code) {
                return Err(Code::Already.with("the code-only key is already revoked"));
            }
            (code, "code-only", String::from("every release is signed by a full key"))
        }
        _ => {
            let work = st.keys.work.ok_or_else(|| {
                Code::NoRelease.with("no working key (release/ed25519.pub) in the image")
            })?;
            if st.is_revoked(&work) {
                return Err(Code::Already.with(
                    "the working key is already revoked: releases are accepted only from release/spare.pub",
                ));
            }
            let spare = st
                .keys
                .spare
                .filter(|k| *k != work && !st.is_revoked(k))
                .ok_or_else(|| Code::NoRelease.with("no usable spare key (release/spare.pub) in the image: revoking would turn releases off; reinstall the image with new keys"))?;
            let spare = crate::keys::fingerprint(&spare);
            (work, "working", alloc::format!("releases are accepted only from the spare key {spare}"))
        }
    };
    let fp = crate::keys::fingerprint(&work);
    let mut signed = alloc::vec::Vec::new();
    for s in 0..2u8 {
        if keys[usize::from(s)] == Some(work) {
            signed.push(s);
        }
    }
    let mut note = String::new();
    for &s in &signed {
        let mark = match (st.header.active == Some(s), st.header.trial == Some(s)) {
            (true, _) => " (in effect)",
            (_, true) => " (trial: cancelled)",
            _ => "",
        };
        let _ = writeln!(
            note,
            "slot {}{mark} is signed by it: it will not boot again",
            slot_name(s)
        );
    }
    match confirm {
        None => {
            return Ok(alloc::format!(
                "revoke the working release key {fp}?\nafter it, {after}\n{note}confirm: release key revoke {fp}\n{}",
                code_fp.map_or_else(String::new, |c| alloc::format!("or the code-only key: release key revoke {c}\n"))
            ));
        }
        Some(c) if c != fp => {
            return Err(Code::Failed.with(alloc::format!(
                "{c} is not the working key ({fp}): nothing revoked"
            )));
        }
        Some(_) => {}
    }
    // Полный список в заголовке (чужие ключи на диске) не мешает отзыву:
    // он держится копией на томе.
    let old = st.header.clone();
    let header_full = st.header.revoke(work).is_err();
    let cancelled = st.header.trial.is_some_and(|t| signed.contains(&t));
    if cancelled {
        st.header.cancel();
    }
    drop(g);
    save_header(&turn, old).await?;
    let mut g = STATE.lock();
    let st = g.as_mut().ok_or_else(|| Code::NoRelease.with("releases are off"))?;
    if cancelled && let Some((slot, true)) = st.running {
        st.running = Some((slot, false));
    }
    crate::vaultkey::changed();
    // Копия отзывов — на томе (без тома — только в заголовке). Ответ — после
    // записи: `reboot` сразу за отзывом не теряет его (аудит 16.12, H11).
    let mut all = st.revoked();
    if !all.contains(&work) {
        all.push(work);
    }
    drop(g);
    let saved = crate::volume::write_kernel_file(REVOKED_FILE, || hashes_text(&all)).await;
    if header_full && saved.is_err() {
        let trial = if cancelled { ", but the trial release is cancelled" } else { "" };
        return Err(Code::Failed.with(alloc::format!(
            "the revocation list on the release disk is full and the volume is not writable: nothing revoked{trial}"
        )));
    }
    let msg = alloc::format!("{name} release key {fp} revoked");
    log!("release", "{msg}");
    crate::audit::record("release", &msg);
    let mut text = alloc::format!("{msg}: {after}\n{note}");
    match saved {
        Ok(()) => {}
        Err(-19) => text.push_str(
            "no data volume: only the release disk holds the revocation, a new release disk would not know it\n",
        ),
        Err(e) => {
            log!(
                "release",
                "WARNING: revocation not saved on the volume (error {e})"
            );
            let _ = writeln!(
                text,
                "WARNING: the revocation is not saved on the volume (error {e}): only the release disk holds it"
            );
        }
    }
    if header_full {
        text.push_str(
            "the release disk revocation list is full: the volume holds this revocation\n",
        );
    }
    Ok(text)
}

/// Идущая проба отменена: слот можно переписать, подтверждать нечего.
fn trial_over() {
    if let Some(st) = STATE.lock().as_mut()
        && let Some((slot, true)) = st.running
    {
        st.running = Some((slot, false));
    }
}

/// `release cancel`: не пробовать записанный выпуск.
pub async fn cancel() -> Result<String, Refusal> {
    let turn = CHANGE.lock().await;
    let mut g = STATE.lock();
    let st = g.as_mut().ok_or_else(|| Code::NoRelease.with("releases are off"))?;
    let old = st.header.clone();
    if !st.header.cancel() && !st.unwritten {
        return Err(Code::NoTrial.with("no trial release"));
    }
    drop(g);
    save_header(&turn, old).await?;
    trial_over();
    crate::vaultkey::changed();
    crate::audit::record("release", "trial cancelled");
    Ok(alloc::format!(
        "trial release cancelled: the next boot runs the release in effect\n{}",
        lone_note()
    ))
}

/// Попыток записать отмену перед перезагрузкой и пауза между ними, мс.
const CANCEL_TRIES: u32 = 10;
const CANCEL_PAUSE_MS: u64 = 3_000;

/// Отмена пробы, за которой сразу перезагрузка: незаписанная начала бы пробу
/// снова, вместе с её миграцией. Диск не принимает — запись повторяется, а не
/// вышло — журнал говорит, что будет дальше.
pub async fn cancel_for_reboot() {
    for left in (0..CANCEL_TRIES).rev() {
        let Err(e) = cancel().await else { return };
        if e.code == Code::NoTrial || e.code == Code::NoRelease {
            return;
        }
        if left == 0 {
            log!(
                "release",
                "ERROR: the cancelled trial is not saved ({}): the next boot may try this release again",
                e.text
            );
            crate::audit::record("release", "the cancelled trial is not saved: the next boot may try it again");
            return;
        }
        log!("release", "WARNING: the cancelled trial is not saved yet: {}", e.text);
        crate::timer::sleep_ms(CANCEL_PAUSE_MS).await;
    }
}

/// `release rollback`: отменить пробу или пробовать прежний выпуск.
///
/// Прежнему выпуску сначала запечатывается копия ключа хранилища: после
/// подтверждения нынешнего она стёрта.
pub async fn rollback() -> Result<String, Refusal> {
    let target = || {
        let g = STATE.lock();
        let h = &g.as_ref()?.header;
        let slot = h.rollback_target()?;
        Some((slot, h.slots[usize::from(slot)].clone())).filter(|(_, s)| s.len != 0)
    };
    let before = target();
    let mut _sealed = None;
    if let Some((slot, _)) = &before
        && crate::vaultkey::follows_kernels()
    {
        let kernel = slot_kernel(*slot).await.map_err(|e| {
            Code::NoRelease.with(alloc::format!(
                "previous release in slot {}: {e}: no rollback",
                slot_name(*slot)
            ))
        })?;
        _sealed = Some(crate::vaultkey::prepare(kernel).await?);
    }
    // Границы на томе могли пропасть: сравнивать прежний выпуск не с чем.
    if let Some(why) = crate::volume::lost_refusal() {
        return Err(Code::Failed.with(alloc::format!("{why}: no rollback")));
    }
    let turn = CHANGE.lock().await;
    if target() != before {
        return Err(Code::Busy.with("the release disk changed meanwhile: try again"));
    }
    let mut g = STATE.lock();
    let st = g.as_mut().ok_or_else(|| Code::NoRelease.with("releases are off"))?;
    // Прежний выпуск ниже границ на томе (`release_epoch`, `data_format`) не
    // запустил бы программ: отказ сразу, а не машина без программ после
    // перезагрузки (и не автоматический откат в режиме восстановления —
    // `boot.rs` — на выпуск до исправления уязвимости).
    if let Some(slot) = st.header.rollback_target()
        && let Some(f) = st.header.slots[usize::from(slot)].floors
        && let Some((kind, why)) = crate::apps::floor_refusal(f.data_format, f.release_epoch)
            .or_else(|| kernel_epoch_refusal(f.os_epoch))
    {
        let id = rel::short(&st.header.slots[usize::from(slot)].id);
        crate::audit::record(kind, &alloc::format!("rollback refused: {id}: {why}"));
        return Err(Code::TooOld.with(alloc::format!(
            "previous release {id} in slot {}: {why}: no rollback",
            slot_name(slot)
        )));
    }
    // Идёт проба прежнего выпуска — подтверждать нечего (как `cancel`).
    let old = st.header.clone();
    let msg = st
        .header
        .rollback()
        .map_err(|e| Code::NoRelease.with(e))?;
    drop(g);
    save_header(&turn, old).await?;
    trial_over();
    crate::vaultkey::changed();
    crate::audit::record("release", &alloc::format!("rollback: {msg}"));
    Ok(alloc::format!("{msg}\nreboot to apply: ssh HOST reboot\n{}", lone_note()))
}

/// Источник байтов `release set` (канал SSH): `None` — конец.
pub trait Source {
    async fn chunk(&mut self, buf: &mut [u8]) -> Result<usize, &'static str>;
}

/// Запись выпуска в слот: блоки пачками, подпись по контейнеру, SHA-256 по
/// базе, разделы `base` и `id` — по ходу (они в контейнере, за первым блоком).
struct Writer {
    /// Когда задача последний раз уступила исполнителю (мкс).
    since: u64,
    dev: blk::Device,
    items: alloc::vec::Vec<(u64, blk::Frame)>,
    /// Блоков в пачке готово; байт в текущем блоке.
    full: usize,
    fill: usize,
    block_no: u64,
    /// Байт записано (позиция следующего в контейнере).
    len: u64,
    max: u64,
    /// Сколько байт поток может занять: слот, затем — контейнер без базы
    /// или контейнер с базой. Блок сверх этого не пишется: база стоит в
    /// конце слота, и лишние байты ушли бы за слот (аудит 16.12, C2).
    end: u64,
    /// Хеш подписи — по контейнеру; хеш базы — по тому, что за ним.
    sig: Hasher,
    /// SHA-256 контейнера (те же байты, что под подписью): им заголовок
    /// диска определяет выпуск в слоте.
    container: sha2::Sha256,
    base: sha2::Sha256,
    /// Заголовок контейнера (первый блок): по нему длина и разделы.
    first: alloc::vec::Vec<u8>,
    /// В контейнере есть раздел `kernel`.
    has_kernel: bool,
    app_len: Option<u64>,
    /// Разделы, которые читаются по ходу: имя, смещение, длина, байты.
    capture: alloc::vec::Vec<(&'static str, u64, u64, alloc::vec::Vec<u8>)>,
    slot: u8,
    /// Первый блок данных слота (после подписи) и их число.
    data_start: u64,
    data_blocks: u64,
    /// База пишется в конец слота (`rel::base_at`).
    at_base: bool,
    /// Блок подписи: стоит перед контейнером.
    signature: Box<[u8; BLOCK]>,
    /// Слот ещё не тронут: блоки копятся в памяти до [`Writer::open`].
    held: bool,
    /// Памяти не хватило: можно стереть слот до проверки подписи.
    may_erase: bool,
}

/// Какая база записана в конце слота (заголовок диска).
fn base_mark(slot: u8) -> Option<BaseRef> {
    STATE.lock().as_ref()?.header.bases[usize::from(slot)]
}

/// Базы слотов, чьи байты с загрузки прочитаны или записаны.
static BASES_SEEN: IrqMutex<[Option<BaseRef>; 2]> = IrqMutex::new("release bases", [None; 2]);

/// В слоте ли база `want` на самом деле — на каждом из дисков пары. Отметка в
/// заголовке этого не доказывает: её получает и отставший диск, на который
/// нечитаемый слот не скопировали. Негодная отметка снимается.
async fn base_kept(dev: &blk::Device, slot: u8, want: BaseRef) -> Result<bool, String> {
    if base_mark(slot) != Some(want) {
        return Ok(false);
    }
    if BASES_SEEN.lock()[usize::from(slot)] == Some(want) {
        return Ok(true);
    }
    let disks = match dev {
        blk::Device::ReleasePair(first, peer) => {
            let peer = peer.lock().clone();
            [Some(blk::Device::Nvme(first.clone())), peer.map(blk::Device::Nvme)]
        }
        one => [Some(one.clone()), None],
    };
    for disk in disks.into_iter().flatten() {
        // Своей задачей: брошенный запрос к диску ждал бы его на месте.
        match detached(base_sum(disk, slot, want.len)).await {
            Ok(sum) if sum == want.sha256 => {}
            r => {
                log!(
                    "release",
                    "WARNING: base {} of slot {} is not whole on the disk ({}): it must be sent again",
                    want.short(),
                    slot_name(slot),
                    r.err().unwrap_or("bad checksum")
                );
                detached(set_base_mark(slot, None)).await?;
                return Ok(false);
            }
        }
    }
    BASES_SEEN.lock()[usize::from(slot)] = Some(want);
    Ok(true)
}

/// SHA-256 базы длиной `len` в конце слота.
async fn base_sum(mut dev: blk::Device, slot: u8, len: u64) -> Result<[u8; 32], &'static str> {
    const NO_MEMORY: &str = "no memory for the block";
    let stop = 1 + (u64::from(slot) + 1) * (dev.blocks().saturating_sub(1) / 2);
    let mut items = Vec::new();
    for _ in 0..WRITE_BATCH {
        items.push((0, blk::Frame::new().ok_or(NO_MEMORY)?));
    }
    let (mut hash, mut left) = (sha2::Sha256::new(), len);
    let mut at = stop - rel::base_blocks(len);
    while at < stop {
        let n = (stop - at).min(WRITE_BATCH as u64);
        let batch = &mut items[..n as usize];
        for (item, block) in batch.iter_mut().zip(at..) {
            item.0 = block;
        }
        blk::run_on(&mut dev, blk::Op::Read, batch).await.map_err(|_| "read error")?;
        for (_, frame) in batch {
            let part = left.min(BLOCK as u64);
            hash.update(&frame.bytes()[..part as usize]);
            left -= part;
        }
        at += n;
        crate::user::yield_now().await;
    }
    Ok(hash.finalize().into())
}

async fn set_base_mark(slot: u8, base: Option<BaseRef>) -> Result<(), String> {
    BASES_SEEN.lock()[usize::from(slot)] = base;
    let turn = CHANGE.lock().await;
    let old = {
        let mut g = STATE.lock();
        let st = g.as_mut().ok_or("releases are off")?;
        if st.header.bases[usize::from(slot)] == base {
            return Ok(());
        }
        let old = st.header.clone();
        st.header.bases[usize::from(slot)] = base;
        st.header.seq += 1;
        old
    };
    save_header(&turn, old).await.map_err(String::from)
}

/// Приём выпуска занимает CPU 0 не дольше этого подряд (мкс). Хеши порции в
/// 256 КиБ держали исполнитель дольше, и `fsync` программ ждал выкладку.
const FEED_SLICE_US: u64 = 1_000;

impl Writer {
    async fn feed(&mut self, mut data: &[u8]) -> Result<(), String> {
        while !data.is_empty() {
            if crate::time::uptime_us() - self.since >= FEED_SLICE_US {
                crate::user::yield_now().await;
                self.since = crate::time::uptime_us();
            }
            // Контейнер кончился, дальше — база: в конец слота.
            if !self.at_base
                && self.fill == 0
                && Some(self.len) == self.app_len
                && let Some(r) = self.base_ref()?
            {
                self.start_base(r).await?;
            }
            let take = (BLOCK - self.fill).min(data.len());
            let part = &data[..take];
            self.items[self.full].1.bytes()[self.fill..self.fill + take].copy_from_slice(part);
            self.hash(part).await?;
            data = &data[take..];
            self.fill += take;
            self.len += take as u64;
            if self.len > self.end {
                return Err(self.overrun());
            }
            if self.fill == BLOCK {
                self.items[self.full].0 = self.slot_block()?;
                self.block_no += 1;
                self.full += 1;
                self.fill = 0;
                if self.full == self.items.len() {
                    match blk::Frame::for_user().filter(|_| self.held) {
                        Some(frame) => self.items.push((0, frame)),
                        // Память кончилась: дальше сразу в слот.
                        None if self.held && !self.may_erase => {
                            return Err(String::from(
                                "no memory for the bundle: the slot of the rollback would be erased before the signature is checked, and that needs an admin key",
                            ));
                        }
                        None if self.held => self.open().await?,
                        None => self.write_full().await?,
                    }
                }
            }
        }
        Ok(())
    }

    /// Стирает слот и пишет то, что накоплено: дальше блоки идут на диск.
    /// Прежний выпуск слота (к нему ведёт откат) пропадает только здесь.
    async fn open(&mut self) -> Result<(), String> {
        self.held = false;
        detached(erase_slot(self.slot)).await?;
        self.drop_old_base().await?;
        let mut frame = blk::Frame::new().ok_or("release disk: no memory for the block")?;
        frame.bytes().copy_from_slice(&self.signature[..]);
        write_slot(&self.dev, alloc::vec![(self.data_start - 1, frame)]).await?;
        self.write_full().await
    }

    /// Готовые блоки — на диск; начатый остаётся первым.
    async fn write_full(&mut self) -> Result<(), String> {
        let started = self.items.split_off(self.full);
        let ready = core::mem::replace(&mut self.items, started);
        self.items.extend(write_slot(&self.dev, ready).await?);
        self.items.truncate(WRITE_BATCH);
        self.full = 0;
        Ok(())
    }

    /// Контейнер заденет базу в конце слота — она больше не верна.
    async fn drop_old_base(&self) -> Result<(), String> {
        if let (Some(app_len), Some(old)) = (self.app_len, base_mark(self.slot))
            && !rel::fits(self.data_blocks, app_len, old.len)
        {
            detached(set_base_mark(self.slot, None)).await?;
        }
        Ok(())
    }

    /// Почему поток длиннее, чем можно записать.
    fn overrun(&self) -> String {
        if self.at_base {
            String::from("data after the base: the release is not stored")
        } else if self.len > self.max {
            alloc::format!("release larger than the slot ({} MiB)", self.max >> 20)
        } else {
            String::from(
                "data after the bundle (no base reference in it): the release is not stored",
            )
        }
    }

    /// Номер блока для очередного полного блока: только внутри данных слота.
    fn slot_block(&self) -> Result<u64, String> {
        if self.block_no < self.data_start || self.block_no >= self.data_start + self.data_blocks {
            return Err(String::from(
                "release set: write outside the slot: the release is not stored",
            ));
        }
        Ok(self.block_no)
    }

    /// Хеши и разделы по куску `part`, который начинается с `self.len`.
    async fn hash(&mut self, part: &[u8]) -> Result<(), String> {
        let at = self.len;
        if self.first.len() < BLOCK {
            self.first
                .extend_from_slice(&part[..part.len().min(BLOCK - self.first.len())]);
            if self.first.len() == BLOCK {
                self.header().await?;
            }
        }
        // Пока длина контейнера неизвестна, байты — в первом блоке, а он
        // всегда в контейнере.
        let app_len = self.app_len.unwrap_or(u64::MAX);
        let split = (app_len.saturating_sub(at) as usize).min(part.len());
        self.sig.update(&part[..split]);
        self.container.update(&part[..split]);
        self.base.update(&part[split..]);
        let end = at + part.len() as u64;
        // Поток непрерывен: следующий нужный байт раздела не раньше `at`.
        for (_, off, size, buf) in &mut self.capture {
            let from = (*off + buf.len() as u64).max(at);
            let to = (*off + *size).min(end);
            if from < to {
                buf.extend_from_slice(&part[(from - at) as usize..(to - at) as usize]);
            }
        }
        Ok(())
    }

    /// Ссылка на базу из контейнера (раздел прочитан целиком).
    fn base_ref(&self) -> Result<Option<BaseRef>, String> {
        match self.capture.iter().find(|c| c.0 == "base") {
            Some((_, _, size, buf)) if buf.len() as u64 == *size => BaseRef::parse(buf)
                .map(Some)
                .map_err(|e| alloc::format!("{e}: the release is not stored")),
            Some(_) => Err(String::from(
                "base reference outside the bundle: the release is not stored",
            )),
            None => Ok(None),
        }
    }

    /// Дальше пишется база: в конец слота. Прежняя база там больше не верна.
    async fn start_base(&mut self, r: BaseRef) -> Result<(), String> {
        let app_len = self.app_len.unwrap_or(self.len);
        if !rel::fits(self.data_blocks, app_len, r.len) {
            return Err(alloc::format!(
                "release larger than the slot ({} MiB)",
                (self.data_blocks * BLOCK as u64) >> 20
            ));
        }
        if self.len != app_len {
            return Err(String::from("base out of place: the release is not stored"));
        }
        set_base_mark(self.slot, None).await?;
        self.block_no = self.data_start + rel::base_at(self.data_blocks, r.len).unwrap_or(0);
        self.at_base = true;
        // Дальше — ровно база: она кончается последним блоком слота.
        self.end = app_len.saturating_add(r.len).min(self.max);
        Ok(())
    }

    /// Первый блок прочитан: длина контейнера и разделы для чтения по ходу.
    async fn header(&mut self) -> Result<(), String> {
        let secs = bnd::sections(&self.first)
            .ok_or("not a WS-OS bundle (tools/bundle.py): the release is not stored")?;
        let app_len = bnd::bundle_len(&self.first).ok_or("bad bundle header")?;
        self.app_len = Some(app_len);
        if !self.held {
            self.drop_old_base().await?;
        }
        for s in secs {
            self.has_kernel |= s.name == "kernel";
            let name = match s.name.as_str() {
                "base" => "base",
                "id" => "id",
                "manifest" => "manifest",
                "kernel.ref" => "kernel.ref",
                wsos_manifest::needs::SECTION => wsos_manifest::needs::SECTION,
                wsos_manifest::configs::SECTION => wsos_manifest::configs::SECTION,
                wsos_manifest::gateway::SECTION => wsos_manifest::gateway::SECTION,
                wsos_manifest::components::SECTION
                    if s.len > wsos_manifest::components::MAX_SECTION =>
                {
                    return Err(String::from("section components is too long"));
                }
                _ => continue,
            };
            // Манифест — для проверки формата данных (О9), прав и
            // границ отката: слишком длинный — отказ, а не пропуск проверок
            // (аудит 2026-12-16, M14).
            if name == "manifest" && s.len > MAX_MANIFEST {
                return Err(String::from(
                    "manifest section is too long: the release is not stored",
                ));
            }
            let most = match name {
                "manifest" => MAX_MANIFEST,
                wsos_manifest::configs::SECTION => wsos_manifest::configs::MAX_SECTION,
                wsos_manifest::gateway::SECTION => wsos_manifest::gateway::MAX_SECTION,
                _ => bnd::MAX_BASE_REF,
            };
            if s.len > most {
                return Err(alloc::format!("section {name} is too long"));
            }
            self.capture.push((
                name,
                s.offset,
                s.len,
                alloc::vec::Vec::with_capacity(s.len as usize),
            ));
        }
        // Без ссылки на базу за контейнером ничего не пишется.
        if !self.capture.iter().any(|c| c.0 == "base") {
            self.end = self.end.min(app_len);
        }
        if self.len > self.end {
            return Err(self.overrun());
        }
        Ok(())
    }

    fn section(&self, name: &str) -> Option<&[u8]> {
        self.capture
            .iter()
            .find(|c| c.0 == name)
            .map(|c| c.3.as_slice())
    }

    async fn finish(&mut self) -> Result<(), String> {
        if self.fill > 0 {
            self.items[self.full].1.bytes()[self.fill..].fill(0);
            self.items[self.full].0 = self.slot_block()?;
            self.full += 1;
            self.fill = 0;
        }
        self.write_full().await?;
        let mut dev = self.dev.clone();
        detached(async move { blk::flush_on(&mut dev).await })
            .await
            .map_err(|_| String::from("release disk: write error"))
    }
}

/// Слот перед записью: пуст, не пробуется и не действует.
async fn erase_slot(slot: u8) -> Result<(), &'static str> {
    let turn = CHANGE.lock().await;
    let old = {
        let mut g = STATE.lock();
        let st = g.as_mut().ok_or("releases are off")?;
        let old = st.header.clone();
        if st.header.trial == Some(slot) {
            st.header.cancel();
        }
        st.header.slots[usize::from(slot)] = rel::Slot::default();
        st.header.seq += 1;
        old
    };
    save_header(&turn, old).await
}

/// Блоки в слот пачками; возвращает их буферы. Пишет своя задача: сеанс
/// `release set` может оборваться, а брошенный запрос ждал бы диск на месте
/// вместе со всем ядром (`Drop` пачки в драйвере).
async fn write_slot(
    dev: &blk::Device,
    mut items: alloc::vec::Vec<(u64, blk::Frame)>,
) -> Result<alloc::vec::Vec<(u64, blk::Frame)>, &'static str> {
    /// Запись оборванного сеанса ложится раньше записи следующего.
    static TURN: crate::sync::AsyncLock = crate::sync::AsyncLock::new("release slot");
    let mut dev = dev.clone();
    detached(async move {
        let _turn = TURN.lock().await;
        for batch in items.chunks_mut(WRITE_BATCH) {
            blk::run_on(&mut dev, blk::Op::Write, batch)
                .await
                .map_err(|_| "release disk: write error")?;
        }
        Ok(items)
    })
    .await
}

/// `release set`: подпись, затем контейнер (и база, если есть) — в
/// недействующий слот.
///
/// Под уже взятым [`begin`]. `image_kernel` — с работающего ядра выпуска
/// можно вернуться на ядро образа. `may_erase` — ключу можно стереть слот до
/// проверки подписи, если контейнер не помещается в память.
pub async fn set_held(
    src: &mut impl Source,
    image_kernel: bool,
    config: Option<wsos_manifest::configs::Choice>,
    may_erase: bool,
    hold: bool,
) -> Result<String, Refusal> {
    crate::vaultkey::ready()?;
    let (slot, start, max, key) = {
        let mut g = STATE.lock();
        let st = g.as_mut().ok_or_else(|| Code::NoRelease.with("releases are off: no release/ed25519.pub in the image secrets or no release disk"))?;
        let slot = st.header.target();
        // Слот идущей пробной загрузки не переписывается: `confirm` сделал
        // бы действующим выпуск, который ни разу не загружался (и прежний
        // действующий был бы потерян для отката).
        if st.running == Some((slot, true)) {
            return Err(Code::TrialRunning.with(alloc::format!(
                "slot {} is on its trial boot: release confirm or release cancel first",
                slot_name(slot)
            )));
        }
        (
            slot,
            slot_start(st, slot),
            (st.slot_blocks - 1) * BLOCK as u64,
            st.trust(),
        )
    };
    // Подпись: текст до `-----END SSH SIGNATURE-----`. Граница — в
    // `wsos_manifest::release::split_signature` (тест на хосте): длиннее
    // блока слота сюда не попадает.
    let mut pending = alloc::vec::Vec::new();
    let mut buf = alloc::vec![0u8; 16 * 1024];
    let split = loop {
        if let Some(split) = rel::split_signature(&pending).map_err(String::from)? {
            break split;
        }
        let n = src.chunk(&mut buf).await?;
        if n == 0 {
            return Err(Code::BadInput.with(
                "no signature: cat release.img.sig release.img | ssh HOST release set",
            ));
        }
        pending.extend_from_slice(&buf[..n]);
    };
    let text =
        core::str::from_utf8(&pending[..split.payload_at]).map_err(|_| "signature is not text")?;
    let sig = signature(text, &key)?;
    while pending.len() < split.payload_at + BLOCK {
        let n = src.chunk(&mut buf).await?;
        if n == 0 {
            break;
        }
        pending.extend_from_slice(&buf[..n]);
    }
    let head = &pending[split.payload_at..];
    if bnd::sections(head).is_none() || bnd::bundle_len(head).is_none() {
        return Err(Code::BadRelease.with(
            "not a WS-OS bundle (tools/bundle.py): the release is not stored",
        ));
    }
    let app_len = bnd::bundle_len(head).unwrap_or(0);
    if app_len > max {
        return Err(Code::BadRelease.with(alloc::format!(
            "release larger than the slot ({} MiB)",
            max >> 20
        )));
    }
    // Свой дескриптор диска (общая очередь): пачки пишутся без блокировки
    // состояния — заголовок тем временем может писать `confirm`.
    let dev = STATE
        .lock()
        .as_ref()
        .map(|st| st.disk.disk.clone())
        .ok_or_else(|| Code::NoRelease.with("releases are off"))?;
    let mut block = Box::new([0u8; BLOCK]);
    // Переводы строки после текста — в блок, сколько влезет (`load` читает
    // до нуля или конца блока).
    block[..split.stored].copy_from_slice(&pending[..split.stored]);
    let mut items = alloc::vec::Vec::with_capacity(WRITE_BATCH);
    for _ in 0..WRITE_BATCH {
        items.push((
            0u64,
            blk::Frame::new().ok_or("release set: no memory for the write buffer")?,
        ));
    }
    let mut w = Writer {
        since: crate::time::uptime_us(),
        dev,
        items,
        full: 0,
        fill: 0,
        block_no: start + 1,
        len: 0,
        max,
        end: max,
        sig: Hasher::new(sig.0.hash),
        container: sha2::Sha256::new(),
        base: sha2::Sha256::new(),
        first: alloc::vec::Vec::new(),
        has_kernel: false,
        app_len: None,
        capture: alloc::vec::Vec::new(),
        slot,
        data_start: start + 1,
        data_blocks: max / BLOCK as u64,
        at_base: false,
        signature: block,
        held: true,
        may_erase,
    };
    // Прежний выпуск слота — то, к чему ведёт откат. Поэтому контейнер
    // копится в памяти, и слот стирается, только когда проверены подпись,
    // манифест и права: оборванная передача и любой отказ машину без отката
    // не оставляют (аудит 2026-12-21, П-5). Не помещается в память — пишется
    // сразу, как прежде: подпись покрывает весь контейнер, и обрыв виден лишь
    // в конце.
    // Длина — из заголовка, который ещё никто не проверил: ключу выкатки она
    // дала бы стереть откат и без ключа подписи (аудит 2026-12-23, С-1).
    let stage = (crate::memory::usage().1 / STAGE_SHARE).min(STAGE_MAX);
    if app_len > stage {
        if !may_erase {
            return Err(Code::Denied.with(alloc::format!(
                "the bundle ({} MiB) does not fit in memory ({} MiB for it): the slot of the rollback would be erased before the signature is checked, and that needs an admin key",
                app_len >> 20,
                stage >> 20
            )));
        }
        log!(
            "release",
            "WARNING: the bundle ({} MiB) does not fit in memory: slot {} is erased before the signature is checked",
            app_len >> 20,
            slot_name(slot)
        );
        w.open().await?;
    }
    // Контейнер — из stdin; `got` — что пришло за ним (начало базы).
    let mut got = pending.split_off(split.payload_at);
    loop {
        let n = ((app_len - w.len) as usize).min(got.len());
        w.feed(&got[..n]).await?;
        got.drain(..n);
        if w.len == app_len {
            break;
        }
        let n = src.chunk(&mut buf).await?;
        if n == 0 {
            return Err(Code::BadRelease.with(alloc::format!(
                "release cut short: {} of {app_len} bytes of the bundle: the release is not stored",
                w.len
            )));
        }
        got.extend_from_slice(&buf[..n]);
    }
    if got.is_empty() {
        let n = src.chunk(&mut buf).await?;
        got.extend_from_slice(&buf[..n]);
    }
    if w.first.len() < BLOCK {
        w.header().await?;
    }
    let base_ref = w.base_ref()?;
    let digest = core::mem::replace(&mut w.sig, Hasher::new(sig.0.hash)).finish();
    verify(&sig, &digest)
        .map_err(|e| Code::BadRelease.with(alloc::format!("{e}: the release is not stored")))?;
    // Выпуск старше данных на томе не загрузился бы (`apps::format_refusal`):
    // отказ сразу, слот и действующий выпуск не тронуты.
    // То же для эпохи выпусков (`release_epoch`): старый подписанный выпуск
    // после исправления уязвимости не принимается.
    // Без манифеста, с оборванным или неразборчивым — отказ: иначе проверки
    // ниже (формат, права, границы отката) молча пропускались бы (аудит
    // 2026-12-16, M14). Без манифеста выпуск и не загрузится.
    let complete = w
        .capture
        .iter()
        .find(|c| c.0 == "manifest")
        .is_some_and(|c| c.3.len() as u64 == c.2);
    let manifest = w
        .section("manifest")
        .filter(|_| complete)
        .and_then(|t| core::str::from_utf8(t).ok())
        .and_then(|t| wsos_manifest::Manifest::parse(t).ok());
    // Раньше «манифест не читается»: незнакомый ключ — чаще всего новая версия.
    let needs = w.section(wsos_manifest::needs::SECTION);
    if let Some(why) = wsos_manifest::needs::refusal(needs, manifest.as_ref()) {
        crate::audit::record("release", &alloc::format!("refused: {why}"));
        return Err(Code::BadRelease.with(alloc::format!("{why}: the release is not stored")));
    }
    if manifest.is_none() {
        return Err(Code::BadRelease.with(
            "no readable manifest in the release: the release is not stored",
        ));
    }
    // Те же правила — при каждой загрузке слота.
    if let Some(why) = manifest.as_ref().and_then(policy::foreign) {
        crate::audit::record("release", &alloc::format!("refused: {why}"));
        return Err(Code::BadRelease.with(alloc::format!("{why}: the release is not stored")));
    }
    if let Some((kind, why)) = manifest.as_ref().and_then(crate::apps::format_refusal) {
        crate::audit::record(kind, &alloc::format!("release refused: {why}"));
        return Err(Code::TooOld.with(alloc::format!("{why}: the release is not stored")));
    }
    let running_kernel = crate::chain::chosen().map(|c| c.kernel);
    let kernel = kernel_change(w.section("kernel.ref"))
        .map_err(|e| alloc::format!("{e}: the release is not stored"))?;
    if kernel.is_some() != w.has_kernel {
        return Err(Code::BadRelease.with(
            "sections kernel and kernel.ref come together: the release is not stored",
        ));
    }
    // У тестового ядра нет лимитов на адрес шлюза и открыты /metrics.
    let test_kernel = needs
        .and_then(wsos_manifest::needs::Needs::parse)
        .is_some_and(|n| n.test_kernel);
    if kernel.is_some() && test_kernel && !crate::config::TEST_ROUTES {
        crate::audit::record("release", "refused: a test kernel");
        return Err(Code::BadRelease.with(
            "the kernel of the release is a test build: build it with PROFILE=release: the release is not stored",
        ));
    }
    let os_epoch = kernel.map(|_| epoch_of(w.section(wsos_manifest::needs::SECTION)));
    // Подписанный старый выпуск не возвращает машину к ядру с уязвимостью.
    if let Some((kind, why)) = kernel_epoch_refusal(os_epoch) {
        crate::audit::record(kind, &alloc::format!("release refused: {why}"));
        return Err(Code::TooOld.with(alloc::format!("{why}: the release is not stored")));
    }
    // Молчаливый возврат к ядру образа: старее, и том может его не принять.
    if kernel.is_none() && running_kernel.is_some() && !image_kernel {
        return Err(Code::BadRelease.with(
            "the release has no kernel, and the running kernel came with a release: add it (wsos deploy --kernel FILE) or go back to the kernel of the image (release set --image-kernel): the release is not stored",
        ));
    }
    let fit = Fit::of(manifest.as_ref(), kernel.is_some());
    // Ключ только для кода: права и ядро меняет человек полным ключом.
    let only_code = key.keys.only_code(&sig.0.key);
    let gateway = policy::gateway_change(manifest.as_ref(), w.section(wsos_manifest::gateway::SECTION)).await;
    if only_code {
        let running = RUNNING_PARTS.lock().0;
        let same = match &manifest {
            Some(m) => wsos_manifest::rights::code_only(running, m),
            None => Err(String::from("no readable manifest in the release")),
        };
        let why = match same {
            Err(why) => Some(why),
            Ok(()) if kernel != running_kernel => {
                Some(String::from("the kernel differs from the running one"))
            }
            Ok(()) => gateway.as_ref().err().cloned(),
        };
        if let Some(why) = why {
            let short = why.replace("\n  ", "; ");
            crate::audit::record("release", &alloc::format!("refused: code-only key: {short}"));
            return Err(Code::BadRelease.with(alloc::format!(
                "signed by the code-only key (release/code.pub), but {why}\na person signs it with the working key: the release is not stored"
            )));
        }
    }
    // Загрузка узнает принятое по записи на томе.
    if only_code && !fit.as_image && !crate::volume::mounted() {
        return Err(Code::BadRelease.with(
            "signed by the code-only key (release/code.pub), but the manifest or the kernel is not the one of the image, or it has wsos-out, wsos-tls or wsos-acme, and without a data volume this server cannot remember that it accepted the release\na person signs it with the working key: the release is not stored",
        ));
    }
    // Правки конфигов с консоли, которых новый выпуск не знает.
    let mut configs = match &manifest {
        Some(m) => crate::configs::accept(m, w.section(wsos_manifest::configs::SECTION), config)?,
        None => crate::configs::Verdict::default(),
    };
    crate::configs::fits(&configs)?;
    // Что новый манифест меняет в правах — в ответ и журнал (аудит
    // 2026-12-14, п. 3.4: раньше `release set` молчал).
    let mut rights = manifest_diff(RUNNING_PARTS.lock().0, w.section("manifest"));
    if let Err(why) = &gateway {
        let _ = write!(rights, "\n  ~ {why}");
    }
    // Границы — в заголовок: откат к этому выпуску потом проверяется заранее.
    let floors = floors_of(manifest.as_ref(), os_epoch);
    // Откуда база: прислана следом, уже в конце слота или есть в памяти.
    let sent = !got.is_empty();
    let mut kept = false;
    let mut memory: Option<&'static [u8]> = None;
    let there = match base_ref {
        Some(r) if !sent => base_kept(&w.dev, slot, r).await?,
        _ => false,
    };
    match base_ref {
        None if sent => {
            return Err(Code::BadRelease.with(
                "data after the bundle (no base reference in it): the release is not stored",
            ));
        }
        Some(r) if !rel::fits(w.data_blocks, app_len, r.len) => {
            return Err(Code::BadRelease.with(alloc::format!(
                "release larger than the slot ({} MiB)",
                max >> 20
            )));
        }
        Some(_) if there => kept = true,
        // База не прислана: та же, что у работающего, — из памяти.
        Some(r) if !sent => match *RUNNING_BASE.lock() {
            Some((b, have)) if have == r => memory = Some(b),
            _ => {
                return Err(Code::BadRelease.with(alloc::format!(
                    "base {} is not on the server: send it after the bundle (cat r.img.sig r.img r.base | ssh HOST release set)",
                    r.short()
                )));
            }
        },
        _ => {}
    }
    let from_memory = memory.is_some();
    note_drivers(kernel, w.section(wsos_manifest::needs::SECTION));
    // Ключ хранилища для ядра выпуска — на том раньше заголовка выпусков
    // и раньше, чем стёрт прежний выпуск слота.
    let _sealed = crate::vaultkey::prepare(kernel).await?;
    if w.held {
        w.open().await?;
    }
    // База идёт сразу в конец слота: её SHA-256 — под подписью контейнера, но
    // в память она обычно не помещается. Обрыв здесь оставляет слот пустым.
    for part in memory.unwrap_or(&[]).chunks(256 * 1024) {
        w.feed(part).await?;
    }
    w.feed(&got).await?;
    if sent {
        loop {
            let n = src.chunk(&mut buf).await?;
            if n == 0 {
                break;
            }
            w.feed(&buf[..n]).await?;
        }
    }
    if let Some(r) = base_ref.filter(|r| !kept && w.len != app_len + r.len) {
        return Err(Code::BadRelease.with(alloc::format!(
            "base {} must be {} bytes after the bundle: the release is not stored",
            r.short(),
            r.len
        )));
    }
    w.finish().await?;
    if let Some(r) = base_ref
        && !kept
    {
        if core::mem::take(&mut w.base).finalize().as_slice() != r.sha256 {
            return Err(Code::BadRelease.with(alloc::format!(
                "base {}: SHA-256 does not match the reference: the release is not stored",
                r.short()
            )));
        }
        detached(set_base_mark(slot, Some(r))).await?;
    }
    let id = w
        .section("id")
        .and_then(|t| core::str::from_utf8(t).ok())
        .map_or_else(|| String::from("-"), |t| String::from(t.trim()));
    // В заголовке — длина в памяти: контейнер и база подряд.
    let len = app_len + base_ref.map_or(0, |r| r.len);
    let sha256: [u8; 32] = core::mem::take(&mut w.container).finalize().into();
    let (signer, full_id) = (sig.0.key, id.clone());
    if only_code && !fit.as_image {
        detached(policy::accept(sha256)).await.map_err(|e| {
            Code::Failed.with(alloc::format!(
                "no record that the release is accepted ({e}): the release is not stored"
            ))
        })?;
    }
    // Своей задачей: записанному выпуску нужен и срок (`arm_expiry`). Выбор
    // конфигов — вместе с заголовком: отказ прежних правок не трогает.
    let configs = detached(async move {
        let turn = CHANGE.lock().await;
        let adopted = crate::configs::adopt(&mut configs).await?;
        let mut g = STATE.lock();
        let Some(st) = g.as_mut() else {
            drop(g);
            adopted.undo().await;
            return Err(Code::NoRelease.with("releases are off"));
        };
        let old = st.header.clone();
        st.header.stored(slot, len, &full_id, sha256);
        // Той же записью: отдельная могла бы не удаться, и проба осталась бы
        // без удержания.
        st.header.trial_hold = hold;
        st.header.slots[usize::from(slot)].floors = Some(floors);
        drop(g);
        if let Err(e) = save_header(&turn, old).await {
            adopted.undo().await;
            return Err(e.into());
        }
        learn(sha256, signer, kernel, floors, fit);
        arm_expiry(slot);
        Ok::<_, Refusal>(configs)
    })
    .await?;
    let config_note = &configs.note;
    crate::audit::record(
        "release",
        &alloc::format!(
            "stored {} sha256 {} in slot {} ({} KiB){}{}",
            rel::short(&id),
            rel::sha_short(&sha256),
            slot_name(slot),
            len / 1024,
            if only_code { ", code-only key" } else { "" },
            if rights.is_empty() {
                String::new()
            } else {
                alloc::format!(", rights: {}", rights.trim_start().replace("\n  ", "; "))
            }
        ),
    );
    let base_note = match base_ref {
        Some(r) if kept => alloc::format!(", base {} already in the slot", r.short()),
        Some(r) if from_memory => alloc::format!(", base {} from memory", r.short()),
        Some(r) => alloc::format!(", base {} sent", r.short()),
        None => String::new(),
    };
    let rights = if rights.is_empty() {
        String::new()
    } else {
        alloc::format!("rights change:{rights}\n")
    };
    let kernel_note = match (kernel, running_kernel) {
        (Some(new), old) if old != Some(new) => {
            alloc::format!("kernel: {} from the release\n", rel::sha_short(&new))
        }
        (None, Some(_)) => String::from("kernel: back to the one of the image\n"),
        _ => String::new(),
    };
    if !kernel_note.is_empty() {
        crate::audit::record("release", kernel_note.trim_end());
    }
    Ok(alloc::format!(
        "release {} ({} KiB{base_note}) stored in slot {}, signature ok\n{kernel_note}{rights}{config_note}it is tried from the next boot (ssh HOST reboot) within {} h, otherwise cancelled; not confirmed in {} boots — back to the release in effect\n{}",
        rel::short(&id),
        len / 1024,
        slot_name(slot),
        ARMED_EXPIRY_US / 3_600_000_000,
        rel::MAX_TRIAL_BOOTS,
        lone_note()
    ))
}

/// `release manifest`: манифест, который сейчас работает, как есть.
pub fn manifest_text() -> Result<String, Refusal> {
    let text = RUNNING_PARTS.lock().0.unwrap_or(&[]);
    if text.is_empty() {
        return Err(Code::NotFound.with("there is no manifest"));
    }
    Ok(String::from_utf8_lossy(text).into_owned())
}

/// Наибольший манифест, который `release set` читает для проверки формата
/// данных, прав и границ отката; длиннее не разобрать — отказ.
const MAX_MANIFEST: u64 = wsos_manifest::toml::MAX_LEN as u64;

/// Права, которые меняет новый манифест (`+` расширяет, `-` сужает), строками
/// после перевода строки; пусто — манифесты не разобрать или права те же.
fn manifest_diff(old: Option<&[u8]>, new: Option<&[u8]>) -> String {
    let parse = |b: Option<&[u8]>| {
        let text = core::str::from_utf8(b?).ok()?;
        wsos_manifest::Manifest::parse(text).ok()
    };
    let (Some(o), Some(n)) = (parse(old), parse(new)) else {
        return String::new();
    };
    let mut out = String::new();
    for line in o.rights_diff(&n) {
        out.push_str("\n  ");
        out.push_str(&line);
    }
    out
}
