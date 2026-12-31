//! Том данных в `/data` (этап 10): файлы программ, переживающие
//! перезагрузку и обновление образа. Манифест: `volume = true`.
//!
//! - Диск — первый с томом WS-OS или, если такого нет, первый пустой (места
//!   суперблоков — нули): только его ядро размечает. Диск с загрузчиком, чужой
//!   файловой системой или хранилищем `/db` не трогается никогда.
//! - Файлы тома живут в памяти, как tmpfs (те же `MemFile`: `read`, `write`,
//!   `MAP_SHARED`, блокировки), и при монтировании читаются с диска целиком:
//!   том не больше памяти под файлы (`fs::mem_limit`).
//! - Разметка диска — крейт `wsos-store`. Состояние
//!   после сбоя — ровно одно из зафиксированных: `rename` и замена файла
//!   атомарны, порядок `fsync` соблюдён (каждый — полная фиксация).
//! - `encrypt = true`: пустой диск размечается шифрованным, служебные файлы
//!   ядра — в открытой области диска (`open.rs`).
//! - Фиксация смотрит только на изменённые имена и файлы (`names.rs`): её
//!   время не растёт с числом файлов тома.
//! - Когда: `fsync`, `fdatasync`, `sync`, `syncfs`, `msync` (возврат — после
//!   сброса на диск), и раз в [`COMMIT_PERIOD_MS`] сама. Без изменений —
//!   ничего не пишется.
//! - Хранилищем владеет одна задача ([`committer`]). Снимок файлов берётся
//!   сразу и целиком (`MemFile::freeze`), а копирование страниц и запись на
//!   диск (`commit.rs`) идут, пока ядро обслуживает сеть и программы. Прежнее
//!   содержимое страницы, до которой очередь не дошла, сохраняет сама запись
//!   программы. Изменения после снимка — в следующую фиксацию. `fsync` ждёт
//!   первой фиксации, начатой после вызова; все `fsync`, пришедшие за время
//!   одной записи, закрывает одна следующая (групповая фиксация).
//! - Проверка, зеркало и удаление снимков (`upkeep.rs`) идут порциями между
//!   фиксациями.

use crate::blk;
use crate::fs::{self, MemFile};
use crate::storage::{self, CIPHER, guard};
use crate::sync::IrqMutex;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::poll_fn;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::task::{Poll, Waker};
use disks::Disks;
use wsos_store::pace::{self, Pace};
use wsos_store::{BLOCK, Block, Error, Kind, MAX_PATH, MIN_BLOCKS, Probe, Store, Sum};
use wsos_tmpfs::Kind as TreeKind;

pub mod archive;
mod commit;
mod disks;
mod listed;
mod names;
mod open;
mod slices;
mod upkeep;

pub use open::{closed, erase, keeps_data, unlock};
pub use upkeep::{Contents, Entry};

/// Точка монтирования.
pub const MOUNT: &str = "/data";
/// Период фиксации без `fsync`, мс.
pub const COMMIT_PERIOD_MS: u64 = 5_000;

struct State {
    store: Box<Store>,
    disks: Disks,
    /// Файлы тома по номеру в хранилище (`MemFile::id`).
    files: BTreeMap<u32, Arc<MemFile>>,
    /// Чьи страницы попали в последнюю фиксацию (`fs::take_fresh`).
    shares: Vec<(Arc<fs::DataOwner>, u64)>,
    /// В хранилище — часть изменений программ: без остальных не фиксировать.
    torn: bool,
    /// Неудачная фиксация всё же записала служебные файлы ядра.
    kernel_saved: bool,
    /// Служебные файлы перенесены в хранилище не до конца: в нём есть ссылки
    /// на незаписанные блоки. Следующая фиксация перенесёт их заново.
    half: bool,
    /// Отдельная запись удалённого вместила не всё: остальное — следующей.
    part: bool,
    /// Списку изменённых имён верить нельзя: сверить все.
    lost: bool,
    /// Узлов над изменёнными страницами, с которыми пора делать контрольную
    /// точку.
    leaves: usize,
    /// Суперблок отправлен, а диск о нём не ответил: до удачного повтора
    /// хранилище не меняется.
    unsealed: Option<commit::Unsealed>,
    /// Том шифрован: служебные файлы ядра — не в хранилище.
    open: Option<open::Open>,
}

impl State {
    /// Лежит ли файл `m` в хранилище под номером `id`.
    fn holds(&self, id: Option<u32>, m: &Arc<MemFile>) -> bool {
        id.and_then(|id| self.files.get(&id))
            .is_some_and(|f| Arc::ptr_eq(f, m))
    }
}

fn mib(blocks: u64) -> u64 {
    (blocks * BLOCK as u64) >> 20
}

/// Служебные файлы ядра на томе (правила доступа во время работы,
/// `rules.rs`): имена `.wsos/…`. Программам они не видны; файлы программ
/// под `/data/.wsos` на диск не попадают.
const KERNEL_DIR: &str = ".wsos/";

/// Служебный файл не бывает длиннее (настройки программ — до 512 КиБ). Длину
/// называет диск или архив, а читается такой файл в кучу ядра целиком: без
/// предела строка каталога роняла бы ядро при каждой загрузке.
const KERNEL_FILE_MAX: u64 = 4 << 20;

/// Не слишком ли длинен служебный файл `name` из `len` байт. Журналы целиком
/// в кучу не читаются.
fn too_long(name: &str, len: u64) -> bool {
    len > KERNEL_FILE_MAX && !open::logged(name)
}

/// Служебные файлы ядра: имя (без `.wsos/`) и содержимое.
static KERNEL_FILES: IrqMutex<Vec<(String, Arc<MemFile>)>> =
    IrqMutex::new("volume kernel files", Vec::new());

/// Есть ли том: служебные файлы переживут перезагрузку.
pub fn mounted() -> bool {
    MOUNTED.load(Ordering::Acquire)
}

/// Сам служебный файл ядра: для тех, кто пишет в него на месте
/// (`logfile.rs`). Загрузка архива может его заменить: не хранить.
pub fn kernel_handle(name: &str) -> Option<Arc<MemFile>> {
    let files = KERNEL_FILES.lock();
    files
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, m)| m.clone())
}

/// Содержимое служебного файла без проверки подписи: `Some(None)` — не
/// прочёлся с диска.
pub fn kernel_raw(name: &str) -> Option<Option<Vec<u8>>> {
    let m = kernel_handle(name)?;
    if too_long(name, m.len()) {
        return Some(None);
    }
    let mut out = alloc::vec![0u8; m.len() as usize];
    let n = m.read_at(0, &mut out);
    out.truncate(n);
    Some((!m.damaged()).then_some(out))
}

/// Ставит служебный файл в память: на диск он попадёт с ближайшей фиксацией
/// и вместе со всеми, что записаны до неё. Для загрузки, пока других
/// писателей нет.
pub fn place_kernel_file(name: &str, data: &[u8]) -> Result<(), i64> {
    let new = MemFile::new(data)?;
    let mut files = KERNEL_FILES.lock();
    files.retain(|(n, _)| n != name);
    files.push((String::from(name), new));
    Ok(())
}

/// То же без проверки подписи: только для запертой машины.
pub fn kernel_unchecked(name: &str) -> Option<Vec<u8>> {
    let mut out = kernel_raw(name)??;
    cut_seal(&mut out);
    Some(out)
}

/// Файлы без подписи: журнал дописывается на месте, и ядро из него ничего не
/// берёт; копии ключа хранилища — то, без чего подпись не проверить.
fn unsigned(name: &str) -> bool {
    [crate::logfile::NAME, crate::accesslog::NAME, crate::vaultkey::FILE].contains(&name)
}

/// Служебный файл ядра с тома. Без верной подписи ([`Seal`]) — как
/// отсутствующий: `status` и лог о нём скажут.
pub fn kernel_file(name: &str) -> Option<Vec<u8>> {
    let raw = kernel_raw(name)?;
    let damaged = raw.is_none();
    let mut out = raw.unwrap_or_default();
    let seal = if damaged {
        Seal::Unread
    } else {
        unseal(name, &mut out)
    };
    match seal {
        Seal::NoKey if crate::vaultkey::locked() => crate::vaultkey::unverified(name, out),
        Seal::Valid | Seal::NoKey => Some(out),
        why => {
            let mut refused = REFUSED.lock();
            if !refused.iter().any(|n| n == name) {
                refused.push(String::from(name));
                log!(
                    "volume",
                    "WARNING: {KERNEL_DIR}{name} is ignored: {}",
                    match why {
                        Seal::Unread => "its blocks on the disk are damaged",
                        Seal::Missing => "it is not signed with vault/key",
                        _ => "its signature does not match (another vault/key or a change past the kernel)",
                    }
                );
            }
            None
        }
    }
}

/// Служебные файлы, которые ядро не приняло.
static REFUSED: IrqMutex<Vec<String>> = IrqMutex::new("refused kernel files", Vec::new());

pub fn refused() -> Vec<String> {
    REFUSED.lock().clone()
}

/// Файлы, чьё содержимое не прочлось при монтировании: номер, имя и сам файл,
/// пока он есть.
type Damaged = (u32, String, alloc::sync::Weak<MemFile>);
/// Цель ссылки, которая не прочлась с диска. По ней выгрузка узнаёт такую и
/// после возврата к снимку, когда на диске она уже обычная.
const DAMAGED_LINK: &str = "(damaged)";

static DAMAGED: IrqMutex<Vec<Damaged>> = IrqMutex::new("damaged files", Vec::new());
/// Столько ошибок чтения (не сумм) подряд за загрузку тома — не порча
/// файла, а неисправный диск.
const MAX_READ_ERRORS: u32 = 8;

/// Файлы тома, которые всё ещё испорчены: не удалены и не начаты заново.
pub fn damaged() -> Vec<String> {
    let list = DAMAGED.lock();
    let still = |m: &alloc::sync::Weak<MemFile>| m.upgrade().is_some_and(|m| m.damaged());
    list.iter()
        .filter(|(_, _, m)| still(m))
        .map(|(_, path, _)| path.clone())
        .collect()
}

/// Файлы снимка, прочитанные в память, — для [`Request::Rewind`]; в дереве они
/// уже есть.
pub struct Loaded {
    /// По номеру в снимке.
    pub files: BTreeMap<u32, Arc<MemFile>>,
    /// Служебные файлы ядра, которые меняются той же фиксацией.
    pub system: Vec<(String, Arc<MemFile>)>,
}

/// Файл `path` с номером `id` не прочёлся: до удаления или новой записи он
/// отвечает `EIO`.
fn mark_damaged(id: u32, path: &str, m: &Arc<MemFile>, why: &str) {
    log!(
        "volume",
        "ERROR: file {}: {why}: it answers EIO until it is deleted or written anew; the rest of the volume is mounted",
        path.escape_debug()
    );
    m.set_damaged();
    crate::metrics::VOL_DAMAGED_FILES.inc();
    DAMAGED.lock().push((id, String::from(path), Arc::downgrade(m)));
}

/// Был ли файл с номером `id` испорчен при монтировании.
fn was_damaged(id: u32) -> bool {
    DAMAGED.lock().iter().any(|(d, _, _)| *d == id)
}

/// Записанные на том служебные файлы ([`listed`]).
static LISTED: IrqMutex<Option<listed::Listed>> = IrqMutex::new("listed kernel files", None);
static LOST: IrqMutex<listed::Lost> = IrqMutex::new(
    "lost kernel files",
    listed::Lost { programs: Vec::new(), login: Vec::new() },
);

fn reset_mark() -> String {
    crate::apps::get().and_then(|m| m.rules_reset.clone()).unwrap_or_default()
}

/// Сверяет служебные файлы со списком записанных. Зовётся, когда известен
/// ключ их подписи: после `vaultkey::init` (`fresh` — ключ сделан сейчас) и
/// когда заперший машину ключ открылся.
pub fn check_listed(fresh: bool) {
    if !mounted() || crate::vaultkey::locked() {
        return;
    }
    let read = |name: &str| kernel_file(name).and_then(|t| listed::Listed::parse(&t));
    let mut found = read(listed::FILE);
    if let Some(other) = read(crate::boot::FILE) {
        match &mut found {
            Some(l) => {
                l.add(other.names.iter().map(String::as_str));
            }
            None => found = Some(other),
        }
    }
    // Том прежнего ядра списка не знает, но его счётчик загрузок подписан.
    let sealed = crate::vaultkey::enforced() && !fresh && kernel_file(crate::boot::FILE).is_none();
    let lost = listed::lost(found.as_ref(), |n| kernel_file(n).is_some(), &reset_mark(), sealed);
    if found.is_none() && !lost.programs.is_empty() {
        let names = listable();
        found = Some(listed::Listed::unknown(names.iter().map(String::as_str), reset_mark()));
    }
    for name in lost.programs.iter().chain(&lost.login) {
        log!(
            "volume",
            "ERROR: {KERNEL_DIR}{name} was written on this volume and is lost or changed past the kernel"
        );
        crate::audit::record("volume-file-lost", name);
    }
    *LISTED.lock() = found;
    *LOST.lock() = lost;
}

/// Запасной ключ открыл запертую машину: `open` ставит его, и список сверяется
/// раньше любой записи. Запертая машина списка не читала, и первая же запись
/// (новые копии ключа) составила бы его заново — без пропавших файлов.
pub async fn opened(open: impl FnOnce()) {
    let _turn = KERNEL_WRITES.lock().await;
    open();
    check_listed(false);
}

/// Значение счётчика TPM; `None` — счётчик ещё не заведён или его не будет.
static COUNT: IrqMutex<Option<u64>> = IrqMutex::new("volume counter", None);

fn hash(data: &[u8]) -> listed::Hash {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).into()
}

/// Читает счётчик TPM: помнит ли он уже какой-нибудь том.
pub fn read_count() -> Result<Option<u64>, String> {
    let count = match crate::tpm::block_on(crate::tpm::count())? {
        wsos_tpm::Count::At(n) => Some(n),
        _ => None,
    };
    *COUNT.lock() = count;
    Ok(count)
}

/// Последнее ли состояние тома смонтировано ([`listed::fresh`]). Зовётся, когда
/// ключ подписи открыт.
pub fn check_fresh() -> Result<(), String> {
    let count = read_count()?;
    let listed = kernel_file(listed::FILE).and_then(|t| listed::Listed::parse(&t));
    let starting = match count {
        Some(_) => crate::tpm::block_on(crate::tpm::starting())?,
        None => false,
    };
    listed::fresh(listed.as_ref(), count, starting, |n| kernel_file(n).map(|t| hash(&t)))
}

/// Заводит счётчик состояний или догоняет его; `accept` — владелец принял
/// нынешнее содержимое тома, какой бы номер на нём ни был. Не вышло — том
/// остаётся без номера или с прежним, это скажет лог.
pub async fn number(accept: bool) {
    if !mounted() || !crate::vaultkey::follows_kernels() {
        return;
    }
    let _turn = KERNEL_WRITES.lock().await;
    if let Err(why) = number_held(accept).await {
        log!("volume", "WARNING: the TPM does not keep the state of the volume, an older copy of its system files would not be noticed: {why}");
    }
}

async fn number_held(accept: bool) -> Result<(), String> {
    let written = |e: i64| alloc::format!("the volume is not written (error {e})");
    let now = LISTED.lock().clone().and_then(|l| l.number);
    let known = *COUNT.lock();
    if let (false, Some(count), Some(listed::Number::At(n))) = (accept, known, now) {
        // Питание пропало между томом и счётчиком.
        if n != count {
            advance_to(n).await;
        }
        return remembered().await;
    }
    let count = match crate::tpm::count().await? {
        wsos_tpm::Count::At(n) => n,
        _ => {
            // Том должен знать о счётчике раньше, чем у того появится
            // значение: иначе обрыв между ними запер бы машину. А TPM — о
            // начале: без отметки такой том годился бы и потом.
            crate::tpm::start().await?;
            let mut list = LISTED.lock().clone().unwrap_or_default();
            list.number = Some(listed::Number::Pending);
            put_with(Vec::new(), Some(list)).await.map_err(written)?;
            let count = crate::tpm::advance().await?;
            crate::vaultkey::cut("the counter has a value, the volume does not know it").await;
            count
        }
    };
    *COUNT.lock() = Some(count);
    let list = listing(&[], true).ok_or("no list")?;
    put_with(Vec::new(), Some(list)).await.map_err(written)?;
    advance_to(count + 1).await;
    remembered().await
}

/// Номер на томе есть: счётчик больше не заводится. После обрыва питания его мог
/// поставить уже и обычный служебный файл.
async fn remembered() -> Result<(), String> {
    if crate::tpm::starting().await? {
        crate::tpm::started().await?;
        log!("volume", "the TPM remembers the state of the system files from now on");
    }
    Ok(())
}

/// Список с номером `n` на диске: счётчик — за ним. Зовётся под очередью
/// [`KERNEL_WRITES`].
async fn advance_to(n: u64) {
    let count = match crate::tpm::advance().await {
        Ok(count) => count,
        // Номер на диске впереди на единицу — годное состояние, а следующая
        // запись возьмёт его же.
        Err(why) => {
            log!("volume", "WARNING: the counter in the TPM is not advanced: {why}");
            return;
        }
    };
    *COUNT.lock() = Some(count);
    if count == n {
        return;
    }
    // Счётчик двигал кто-то ещё.
    let list = LISTED.lock().clone();
    if let Some(mut list) = list {
        list.number = Some(listed::Number::At(count));
        if let Err(e) = put_with(Vec::new(), Some(list)).await {
            log!("volume", "WARNING: the state number is not written to the volume (error {e})");
        }
    }
}

/// Строка команды `vault`.
pub fn count_text() -> String {
    match *COUNT.lock() {
        Some(n) => alloc::format!("the TPM remembers state {n} of the system files: an older copy of the volume locks the key\n"),
        None => String::from("the TPM does not remember the state of the volume yet (it starts when the boot is confirmed)\n"),
    }
}

/// Почему программам нельзя запускаться: пропали запреты с тома.
pub fn lost_refusal() -> Option<String> {
    let lost = LOST.lock();
    (!lost.programs.is_empty()).then(|| {
        alloc::format!(
            "system files of the volume are lost: {} (revoked keys, epochs, quarantine or an unfinished migration may be in them): restore the volume, or accept the loss with ssh HOST boot clear --lost",
            lost.programs.join(", ")
        )
    })
}

/// Пропавшие файлы, без которых не решить, кого пускать на консоль.
pub fn lost_login() -> Option<String> {
    let lost = LOST.lock();
    (!lost.login.is_empty()).then(|| lost.login.join(", "))
}

/// Администратор принял потерю: список — из того, что на томе есть.
pub async fn accept_lost() -> Result<(), i64> {
    may_write(listed::FILE)?;
    let _turn = KERNEL_WRITES.lock().await;
    let old = LISTED.lock().take();
    let r = put_kernel_files(Vec::new()).await;
    if r.is_err() {
        *LISTED.lock() = old;
    } else {
        *LOST.lock() = listed::Lost::default();
    }
    r
}

/// Годные подписанные файлы на томе.
fn listable() -> Vec<String> {
    let mut names: Vec<String> = KERNEL_FILES.lock().iter().map(|(n, _)| n.clone()).collect();
    names.retain(|n| !unsigned(n) && kernel_file(n).is_some());
    names
}

/// Список вместе с файлами `new`, которые сейчас пишутся (имя и хеш); `None` — в
/// нём уже всё есть, если не `anyway`.
fn listing(new: &[(&str, listed::Hash)], anyway: bool) -> Option<listed::Listed> {
    let old = LISTED.lock().clone();
    let mut list = old.clone().unwrap_or_default();
    list.set_reset(reset_mark(), |n| kernel_file(n).is_some());
    if old.is_none() {
        list.add(listable().iter().map(String::as_str));
    }
    list.add(new.iter().map(|(n, _)| *n).filter(|n| !unsigned(n)));
    if let Some(count) = *COUNT.lock() {
        list.mark(|name| match new.iter().find(|(n, _)| *n == name) {
            Some((_, hash)) => Some(*hash),
            None => kernel_file(name).map(|t| hash(&t)),
        });
        let same = old.as_ref().is_some_and(|old| old.number.is_some() && {
            list.number = old.number;
            *old == list
        });
        list.number = Some(listed::Number::At(count + 1));
        return (anyway || !same).then_some(list);
    }
    (anyway || old.as_ref() != Some(&list)).then_some(list)
}

/// Добавляет к подписанным файлам `system`, которые заменит загрузка архива,
/// список с ними. Зовётся под очередью [`KERNEL_WRITES`], до [`listed_now`].
fn listing_with(
    system: &mut Vec<(String, Arc<MemFile>)>,
) -> Result<Option<listed::Listed>, i64> {
    let new = system.iter().map(|(name, file)| {
        let mut data = alloc::vec![0u8; file.len() as usize];
        let n = file.read_at(0, &mut data);
        data.truncate(n);
        cut_seal(&mut data);
        (name.as_str(), hash(&data))
    });
    let Some(list) = listing(&new.collect::<Vec<_>>(), false) else {
        return Ok(None);
    };
    let mut text = list.render().into_bytes();
    seal(listed::FILE, &mut text);
    system.push((String::from(listed::FILE), MemFile::new(&text)?));
    Ok(Some(list))
}

/// Список с диска — уже этот: счётчик TPM за ним.
async fn listed_now(list: listed::Listed) {
    let number = list.number;
    *LISTED.lock() = Some(list);
    if let Some(listed::Number::At(n)) = number {
        advance_to(n).await;
    }
}

/// Ставит список в память: на диск он попадёт с ближайшей фиксацией.
pub fn place_listing() -> Result<(), i64> {
    let Some(list) = listing(&[], false) else { return Ok(()) };
    let mut text = list.render().into_bytes();
    seal(listed::FILE, &mut text);
    place_kernel_file(listed::FILE, &text)
}

/// Есть ли служебный файл, подписанный не нынешним ключом.
pub fn sealed_by_another() -> bool {
    let names: Vec<String> = KERNEL_FILES.lock().iter().map(|(n, _)| n.clone()).collect();
    names.iter().filter(|n| !unsigned(n)).any(|name| {
        let Some(Some(mut data)) = kernel_raw(name) else {
            return false;
        };
        let signed = cut_seal(&mut data.clone()).is_some();
        signed && unseal(name, &mut data) != Seal::Valid
    })
}

/// Строки списка для файла счётчика загрузок: вторая копия.
pub fn listed_text() -> String {
    LISTED.lock().as_ref().map(listed::Listed::render_names).unwrap_or_default()
}

/// Подпись служебного файла в его конце: метка и HMAC-SHA256 имени и
/// содержимого ключом от секрета `vault/key`. Суммы тома говорят о
/// целости, а не о том, кто писал: без подписи строка `add ssh-ed25519 …`,
/// дописанная в `.wsos/keys` на диске, давала вход администратора (аудит 21
/// декабря 2026, У-2). Старую подписанную версию (снимок диска) подпись не
/// отличает, её замечает счётчик TPM ([`check_fresh`]). Без `vault/key`
/// подписывать нечем: файлы — как есть; если ключ заперт — только запреты из
/// них (`vaultkey::unverified`).
const SEAL: &[u8; 8] = b"\nWSOSig1";
const SEAL_LEN: usize = SEAL.len() + 32;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Seal {
    Valid,
    /// Ключа нет: проверить нечем.
    NoKey,
    Missing,
    Wrong,
    /// Файл не прочёлся с диска.
    Unread,
}

fn seal_key() -> Option<wsos_vault::Zeroizing<[u8; 32]>> {
    let master = crate::vaultkey::master()?;
    Some(wsos_vault::Zeroizing::new(crate::audit::hmac(
        &master,
        &[b"wsos-volume-file-seal"],
    )))
}

/// Снимает подпись с `data`, не проверяя.
fn cut_seal(data: &mut Vec<u8>) -> Option<Vec<u8>> {
    let at = data.len().checked_sub(SEAL_LEN)?;
    if !data[at..].starts_with(SEAL) {
        return None;
    }
    let tag = data.split_off(at + SEAL.len());
    data.truncate(at);
    Some(tag)
}

/// Снимает подпись с `data` и проверяет её.
fn unseal(name: &str, data: &mut Vec<u8>) -> Seal {
    let tag = cut_seal(data);
    let Some(key) = seal_key() else {
        return Seal::NoKey;
    };
    let Some(tag) = tag else {
        return Seal::Missing;
    };
    let want = crate::audit::hmac(&key, &[name.as_bytes(), b"\0", data]);
    // Время сравнения не зависит от места расхождения.
    let diff = want.iter().zip(&tag).fold(0, |d, (a, b)| d | (a ^ b));
    if diff == 0 { Seal::Valid } else { Seal::Wrong }
}

fn seal(name: &str, data: &mut Vec<u8>) {
    if let Some(key) = seal_key() {
        let tag = crate::audit::hmac(&key, &[name.as_bytes(), b"\0", data]);
        data.extend_from_slice(SEAL);
        data.extend_from_slice(&tag);
    }
}

/// Записи служебных файлов — по одной: каждая видит результат предыдущей.
static KERNEL_WRITES: crate::sync::AsyncLock = crate::sync::AsyncLock::new("volume kernel writes");

/// Записывает служебный файл ядра и фиксирует том (возврат — после записи
/// на диск). Без тома — `Err(-ENODEV)`.
///
/// Содержимое строит `render` уже после очереди записей: две команды
/// консоли подряд не запишут на диск старое состояние поверх нового.
/// Замена атомарна: новая версия собирается целиком в новом `MemFile` и
/// подставляется вместо старой одним действием; фиксация видит либо
/// прежнюю, либо новую. Если фиксация не удалась, в памяти возвращается
/// прежняя версия: на диск её не допишет чужая фиксация позже, и
/// сообщение «не сохранено, до перезагрузки» остаётся правдой. Такой файл
/// запоминается ([`unsaved`]): повтор команды его допишет.
pub async fn write_kernel_file(name: &str, render: impl FnOnce() -> Vec<u8>) -> Result<(), i64> {
    if let Err(e) = may_write(name) {
        return Err(not_written(&[name], e));
    }
    let _turn = KERNEL_WRITES.lock().await;
    replace_kernel_files(alloc::vec![(name, render())]).await
}

/// То же для нескольких файлов: на диске — либо все прежние, либо все новые.
pub async fn write_kernel_files(
    files: &[(&str, &(dyn Fn() -> Vec<u8> + Sync))],
) -> Result<(), i64> {
    let names: Vec<&str> = files.iter().map(|(name, _)| *name).collect();
    for name in &names {
        if let Err(e) = may_write(name) {
            return Err(not_written(&names, e));
        }
    }
    let _turn = KERNEL_WRITES.lock().await;
    replace_kernel_files(
        files
            .iter()
            .map(|(name, render)| (*name, render()))
            .collect(),
    )
    .await
}

/// Служебные файлы, последняя запись которых не удалась: в памяти ядра
/// новое, на томе прежнее. Без тома сюда ничего не попадает.
static UNSAVED: IrqMutex<Vec<String>> = IrqMutex::new("unsaved kernel files", Vec::new());
/// Сколько записей служебных файлов не удалось.
static FAILED_WRITES: AtomicU64 = AtomicU64::new(0);

/// Не записан ли на том служебный файл.
pub fn unsaved(name: &str) -> bool {
    UNSAVED.lock().iter().any(|n| n == name)
}

pub fn failed_writes() -> u64 {
    FAILED_WRITES.load(Ordering::Acquire)
}

fn not_written(names: &[&str], e: i64) -> i64 {
    if mounted() {
        let mut list = UNSAVED.lock();
        for name in names {
            if !list.iter().any(|n| n == name) {
                list.push(String::from(*name));
            }
        }
        FAILED_WRITES.fetch_add(1, Ordering::AcqRel);
    }
    e
}

/// Ключ хранилища заперт (ENOKEY): подписать файл нечем.
pub const LOCKED: i64 = -126;

fn may_write(name: &str) -> Result<(), i64> {
    if !mounted() {
        return Err(-19); // ENODEV
    }
    // Счётчик загрузок нужен и запертой машине: он не даёт программе, от
    // которой падает ядро, перезагружать её без конца.
    if crate::vaultkey::locked() && !unsigned(name) && name != crate::boot::FILE {
        return Err(LOCKED);
    }
    Ok(())
}

/// Начинает служебные файлы заново под новым ключом хранилища: остаются
/// журнал и `kept`, `copies` — копии ключа. Одной фиксацией; не вышло — всё
/// прежнее.
pub async fn restart_kernel_files(
    kept: Vec<(&str, Vec<u8>)>,
    copies: Option<Vec<u8>>,
) -> Result<(), i64> {
    let _turn = KERNEL_WRITES.lock().await;
    let mut new = Vec::new();
    let mut list = listed::Listed { reset: reset_mark(), ..listed::Listed::default() };
    list.add(kept.iter().map(|(name, _)| *name));
    let count = *COUNT.lock();
    let number = count.filter(|_| copies.is_some()).map(|n| n + 1);
    if number.is_some() {
        list.mark(|name| kept.iter().find(|(n, _)| *n == name).map(|(_, data)| hash(data)));
        list.number = number.map(listed::Number::At);
    }
    let mut index = list.render().into_bytes();
    seal(listed::FILE, &mut index);
    new.push((String::from(listed::FILE), MemFile::new(&index).map_err(|_| -12)?));
    for (name, mut data) in kept {
        if name == crate::boot::FILE {
            data = listed::without(&data);
        }
        seal(name, &mut data);
        new.push((String::from(name), MemFile::new(&data).map_err(|_| -12)?));
    }
    if let Some(copies) = copies {
        let file = MemFile::new(&copies).map_err(|_| -12)?;
        new.push((String::from(crate::vaultkey::FILE), file));
    }
    let old = {
        let mut files = KERNEL_FILES.lock();
        let logs = files.iter().filter(|(n, _)| n == crate::logfile::NAME || n == crate::accesslog::NAME);
        new.extend(logs.cloned());
        core::mem::replace(&mut *files, new)
    };
    let r = sync_kernel().await;
    if r.is_err() {
        *KERNEL_FILES.lock() = old;
    } else {
        REFUSED.lock().clear();
        *LISTED.lock() = Some(list);
        *LOST.lock() = listed::Lost::default();
        if let Some(n) = number {
            advance_to(n).await;
        }
    }
    r
}

/// Подставляет новые версии под одним замком и фиксирует том. Зовётся под
/// очередью [`KERNEL_WRITES`].
async fn replace_kernel_files(data: Vec<(&str, Vec<u8>)>) -> Result<(), i64> {
    let names: Vec<&str> = data.iter().map(|(name, _)| *name).collect();
    match put_kernel_files(data).await {
        Ok(()) => {
            UNSAVED.lock().retain(|n| !names.contains(&n.as_str()));
            Ok(())
        }
        Err(e) => Err(not_written(&names, e)),
    }
}

async fn put_kernel_files(data: Vec<(&str, Vec<u8>)>) -> Result<(), i64> {
    // Запертой машине список подписать нечем.
    let list = match crate::vaultkey::locked() {
        true => None,
        false => {
            let new: Vec<_> = data.iter().map(|(name, data)| (*name, hash(data))).collect();
            listing(&new, false)
        }
    };
    let number = list.as_ref().and_then(|l| l.number);
    put_with(data, list).await?;
    if let Some(listed::Number::At(n)) = number {
        advance_to(n).await;
    }
    Ok(())
}

/// Пишет файлы и вместе с ними список `list`.
async fn put_with(
    mut data: Vec<(&str, Vec<u8>)>,
    list: Option<listed::Listed>,
) -> Result<(), i64> {
    if let Some(list) = &list {
        data.push((listed::FILE, list.render().into_bytes()));
    }
    let mut new = Vec::with_capacity(data.len());
    for (name, data) in &mut data {
        if !unsigned(name) {
            seal(name, data);
        }
        new.push((*name, MemFile::new(data).map_err(|_| -12)?));
    }
    let old: Vec<Option<Arc<MemFile>>> = {
        let mut files = KERNEL_FILES.lock();
        new.iter()
            .map(
                |(name, new)| match files.iter_mut().find(|(n, _)| n == name) {
                    Some((_, m)) => Some(core::mem::replace(m, new.clone())),
                    None => {
                        files.push((String::from(*name), new.clone()));
                        None
                    }
                },
            )
            .collect()
    };
    let r = sync_kernel().await;
    if r.is_ok() {
        REFUSED
            .lock()
            .retain(|n| !new.iter().any(|(name, _)| n == name));
        if list.is_some() {
            *LISTED.lock() = list;
        }
    } else {
        let mut files = KERNEL_FILES.lock();
        for ((name, new), old) in new.iter().zip(old) {
            let Some(i) = files
                .iter()
                .position(|(n, m)| n == name && Arc::ptr_eq(m, new))
            else {
                continue;
            };
            match old {
                Some(old) => files[i].1 = old,
                None => {
                    files.remove(i);
                }
            }
        }
    }
    r
}

/// Том смонтирован (иначе `sync` — сразу `Ok`).
static MOUNTED: AtomicBool = AtomicBool::new(false);
/// Поколение (номер фиксации) тома: сколько фиксаций прошло после снимка
/// (`migrate.rs`).
static GENERATION: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Номер последней фиксации тома.
pub fn generation() -> u64 {
    GENERATION.load(Ordering::Acquire)
}

/// Учёт фиксаций: номера по порядку.
struct Ctl {
    /// Нужна фиксация с номером не меньше этого.
    wanted: u64,
    /// Номер последней начатой.
    started: u64,
    /// Номер последней завершённой.
    finished: u64,
    /// Номер последней удачной.
    ok: u64,
    /// Номер последней, которая записала служебные файлы ядра: они удаются и
    /// без данных программ.
    kernel_ok: u64,
    /// Код ошибки последней неудачной.
    error: i64,
    /// Ждущие `sync`.
    waiters: Vec<Waker>,
    /// Задача фиксаций, ждущая запроса.
    committer: Option<Waker>,
}

/// Когда диск тома начал отказывать (время с загрузки, мкс); 0 — фиксации идут.
static FAILING_SINCE: AtomicU64 = AtomicU64::new(0);

/// Сколько секунд том не сохраняет данные из-за ошибок диска. `None` — всё
/// в порядке.
pub fn failing_s() -> Option<u64> {
    match FAILING_SINCE.load(Ordering::Relaxed) {
        0 => None,
        since => Some(crate::time::uptime_us().saturating_sub(since) / 1_000_000),
    }
}

static CTL: IrqMutex<Ctl> = IrqMutex::new(
    "volume commits",
    Ctl {
        wanted: 0,
        started: 0,
        finished: 0,
        ok: 0,
        kernel_ok: 0,
        error: 0,
        waiters: Vec::new(),
        committer: None,
    },
);

/// Работа для задачи фиксаций: диск тома трогает только она.
pub enum Request {
    /// Сверить все блоки с печатями; испорченные на одной половине зеркала —
    /// исправить.
    Scrub,
    /// Вернуть отставшую половину зеркала, даже если она ушла вперёд одна.
    Replace,
    /// То же при загрузке: только если она просто отстала.
    Join,
    Accept,
    /// Занять место, на которое вырос диск.
    Grow,
    /// Порция очистки свободных блоков; `start` — начать её заново.
    Trim {
        start: bool,
    },
    /// Закрепить зафиксированное состояние под именем.
    Snapshot(String),
    /// Сделать снимок `name` нынешним состоянием, а нынешнее оставить снимком
    /// `before`. Программы остановлены. Без `loaded` дальше — только
    /// перезагрузка.
    Rewind {
        name: String,
        before: String,
        loaded: Option<Loaded>,
    },
    /// Отпустить файлы программ из памяти: сейчас их прочтут из снимка. До
    /// удачного [`Request::Rewind`] с ними на диск идут только служебные файлы
    /// ядра.
    Forget,
    Drop(String),
    /// Каталог снимка.
    Open(String),
    /// Страницы файла в снимке.
    Pages {
        view: Arc<Contents>,
        id: u32,
        first: u32,
        count: u32,
    },
    /// Небольшие файлы снимка целиком, одной пачкой ([`upkeep::together`]).
    Files {
        view: Arc<Contents>,
        ids: Vec<u32>,
    },
    Snapshots,
}

pub enum Reply {
    Repaired(u64),
    Done,
    /// Блоков в томе было и стало.
    Grown(u64, u64),
    /// О скольких блоках сказано диску этой порцией; 0 — обо всех уже.
    Trimmed(u64),
    Opened(Arc<Contents>),
    /// `None` — нули.
    Pages(Vec<Option<Box<Block>>>),
    /// Файл и его страницы. Чего здесь нет, читать через [`Request::Pages`]:
    /// там видна причина.
    Files(BTreeMap<u32, Vec<Option<Box<Block>>>>),
    Snapshots(Vec<SnapshotInfo>),
}

pub struct SnapshotInfo {
    pub name: String,
    pub created: u64,
    pub generation: u64,
    /// Занято на томе, когда снимок сделан, блоков.
    pub blocks: u64,
}

type Answer = IrqMutex<(Option<Result<Reply, Error>>, Option<Waker>)>;
static REQUESTS: IrqMutex<VecDeque<(Request, Option<Arc<Answer>>)>> =
    IrqMutex::new("volume requests", VecDeque::new());

pub fn mirror_status() -> String {
    disks::status()
}

fn post(request: Request, answer: Option<Arc<Answer>>) {
    REQUESTS.lock().push_back((request, answer));
    let waiter = CTL.lock().committer.take();
    if let Some(waiter) = waiter {
        waiter.wake();
    }
}

/// Выполняет запрос к тому в задаче фиксаций и ждёт ответа.
pub async fn ask(request: Request) -> Result<Reply, Error> {
    if !mounted() {
        return Err(Error::Invalid("no mounted data volume"));
    }
    let answer = Arc::new(IrqMutex::new("volume answer", (None, None)));
    post(request, Some(answer.clone()));
    poll_fn(|cx| {
        let mut state = answer.lock();
        if let Some(result) = state.0.take() {
            return Poll::Ready(result);
        }
        state.1 = Some(cx.waker().clone());
        Poll::Pending
    })
    .await
}

/// Команды обслуживания зеркала (`volume …` в консоли).
pub async fn mirror_maintenance(request: Request) -> Result<String, String> {
    match ask(request).await {
        Ok(Reply::Repaired(n)) => Ok(alloc::format!(
            "volume scrub completed, repaired {n} blocks\n"
        )),
        Ok(_) => Ok(mirror_status()),
        Err(error) => Err(alloc::format!("volume maintenance failed: {error:?}")),
    }
}

/// `volume grow` в консоли.
pub async fn grow_command() -> Result<String, String> {
    match ask(Request::Grow).await {
        Ok(Reply::Grown(before, now)) if now > before => Ok(alloc::format!(
            "volume grown from {} to {} MiB\n",
            mib(before),
            mib(now)
        )),
        Ok(Reply::Grown(now, _)) => Ok(alloc::format!(
            "the disk has no new space: the volume has {} MiB\n",
            mib(now)
        )),
        Ok(_) => Err(String::from("unexpected reply")),
        Err(error) => Err(alloc::format!("volume grow failed: {error:?}")),
    }
}

/// `volume trim` в консоли: порциями, между ними — пауза для фиксаций, не
/// короче самой порции (до 1 с). Оборвался вход — очистка остановилась.
pub async fn trim_command() -> Result<String, String> {
    let mut total = 0;
    let mut start = true;
    loop {
        let began = crate::time::uptime_us();
        match ask(Request::Trim { start }).await {
            Ok(Reply::Trimmed(0)) => break,
            Ok(Reply::Trimmed(blocks)) => total += blocks,
            Ok(_) => return Err(String::from("unexpected reply")),
            Err(Error::Invalid(why)) => return Err(alloc::format!("volume trim failed: {why}")),
            Err(error) => return Err(alloc::format!("volume trim failed: {error:?}")),
        }
        start = false;
        let busy_ms = (crate::time::uptime_us() - began) / 1000;
        crate::timer::sleep_ms(busy_ms.clamp(1, 1000)).await;
    }
    Ok(alloc::format!(
        "the disk was told about {} MiB of free space\n",
        mib(total)
    ))
}

fn errno(e: Error) -> i64 {
    match e {
        Error::NoSpace => -28,  // ENOSPC
        Error::NoMemory => -12, // ENOMEM
        _ => -5,                // EIO
    }
}

/// Что видно на томе до монтирования ([`early`]).
pub enum Early {
    /// Диска с томом нет.
    Absent,
    /// Диск есть, но это ядро его не прочитало.
    Unread,
    /// Служебные файлы в порядке имён запроса, без проверки подписи; `None` —
    /// файла нет.
    Files(Vec<Option<Vec<u8>>>),
}

/// Читает служебные файлы `names` с тома до его монтирования, ничего на диск
/// не записывая: ими ядро образа решает, запускать ли ядро выпуска.
pub fn early(nvme: &crate::nvme::Selection, mirror: &crate::nvme::Selection, names: &[&str]) -> Early {
    let mut own: Vec<blk::Device> = Vec::new();
    let mut unread = false;
    for selection in [nvme, mirror].into_iter().flatten() {
        match selection {
            Ok((disk, _)) => own.push(blk::Device::Nvme(disk.clone())),
            Err(_) => unread = true,
        }
    }
    // Том — на NVMe или среди общих дисков, как в [`select_single`].
    let mut shared = if nvme.is_none() { blk::disks() } else { Vec::new() };
    let mut best: Option<(u64, Vec<Option<Vec<u8>>>)> = None;
    let disks = own.iter_mut().chain(shared.iter_mut().map(|f| &mut f.disk));
    for disk in disks {
        match Store::probe(disk) {
            Ok(Probe::Store { role, guard: CIPHER, generation, .. }) if role == storage::DATA => {
                match open::early(disk, generation, names) {
                    Ok(files) => {
                        if best.as_ref().is_none_or(|b| b.0 < generation) {
                            best = Some((generation, files));
                        }
                    }
                    Err(e) => {
                        log!("volume", "WARNING: the system files are not readable before the mount: {e:?}");
                        unread = true;
                    }
                }
                continue;
            }
            Ok(probe) if disks::ours(&probe) => {}
            Ok(Probe::Damaged) => {
                unread = true;
                continue;
            }
            Ok(_) | Err(Error::Invalid(_)) => continue,
            Err(_) => {
                unread = true;
                continue;
            }
        }
        let files = Store::mount_as(disk, storage::DATA, guard(storage::DATA)).and_then(|store| {
            let mut store = store.ok_or(Error::Corrupt("no store"))?;
            let files: Result<Vec<_>, Error> =
                names.iter().map(|name| early_file(&mut store, disk, name)).collect();
            Ok((store.generation(), files?))
        });
        match files {
            // У зеркала верна половина, где фиксаций больше.
            Ok(files) if best.as_ref().is_none_or(|b| b.0 < files.0) => best = Some(files),
            Ok(_) => {}
            Err(e) => {
                log!("volume", "WARNING: the volume is not readable before the mount: {e:?}");
                unread = true;
            }
        }
    }
    if nvme.is_none() {
        blk::give_back(shared);
    }
    match best {
        Some((_, files)) => Early::Files(files),
        None if unread => Early::Unread,
        None => Early::Absent,
    }
}

/// Служебные файлы, которые нужны до монтирования, коротки.
const MAX_EARLY: u64 = 4 * BLOCK as u64;

fn early_file(
    store: &mut Store,
    disk: &mut blk::Device,
    name: &str,
) -> Result<Option<Vec<u8>>, Error> {
    let id = match store.resolve(&alloc::format!("{KERNEL_DIR}{name}")) {
        Ok(id) => id,
        Err(Error::NotFound) => return Ok(None),
        Err(e) => return Err(e),
    };
    let len = store.row(id)?.len;
    if len > MAX_EARLY {
        return Err(Error::Corrupt("a file of the kernel is too long"));
    }
    let mut out = alloc::vec![0; len as usize];
    for (page, part) in out.chunks_mut(BLOCK).enumerate() {
        let mut data = storage::empty_block();
        store.read_page(disk, id, page as u32, &mut data)?;
        part.copy_from_slice(&data[..part.len()]);
    }
    cut_seal(&mut out);
    Ok(Some(out))
}

/// Монтирует том (манифест с `volume = true`).
pub fn init(nvme: crate::nvme::Selection, secondary: crate::nvme::Selection) {
    let (name, disks, store) = if secondary.is_some() && nvme.is_some() {
        if storage::encrypt() {
            storage::refuse("volume", String::from("encrypt = true does not work with a mirror of /data: remove the mirror"));
            return;
        }
        match Disks::open_pair(nvme, secondary) {
            Ok((disks, store)) => (String::from("NVMe /data mirror"), disks, store),
            Err(error) => {
                log!(
                    "volume",
                    "cannot open NVMe mirror: {error:?}; /data is in memory only"
                );
                return;
            }
        }
    } else {
        let Some((name, disk, store)) = select_single(nvme) else {
            return;
        };
        (name, Disks::One(disk), store)
    };
    start(&name, disks, store, None);
}

/// Файлы тома — в память, и дальше его ведёт задача фиксаций.
fn start(name: &str, disks: Disks, mut store: Store, open: Option<open::Open>) {
    if store.rolled_back() {
        crate::metrics::VOL_ROLLED_BACK.set(1);
        log!(
            "volume",
            "ERROR: {name}: the newest state is damaged, the previous one is mounted: the last commit is lost"
        );
    }
    let leaves = (crate::memory::heap_size() as usize / 128 / BLOCK).clamp(64, 1024);
    store.set_node_cache(8 * leaves);
    let mut st = State {
        store: Box::new(store),
        disks,
        files: BTreeMap::new(),
        shares: Vec::new(),
        torn: false,
        part: false,
        kernel_saved: false,
        half: false,
        lost: false,
        leaves,
        unsealed: None,
        open,
    };
    let started = crate::time::uptime_us();
    match load(&mut st) {
        Ok((names, bytes)) => {
            let (blocks, used) = st.store.capacity();
            crate::metrics::VOL_BLOCKS.set(blocks);
            crate::metrics::VOL_USED_BLOCKS.set(used);
            log!(
                "volume",
                "{name}: generation {}, {names} names, {} KiB of files, {} of {} MiB used, read in {} ms, mounted on {MOUNT}",
                st.store.generation(),
                bytes / 1024,
                mib(used),
                mib(blocks),
                (crate::time::uptime_us() - started) / 1000
            );
            crate::crash::attach(&mut st.disks.device());
            if let Disks::One(disk) = &st.disks {
                blk::activate(disk.clone());
            }
            GENERATION.store(st.store.generation(), Ordering::Release);
            MOUNTED.store(true, Ordering::Release);
            storage::mounted("volume", MOUNT, st.open.is_some());
            crate::executor::spawn(committer(st));
            crate::logfile::start(blocks * BLOCK as u64);
            crate::accesslog::start(blocks * BLOCK as u64);
            crate::executor::spawn(crate::logrotate::keeper());
        }
        Err(e) => {
            log!("volume", "{name}: cannot load into memory: {e}");
            // Служебные файлы уже показаны, а писать их некому.
            if st.open.is_some() {
                MOUNTED.store(false, Ordering::Release);
                storage::refuse("volume", alloc::format!("{MOUNT} is not loaded: {e}"));
            }
        }
    }
}

fn select_single(nvme: crate::nvme::Selection) -> Option<(String, blk::Device, Store)> {
    // Диск NVMe для /data не попадает в список дисков для выпусков
    // и автоматической разметки. При ошибке выбора /data остаётся в памяти.
    let (candidates, allow_format) = match nvme {
        Some(Ok((disk, format))) => (
            alloc::vec![blk::Found {
                name: alloc::string::String::from("NVMe /data"),
                disk: blk::Device::Nvme(disk),
            }],
            format,
        ),
        Some(Err(e)) => {
            log!("volume", "NVMe /data: {e}; /data is in memory only");
            return None;
        }
        None => (blk::disks(), true),
    };
    let mut chosen = None;
    // Шифрованный том: смонтирует [`unlock`].
    let mut held = false;
    // Имя, диск и начата ли на нём разметка.
    let mut blank: Option<(String, blk::Device, bool)> = None;
    // Диск, на котором, может быть, и лежит том.
    let mut broken: Option<String> = None;
    let shared = nvme_given(&candidates);
    let mut rest = Vec::new();
    for found in candidates {
        let (name, mut disk) = (found.name, found.disk);
        if chosen.is_some() || held {
            rest.push(blk::Found { name, disk });
            continue;
        }
        match Store::probe(&mut disk) {
            Ok(Probe::Store { role, guard: CIPHER, generation, .. }) if role == storage::DATA => {
                match open::hold(name.clone(), disk.clone(), generation) {
                    Ok(()) => {
                        held = true;
                        continue;
                    }
                    Err(e) => {
                        log!("volume", "{name}: damaged encrypted volume ({e:?}): left alone");
                        broken = Some(name.clone());
                    }
                }
            }
            Ok(probe) if disks::ours(&probe) => match Store::mount_as(&mut disk, storage::DATA, guard(storage::DATA)) {
                Ok(Some(store)) => {
                    chosen = Some((name, disk, store));
                    continue;
                }
                Ok(None) => {}
                Err(e) => {
                    log!("volume", "{name}: damaged volume ({}): left alone", storage::unread(e));
                    broken = Some(name.clone());
                }
            },
            Ok(Probe::Damaged) => {
                log!("volume", "{name}: all superblocks are damaged: left alone");
                broken = Some(name.clone());
            }
            Ok(Probe::Started) if allow_format && blank.as_ref().is_none_or(|(.., started)| !started) => {
                // Начатая разметка важнее просто пустого диска: на ней уже ключи.
                if let Some((name, disk, _)) = blank.replace((name, disk, true)) {
                    rest.push(blk::Found { name, disk });
                }
                continue;
            }
            Ok(Probe::Started) => log!("volume", "{name}: an unfinished encrypted volume: left alone"),
            Ok(Probe::Blank) if !allow_format => {
                log!("volume", "{name}: blank disk and format not enabled");
            }
            Ok(Probe::Blank) if blank.is_none() => {
                blank = Some((name, disk, false));
                continue;
            }
            // Хранилище `/db`.
            Ok(Probe::Blank | Probe::Store { .. }) => {}
            Ok(Probe::Unfinished { .. }) => {
                log!("volume", "{name}: an unfinished mirror copy: left alone");
            }
            Ok(Probe::Other) if storage::marked(&mut disk, b"WSOSVOL1") => {
                log!(
                    "volume",
                    "WARNING: {name}: the volume format before 2026-12-21 is not supported: export it with the previous release, wipe the disk, import"
                );
                broken = Some(name.clone());
            }
            Ok(Probe::Other) => log!("volume", "{name}: not a WS-OS volume: left alone"),
            Err(Error::Invalid(_)) => log!(
                "volume",
                "{name}: {} MiB is too small for a volume, {} MiB needed: left alone",
                mib(wsos_store::Disk::blocks(&disk)),
                mib(MIN_BLOCKS)
            ),
            Err(e) => {
                log!("volume", "{name}: cannot read ({}): left alone", storage::unread(e));
                broken = Some(name.clone());
            }
        }
        rest.push(blk::Found { name, disk });
    }
    let done = chosen.is_some() || held;
    if !done {
        blank = spared("volume", blank, broken.as_deref());
    }
    // Остальные диски — хранилищу `/files`.
    if shared {
        if done
            && let Some((name, disk, _)) = blank.take()
        {
            rest.push(blk::Found { name, disk });
        }
        blk::give_back(rest);
    }
    if held {
        return None;
    }
    match (chosen, blank) {
        (Some(c), _) => Some(c),
        (None, Some((name, disk, started))) if started || storage::encrypt() => {
            open::hold_blank(name, disk);
            None
        }
        (None, Some((name, mut disk, _))) => {
            match Store::format_as(&mut disk, Box::new(Sum), storage::DATA) {
                Ok(store) => {
                    log!("volume", "{name}: blank disk formatted");
                    Some((name, disk, store))
                }
                Err(e) => {
                    log!("volume", "{name}: format failed: {e:?}");
                    None
                }
            }
        }
        (None, None) => {
            log!(
                "volume",
                "volume = true, but there is no WS-OS volume and no blank disk: {MOUNT} is in memory only"
            );
            None
        }
    }
}

/// Пустой диск — под разметку, если рядом нет диска `broken`, который
/// может быть нашим: иначе машина молча начала бы с пустого хранилища, а
/// данные лежали бы рядом (аудит 21 декабря 2026, Х-2). Такой пустой диск не
/// достаётся и остальным хранилищам.
pub fn spared<T: DiskName>(
    subsystem: &'static str,
    blank: Option<T>,
    broken: Option<&str>,
) -> Option<T> {
    let Some(broken) = broken else { return blank };
    if let Some(disk) = blank {
        log!(
            subsystem,
            "ERROR: {}: blank, but not formatted: the data may be on {broken}, which is not usable. Repair it, or detach or wipe it to start with an empty disk",
            disk.name()
        );
    }
    None
}

pub trait DiskName {
    fn name(&self) -> &str;
}

impl DiskName for (String, blk::Device, bool) {
    fn name(&self) -> &str {
        &self.0
    }
}

impl DiskName for blk::Found {
    fn name(&self) -> &str {
        &self.name
    }
}

/// Диски из общего списка, а не назначенный NVMe.
fn nvme_given(candidates: &[blk::Found]) -> bool {
    !candidates
        .iter()
        .any(|f| matches!(f.disk, blk::Device::Nvme(_)))
}

/// Файлы тома — в дерево под `/data`. Возвращает число имён и объём файлов.
fn load(st: &mut State) -> Result<(usize, u64), &'static str> {
    const NO_MEMORY: &str = "out of memory for files";
    let mut names = names::walk(&st.store).map_err(|_| NO_MEMORY)?;
    // Родитель раньше детей: путь каталога — префикс путей в нём.
    names.sort();
    let mut links: BTreeMap<u32, String> = BTreeMap::new();
    let mut bytes = 0;
    let started = crate::time::uptime_us();
    let mut next_report = 64u64 << 20;
    let mut read_errors = 0;
    // Файлы — по порядку на диске, а не имён: соседние блоки уходят диску
    // одним запросом.
    let mut order: Vec<(u64, u32, &String)> = Vec::new();
    for (path, id) in &names {
        let r = st.store.row(*id).map_err(|_| "damaged catalogue")?;
        if r.kind != Kind::Dir {
            order.push((st.store.place(*id), *id, path));
        }
    }
    order.sort_unstable();
    let mut ahead: BTreeMap<u32, _> = BTreeMap::new();
    let mut asked = 0;
    for (n, &(_, ref id, path)) in order.iter().enumerate() {
        let r = st.store.row(*id).map_err(|_| "damaged catalogue")?;
        if st.files.contains_key(id) {
            continue;
        }
        if n >= asked {
            let next = order[n..].iter().map(|&(_, id, _)| id);
            let (seen, list) = upkeep::together(next, |id| st.store.row(id).map_or(0, |r| r.len));
            asked = n + seen;
            ahead = st.store.read_files(&mut st.disks, &list).into_iter().collect();
        }
        let m = MemFile::new(&[]).map_err(|_| NO_MEMORY)?;
        // Длину ссылки с диска проверить до выделения памяти под неё.
        let long = r.kind == Kind::Link && r.len > MAX_PATH as u64;
        let put = |page: u64, data: &Block| {
            let at = page * BLOCK as u64;
            let n = (r.len - at).min(BLOCK as u64) as usize;
            match m.write_at(Some(at), &data[..n]) {
                Ok(end) if end == at + n as u64 => Ok(()),
                _ => Err(Error::NoMemory),
            }
        };
        // Разреженный файл с машины побольше: один он не должен оставить без
        // тома все программы.
        let unread = r.kind == Kind::File && r.len > fs::mem_limit();
        let long_own = r.kind == Kind::File
            && path.strip_prefix(KERNEL_DIR).is_some_and(|name| too_long(name, r.len));
        let read = if long {
            Err(Error::Corrupt("link length"))
        } else if long_own {
            Err(Error::Corrupt("longer than a file of the kernel may be"))
        } else if unread {
            Err(Error::Corrupt("longer than files may be with the memory of this machine"))
        } else if let Some(pages) = ahead.remove(id) {
            pages.iter().try_for_each(|(page, data)| put(u64::from(*page), data))
        } else {
            upkeep::load(&mut st.store, &mut st.disks, *id, put)
        };
        let mut broken = match read {
            Ok(()) => None,
            Err(Error::NoMemory) => return Err(NO_MEMORY),
            Err(Error::Corrupt(why)) => Some(why),
            Err(_) => {
                read_errors += 1;
                if read_errors > MAX_READ_ERRORS {
                    return Err("read error");
                }
                Some("read error")
            }
        };
        if r.kind == Kind::Link {
            let mut text = alloc::vec![0; if broken.is_none() { r.len as usize } else { 0 }];
            m.read_at(0, &mut text);
            let text = String::from_utf8(text).unwrap_or_else(|_| {
                broken = Some("not UTF-8");
                String::new()
            });
            if let Some(why) = broken {
                log!("volume", "ERROR: link {}: {why}: it leads nowhere", path.escape_debug());
            }
            // Имя остаётся: прочесть по нему нечего, удалить можно.
            links.insert(*id, if broken.is_some() { String::from(DAMAGED_LINK) } else { text });
            continue;
        }
        if unread || long_own {
            m.set_unread(r.len);
        } else {
            m.extend(r.len).map_err(|_| NO_MEMORY)?;
        }
        if let Some(why) = broken {
            mark_damaged(*id, path, &m, why);
        }
        // С диска — не изменения.
        m.freeze(false);
        m.thaw(true);
        m.set_times(upkeep::times(&r));
        bytes += r.len;
        if bytes >= next_report {
            next_report = bytes + (64 << 20);
            log!(
                "volume",
                "loading: {} MiB in {} ms",
                bytes >> 20,
                (crate::time::uptime_us() - started) / 1000
            );
        }
        st.files.insert(*id, m);
    }
    // Служебные файлы ставятся только после всех имён: том, загрузка
    // которого оборвалась, не должен успеть подменить ключи и правила
    // (аудит 2026-12-14, п. 2.6); имена программ при отказе убираются.
    let mut kernel_files: Vec<(String, Arc<MemFile>)> = Vec::new();
    let areas = Areas::of_manifest();
    let mut said = Vec::new();
    fs::with(crate::apps::live(), |t| -> Result<(), &'static str> {
        let _ = t.remove(MOUNT, true);
        let fresh = |t: &mut fs::Tree| {
            if t.lookup("/", MOUNT, false).is_err() {
                t.insert(String::from(MOUNT), TreeKind::Dir, 0o40755)
                    .map_err(|_| "cannot create /data")?;
            }
            Ok(())
        };
        fresh(t)?;
        // Имена тома — сверх запаса узлов программ (аудит 2026-12-14, п. 2.6).
        t.grow_node_limit(names.len());
        let r = (|| {
            let mut times = Vec::new();
            for (path, id) in &names {
                let row = st.store.row(*id).map_err(|_| "damaged catalogue")?;
                // Служебные файлы ядра — не в дереве программ.
                if let Some(rest) = path.strip_prefix(KERNEL_DIR) {
                    if let Some(m) = st.files.get(id) {
                        kernel_files.push((String::from(rest), m.clone()));
                    }
                    continue;
                }
                if path == KERNEL_DIR.trim_end_matches('/') {
                    continue;
                }
                let full = alloc::format!("{MOUNT}/{path}");
                let kind = match st.files.get(id) {
                    Some(m) => TreeKind::Mem(m.clone()),
                    None => {
                        times.push((full.clone(), upkeep::times(&row)));
                        match links.get(id) {
                            Some(to) => TreeKind::Symlink(to.clone()),
                            None => TreeKind::Dir,
                        }
                    }
                };
                t.insert(full, kind, row.mode)
                    .map_err(|_| "cannot insert a name")?;
            }
            // После всех имён: вставка меняет метки каталога над ней.
            for (path, times) in times {
                t.set_times(&path, times);
            }
            // Номер — после содержимого: прочитанное с диска не изменения.
            for (id, m) in &st.files {
                if !m.set_id(*id) {
                    return Err(NO_MEMORY);
                }
            }
            Ok(())
        })();
        if r.is_err() {
            let _ = t.remove(MOUNT, true);
            fresh(t)?;
            return r;
        }
        // Дальше дерево помнит, какие имена менялись.
        t.watch(MOUNT);
        said = areas.lay_out(t);
        r
    })
    .map_err(|_| "no root tree")??;
    Areas::report(said);
    fs::adopt_areas(crate::apps::live());
    if st.open.is_some() {
        kernel_files.retain(|(name, _)| open::logged(name));
    }
    KERNEL_FILES.lock().append(&mut kernel_files);
    Ok((names.len(), bytes))
}

/// Области программ в `/data` по манифесту (`Process::area`,
/// `fs::areas`): какие создать и кому отдать файлы тома, записанного до
/// частных `/data` (тогда все программы видели один общий `/data`).
pub(crate) struct Areas {
    all: Vec<String>,
    /// Хозяин прежнего каталога `acme`: программа с `acme = true`
    /// (`wsos-acme` хранит там ключ аккаунта).
    acme: Option<String>,
    /// Хозяин остальных прежних файлов: первая программа с портом, кроме
    /// клиента ACME (приложение); без такой — первая программа, без
    /// программ — первое задание. `None` — процессов нет: том не
    /// раскладывается (иначе `.apps` пометил бы его разложенным, а файлы
    /// остались бы в корне).
    main: Option<String>,
}

impl Areas {
    /// Из манифеста; берётся до блокировки дерева.
    pub(crate) fn of_manifest() -> Self {
        let Some(m) = crate::apps::get() else {
            return Self {
                all: Vec::new(),
                acme: None,
                main: None,
            };
        };
        let area = |p: &wsos_manifest::Program| String::from(p.process.area.as_str());
        let service =
            |p: &&wsos_manifest::Program| !p.acme && !p.tls && !p.notify && p.control.is_none();
        let main = m
            .programs
            .iter()
            .filter(service)
            .find(|p| p.port.is_some())
            .or_else(|| m.programs.iter().find(service))
            .or(m.programs.first())
            .map(area);
        let all: Vec<String> = m.areas().into_iter().map(String::from).collect();
        let main = main.or_else(|| all.first().cloned());
        Self {
            all,
            acme: m.programs.iter().find(|p| p.acme).map(area),
            main,
        }
    }

    /// Раскладывает `/data` дерева `t` (взгляд ядра, без подмен): том без
    /// `/data/.apps` записан до частных `/data` — его имена верхнего уровня
    /// переносятся в область хозяина ([`Areas::acme`], [`Areas::main`]);
    /// затем создаются недостающие области манифеста. Возвращает строки
    /// для лога (пишутся после блокировки дерева): без области программа не
    /// запустится (`apps::start`), данные не теряются.
    #[must_use]
    pub(crate) fn lay_out(&self, t: &mut fs::Tree) -> Vec<String> {
        let mut said = Vec::new();
        let top = alloc::format!("{MOUNT}/{}", fs::AREAS);
        let mkdir = |t: &mut fs::Tree, path: &str, mode: u32| {
            if t.lookup("/", path, false).is_err() {
                let _ = t.insert(String::from(path), TreeKind::Dir, fs::S_IFDIR | mode);
            }
        };
        let legacy = self.main.is_some()
            && t.lookup("/", MOUNT, false).is_ok()
            && t.lookup("/", &top, false).is_err();
        if legacy {
            let old: Vec<String> = t.list(MOUNT).into_iter().map(|(name, _)| name).collect();
            if !old.is_empty() {
                mkdir(t, &top, 0o700);
            }
            for name in old {
                let owner = match (&self.acme, name.as_str()) {
                    (Some(a), "acme") => Some(a),
                    _ => self.main.as_ref(),
                };
                let Some(owner) = owner else {
                    said.push(alloc::format!(
                        "WARNING: {MOUNT}/{name}: no program to own it, left as is"
                    ));
                    continue;
                };
                let dir = alloc::format!("{top}/{owner}");
                mkdir(t, &dir, 0o755);
                let (from, to) = (
                    alloc::format!("{MOUNT}/{name}"),
                    alloc::format!("{dir}/{name}"),
                );
                said.push(match t.rename(&from, &to, true) {
                    Ok(()) => {
                        alloc::format!("{from} moved to {to}: each program has its own {MOUNT}")
                    }
                    Err(e) => alloc::format!("WARNING: {from} not moved to {to} (error {e})"),
                });
            }
        }
        if t.lookup("/", MOUNT, false).is_ok() && !self.all.is_empty() {
            mkdir(t, &top, 0o700);
            for a in &self.all {
                mkdir(t, &alloc::format!("{top}/{a}"), 0o755);
            }
        }
        said
    }

    /// Строки [`Areas::lay_out`] — в лог.
    pub(crate) fn report(said: Vec<String>) {
        for line in said {
            log!("volume", "{line}");
        }
    }
}

/// Фиксирует изменения тома; `Ok` — они на диске. Без тома — `Ok`.
/// Ждёт первой фиксации, начатой после вызова.
pub async fn sync() -> Result<(), i64> {
    synced(|c| c.ok).await
}

/// Файлов программ в памяти нет или они не те, что на диске, и до перезагрузки
/// записываются только служебные файлы ядра.
pub fn abandoned() -> bool {
    commit::abandoned()
}

/// То же, и диск отказал: не записываются и они.
pub fn stuck() -> bool {
    commit::stuck()
}

/// То же для служебных файлов ядра: данные программ, которые том не принял,
/// отзыву ключа или новым правилам не помеха.
async fn sync_kernel() -> Result<(), i64> {
    synced(|c| c.kernel_ok).await
}

async fn synced(ok: fn(&Ctl) -> u64) -> Result<(), i64> {
    if !MOUNTED.load(Ordering::Acquire) {
        return Ok(());
    }
    let need = request();
    poll_fn(|cx| {
        let mut c = CTL.lock();
        if c.finished >= need {
            // Удачная фиксация с номером не меньше нужного покрывает вызов.
            return Poll::Ready(if ok(&c) >= need { Ok(()) } else { Err(c.error) });
        }
        if !c.waiters.iter().any(|w| w.will_wake(cx.waker())) {
            c.waiters.push(cx.waker().clone());
        }
        Poll::Pending
    })
    .await
}

/// Порция несохранённого в общей фиксации, по скорости диска.
static PACE: IrqMutex<Pace> = IrqMutex::new("volume pace", Pace::new());

/// Сколько области можно записать сейчас, пока фиксации ждут соседи: остаток
/// порции, не меньше страницы; `None` — не делится.
pub fn write_step(owner: &fs::DataOwner) -> Option<u64> {
    (mounted() && owner.neighbours().1).then(|| {
        let step = PACE.lock().step(true, fs::DataOwner::writers(), crate::time::uptime_us());
        step.saturating_sub(owner.fresh()).max(BLOCK as u64)
    })
}

/// Накопила ли область порцию; `Some(ждут ли фиксации соседи)` — накопила.
fn over_step(owner: &fs::DataOwner) -> Option<bool> {
    // Меньшей порции не бывает.
    if owner.fresh() < pace::STEP_MIN {
        return None;
    }
    let (any, waiting) = owner.neighbours();
    let writers = fs::DataOwner::writers();
    (any && owner.fresh() >= PACE.lock().step(waiting, writers, crate::time::uptime_us())).then_some(waiting)
}

/// Придётся ли записи в файл области ждать ([`admit`]).
pub fn must_wait(owner: &fs::DataOwner) -> bool {
    mounted() && over_step(owner).is_some()
}

/// Перед записью в файл области. Несохранённого у области набралось на
/// порцию — сначала оно уходит на диск: фиксация общая, и `fsync` соседа
/// ждал бы записи всего накопленного. Пока соседи фиксации ждут, порции ещё
/// и оплачиваются временем. После ожидания — проверка снова: порцию мог
/// занять другой поток программы, и сотня потоков не пишет сотню порций.
/// Каждая фиксация счёт несохранённого обнуляет, а на ошибке ожидание
/// кончается: запись продвигается. Единственной области ограничений нет.
pub async fn admit(owner: &fs::DataOwner) {
    if !mounted() {
        return;
    }
    let mut held = false;
    loop {
        let Some(waiting) = over_step(owner) else {
            return;
        };
        if !core::mem::replace(&mut held, true) {
            crate::metrics::VOL_WRITES_HELD.inc();
        }
        settle_up(owner, waiting).await;
        // Ошибку диска узнает `fsync` самой программы.
        if sync().await.is_err() {
            return;
        }
    }
}

/// `fsync` программы с областью `owner`.
pub async fn sync_for(owner: &fs::DataOwner) -> Result<(), i64> {
    if abandoned() {
        return Err(-5); // EIO: на диск это уже не попадёт
    }
    if mounted() {
        owner.note_sync();
        // Массовая запись не обходит оплату своим `fsync`; короткие
        // транзакции время диска не тратят и не ждут.
        if owner.fresh() > pace::SMALL {
            settle_up(owner, owner.neighbours().1).await;
        }
    }
    sync().await
}

/// Записи в файл области не хватило места: `true` — фиксация могла его
/// вернуть, и запись стоит повторить. Удалённый файл числится за областью, пока
/// его удаление не на диске, и без ожидания программа, которая удалила старое
/// и сразу пишет новое, получала бы `ENOSPC`, хотя место уже её. Так же
/// отвечает ext4. Имена не менялись и фиксация не идёт — возвращать нечего, и
/// отказ сразу.
pub async fn make_room(owner: &fs::DataOwner) -> bool {
    let due = || {
        let c = CTL.lock();
        c.started > c.finished
    };
    let renamed = || fs::with(crate::apps::live(), |t| t.changes() > 0).unwrap_or(false);
    mounted() && (due() || renamed()) && sync_for(owner).await.is_ok()
}

async fn settle_up(owner: &fs::DataOwner, waiting: bool) {
    let us = owner.unpaid_us();
    if waiting && us != 0 {
        crate::timer::sleep_ms(us.div_ceil(1000)).await;
    }
}

/// Фиксация с данными `shares` заняла `us`: порция — по скорости диска,
/// время — на счёт тех, чьих данных в ней много.
fn account(shares: &[(Arc<fs::DataOwner>, u64)], us: u64) {
    #[cfg(feature = "save-race-test")]
    {
        let race = shares.iter().find(|(o, _)| o.is("race")).map_or(0, |(_, n)| *n);
        log!("volume", "save-race-test: a commit counts {race} pages");
    }
    let total: u64 = shares.iter().map(|(_, n)| n).sum();
    PACE.lock().committed(total * BLOCK as u64, us, crate::time::uptime_us());
    for (owner, n) in shares {
        if n * BLOCK as u64 > pace::SMALL {
            owner.pay(us * n / total);
        }
    }
}

/// Просит фиксацию, не дожидаясь её (`msync` с `MS_ASYNC`); номер нужной.
pub fn request() -> u64 {
    let mut c = CTL.lock();
    let need = c.started + 1;
    c.wanted = c.wanted.max(need);
    if let Some(w) = c.committer.take() {
        w.wake();
    }
    need
}

/// Начинает фиксацию, если её просили; её номер.
fn begin() -> Option<u64> {
    let mut c = CTL.lock();
    if c.wanted <= c.started {
        return None;
    }
    c.started += 1;
    Some(c.started)
}

/// Фиксация `seq` закончена; `kernel` — служебные файлы записаны, даже если
/// остальное — нет.
fn end(seq: u64, result: Result<(), Error>, kernel: bool) {
    let waiters = {
        let mut c = CTL.lock();
        c.finished = seq;
        if result.is_ok() || kernel {
            c.kernel_ok = seq;
        }
        match result {
            Ok(()) => c.ok = seq,
            Err(e) => c.error = errno(e),
        }
        core::mem::take(&mut c.waiters)
    };
    for w in waiters {
        w.wake();
    }
}

/// Начатая работа и кто ждёт её конца.
type Running = (upkeep::Job, Option<Arc<Answer>>);

fn reply(answer: Option<Arc<Answer>>, result: Result<Reply, Error>) {
    let Some(answer) = answer else { return };
    let waiter = {
        let mut answer = answer.lock();
        answer.0 = Some(result);
        answer.1.take()
    };
    if let Some(waiter) = waiter {
        waiter.wake();
    }
}

/// Один запрос или порции начатой работы, пока не прошло `share_us`; `false` —
/// делать нечего.
async fn upkeep_turn(
    st: &mut State,
    running: &mut Option<Running>,
    later: &mut VecDeque<(Request, Option<Arc<Answer>>)>,
    share_us: u64,
) -> bool {
    let next = if running.is_none() && !later.is_empty() {
        later.pop_front()
    } else {
        let next = REQUESTS.lock().pop_front();
        match next {
            Some(r) if running.is_some() && upkeep::queued(&r.0) => {
                later.push_back(r);
                None
            }
            next => next,
        }
    };
    if let Some((request, answer)) = next {
        let quiet = matches!(request, Request::Join);
        match upkeep::serve(st, request).await {
            Ok(Err(job)) => *running = Some((job, answer)),
            Ok(Ok(done)) => reply(answer, Ok(done)),
            Err(error) => {
                if quiet {
                    log!(
                        "volume",
                        "initial mirror synchronization deferred: {error:?}"
                    );
                }
                reply(answer, Err(error));
            }
        }
    } else if running.is_some() {
        let until = crate::time::uptime_us() + share_us;
        while let Some((mut job, answer)) = running.take() {
            match upkeep::step(st, &mut job).await {
                Ok(None) => *running = Some((job, answer)),
                Ok(Some(done)) => reply(answer, Ok(done)),
                Err(error) => {
                    if matches!(job, upkeep::Job::Join { .. }) {
                        log!("volume", "mirror synchronization stopped: {error:?}");
                    }
                    reply(answer, Err(error));
                }
            }
            // Порции не занимают процессор подряд.
            crate::user::yield_now().await;
            if crate::time::uptime_us() >= until {
                break;
            }
        }
    } else {
        return false;
    }
    commit::settle(st).await;
    true
}

/// Дольше фиксация обслуживания не ждёт: тома одного хватает на обоих.
const SHARE_MOST_US: u64 = 10_000;

/// Задача фиксаций: по запросу или раз в [`COMMIT_PERIOD_MS`].
async fn committer(mut st: State) {
    commit::settle(&mut st).await;
    if st.disks.pair().is_some_and(|p| !p.in_sync()) && !st.disks.held() {
        post(Request::Join, None);
    }
    // Диск вырос, пока машина была выключена.
    if st.disks.pair().is_none_or(disks::Pair::in_sync)
        && let Err(error) = upkeep::grow(&mut st).await
    {
        log!("volume", "cannot check the disk for new space: {error:?}");
    }
    // Выгрузка, которую оборвал сбой, своего снимка не удалила.
    for snapshot in st.store.snapshots() {
        if snapshot.name.starts_with(archive::TEMPORARY) {
            post(Request::Drop(snapshot.name.clone()), None);
        }
    }
    let period_us = COMMIT_PERIOD_MS * 1000;
    let mut due = crate::time::uptime_us() + period_us;
    let mut tidied = due;
    let mut share_us = 0;
    let mut running: Option<Running> = None;
    let mut later = VecDeque::new();
    loop {
        if running.is_none() && later.is_empty() {
            let wanted = poll_fn(|cx| {
                let mut c = CTL.lock();
                if c.wanted > c.started || !REQUESTS.lock().is_empty() {
                    return Poll::Ready(());
                }
                c.committer = Some(cx.waker().clone());
                Poll::Pending
            });
            let left = due.saturating_sub(crate::time::uptime_us()).div_ceil(1000);
            embassy_futures::select::select(wanted, crate::timer::sleep_ms(left)).await;
        }
        let worked = upkeep_turn(&mut st, &mut running, &mut later, share_us).await;
        // Обслуживание не должно фиксировать том на каждой порции.
        let wanted = {
            let c = CTL.lock();
            c.wanted > c.started
        };
        if worked && !wanted && crate::time::uptime_us() < due {
            continue;
        }
        due = crate::time::uptime_us() + period_us;
        let seq = {
            let mut c = CTL.lock();
            c.started += 1;
            c.started
        };
        let started = crate::time::uptime_us();
        // Под потоком фиксаций между двумя — одна доля работы: треть времени
        // тома. По одной порции удаление снимка шло бы минутами.
        let (writes, flushes) = (
            crate::metrics::VOL_WRITES.get(),
            crate::metrics::VOL_FLUSHES.get(),
        );
        st.kernel_saved = false;
        let result = commit::commit(&mut st).await;
        share_us = ((crate::time::uptime_us() - started) / 2).min(SHARE_MOST_US);
        commit::settle(&mut st).await;
        let shares = core::mem::take(&mut st.shares);
        if result.is_err() {
            fs::restore_fresh(&shares);
        }
        if let Ok(true) = result {
            let us = crate::time::uptime_us() - started;
            account(&shares, us);
            crate::metrics::VOL_COMMITS.inc();
            crate::metrics::VOL_COMMIT_US_MAX.max(us);
            commit::space(&st.store);
            if us > 100_000 {
                log!(
                    "volume",
                    "slow commit: {} ms, {} blocks written, {} flushes",
                    us / 1000,
                    crate::metrics::VOL_WRITES.get() - writes,
                    crate::metrics::VOL_FLUSHES.get() - flushes
                );
            }
        }
        match result {
            Ok(_) => FAILING_SINCE.store(0, Ordering::Relaxed),
            Err(Error::Io | Error::Corrupt(_)) => {
                let _ = FAILING_SINCE.compare_exchange(
                    0,
                    started.max(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
            }
            // Нехватка места и памяти — свои причины (`volume-full`).
            Err(_) => {}
        }
        // О запрете записи сказано при монтировании: не повторять каждый период.
        if let Err(e) = result
            && !st.disks.held()
        {
            let ms = (crate::time::uptime_us() - started) / 1000;
            log!("volume", "commit failed: {e:?} ({ms} ms)");
        }
        end(seq, result.map(|_| ()), core::mem::take(&mut st.kernel_saved));
        // Пока идёт выгрузка или удаление снимка, блоки держат они.
        let now = crate::time::uptime_us();
        if let Ok(changed) = result
            && running.is_none()
            && now >= tidied
        {
            tidied = now + period_us;
            if let Err(e) = commit::tidy(&mut st, !changed).await {
                log!("volume", "cannot free the space of deleted files: {e:?}");
            }
        }
    }
}
