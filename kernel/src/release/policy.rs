//! Годится ли подписанный выпуск этому серверу. Подпись доказывает издателя,
//! но не то, что он вправе менять и для какого сервера собирал. Диск выпусков
//! может переписать и тот, у кого входа на сервер нет, поэтому одни и те же
//! правила действуют и в `release set`, и при загрузке слота, и в `release
//! live`, и при выборе ядер, которым открывается ключ хранилища:
//!
//! - выпуск назначен этому серверу (`release_target`);
//! - `profile = "unrestricted"` приносит только образ;
//! - ключ только для кода (`release/code.pub`) не меняет прав и ядра;
//! - ядро выпуска не старее записанной на томе эпохи безопасности;
//! - ядро выпуска не подписано ключом, отозванным на томе ([`REVOKED_FILE`]).
//!
//! С чем сравнивать выпуск ключа кода, при загрузке уже неизвестно: прежний
//! манифест лежит на том же диске. Поэтому принятое `release set` записано на
//! томе ([`ACCEPTED_FILE`]). Без записи годится лишь то, что повторяет образ:
//! его манифест и его ядро.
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
use wsos_manifest::Manifest;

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

/// Повторяет ли выпуск образ: тот же манифест и ядро образа.
pub(super) fn as_image(m: &Manifest, own_kernel: bool) -> bool {
    !own_kernel && wsos_manifest::rights::code_only(*IMAGE.lock(), m).is_ok()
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
        Early::Absent => false,
        // Том новее этого ядра или сбоит: решит проверка после монтирования.
        Early::Unread => true,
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
    // Запертая машина подписи не проверит, но программы запустит: выпуск был
    // принят, если так говорит и непроверенный файл.
    let text = if crate::vaultkey::locked() {
        crate::volume::kernel_unchecked(ACCEPTED_FILE)
    } else {
        crate::volume::kernel_file(ACCEPTED_FILE)
    };
    text.is_some_and(|t| parse_hashes(&t).contains(sha256))
}

/// Записывает на том, что `release set` принял выпуск ключа кода. Зовётся до
/// заголовка: слот без записи не загрузился бы.
pub(super) async fn accept(sha256: [u8; 32]) -> Result<(), i64> {
    let slots: Vec<[u8; 32]> = {
        let g = STATE.lock();
        let slots = g.as_ref().map(|st| &st.header.slots);
        slots.into_iter().flatten().filter_map(|s| s.sha256).collect()
    };
    crate::volume::write_kernel_file(ACCEPTED_FILE, || {
        let old = crate::volume::kernel_file(ACCEPTED_FILE).unwrap_or_default();
        let mut all = parse_hashes(&old);
        all.retain(|h| slots.contains(h) && *h != sha256);
        all.push(sha256);
        hashes_text(&all)
    })
    .await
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
        if crate::volume::mounted() {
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
}
