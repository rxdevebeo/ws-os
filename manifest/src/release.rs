//! Выпуски на отдельном диске (`kernel/src/release.rs`): два слота
//! ramdisk-контейнера (`tools/bundle.py`: rootfs, манифест, сайт), подпись
//! выпуска, выбор слота при загрузке и откат.
//!
//! Разметка диска (блоки по 4 КиБ): блок 0 — [`Header`] (первые 512 байт:
//! запись одного сектора атомарна), затем два слота поровну. Первый блок
//! слота — подпись (текст SSHSIG, `ssh-keygen -Y sign -n wsos-release`),
//! дальше — контейнер.
//!
//! Подпись — обычная подпись файла OpenSSH ([`SshSig`]): выпуск подписывают
//! `ssh-keygen -Y sign -f ключ -n wsos-release выпуск.img`, без своего
//! инструмента. Доверенный ключ — `release/ed25519.pub` в секретах образа
//! (не выпуска): выпуск не может сменить ключ, которым его проверяют.
//!
//! Слой базы (`crate::bundle`) лежит не сразу за контейнером, а в конце
//! слота ([`base_at`]): его место не зависит от размера приложения. Заголовок
//! помнит, какая база записана в конце каждого слота ([`Header::bases`]), —
//! выпуск с той же базой пишет только контейнер (килобайты), а не 100 МиБ.
//! В памяти после загрузки — снова [контейнер][база], как в образе.
//!
//! Выбор при загрузке ([`Header::choose`]): новый выпуск (`trial`) пробуется
//! не больше [`MAX_TRIAL_BOOTS`] загрузок; не подтверждён (загрузка не
//! прожила `HEALTHY_MS`, `kernel/src/boot.rs`) — снова действующий
//! (`active`), а без него — контейнер образа. Подтверждённый выпуск
//! становится действующим.

use crate::hardware::{self, Stamp};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

pub const MAGIC: &[u8; 8] = b"WSOSREL1";
/// Пространство имён подписи (`ssh-keygen -Y sign -n`).
pub const NAMESPACE: &str = "wsos-release";
/// Сколько загрузок пробуется новый выпуск без подтверждения.
pub const MAX_TRIAL_BOOTS: u8 = 2;
/// Размер подписи в первом блоке слота, не больше.
pub const MAX_SIGNATURE: usize = 4096;
/// Конец блока подписи OpenSSH в потоке `release set`.
pub const SIGNATURE_END: &[u8] = b"-----END SSH SIGNATURE-----";

/// Где в начале потока `release set` кончается подпись.
///
/// `Ok(None)` — маркера ещё нет и прочитано не больше блока: нужно ещё.
/// `Ok(Some)` — подпись найдена. В блок слота пишется `stored` байт
/// (`stored <= MAX_SIGNATURE`); контейнер в потоке начинается с `payload_at`
/// (хвостовые переводы строки могут уйти дальше блока и в контейнер не входят).
/// `Err` — маркер кончается за пределами блока или блок уже полон, а маркера нет.
pub fn split_signature(pending: &[u8]) -> Result<Option<SignatureSplit>, &'static str> {
    if let Some(p) = pending
        .windows(SIGNATURE_END.len())
        .position(|w| w == SIGNATURE_END)
    {
        if p + SIGNATURE_END.len() > MAX_SIGNATURE {
            return Err("signature does not fit in the slot block (4096 bytes)");
        }
        let mut payload_at = p + SIGNATURE_END.len();
        while pending
            .get(payload_at)
            .is_some_and(|c| *c == b'\n' || *c == b'\r')
        {
            payload_at += 1;
        }
        return Ok(Some(SignatureSplit {
            stored: payload_at.min(MAX_SIGNATURE),
            payload_at,
        }));
    }
    if pending.len() > MAX_SIGNATURE {
        return Err(
            "stdin must start with the signature (cat release.img.sig release.img | ssh HOST release set)",
        );
    }
    Ok(None)
}

/// Граница подписи в потоке `release set`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureSplit {
    /// Байт, которые помещаются в первый блок слота.
    pub stored: usize,
    /// Смещение контейнера в том же буфере.
    pub payload_at: usize,
}

const ID_LEN: usize = 64;
const NONE: u8 = 0xff;

/// Слот: длина в памяти (контейнер и база; 0 — пуст), SHA-256 контейнера и
/// его подпись для человека (раздел `id`).
///
/// Выпуск определяет `sha256`: его считает ядро по тем же байтам, что
/// проверены подписью, и сверяет при загрузке, подмене на ходу и
/// подтверждении. `id` выбирает издатель, он обрезается до 64 знаков и
/// может совпасть у разных выпусков — только для лога и `release`
/// (аудит 9 декабря 2026, А6). `None` — записан до появления хеша (диск
/// прежней версии): сверять не с чем.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Slot {
    pub len: u64,
    pub id: String,
    pub sha256: Option<[u8; 32]>,
    /// `data_format` и `release_epoch` манифеста выпуска (нет ключа — 0):
    /// по ним откат видит заранее, что прежний выпуск не запустит программ.
    /// `None` — неизвестно (записан до этого поля или манифест не разобран).
    pub floors: Option<Floors>,
    /// Был ли этот выпуск подтверждён: откат ведёт только к такому. `None` —
    /// неизвестно (заголовок записало прежнее ядро).
    pub confirmed: Option<bool>,
}

/// Нижние границы, которые выпуск должен пройти на томе (`apps::format_refusal`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Floors {
    pub data_format: u32,
    pub release_epoch: u32,
    /// Эпоха безопасности ядра выпуска; `None` — ядра в нём нет или
    /// заголовок её не знает.
    pub os_epoch: Option<u32>,
}

/// Первые 16 знаков SHA-256 в шестнадцатеричном виде.
pub fn sha_short(sha256: &[u8; 32]) -> String {
    let mut s = String::new();
    for b in &sha256[..8] {
        s.push_str(&alloc::format!("{b:02x}"));
    }
    s
}

/// Состояние диска выпусков.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Header {
    /// Растёт с каждой записью.
    pub seq: u32,
    /// Действующий (подтверждённый) слот.
    pub active: Option<u8>,
    /// Пробуемый слот и сколько загрузок он уже прошёл.
    pub trial: Option<u8>,
    pub trial_boots: u8,
    /// Пробу отменяет только владелец (`release set --hold`): нездоровая ждёт
    /// его, а не откатывается сама.
    pub trial_hold: bool,
    pub slots: [Slot; 2],
    /// Какая база записана в конце слота и проверена по SHA-256 (не зависит
    /// от того, есть ли в слоте выпуск). `None` — неизвестно.
    pub bases: [Option<crate::bundle::BaseRef>; 2],
    /// Отозванные ключи подписи (`release key revoke`): подписанное ими не
    /// записывается и не загружается, даже если ключ остался в образе.
    pub revoked: [Option<[u8; 32]>; REVOKED_MAX],
}

/// Наибольший номер записи заголовка, которому верят ([`Header::decode`]).
pub const SEQ_MAX: u32 = u32::MAX / 2;

/// Сколько отозванных ключей помнит заголовок. Больше — значит, пора
/// переустановить образ с новыми ключами.
pub const REVOKED_MAX: usize = 4;

/// Смещение базов в заголовке: SHA-256 и длина на слот.
const BASES_AT: usize = 200;
/// Смещение SHA-256 контейнеров слотов (по 32 байта; нули — неизвестен).
const SLOT_SHA_AT: usize = 280;
/// Смещение границ слотов ([`Floors`]): по два u32 на слот, значение + 1
/// (0 — неизвестно, так читаются заголовки прежней версии).
const FLOORS_AT: usize = 344;
/// Смещение отозванных ключей: по 32 байта, нули — пусто.
const REVOKED_AT: usize = 360;
/// Смещение эпох ОС слотов ([`Floors::os_epoch`]): u32 на слот, значение + 1.
const OS_EPOCH_AT: usize = REVOKED_AT + REVOKED_MAX * 32;
/// Смещение признаков [`Slot::confirmed`]: байт на слот, 0 — неизвестно, 1 —
/// нет, 2 — да.
const CONFIRMED_AT: usize = OS_EPOCH_AT + 2 * 4;
const _: () = assert!(CONFIRMED_AT + 2 <= 504);

/// Блоков на базу длиной `len`.
pub fn base_blocks(len: u64) -> u64 {
    len.div_ceil(BLOCK)
}

/// Где база в слоте: номер блока данных (после блока подписи) при
/// `data_blocks` блоках данных. `None` — база не помещается.
pub fn base_at(data_blocks: u64, base_len: u64) -> Option<u64> {
    data_blocks.checked_sub(base_blocks(base_len))
}

/// Помещаются ли контейнер `app_len` и база `base_len` в слот, не задевая
/// друг друга.
pub fn fits(data_blocks: u64, app_len: u64, base_len: u64) -> bool {
    base_at(data_blocks, base_len).is_some_and(|at| app_len.div_ceil(BLOCK) <= at)
}

const BLOCK: u64 = 4096;

/// Что загружать.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    /// Контейнер образа.
    Image,
    /// Слот; `trial` — пробная загрузка нового выпуска.
    Slot { slot: u8, trial: bool },
}

fn fnv(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    })
}

fn slot_of(b: u8) -> Option<u8> {
    (b < 2).then_some(b)
}

impl Header {
    /// Первые 512 байт блока 0. `None` — не диск выпусков или запись
    /// повреждена.
    pub fn decode(b: &[u8]) -> Option<Header> {
        let b = b.get(..512)?;
        if &b[..8] != MAGIC || u32::from_le_bytes(b[8..12].try_into().ok()?) != 1 {
            return None;
        }
        if fnv(&b[..504]) != u64::from_le_bytes(b[504..512].try_into().ok()?) {
            return None;
        }
        let mut slots: [Slot; 2] = Default::default();
        for (i, s) in slots.iter_mut().enumerate() {
            let o = 20 + i * (8 + ID_LEN);
            s.len = u64::from_le_bytes(b[o..o + 8].try_into().ok()?);
            s.id = core::str::from_utf8(&b[o + 8..o + 8 + ID_LEN])
                .ok()?
                .trim_end_matches('\0')
                .chars()
                // Номер печатают в консоль и журнал, а диск могли переписать.
                .map(|c| if c.is_ascii_graphic() { c } else { '?' })
                .collect();
            let sha: [u8; 32] = b[SLOT_SHA_AT + i * 32..SLOT_SHA_AT + (i + 1) * 32]
                .try_into()
                .ok()?;
            s.sha256 = (sha != [0; 32]).then_some(sha);
            let o = FLOORS_AT + i * 8;
            let f = u32::from_le_bytes(b[o..o + 4].try_into().ok()?);
            let e = u32::from_le_bytes(b[o + 4..o + 8].try_into().ok()?);
            let o = OS_EPOCH_AT + i * 4;
            let os = u32::from_le_bytes(b[o..o + 4].try_into().ok()?);
            s.floors = (f != 0 && e != 0).then(|| Floors {
                data_format: f - 1,
                release_epoch: e - 1,
                os_epoch: os.checked_sub(1),
            });
            s.confirmed = match b[CONFIRMED_AT + i] {
                1 => Some(false),
                2 => Some(true),
                _ => None,
            };
        }
        let mut bases = [None, None];
        for (i, base) in bases.iter_mut().enumerate() {
            let o = BASES_AT + i * 40;
            let len = u64::from_le_bytes(b[o + 32..o + 40].try_into().ok()?);
            if len > 0 {
                *base = Some(crate::bundle::BaseRef {
                    sha256: b[o..o + 32].try_into().ok()?,
                    len,
                });
            }
        }
        // Номер растёт на единицу за запись. Такого большого у настоящего
        // заголовка не бывает, а следующая запись обнулила бы его, и новее
        // стала бы прежняя копия.
        let seq = u32::from_le_bytes(b[12..16].try_into().ok()?);
        if seq > SEQ_MAX {
            return None;
        }
        let mut revoked = [None; REVOKED_MAX];
        for (i, r) in revoked.iter_mut().enumerate() {
            let k: [u8; 32] = b[REVOKED_AT + i * 32..REVOKED_AT + (i + 1) * 32]
                .try_into()
                .ok()?;
            *r = (k != [0; 32]).then_some(k);
        }
        Some(Header {
            revoked,
            bases,
            seq,
            active: slot_of(b[16]),
            trial: slot_of(b[17]),
            trial_boots: b[18],
            trial_hold: b[19] == 1,
            slots,
        })
    }

    pub fn encode(&self) -> [u8; 512] {
        let mut b = [0u8; 512];
        b[..8].copy_from_slice(MAGIC);
        b[8..12].copy_from_slice(&1u32.to_le_bytes());
        b[12..16].copy_from_slice(&self.seq.to_le_bytes());
        b[16] = self.active.unwrap_or(NONE);
        b[17] = self.trial.unwrap_or(NONE);
        b[18] = self.trial_boots;
        b[19] = u8::from(self.trial_hold);
        for (i, s) in self.slots.iter().enumerate() {
            let o = 20 + i * (8 + ID_LEN);
            b[o..o + 8].copy_from_slice(&s.len.to_le_bytes());
            // По границе символа: обрезок посреди UTF-8 не разобрал бы
            // `decode`, и диск выпусков перестал бы узнаваться (аудит
            // 2026-12-14, п. 3.4).
            let mut n = s.id.len().min(ID_LEN);
            while !s.id.is_char_boundary(n) {
                n -= 1;
            }
            b[o + 8..o + 8 + n].copy_from_slice(&s.id.as_bytes()[..n]);
            if let Some(sha) = &s.sha256 {
                b[SLOT_SHA_AT + i * 32..SLOT_SHA_AT + (i + 1) * 32].copy_from_slice(sha);
            }
            if let Some(f) = s.floors {
                let o = FLOORS_AT + i * 8;
                b[o..o + 4].copy_from_slice(&f.data_format.saturating_add(1).to_le_bytes());
                b[o + 4..o + 8].copy_from_slice(&f.release_epoch.saturating_add(1).to_le_bytes());
                let os = f.os_epoch.map_or(0, |e| e.saturating_add(1));
                let o = OS_EPOCH_AT + i * 4;
                b[o..o + 4].copy_from_slice(&os.to_le_bytes());
            }
            b[CONFIRMED_AT + i] = s.confirmed.map_or(0, |c| 1 + u8::from(c));
        }
        for (i, base) in self.bases.iter().enumerate() {
            if let Some(r) = base {
                let o = BASES_AT + i * 40;
                b[o..o + 32].copy_from_slice(&r.sha256);
                b[o + 32..o + 40].copy_from_slice(&r.len.to_le_bytes());
            }
        }
        for (i, k) in self.revoked.iter().enumerate() {
            if let Some(k) = k {
                b[REVOKED_AT + i * 32..REVOKED_AT + (i + 1) * 32].copy_from_slice(k);
            }
        }
        let h = fnv(&b[..504]);
        b[504..512].copy_from_slice(&h.to_le_bytes());
        b
    }

    /// Отозван ли ключ подписи.
    pub fn is_revoked(&self, key: &[u8; 32]) -> bool {
        self.revoked.contains(&Some(*key))
    }

    /// Отзыв ключа (заголовок записать). `Err` — список полон.
    pub fn revoke(&mut self, key: [u8; 32]) -> Result<(), &'static str> {
        if self.is_revoked(&key) {
            return Ok(());
        }
        let free = self
            .revoked
            .iter_mut()
            .find(|r| r.is_none())
            .ok_or("the revocation list is full: reinstall the image with new release keys")?;
        *free = Some(key);
        self.seq += 1;
        Ok(())
    }

    /// Выбор при загрузке; меняет счётчик пробных загрузок (заголовок
    /// записать до загрузки слота). Второе значение — строка для лога.
    pub fn choose(&mut self) -> (Choice, Option<String>) {
        if let Some(t) = self.trial {
            if self.trial_boots < MAX_TRIAL_BOOTS && self.slots[usize::from(t)].len > 0 {
                self.trial_boots += 1;
                self.seq += 1;
                return (
                    Choice::Slot {
                        slot: t,
                        trial: true,
                    },
                    None,
                );
            }
            let note = alloc::format!(
                "release {} in slot {} was not confirmed in {} boots: back to {}",
                short(&self.slots[usize::from(t)].id),
                slot_name(t),
                self.trial_boots,
                self.active
                    .map_or(String::from("the image"), |a| alloc::format!(
                        "slot {}",
                        slot_name(a)
                    ))
            );
            self.trial = None;
            self.trial_boots = 0;
            self.trial_hold = false;
            self.seq += 1;
            return (self.active_choice(), Some(note));
        }
        (self.active_choice(), None)
    }

    /// Выбор по заголовку, которому нельзя верить до конца: в нём могла
    /// остаться отменённая проба. Только действующий выпуск; заголовок не
    /// меняется.
    pub fn active_choice(&self) -> Choice {
        match self.active {
            Some(a) if self.slots[usize::from(a)].len > 0 => Choice::Slot {
                slot: a,
                trial: false,
            },
            _ => Choice::Image,
        }
    }

    /// Слот не прошёл проверку при загрузке (подпись, чтение): больше его не
    /// выбирать. От подтверждённого выпуска остаётся SHA-256 ([`Header::lost`]).
    pub fn fail(&mut self, slot: u8) {
        if self.trial == Some(slot) {
            self.trial = None;
            self.trial_boots = 0;
            self.trial_hold = false;
        }
        if self.active == Some(slot) {
            self.active = None;
        }
        let slot_now = &mut self.slots[usize::from(slot)];
        let confirmed = slot_now.confirmed.filter(|c| *c);
        *slot_now = Slot {
            sha256: slot_now.sha256.filter(|_| confirmed.is_some()),
            confirmed,
            ..Slot::default()
        };
        // Не прошла, возможно, база: больше ей не доверять.
        self.bases[usize::from(slot)] = None;
        self.seq += 1;
    }

    /// Подтверждённые выпуски, чьи слоты не прошли проверку: данные на томе —
    /// от них, хотя работает уже другой выпуск.
    pub fn lost(&self) -> impl Iterator<Item = &[u8; 32]> {
        let empty = self.slots.iter().filter(|s| s.len == 0 && s.confirmed == Some(true));
        empty.filter_map(|s| s.sha256.as_ref())
    }

    /// Пробный выпуск проработал без сбоя: он действующий. `false` — пробного
    /// не было.
    pub fn confirm(&mut self, slot: u8) -> bool {
        if self.trial != Some(slot) {
            return false;
        }
        self.active = Some(slot);
        self.slots[usize::from(slot)].confirmed = Some(true);
        self.trial = None;
        self.trial_boots = 0;
        self.trial_hold = false;
        self.seq += 1;
        true
    }

    /// Слот для нового выпуска: не действующий.
    pub fn target(&self) -> u8 {
        match self.active {
            Some(0) => 1,
            _ => 0,
        }
    }

    /// Новый выпуск записан в `slot`: пробовать со следующей загрузки.
    /// `sha256` — контейнера, по тем же байтам, что проверены подписью.
    pub fn stored(&mut self, slot: u8, len: u64, id: &str, sha256: [u8; 32]) {
        self.slots[usize::from(slot)] = Slot {
            len,
            id: {
                // Как в `encode`: не больше `ID_LEN` байт по границе символа,
                // чтобы заголовок в памяти и на диске совпадал.
                let mut n = id.len().min(ID_LEN);
                while !id.is_char_boundary(n) {
                    n -= 1;
                }
                id[..n].to_string()
            },
            sha256: Some(sha256),
            floors: None,
            confirmed: Some(false),
        };
        self.trial = Some(slot);
        self.trial_boots = 0;
        self.trial_hold = false;
        self.seq += 1;
    }

    /// Слот, к которому ведёт [`Header::rollback`], если он переключает на
    /// прежний выпуск (а не отменяет пробу): по нему проверяются границы.
    pub fn rollback_target(&self) -> Option<u8> {
        (self.trial.is_none() && self.active.is_some()).then(|| self.target())
    }

    /// Откат (`release rollback`): идёт или ждёт проба — она отменяется,
    /// следующая загрузка — действующий выпуск; иначе прежний выпуск из
    /// другого слота пробуется со следующей загрузки (не подтвердится — снова
    /// нынешний). Строка — что будет при следующей загрузке.
    pub fn rollback(&mut self) -> Result<String, &'static str> {
        if let Some(t) = self.trial {
            self.cancel();
            return Ok(alloc::format!(
                "trial release {} in slot {} dropped: the next boot runs {}",
                short(&self.slots[usize::from(t)].id),
                slot_name(t),
                self.active
                    .map_or(String::from("the image"), |a| alloc::format!(
                        "slot {}",
                        slot_name(a)
                    ))
            ));
        }
        let Some(current) = self.active else {
            return Err("no release in effect (the image is running): nothing to roll back");
        };
        let other = self.target();
        if self.slots[usize::from(other)].len == 0 {
            return Err("the other slot is empty: nothing to roll back to");
        }
        // Отменённая или неподтвердившаяся проба — не прежний выпуск.
        if self.slots[usize::from(other)].confirmed == Some(false) {
            return Err(
                "the release in the other slot was never confirmed: nothing to roll back to; to try it again: release set",
            );
        }
        self.trial = Some(other);
        self.trial_boots = 0;
        self.trial_hold = false;
        self.seq += 1;
        Ok(alloc::format!(
            "previous release {} in slot {} is tried from the next boot; not confirmed in {} boots — back to slot {}",
            short(&self.slots[usize::from(other)].id),
            slot_name(other),
            MAX_TRIAL_BOOTS,
            slot_name(current)
        ))
    }

    /// Отменить пробу (`release cancel`).
    pub fn cancel(&mut self) -> bool {
        if self.trial.take().is_none() {
            return false;
        }
        self.trial_boots = 0;
        self.trial_hold = false;
        self.seq += 1;
        true
    }
}

pub fn slot_name(s: u8) -> char {
    if s == 0 { 'A' } else { 'B' }
}

/// Первые 16 знаков отпечатка.
pub fn short(id: &str) -> &str {
    id.get(..16).unwrap_or(id)
}

/// Хеш, которым подписан файл (`ssh-keygen` по умолчанию — sha512).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha512,
}

/// Подпись файла OpenSSH (`PROTOCOL.sshsig`), ключ ed25519 или ed25519-sk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshSig {
    pub key: [u8; 32],
    pub namespace: String,
    pub hash: Hash,
    pub signature: [u8; 64],
    /// Флаги и счётчик устройства; `None` — подпись обычного ключа.
    pub stamp: Option<Stamp>,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn u32(&mut self) -> Option<u32> {
        let (n, rest) = self.0.split_first_chunk::<4>()?;
        self.0 = rest;
        Some(u32::from_be_bytes(*n))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        let (s, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(s)
    }
}

impl SshSig {
    /// Разбирает текст `-----BEGIN SSH SIGNATURE-----`.
    pub fn parse(text: &str) -> Result<SshSig, &'static str> {
        let body = text
            .split("-----BEGIN SSH SIGNATURE-----")
            .nth(1)
            .and_then(|r| r.split("-----END SSH SIGNATURE-----").next())
            .ok_or("signature: no -----BEGIN SSH SIGNATURE----- block")?;
        let b64: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let blob = crate::keys::base64_decode(&b64).ok_or("signature: bad base64")?;
        let rest = blob
            .strip_prefix(b"SSHSIG")
            .ok_or("signature: not SSHSIG")?;
        let mut r = Reader(rest);
        if r.u32() != Some(1) {
            return Err("signature: SSHSIG version is not 1");
        }
        let bad = "signature: truncated";
        let mut pk = Reader(r.string().ok_or(bad)?);
        let name = pk.string().ok_or(bad)?;
        let hardware = name == hardware::NAME.as_bytes();
        if !hardware && name != b"ssh-ed25519" {
            return Err("signature: the key is not ed25519 or ed25519-sk");
        }
        let key: [u8; 32] = pk.string().and_then(|k| k.try_into().ok()).ok_or(bad)?;
        if hardware && pk.string() != Some(hardware::APPLICATION.as_bytes()) {
            return Err("signature: the application of the hardware key is not ssh:");
        }
        let namespace = String::from_utf8(r.string().ok_or(bad)?.to_vec()).map_err(|_| bad)?;
        let _reserved = r.string().ok_or(bad)?;
        let hash = match r.string().ok_or(bad)? {
            b"sha512" => Hash::Sha512,
            b"sha256" => Hash::Sha256,
            _ => return Err("signature: hash is not sha512 or sha256"),
        };
        let mut sig = Reader(r.string().ok_or(bad)?);
        if sig.string() != Some(name) {
            return Err("signature: its kind is not that of the key");
        }
        let signature: [u8; 64] = sig.string().and_then(|s| s.try_into().ok()).ok_or(bad)?;
        let stamp = match hardware {
            true => Some(Stamp::from_bytes(sig.0.try_into().map_err(|_| bad)?)),
            false => None,
        };
        Ok(SshSig {
            key,
            namespace,
            hash,
            signature,
            stamp,
        })
    }

    /// Что подписано: `SSHSIG`, пространство имён, хеш и `digest` — хеш файла.
    pub fn signed_data(&self, digest: &[u8]) -> Vec<u8> {
        let mut d = Vec::with_capacity(32 + self.namespace.len() + digest.len());
        d.extend_from_slice(b"SSHSIG");
        let mut string = |s: &[u8]| {
            d.extend_from_slice(&(s.len() as u32).to_be_bytes());
            d.extend_from_slice(s);
        };
        string(self.namespace.as_bytes());
        string(b"");
        string(match self.hash {
            Hash::Sha512 => b"sha512",
            Hash::Sha256 => b"sha256",
        });
        string(digest);
        d
    }
}
