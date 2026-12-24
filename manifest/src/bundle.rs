//! Ramdisk-контейнер (`tools/bundle.py`, `kernel/src/bundle.rs`) и слой базы.
//!
//! Контейнер: заголовок 4 КиБ — магия `WSOSBNDL`, версия (1), число
//! разделов, записи по 32 байта: имя (16 байт с нулями), смещение, длина.
//! Разделы выровнены по 4 КиБ, файл кончается концом последнего раздела,
//! выровненным по 4 КиБ ([`bundle_len`]).
//!
//! Слой базы (этап 15). Выпуск с Bun — 100 МиБ, из них код приложения —
//! килобайты; заливать каждый раз всё — минуты. Поэтому rootfs делится на
//! базу (рантайм и библиотеки: меняется редко) и слой приложения. Раздел
//! `base` контейнера — ссылка на базу ([`BaseRef`]: SHA-256 и длина её
//! архива cpio), сам архив лежит сразу за контейнером:
//!
//! ```text
//! [контейнер: заголовок, rootfs (приложение), manifest, base, id][архив базы]
//! ```
//!
//! Подпись выпуска покрывает только контейнер (`ssh-keygen -Y sign` по
//! файлу контейнера), а значит и ссылку; база проверяется по SHA-256 из
//! ссылки. Поэтому `release set` может не получать базу, если она та же,
//! что у работающего выпуска: ядро дописывает её в слот из памяти. Дерево
//! файлов — база, поверх неё слой приложения (файл приложения заменяет файл
//! базы с тем же путём).

use alloc::string::String;
use alloc::vec::Vec;

pub const MAGIC: &[u8; 8] = b"WSOSBNDL";
pub const ALIGN: u64 = 4096;
/// Наибольшее число разделов, которое разбирается.
pub const MAX_SECTIONS: usize = 100;
/// Раздел со временем файлов базы: по 4 байта (LE, секунды) на запись её
/// архива по порядку. В самом архиве время — 0: база узнаётся по SHA-256, и
/// со временем сборки её пришлось бы передавать каждый раз.
pub const BASE_TIMES: &str = "base-times";
/// Наибольшая длина раздела `base` (текст ссылки).
pub const MAX_BASE_REF: u64 = 128;

/// Закрытый ли это секрет раздела `secrets`: машина с TPM держит такие на
/// томе под своим ключом и из образа не читает, а сборка
/// с `--sealed` в образ их не кладёт. То же правило — в `tools/bundle.py`.
pub fn private_secret(name: &str) -> bool {
    name == "ssh/host_ed25519"
        || ["vault/", "audit/", "tls/", "program/"]
            .iter()
            .any(|dir| name.starts_with(dir))
}

/// Раздел контейнера.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub name: String,
    pub offset: u64,
    pub len: u64,
}

/// Разделы по заголовку контейнера (первые 4 КиБ или меньше). `None` — не
/// контейнер: другая версия, разделов больше [`MAX_SECTIONS`], раздел в
/// заголовке, за пределами `u64` или поверх другого. Раздел, начатый в
/// заголовке, `release set` не прочитал бы (он читает разделы по ходу
/// потока, после заголовка), и манифест такого выпуска не проверялся бы
/// (аудит 2026-12-16, M14).
pub fn sections(header: &[u8]) -> Option<Vec<Section>> {
    if header.get(..8)? != MAGIC {
        return None;
    }
    let u64_at = |o: usize| Some(u64::from_le_bytes(header.get(o..o + 8)?.try_into().ok()?));
    if u32::from_le_bytes(header.get(8..12)?.try_into().ok()?) != 1 {
        return None;
    }
    let count = u32::from_le_bytes(header.get(12..16)?.try_into().ok()?) as usize;
    if count > MAX_SECTIONS {
        return None;
    }
    let mut out: Vec<Section> = Vec::new();
    for i in 0..count {
        let e = 16 + i * 32;
        let name = header.get(e..e + 16)?;
        let name = core::str::from_utf8(name).ok()?.trim_end_matches('\0');
        // Два раздела с одним именем: проверка `release set` брала первый,
        // загрузка — последний (аудит 2026-12-14, п. 3.4). Не контейнер.
        if out.iter().any(|s: &Section| s.name == name) {
            return None;
        }
        let (offset, len) = (u64_at(e + 16)?, u64_at(e + 24)?);
        let end = offset.checked_add(len)?;
        if offset < ALIGN
            || out
                .iter()
                .any(|s| len > 0 && s.len > 0 && offset < s.offset + s.len && s.offset < end)
        {
            return None;
        }
        out.push(Section {
            name: String::from(name),
            offset,
            len,
        });
    }
    Some(out)
}

/// Длина контейнера: конец последнего раздела, выровненный по 4 КиБ (так
/// пишет `tools/bundle.py`), не меньше заголовка. `None` — не контейнер или
/// раздел выходит за `u64`.
pub fn bundle_len(header: &[u8]) -> Option<u64> {
    let mut end = ALIGN;
    for s in sections(header)? {
        let e = s
            .offset
            .checked_add(s.len)?
            .checked_next_multiple_of(ALIGN)?;
        end = end.max(e);
    }
    Some(end)
}

/// Ссылка на базу: `SHA256-HEX ДЛИНА` (раздел `base`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaseRef {
    pub sha256: [u8; 32],
    pub len: u64,
}

impl BaseRef {
    pub fn parse(text: &[u8]) -> Result<BaseRef, &'static str> {
        let text = core::str::from_utf8(text)
            .map_err(|_| "base: not text")?
            .trim();
        let (hex, len) = text.split_once(' ').ok_or("base: SHA256-HEX LENGTH")?;
        let hex = hex.as_bytes();
        if hex.len() != 64 {
            return Err("base: SHA-256 is 64 hex digits");
        }
        let mut sha256 = [0u8; 32];
        for (i, b) in sha256.iter_mut().enumerate() {
            let s = core::str::from_utf8(&hex[2 * i..2 * i + 2]).map_err(|_| "base: bad hex")?;
            *b = u8::from_str_radix(s, 16).map_err(|_| "base: bad hex")?;
        }
        let len: u64 = len.trim().parse().map_err(|_| "base: bad length")?;
        if len == 0 {
            return Err("base: empty");
        }
        Ok(BaseRef { sha256, len })
    }

    /// Начало хеша (как отпечатки выпусков в `release`).
    pub fn short(&self) -> String {
        let mut s = String::new();
        for b in &self.sha256[..6] {
            s.push_str(&alloc::format!("{b:02x}"));
        }
        s
    }
}

/// Где база в ramdisk длиной `total`: (смещение, ссылка). `Ok(None)` — у
/// контейнера нет базы. Ошибка — ссылка испорчена или архив базы не
/// помещается в ramdisk (обрезан).
pub fn base_in(bundle: &[u8], total: u64) -> Result<Option<(u64, BaseRef)>, &'static str> {
    let header = bundle
        .get(..bundle.len().min(ALIGN as usize))
        .ok_or("not a bundle")?;
    let secs = sections(header).ok_or("not a bundle")?;
    let Some(s) = secs.iter().find(|s| s.name == "base") else {
        return Ok(None);
    };
    if s.len > MAX_BASE_REF {
        return Err("base: reference too long");
    }
    let end = s.offset.checked_add(s.len).ok_or("base: bad section")?;
    let text = bundle
        .get(s.offset as usize..end as usize)
        .ok_or("base: section outside the bundle")?;
    let r = BaseRef::parse(text)?;
    let at = bundle_len(header).ok_or("not a bundle")?;
    if at.checked_add(r.len).is_none_or(|e| e > total) {
        return Err("base layer is missing or cut short after the bundle");
    }
    Ok(Some((at, r)))
}
