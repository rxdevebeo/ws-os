//! Ramdisk-контейнер (`tools/bundle.py`): образ сайта и файлы программ.
//!
//! Заголовок 4 КиБ: магия `WSOSBNDL`, версия (1), число разделов, записи по
//! 32 байта: имя (16 байт), смещение, длина. Разделы: `site` — FAT32 сайта,
//! `rootfs` — архив cpio newc для слоя Linux, `secrets` — cpio с секретами
//! развёртывания (`secrets.rs`), `manifest` — манифест образа (`apps.rs`), `id` — отпечаток содержимого (`boot.rs`). Ramdisk без магии — образ сайта
//! целиком (как до контейнера).
//!
//! Разделы `kernel` (ELF) и `kernel.ref` (`ВЕРСИЯ SHA256-HEX`) — ядро, которое
//! ядро образа запускает вместо себя (`chain.rs`).
//!
//! Раздел `base` — ссылка на слой базы (SHA-256 и длина архива cpio), сам
//! архив — сразу за контейнером (`wsos_manifest::bundle`, этап 15). Дерево
//! файлов — база, поверх неё `rootfs`. База проверяется по SHA-256 здесь,
//! для образа и для выпуска; подпись выпуска покрывает ссылку.

use sha2::Digest as _;
use wsos_manifest::bundle::{BASE_TIMES, BaseRef};

pub struct Ramdisk {
    /// Образ сайта: (виртуальный адрес, длина) — как ждёт `site::init`.
    pub site: Option<(u64, u64)>,
    /// Архив файлов программ.
    pub rootfs: Option<&'static [u8]>,
    /// Архив секретов (`secrets.rs`).
    pub secrets: Option<&'static [u8]>,
    /// Манифест образа (текст, `apps.rs`).
    pub manifest: Option<&'static [u8]>,
    /// Ядро выпуска (ELF, `chain.rs`) и ссылка на него: версия соглашения и
    /// SHA-256.
    pub kernel: Option<&'static [u8]>,
    pub kernel_ref: Option<&'static [u8]>,
    /// Что выпуску нужно от системы (`wsos_manifest::needs`).
    pub needs: Option<&'static [u8]>,
    /// Состав выпуска (`wsos_manifest::components`).
    pub components: Option<&'static [u8]>,
    /// Суммы файлов шлюза `wsos-out` (`wsos_manifest::gateway`).
    pub gateway: Option<&'static [u8]>,
    /// Отпечаток содержимого контейнера (SHA-256 разделов, hex; `boot.rs`).
    pub id: Option<&'static [u8]>,
    /// Слой базы (архив cpio за контейнером), проверенный по ссылке.
    pub base: Option<(&'static [u8], BaseRef)>,
    /// Ссылка на базу есть, а базы нет или она не та.
    pub base_error: Option<&'static str>,
    /// Время файлов базы ([`BASE_TIMES`]).
    pub base_times: &'static [u8],
}

/// Слои дерева файлов программ.
pub struct Layers {
    /// Архивы cpio: база, если есть, затем приложение.
    pub archives: alloc::vec::Vec<&'static [u8]>,
    /// Время файлов базы; без базы — пусто.
    pub base_times: &'static [u8],
    /// Состав выпуска, если сборка его записала.
    pub components: Option<&'static [u8]>,
}

impl Ramdisk {
    const fn empty() -> Ramdisk {
        Ramdisk {
            site: None,
            rootfs: None,
            secrets: None,
            manifest: None,
            kernel: None,
            kernel_ref: None,
            needs: None,
            components: None,
            gateway: None,
            id: None,
            base: None,
            base_error: None,
            base_times: &[],
        }
    }

    pub fn layers(&self) -> Layers {
        let base = self.base.map(|(b, _)| b);
        Layers {
            archives: base.into_iter().chain(self.rootfs).collect(),
            base_times: base.map_or(&[], |_| self.base_times),
            components: self.components,
        }
    }
}

pub fn split(ramdisk: Option<(u64, u64)>) -> Ramdisk {
    let Some((addr, len)) = ramdisk else {
        return Ramdisk::empty();
    };
    // SAFETY: загрузчик отобразил ramdisk целиком и больше его не трогает.
    let bytes: &'static [u8] =
        unsafe { core::slice::from_raw_parts(addr as *const u8, len as usize) };
    if bytes.get(..8) != Some(b"WSOSBNDL") {
        return Ramdisk {
            site: Some((addr, len)),
            ..Ramdisk::empty()
        };
    }
    let mut out = sections(addr, len);
    match wsos_manifest::bundle::base_in(bytes, len) {
        Ok(None) => {}
        Ok(Some((at, r))) => {
            let base = &bytes[at as usize..(at + r.len) as usize];
            if sha2::Sha256::digest(base).as_slice() == r.sha256 {
                log!(
                    "bundle",
                    "base {}: {} KiB, SHA-256 ok",
                    r.short(),
                    r.len / 1024
                );
                out.base = Some((base, r));
            } else {
                out.base_error = Some("base layer: SHA-256 does not match the reference");
            }
        }
        Err(e) => out.base_error = Some(e),
    }
    if let Some(e) = out.base_error {
        log!("bundle", "ERROR: {e}");
    }
    out
}

/// Разделы контейнера по адресу `addr` длиной `len` (заголовок уже
/// проверен) без слоя базы: его ищет [`split`].
pub fn sections(addr: u64, len: u64) -> Ramdisk {
    // SAFETY: контейнер в памяти целиком (ramdisk загрузчика или кадры
    // выпуска) и больше не меняется.
    let bytes: &'static [u8] =
        unsafe { core::slice::from_raw_parts(addr as *const u8, len as usize) };
    let mut out = Ramdisk::empty();
    // Заголовок — общим разбором `wsos_manifest::bundle` (`get` вместо
    // индексов): обрезанный контейнер — пустой результат, а не паника ядра
    // (аудит 9 декабря 2026, А4).
    let Some(table) = wsos_manifest::bundle::sections(bytes) else {
        log!("bundle", "ERROR: section table is truncated or malformed");
        return out;
    };
    for (i, section) in table.iter().enumerate() {
        let (name, off, size) = (section.name.as_str(), section.offset, section.len);
        if off.checked_add(size).is_none_or(|end| end > len) {
            log!("bundle", "section {i} is outside the ramdisk");
            continue;
        }
        match name {
            "site" => out.site = Some((addr + off, size)),
            "rootfs" => out.rootfs = Some(&bytes[off as usize..(off + size) as usize]),
            "secrets" => out.secrets = Some(&bytes[off as usize..(off + size) as usize]),
            "manifest" => out.manifest = Some(&bytes[off as usize..(off + size) as usize]),
            "id" => out.id = Some(&bytes[off as usize..(off + size) as usize]),
            "kernel" => out.kernel = Some(&bytes[off as usize..(off + size) as usize]),
            "kernel.ref" => out.kernel_ref = Some(&bytes[off as usize..(off + size) as usize]),
            wsos_manifest::needs::SECTION => {
                out.needs = Some(&bytes[off as usize..(off + size) as usize]);
            }
            wsos_manifest::components::SECTION => {
                out.components = Some(&bytes[off as usize..(off + size) as usize]);
            }
            wsos_manifest::gateway::SECTION => {
                out.gateway = Some(&bytes[off as usize..(off + size) as usize]);
            }
            BASE_TIMES => out.base_times = &bytes[off as usize..(off + size) as usize],
            "base" | wsos_manifest::configs::SECTION => {}
            other => log!("bundle", "unknown section {other}"),
        }
        log!("bundle", "{name}: {} KiB", size / 1024);
    }
    out
}
