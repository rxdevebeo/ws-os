//! Секреты, переданные при развёртывании (находка 17, этап 6): раздел
//! `secrets` ramdisk-контейнера — архив cpio newc (`tools/bundle.py
//! --secrets`). В бинарник ядра они не попадают: ядро собирается без них и
//! одинаково для всех серверов, а секреты кладутся в контейнер только при
//! развёртывании (`tools/hetzner.sh deploy`).
//!
//! Файлы:
//! - `ssh/host_ed25519` — зерно ключа хоста SSH (64 шестнадцатеричных знака);
//! - `tls/cert.pem`, `tls/key.pem` — сертификат (с цепочкой) и ключ для
//!   терминатора TLS. Их получает только терминатор — в окружении
//!   (`apps.rs`); в дереве файлов программ секретов нет. Во время работы
//!   пакет меняется с консоли (`tls.rs`, на томе).
//! - `program/ПРОГРАММА/ИМЯ` — значения секретов программ (`vault.rs`);
//! - `vault/key` — ключ файла секретов на томе (64 шестнадцатеричных знака);
//! - `audit/key` — начальный ключ защищённого журнала (`audit.rs`).
//!
//!   Программы, `vault`, `audit`, `tls` и ключ хоста SSH — закрытые: образ
//!   лежит на диске открыто, и машина с TPM хранит их не в нём, а на томе под
//!   запечатанным ключом.
//! - `net/ipv4` — адреса машины, в том числе IPv6 и дополнительные: ключи
//!   сети, как в манифесте (`ipv4_address`, `ipv6_address`, `ipv4_extra`…), и
//!   важнее них (`net::secret_network`).

use crate::sync::IrqMutex;

static ARCHIVE: IrqMutex<Option<&'static [u8]>> = IrqMutex::new("secrets", None);

pub fn init(archive: Option<&'static [u8]>) {
    if let Some(a) = archive {
        let names = entries(a).filter(|(_, d)| !d.is_empty()).count();
        log!("secrets", "{names} files");
    }
    *ARCHIVE.lock() = archive;
}

/// Имена файлов раздела.
pub fn names() -> impl Iterator<Item = &'static str> {
    (*ARCHIVE.lock())
        .into_iter()
        .flat_map(entries)
        .filter(|(_, d)| !d.is_empty())
        .map(|(n, _)| n)
}

/// Содержимое файла `name` из раздела секретов. Закрытых для машины с
/// запечатанным ключом нет: её секреты — на томе (`vaultkey.rs`).
pub fn get(name: &str) -> Option<&'static [u8]> {
    if crate::vaultkey::private(name) && crate::vaultkey::enforced() {
        return None;
    }
    let archive = (*ARCHIVE.lock())?;
    entries(archive).find(|(n, _)| *n == name).map(|(_, d)| d)
}

/// То же из другого архива: передача первой ступени (`chain.rs`).
pub fn find(archive: &'static [u8], name: &str) -> Option<&'static [u8]> {
    entries(archive).find(|(n, _)| *n == name).map(|(_, d)| d)
}

/// Записи архива cpio newc: (имя, данные). Разбор останавливается на
/// повреждённом заголовке или `TRAILER!!!`.
fn entries(a: &'static [u8]) -> impl Iterator<Item = (&'static str, &'static [u8])> {
    let mut pos = 0usize;
    core::iter::from_fn(move || {
        let hdr = a.get(pos..pos + 110)?;
        if &hdr[..6] != b"070701" {
            return None;
        }
        let field = |i: usize| {
            let s = core::str::from_utf8(&hdr[6 + i * 8..14 + i * 8]).ok()?;
            usize::from_str_radix(s, 16).ok()
        };
        let (size, name_len) = (field(6)?, field(11)?);
        let name_start = pos + 110;
        let name = a.get(name_start..name_start + name_len.checked_sub(1)?)?;
        let name = core::str::from_utf8(name).ok()?;
        let data_start = (name_start + name_len).next_multiple_of(4);
        let data = a.get(data_start..data_start.checked_add(size)?)?;
        pos = (data_start + size).next_multiple_of(4);
        if name == "TRAILER!!!" {
            return None;
        }
        Some((name, data))
    })
}
