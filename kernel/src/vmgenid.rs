//! Поколение виртуальной машины (ACPI VMGENID): гипервизор меняет 16 байт в
//! памяти, когда машина продолжает работу из снимка или стала клоном.
//!
//! Память такой машины — копия: генератор случайных чисел, ключи сеансов
//! TLS и SSH, номера TCP, открытые соединения и задания в полёте есть ещё у
//! кого-то. Поэтому:
//! - генератор сравнивает поколение при каждой выдаче и подмешивает новое до
//!   неё ([`current`], `rng::fill`);
//! - сеть с первой же проверки ничего не принимает и не отправляет
//!   ([`changed`], `net::poll`);
//! - задача [`spawn`] пишет событие и штатно перезагружает машину: данные
//!   зафиксированы, а всё унаследованное состояние исчезает вместе с
//!   памятью.
//!
//! Где лежат 16 байт, говорит устройство ACPI с `_CID "VM_Gen_Counter"` и
//! методом `ADDR`. Интерпретатора AML в ядре нет, поэтому понимаются только три
//! раскладки. QEMU/KVM: в SSDT имя `VGIA` с адресом блока, поколение — в блоке
//! со смещения 40. Hyper-V и Azure: в DSDT адрес поколения назван в блоке
//! прошивки (`aml::generation`). VMware: адрес — в регистрах, а где они, говорит
//! DSDT (`aml::vmware`). Иное — предупреждение: снимок с памятью на
//! таком гипервизоре ядро не заметит.

use crate::memory;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Смещение поколения в блоке `VGIA` (QEMU `VMGENID_GUID_OFFSET`).
const OFFSET: u64 = 40;
/// Как часто задача смотрит, не сменилось ли поколение, мс.
const POLL_MS: u64 = 50;

/// Адрес поколения в отображении ядра; 0 — устройства нет.
static ADDRESS: AtomicU64 = AtomicU64::new(0);
/// Поколение, в котором машина загрузилась.
static BOOTED: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
/// Поколение сменилось: до перезагрузки сеть закрыта.
static CHANGED: AtomicBool = AtomicBool::new(false);

/// Адрес блока из `Name (VGIA, 0x…)` таблицы SSDT: NameOp, имя, DWordConst.
fn block_address(table: &[u8]) -> Option<u64> {
    let at = table.windows(6).position(|w| w == b"\x08VGIA\x0C")? + 6;
    let value = table.get(at..at + 4)?;
    Some(u64::from(u32::from_le_bytes(value.try_into().ok()?))).filter(|&a| a != 0)
}

/// Таблица SSDT при разборе ACPI.
pub fn ssdt(table: &[u8]) {
    if has_device(table) {
        start(block_address(table).map(|a| a + OFFSET));
    }
}

/// Таблица DSDT; `address` — где, по словам прошивки, поколение.
pub fn dsdt(table: &[u8], address: Option<u64>) {
    if has_device(table) {
        start(address);
    }
}

fn has_device(table: &[u8]) -> bool {
    const ID: &[u8] = b"VM_Gen_Counter";
    table.windows(ID.len()).any(|w| w.eq_ignore_ascii_case(ID))
}

/// Запоминает поколение по физическому адресу `address`.
fn start(address: Option<u64>) {
    let address = address
        // Слова читаются целиком, и страница должна быть отображена.
        .filter(|&a| a % 8 == 0 && memory::phys_mapped(a, 16))
        .map(memory::phys_to_virt);
    let Some(address) = address else {
        log!(
            "vmgenid",
            "WARNING: unknown layout of the VM generation device: restoring a snapshot with memory goes unnoticed"
        );
        return;
    };
    ADDRESS.store(address, Ordering::Relaxed);
    let now = read(address);
    for (slot, word) in BOOTED.iter().zip(now) {
        slot.store(word, Ordering::Relaxed);
    }
    log!("vmgenid", "VM generation {:016x}{:016x}", now[0], now[1]);
}

fn read(address: u64) -> [u64; 2] {
    let p = address as *const u64;
    // SAFETY: адрес проверен в `start`: отображён и выровнен; пишет туда
    // только гипервизор, поэтому чтение — volatile.
    unsafe { [p.read_volatile(), p.add(1).read_volatile()] }
}

/// Нынешнее поколение; без устройства — нули.
pub fn current() -> [u64; 2] {
    match ADDRESS.load(Ordering::Relaxed) {
        0 => [0; 2],
        address => read(address),
    }
}

/// Сменилось ли поколение с загрузки. Однажды сменившись, остаётся таким.
pub fn changed() -> bool {
    if CHANGED.load(Ordering::Relaxed) {
        return true;
    }
    let now = current();
    let same = BOOTED
        .iter()
        .zip(now)
        .all(|(b, n)| b.load(Ordering::Relaxed) == n);
    if !same {
        CHANGED.store(true, Ordering::Relaxed);
    }
    !same
}

/// Задача: смена поколения — событие и штатная перезагрузка.
pub fn spawn() {
    if ADDRESS.load(Ordering::Relaxed) == 0 {
        return;
    }
    crate::executor::spawn(async {
        while !changed() {
            crate::timer::sleep_ms(POLL_MS).await;
        }
        crate::serial::record(
            Some(wsos_logrec::Level::Warning),
            "vmgenid",
            format_args!(
                "the machine was restored from a snapshot or cloned: network closed, restarting"
            ),
            &[],
        );
        crate::audit::record(
            "vmgenid",
            "new VM generation (snapshot or clone): restarting",
        );
        crate::boot::reboot_clean().await;
    });
}
