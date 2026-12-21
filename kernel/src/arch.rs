//! Низкоуровневые операции x86-64.

use x86_64::instructions::port::Port;

/// # Safety
/// Чтение порта может иметь побочные эффекты у устройства.
pub unsafe fn inb(port: u16) -> u8 {
    unsafe { Port::new(port).read() }
}

/// # Safety
/// Запись в порт управляет устройством напрямую.
pub unsafe fn outb(port: u16, value: u8) {
    unsafe { Port::new(port).write(value) }
}

/// # Safety
/// Чтение порта может иметь побочные эффекты у устройства.
pub unsafe fn inw(port: u16) -> u16 {
    unsafe { Port::new(port).read() }
}

/// # Safety
/// Запись в порт управляет устройством напрямую.
pub unsafe fn outw(port: u16, value: u16) {
    unsafe { Port::new(port).write(value) }
}

/// # Safety
/// Чтение порта может иметь побочные эффекты у устройства.
pub unsafe fn inl(port: u16) -> u32 {
    unsafe { Port::new(port).read() }
}

/// # Safety
/// Запись в порт управляет устройством напрямую.
pub unsafe fn outl(port: u16, value: u32) {
    unsafe { Port::new(port).write(value) }
}

/// Останавливает CPU. Прерывания выключены, поэтому `hlt` не вернётся.
pub fn halt_forever() -> ! {
    x86_64::instructions::interrupts::disable();
    loop {
        x86_64::instructions::hlt();
    }
}

/// Перезагружает машину: регистр сброса из ACPI FADT, затем порт 0xCF9
/// (чипсеты Intel, QEMU, KVM, VirtualBox), затем контроллер клавиатуры,
/// затем тройная ошибка (пустая IDT и `int3`). Не возвращается.
pub fn reset() -> ! {
    x86_64::instructions::interrupts::disable();
    crate::acpi::reset();
    // SAFETY: запись в порты сброса только перезагружает машину.
    unsafe {
        outb(0xCF9, 0x02);
        outb(0xCF9, 0x06);
    }
    crate::time::spin_us(100_000);
    // SAFETY: команда 0xFE контроллера 8042 — импульс на линии RESET.
    unsafe {
        for _ in 0..1000 {
            if inb(0x64) & 0x02 == 0 {
                break;
            }
        }
        outb(0x64, 0xFE);
    }
    crate::time::spin_us(100_000);
    // SAFETY: IDT нулевой длины: любое исключение — тройная ошибка и сброс.
    unsafe {
        let empty = x86_64::structures::DescriptorTablePointer {
            limit: 0,
            base: x86_64::VirtAddr::new(0),
        };
        x86_64::instructions::tables::lidt(&empty);
        core::arch::asm!("int3", options(nomem, nostack));
    }
    halt_forever()
}
