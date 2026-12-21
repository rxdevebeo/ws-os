//! Завершение QEMU через `isa-debug-exit` (порт 0xF4) для автоматических тестов.
//! Без фичи `qemu-exit` функции ничего не делают.

#[derive(Clone, Copy)]
#[repr(u32)]
pub enum ExitCode {
    /// QEMU вернёт код (0x10 << 1) | 1 = 33.
    Success = 0x10,
    /// QEMU вернёт код 35.
    Failure = 0x11,
}

#[cfg_attr(not(feature = "qemu-exit"), allow(dead_code))]
pub fn exit(code: ExitCode) {
    // Строки лога из буфера должны попасть в вывод до завершения.
    crate::serial::flush();
    exit_now(code);
}

/// [`exit`] без вывода лога: после сбоя ядра его выводит `crate::die`.
pub fn exit_now(code: ExitCode) {
    #[cfg(feature = "qemu-exit")]
    // SAFETY: порт 0xF4 занят устройством isa-debug-exit, которое добавляет tools/qemu.sh.
    unsafe {
        x86_64::instructions::port::Port::<u32>::new(0xF4).write(code as u32);
    }
    #[cfg(not(feature = "qemu-exit"))]
    let _ = code;
}
