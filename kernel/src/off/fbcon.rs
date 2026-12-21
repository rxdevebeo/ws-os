//! Заглушка консоли на экране: ядро собрано без фичи `drv-fbcon`. Лог идёт
//! только в COM1 (и в историю `log`).

use bootloader_api::info::FrameBuffer;

/// Рано для лога; что фреймбуфер есть, а консоли нет, пишет `drivers::report`.
pub fn init(_framebuffer: FrameBuffer) {
    crate::drivers::FRAMEBUFFER_UNUSED.store(true, core::sync::atomic::Ordering::Relaxed);
}

pub fn write(_bytes: &[u8]) {}

pub fn write_raw(_bytes: &[u8]) {}
