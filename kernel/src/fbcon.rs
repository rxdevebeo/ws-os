//! Копия лога на экране (кадровый буфер от загрузчика).
//!
//! У облачных серверов (Hetzner Cloud) консоль — веб-VNC: она показывает экран,
//! а не COM1. Поэтому всё, что уходит в COM1, рисуется и на экране шрифтом 8×16
//! (`font.rs`). Когда строки кончаются, вывод продолжается сверху, а следующая
//! строка стирается заранее: прокрутка кадрового буфера стоила бы мегабайты
//! копирования на каждую строку. Курсор — строка, за которой пустая.

use crate::font;
use crate::sync::IrqMutex;
use bootloader_api::info::{FrameBuffer, FrameBufferInfo, PixelFormat};

/// Яркость текста (серый, чтобы не слепил) и фона.
const FG: u8 = 0xC0;
const BG: u8 = 0x00;

struct Console {
    buffer: &'static mut [u8],
    info: FrameBufferInfo,
    cols: usize,
    rows: usize,
    col: usize,
    row: usize,
}

/// Байт на точку не больше.
const BPP_MOST: usize = 4;

static CONSOLE: IrqMutex<Option<Console>> = IrqMutex::new("fbcon", None);

/// Забирает кадровый буфер у загрузчика и очищает экран.
pub fn init(framebuffer: FrameBuffer) {
    let info = framebuffer.info();
    let buffer = framebuffer.into_buffer();
    let supported = matches!(
        info.pixel_format,
        PixelFormat::Rgb | PixelFormat::Bgr | PixelFormat::U8
    ) && (1..=BPP_MOST).contains(&info.bytes_per_pixel);
    if !supported {
        log!(
            "fbcon",
            "unsupported pixel format {:?}, screen output off",
            info.pixel_format
        );
        return;
    }
    buffer.fill(BG);
    let console = Console {
        buffer,
        info,
        cols: info.width / font::WIDTH,
        rows: info.height / font::HEIGHT,
        col: 0,
        row: 0,
    };
    log!(
        "fbcon",
        "{}x{} {:?}, {} bytes per pixel: {}x{} characters",
        info.width,
        info.height,
        info.pixel_format,
        info.bytes_per_pixel,
        console.cols,
        console.rows
    );
    *CONSOLE.lock() = Some(console);
}

/// Выводит байты лога; `\r` игнорируется, `\n` переводит строку.
pub fn write(bytes: &[u8]) {
    if let Some(console) = CONSOLE.lock().as_mut() {
        console.write(bytes);
    }
}

/// То же для panic и исключений: если лок занят прерванным кодом, вывод
/// пропускается (COM1 всё равно получит сообщение).
pub fn write_raw(bytes: &[u8]) {
    if let Some(mut guard) = CONSOLE.try_lock()
        && let Some(console) = guard.as_mut()
    {
        console.write(bytes);
    }
}

impl Console {
    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            match byte {
                b'\r' => {}
                b'\n' => self.newline(),
                _ => {
                    // `>=`: при `cols == 0` (кадр уже шрифта) иначе строка
                    // не переносилась бы (аудит 2026-12-17, P2-L4).
                    if self.col >= self.cols {
                        self.newline();
                    }
                    let c = if (font::FIRST..=font::LAST).contains(&byte) {
                        byte
                    } else {
                        b'?'
                    };
                    self.draw(c);
                    self.col += 1;
                }
            }
        }
    }

    fn newline(&mut self) {
        self.col = 0;
        self.row = (self.row + 1) % self.rows.max(1);
        self.clear_row((self.row + 1) % self.rows.max(1));
        self.clear_row(self.row);
    }

    fn clear_row(&mut self, row: usize) {
        let bpp = self.info.bytes_per_pixel;
        let line_bytes = self.info.stride * bpp;
        let start = row * font::HEIGHT * line_bytes;
        let end = (start + font::HEIGHT * line_bytes).min(self.buffer.len());
        // Буфер меньше заявленного размера кадра: строка за ним — не паника.
        if let Some(row) = self.buffer.get_mut(start..end) {
            row.fill(BG);
        }
    }

    fn draw(&mut self, c: u8) {
        match self.info.bytes_per_pixel {
            1 => self.draw_as::<1>(c),
            2 => self.draw_as::<2>(c),
            3 => self.draw_as::<3>(c),
            _ => self.draw_as::<BPP_MOST>(c),
        }
    }

    /// `BPP` байт на точку известно при сборке: строка символа — несколько
    /// записей по 8 байт. По байту их 384 на символ, и экран занимал CPU 0
    /// вдесятеро дольше порта; с длиной, известной только при работе, это
    /// вызовы `memcpy` и `memset` — ещё медленнее.
    fn draw_as<const BPP: usize>(&mut self, c: u8) {
        let glyph = &font::GLYPHS[usize::from(c - font::FIRST)];
        let stride = self.info.stride;
        let x0 = self.col * font::WIDTH;
        let y0 = self.row * font::HEIGHT;
        for (dy, bits) in glyph.iter().enumerate() {
            // Серый одинаков для RGB и BGR; четвёртый байт не используется.
            let line: [[u8; BPP]; font::WIDTH] =
                core::array::from_fn(|dx| [if bits & (0x80 >> dx) != 0 { FG } else { BG }; BPP]);
            let at = ((y0 + dy) * stride + x0) * BPP;
            let Some(place) = self.buffer.get_mut(at..at + font::WIDTH * BPP) else {
                return;
            };
            place.copy_from_slice(line.as_flattened());
        }
    }
}
