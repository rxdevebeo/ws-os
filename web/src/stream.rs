//! `/test/stream`: генерируемый ответ заданной длины для проверки потоковой отдачи.
//!
//! Тело пишется порциями по CHUNK байт. Каждая запись ждёт места в буфере TCP,
//! поэтому при медленном клиенте обработчик уступает выполнение, а объём памяти
//! не зависит от длины ответа.

use picoserve::io::Write;
use picoserve::response::Content;

pub const DEFAULT_LEN: u64 = 64 * 1024 * 1024;
pub const MAX_LEN: u64 = 1024 * 1024 * 1024;
pub const CHUNK: usize = 4 * 1024;

/// Байт ответа по смещению. Период 251 (простое число) не делит размер порции,
/// поэтому потерянная, повторённая или переставленная порция меняет SHA-256.
pub fn byte_at(offset: u64) -> u8 {
    (offset % 251) as u8
}

pub struct TestStream {
    len: u64,
}

impl TestStream {
    pub fn new(len: u64) -> Self {
        Self { len }
    }
}

impl Content for TestStream {
    fn content_type(&self) -> &'static str {
        "application/octet-stream"
    }

    fn content_length(&self) -> usize {
        self.len as usize
    }

    async fn write_content<W: Write>(self, mut writer: W) -> Result<(), W::Error> {
        let mut chunk = [0u8; CHUNK];
        let mut offset = 0u64;
        while offset < self.len {
            let n = (self.len - offset).min(CHUNK as u64) as usize;
            for (i, byte) in chunk[..n].iter_mut().enumerate() {
                *byte = byte_at(offset + i as u64);
            }
            writer.write_all(&chunk[..n]).await?;
            offset += n as u64;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pattern_period_does_not_divide_chunk() {
        assert_ne!(CHUNK % 251, 0);
        assert_eq!(byte_at(0), 0);
        assert_eq!(byte_at(250), 250);
        assert_eq!(byte_at(251), 0);
    }
}
