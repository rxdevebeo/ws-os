//! Верить ли устройству, что чтение передало меньше байт, чем просили.
//!
//! В буфере такого чтения остались бы прежние байты. Но старые устройства
//! virtio и часть контроллеров AHCI длину не считают совсем: отказ на каждое
//! их чтение оставил бы машину без диска. Поэтому верят тому, кто хоть раз
//! назвал длину целиком: он считать умеет, и короткое чтение у него — ошибка.

/// Умеет ли устройство считать переданное.
#[derive(Debug, Default)]
pub struct Lengths {
    counts: bool,
}

/// Удачное чтение по словам устройства.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Moved {
    Whole,
    /// Меньше, чем просили, а считать устройство умеет: чтение не удалось.
    Short,
    /// Меньше, но верной длины устройство ещё не называло.
    Unknown,
}

impl Lengths {
    pub fn read(&mut self, moved: usize, expected: usize) -> Moved {
        if moved >= expected {
            self.counts |= expected != 0;
            Moved::Whole
        } else if self.counts {
            Moved::Short
        } else {
            Moved::Unknown
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_that_never_counts_is_not_refused() {
        let mut lengths = Lengths::default();
        for moved in [0, 1, 0, 512] {
            assert_eq!(lengths.read(moved, 4097), Moved::Unknown);
        }
    }

    #[test]
    fn a_short_read_fails_once_the_device_has_counted() {
        let mut lengths = Lengths::default();
        assert_eq!(lengths.read(4097, 4097), Moved::Whole);
        assert_eq!(lengths.read(0, 4097), Moved::Short);
        assert_eq!(lengths.read(4096, 4097), Moved::Short);
        assert_eq!(lengths.read(8193, 8193), Moved::Whole);
        assert_eq!(lengths.read(1, 8193), Moved::Short);
    }

    #[test]
    fn a_command_without_data_teaches_nothing() {
        let mut lengths = Lengths::default();
        assert_eq!(lengths.read(0, 0), Moved::Whole);
        assert_eq!(lengths.read(0, 512), Moved::Unknown);
    }
}
