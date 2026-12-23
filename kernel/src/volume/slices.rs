//! Длинная работа тома уступает исполнителю: сеть, программы и сторож не ждут,
//! пока ядро перебирает десятки тысяч имён.

use crate::time::uptime_us;

/// Сколько времени работать подряд.
const SLICE_US: u64 = 1_000;

pub(super) struct Slices(u64);

impl Slices {
    pub fn new() -> Self {
        Self(uptime_us())
    }

    /// Зовётся после каждого шага; уступает, когда вышло время.
    pub async fn step(&mut self) {
        if uptime_us() - self.0 >= SLICE_US {
            crate::user::yield_now().await;
            self.0 = uptime_us();
        }
    }
}

/// Освобождает список по частям. Мелкий блок возвращается в кучу поиском по
/// списку её дыр: десятки тысяч имён подряд заняли бы процессор на секунды.
pub(super) async fn free<T>(list: impl IntoIterator<Item = T>) {
    let mut pace = Slices::new();
    for item in list {
        drop(item);
        pace.step().await;
    }
}
