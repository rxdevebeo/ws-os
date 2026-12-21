//! Задержки и коды ответов HTTP-запросов.
//!
//! Слой `Timing` оборачивает все маршруты: время запроса — от разбора
//! заголовков до момента, когда ответ целиком передан в буфер TCP (для больших
//! файлов это включает ожидание места в буфере, то есть скорость клиента).
//!
//! Время раскладывается по гистограмме с границами 1-2-5 от 50 мкс до 10 с.
//! Две гистограммы: накопительная (для Prometheus: `*_bucket`, `*_sum`,
//! `*_count`) и текущего окна. Окно закрывает владелец (`rotate`, в ядре — раз
//! в период лога счётчиков), и по закрытому окну считаются p50/p95/p99, максимум
//! и число запросов в секунду. Квантиль — верхняя граница корзины, в которую он
//! попал (не больше максимума окна), то есть оценка сверху с точностью до шага
//! корзин (×2–2,5).
//!
//! Все счётчики атомарные: запись запроса не требует лока и годится для
//! нескольких ядер. Запрос, записанный во время `rotate`, попадает в одно из
//! двух соседних окон — целиком, и корзиной, и максимумом ([`Windows`]).

use alloc::string::String;
use core::cell::Cell;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering};
use picoserve::ResponseSent;
use picoserve::io::Read;
use picoserve::request::RequestParts;
use picoserve::response::{Body, Connection, HeadersIter, Response, ResponseWriter};
use picoserve::routing::{Layer, Next};

/// Источник монотонного времени, мкс.
pub trait Clock: Sync {
    fn now_us(&self) -> u64;
}

/// Верхние границы корзин, мкс; последняя корзина — всё, что больше.
pub const BOUNDS_US: [u64; 17] = [
    50, 100, 200, 500, 1_000, 2_000, 5_000, 10_000, 20_000, 50_000, 100_000, 200_000, 500_000,
    1_000_000, 2_000_000, 5_000_000, 10_000_000,
];
const BUCKETS: usize = BOUNDS_US.len() + 1;

struct Histogram {
    buckets: [AtomicU64; BUCKETS],
    sum_us: AtomicU64,
    max_us: AtomicU64,
}

impl Histogram {
    const fn new() -> Self {
        Self {
            buckets: [const { AtomicU64::new(0) }; BUCKETS],
            sum_us: AtomicU64::new(0),
            max_us: AtomicU64::new(0),
        }
    }

    fn record(&self, us: u64) {
        let bucket = BOUNDS_US
            .iter()
            .position(|&b| us <= b)
            .unwrap_or(BOUNDS_US.len());
        self.buckets[bucket].fetch_add(1, Ordering::Relaxed);
        self.sum_us.fetch_add(us, Ordering::Relaxed);
        self.max_us.fetch_max(us, Ordering::Relaxed);
    }

    fn take(&self) -> Snapshot {
        Snapshot {
            buckets: core::array::from_fn(|i| self.buckets[i].swap(0, Ordering::Relaxed)),
            max_us: self.max_us.swap(0, Ordering::Relaxed),
        }
    }
}

/// Две гистограммы окна: в одну пишут, другую закрывают. Запись отмечается в
/// `writers` своей гистограммы, а закрытие ждёт, пока отметок не останется:
/// иначе корзина запроса попадала бы в одно окно, а его максимум — в другое,
/// и p95 (он не больше максимума) выходил бы нулём.
struct Windows {
    /// Номер открытого окна; его гистограмма — по чётности.
    open: AtomicU64,
    halves: [(AtomicU64, Histogram); 2],
}

impl Windows {
    const fn new() -> Self {
        Self {
            open: AtomicU64::new(0),
            halves: [const { (AtomicU64::new(0), Histogram::new()) }; 2],
        }
    }

    fn record(&self, us: u64) {
        loop {
            let open = self.open.load(Ordering::SeqCst);
            let (writers, histogram) = &self.halves[(open & 1) as usize];
            writers.fetch_add(1, Ordering::SeqCst);
            // Окно то же — `close` увидит отметку и дождётся.
            let mine = self.open.load(Ordering::SeqCst) == open;
            if mine {
                histogram.record(us);
            }
            writers.fetch_sub(1, Ordering::Release);
            if mine {
                return;
            }
        }
    }

    /// Закрывает окно. Вызывает один владелец; ожидание — пока другие ядра
    /// дописывают начатое (десятки наносекунд).
    fn close(&self) -> Snapshot {
        let old = self.open.fetch_add(1, Ordering::SeqCst);
        let (writers, histogram) = &self.halves[(old & 1) as usize];
        while writers.load(Ordering::SeqCst) != 0 {
            core::hint::spin_loop();
        }
        histogram.take()
    }
}

/// Корзины закрытого окна.
pub struct Snapshot {
    pub buckets: [u64; BUCKETS],
    pub max_us: u64,
}

impl Snapshot {
    pub fn count(&self) -> u64 {
        self.buckets.iter().sum()
    }

    /// Оценка квантиля `q` (0..1) сверху: граница корзины, не больше максимума.
    /// 0 для пустого окна.
    pub fn quantile(&self, q: f64) -> u64 {
        let count = self.count();
        if count == 0 {
            return 0;
        }
        // Метод ближайшего ранга: ранг округляется вверх, поэтому на малых
        // выборках p99 — это самый медленный запрос, а не предпоследний.
        let exact = q * count as f64;
        let rank = (exact as u64 + u64::from(exact > (exact as u64) as f64)).clamp(1, count);
        let mut seen = 0;
        for (i, &n) in self.buckets.iter().enumerate() {
            seen += n;
            if seen >= rank {
                return BOUNDS_US
                    .get(i)
                    .map_or(self.max_us, |&b| b.min(self.max_us));
            }
        }
        self.max_us
    }
}

/// Итоги закрытого окна.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct WindowSummary {
    pub requests: u64,
    /// Запросов в секунду, умноженное на 10 (одна цифра после запятой).
    pub rps_x10: u64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub max_us: u64,
}

pub struct RequestStats {
    total: Histogram,
    window: Windows,
    /// Ответы по классам кодов: 1xx..5xx.
    classes: [AtomicU64; 5],
    /// Запросы, ответ на которые не удалось записать (обрыв соединения, тайм-аут).
    failed: AtomicU64,
    last: [AtomicU64; 6],
    window_start_us: AtomicU64,
}

impl Default for RequestStats {
    fn default() -> Self {
        Self::new()
    }
}

impl RequestStats {
    pub const fn new() -> Self {
        Self {
            total: Histogram::new(),
            window: Windows::new(),
            classes: [const { AtomicU64::new(0) }; 5],
            failed: AtomicU64::new(0),
            last: [const { AtomicU64::new(0) }; 6],
            window_start_us: AtomicU64::new(0),
        }
    }

    /// Записывает запрос: длительность, код ответа (если ответ начат) и успех записи.
    pub fn record(&self, us: u64, status: Option<u16>, ok: bool) {
        self.total.record(us);
        self.window.record(us);
        if let Some(class) = status.map(|s| s / 100).filter(|c| (1..=5).contains(c)) {
            self.classes[usize::from(class - 1)].fetch_add(1, Ordering::Relaxed);
        }
        if !ok {
            self.failed.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Закрывает текущее окно и открывает новое. Возвращает итоги закрытого.
    pub fn rotate(&self, now_us: u64) -> WindowSummary {
        let snapshot = self.window.close();
        let start = self.window_start_us.swap(now_us, Ordering::Relaxed);
        let requests = snapshot.count();
        let elapsed = now_us.saturating_sub(start).max(1);
        let summary = WindowSummary {
            requests,
            rps_x10: requests * 10_000_000 / elapsed,
            p50_us: snapshot.quantile(0.50),
            p95_us: snapshot.quantile(0.95),
            p99_us: snapshot.quantile(0.99),
            max_us: snapshot.max_us,
        };
        let values = [
            summary.requests,
            summary.rps_x10,
            summary.p50_us,
            summary.p95_us,
            summary.p99_us,
            summary.max_us,
        ];
        for (slot, value) in self.last.iter().zip(values) {
            slot.store(value, Ordering::Relaxed);
        }
        summary
    }

    /// Итоги последнего закрытого окна.
    pub fn last_window(&self) -> WindowSummary {
        let v: [u64; 6] = core::array::from_fn(|i| self.last[i].load(Ordering::Relaxed));
        WindowSummary {
            requests: v[0],
            rps_x10: v[1],
            p50_us: v[2],
            p95_us: v[3],
            p99_us: v[4],
            max_us: v[5],
        }
    }

    /// Счётчики строками `имя значение` в формате экспозиции Prometheus:
    /// итоги окна, классы ответов и накопительная гистограмма.
    pub fn render(&self, out: &mut String) {
        let w = self.last_window();
        let _ = writeln!(out, "req_window_requests {}", w.requests);
        let _ = writeln!(out, "req_window_rps {}.{}", w.rps_x10 / 10, w.rps_x10 % 10);
        let _ = writeln!(out, "req_window_p50_us {}", w.p50_us);
        let _ = writeln!(out, "req_window_p95_us {}", w.p95_us);
        let _ = writeln!(out, "req_window_p99_us {}", w.p99_us);
        let _ = writeln!(out, "req_window_max_us {}", w.max_us);
        for (i, class) in self.classes.iter().enumerate() {
            let _ = writeln!(out, "req_{}xx {}", i + 1, class.load(Ordering::Relaxed));
        }
        let _ = writeln!(out, "req_failed {}", self.failed.load(Ordering::Relaxed));
        let mut cumulative = 0;
        for (i, bucket) in self.total.buckets.iter().enumerate() {
            cumulative += bucket.load(Ordering::Relaxed);
            match BOUNDS_US.get(i) {
                Some(bound) => {
                    let _ = writeln!(out, "req_duration_us_bucket{{le=\"{bound}\"}} {cumulative}");
                }
                None => {
                    let _ = writeln!(out, "req_duration_us_bucket{{le=\"+Inf\"}} {cumulative}");
                }
            }
        }
        let _ = writeln!(
            out,
            "req_duration_us_sum {}",
            self.total.sum_us.load(Ordering::Relaxed)
        );
        let _ = writeln!(out, "req_duration_us_count {cumulative}");
    }
}

/// Слой, измеряющий каждый запрос.
pub struct Timing {
    pub stats: &'static RequestStats,
    pub clock: &'static dyn Clock,
}

/// Запоминает код ответа, передавая ответ дальше без изменений.
struct StatusWriter<'a, W> {
    inner: W,
    status: &'a Cell<Option<u16>>,
}

impl<W: ResponseWriter> ResponseWriter for StatusWriter<'_, W> {
    type Error = W::Error;

    async fn write_response<R: Read<Error = Self::Error>, H: HeadersIter, B: Body>(
        self,
        connection: Connection<'_, R>,
        response: Response<H, B>,
    ) -> Result<ResponseSent, Self::Error> {
        self.status.set(Some(response.status_code().as_u16()));
        self.inner.write_response(connection, response).await
    }
}

impl<State, PathParameters> Layer<State, PathParameters> for Timing {
    type NextState = State;
    type NextPathParameters = PathParameters;

    async fn call_layer<
        'a,
        R: Read + 'a,
        NextLayer: Next<'a, R, Self::NextState, Self::NextPathParameters>,
        W: ResponseWriter<Error = R::Error>,
    >(
        &self,
        next: NextLayer,
        state: &State,
        path_parameters: PathParameters,
        _request_parts: RequestParts<'_>,
        response_writer: W,
    ) -> Result<ResponseSent, W::Error> {
        let start = self.clock.now_us();
        let status = Cell::new(None);
        let writer = StatusWriter {
            inner: response_writer,
            status: &status,
        };
        let result = next.run(state, path_parameters, writer).await;
        self.stats.record(
            self.clock.now_us().saturating_sub(start),
            status.get(),
            result.is_ok(),
        );
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quantiles_are_bucket_upper_bounds() {
        let stats = RequestStats::new();
        stats.rotate(0);
        for _ in 0..90 {
            stats.record(80, Some(200), true); // корзина ≤100
        }
        for _ in 0..9 {
            stats.record(3_000, Some(304), true); // корзина ≤5000
        }
        stats.record(70_000, Some(404), false); // корзина ≤100000, максимум
        let w = stats.rotate(10_000_000);
        assert_eq!(w.requests, 100);
        assert_eq!(w.rps_x10, 100); // 100 запросов за 10 с
        assert_eq!(w.p50_us, 100);
        assert_eq!(w.p95_us, 5_000);
        assert_eq!(w.p99_us, 5_000);
        assert_eq!(w.max_us, 70_000);
        assert_eq!(stats.last_window(), w);

        // Новое окно пустое, накопительная гистограмма — нет.
        let empty = stats.rotate(20_000_000);
        assert_eq!(empty, WindowSummary::default());
        let mut out = String::new();
        stats.render(&mut out);
        assert!(out.contains("req_2xx 90\n"));
        assert!(out.contains("req_3xx 9\n"));
        assert!(out.contains("req_4xx 1\n"));
        assert!(out.contains("req_failed 1\n"));
        assert!(out.contains("req_duration_us_bucket{le=\"100\"} 90\n"));
        assert!(out.contains("req_duration_us_bucket{le=\"5000\"} 99\n"));
        assert!(out.contains("req_duration_us_bucket{le=\"+Inf\"} 100\n"));
        assert!(out.contains("req_duration_us_count 100\n"));
        assert!(out.contains(&alloc::format!(
            "req_duration_us_sum {}\n",
            90 * 80 + 9 * 3_000 + 70_000
        )));
    }

    /// Смена окна посреди записи не рвёт запрос между окнами.
    #[test]
    fn windows_are_consistent_under_load() {
        extern crate std;
        const N: u64 = 200_000;
        let stats = RequestStats::new();
        let done = core::sync::atomic::AtomicUsize::new(0);
        let total = std::thread::scope(|s| {
            for _ in 0..2 {
                s.spawn(|| {
                    (0..N).for_each(|_| stats.record(500, Some(200), true));
                    done.fetch_add(1, Ordering::Release);
                });
            }
            let mut total = 0;
            let mut now = 0;
            loop {
                let last = done.load(Ordering::Acquire) == 2;
                now += 1;
                let w = stats.rotate(now);
                total += w.requests;
                let want = if w.requests == 0 { 0 } else { 500 };
                assert_eq!((w.p95_us, w.max_us), (want, want));
                if last {
                    return total;
                }
            }
        });
        assert_eq!(total, 2 * N);
    }

    #[test]
    fn quantile_never_exceeds_max_and_handles_overflow() {
        // 32 запроса: ранг p99 — 32-й (самый медленный), не 31-й.
        let stats = RequestStats::new();
        for _ in 0..31 {
            stats.record(80, Some(200), true);
        }
        stats.record(3_000_000, Some(200), true);
        assert_eq!(stats.rotate(1).p99_us, 3_000_000);

        stats.record(120, Some(200), true);
        let w = stats.rotate(1_000_000);
        // Граница корзины 200, но максимум 120.
        assert_eq!((w.p50_us, w.p99_us, w.max_us), (120, 120, 120));

        stats.record(30_000_000, Some(200), true);
        let w = stats.rotate(2_000_000);
        assert_eq!(w.p99_us, 30_000_000);
    }
}
