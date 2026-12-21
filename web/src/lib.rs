//! Веб-сервис WS-OS. Зависит только от picoserve и трейтов, которые реализует ядро,
//! поэтому собирается и тестируется на хосте.

#![no_std]

extern crate alloc;

pub mod admission;
pub mod conditional;
pub mod latency;
pub mod loopq;
pub mod site;
pub mod stream;
pub mod txring;

use admission::{Admission, Admit};
use alloc::string::String;
use latency::{Clock, RequestStats, Timing};
use picoserve::Router;
use picoserve::response::StatusCode;
use picoserve::routing::{PathRouter, get, parse_path_segment};
use site::{Site, SiteService};
use stream::TestStream;

/// Источник счётчиков для `/metrics`. Формат: строка `имя значение` на счётчик.
pub trait Metrics: Sync {
    fn render(&self, out: &mut String);
    /// Можно ли отдать счётчики клиенту текущего запроса. Счётчики выдают
    /// нагрузку, лимиты и устройство сервера, поэтому ядро отдаёт их только
    /// доверенным адресам (loopback); остальным — 404, как несуществующий путь.
    fn allowed(&self) -> bool {
        true
    }
}

const NOT_FOUND: (StatusCode, &str) = (StatusCode::NOT_FOUND, "not found\n");

/// Служебные маршруты и сайт: всё, что не совпало со служебными маршрутами,
/// ищется в `site`.
/// `test_routes` — маршруты тестов (`/test/stream`): поток до 1 ГиБ на запрос
/// годится для проверки медленных клиентов, но не для рабочего сервера; без
/// них путь отвечает 404.
/// Все маршруты обёрнуты слоями `admission::Admit` (лимит запросов, `429`) и
/// `latency::Timing`: каждый запрос, включая отказы, попадает в `stats`.
pub fn router<S: Site>(
    metrics: &'static dyn Metrics,
    site: &'static S,
    stats: &'static RequestStats,
    clock: &'static dyn Clock,
    admission: &'static dyn Admission,
    test_routes: bool,
) -> Router<impl PathRouter> {
    Router::from_service(SiteService { site })
        .route("/healthz", get(|| async { "ok\n" }))
        .route(
            "/metrics",
            get(move || async move {
                if !metrics.allowed() {
                    return Err(NOT_FOUND);
                }
                let mut body = String::new();
                metrics.render(&mut body);
                Ok(body)
            }),
        )
        .route(
            "/test/stream",
            get(move || async move {
                if test_routes {
                    Ok(TestStream::new(stream::DEFAULT_LEN))
                } else {
                    Err(NOT_FOUND)
                }
            }),
        )
        .route(
            ("/test/stream", parse_path_segment::<u64>()),
            get(move |len: u64| async move {
                if !test_routes {
                    Err(NOT_FOUND)
                } else if len <= stream::MAX_LEN {
                    Ok(TestStream::new(len))
                } else {
                    Err((StatusCode::BAD_REQUEST, "stream length too large\n"))
                }
            }),
        )
        // Слой, добавленный позже, — внешний: `Timing` учитывает и ответы 429.
        .layer(Admit { admission })
        .layer(Timing { stats, clock })
}
