//! HTTP-сервер тестовой сборки ([`config::BUILTIN_HTTP`]): обработчики (слоты) и пул TCP-сокетов с очередью приёма.
//!
//! Слотов MAX_CONNECTIONS, у каждого свой буфер HTTP. Сокетов в пуле больше на
//! ACCEPT_BACKLOG: соединения сверх числа слотов устанавливаются и ждут в очереди,
//! а сбрасываются только при заполненном пуле. Все буферы выделяются при старте,
//! поэтому их объём известен заранее.

use crate::executor::Executor;
use crate::net::tcp::{self, TcpConn};
use crate::site::KernelSite;
use crate::timer::{KernelTimer, sleep_ms};
use crate::{config, metrics};
use alloc::boxed::Box;
use alloc::vec;
use picoserve::routing::PathRouter;
use picoserve::time::Duration;
use picoserve::{Config, Router, Timeouts};

static SERVER_CONFIG: Config = Config::new(Timeouts {
    start_read_request: Duration::from_millis(config::HEADER_TIMEOUT_MS),
    // Тайм-аут простоя между запросами равен тайм-ауту чтения заголовков.
    persistent_start_read_request: Duration::from_millis(config::HEADER_TIMEOUT_MS),
    read_request: Duration::from_millis(config::HEADER_TIMEOUT_MS),
    // Срок на целую запись или сброс буфера. Молчащего и слишком медленного
    // клиента раньше отключает сама запись (`net::tcp`, `SEND_STALL_MS`).
    write: Duration::from_millis(config::WRITE_TIMEOUT_MS),
})
.keep_connection_alive()
.keep_alive_while(keep_alive_allowed)
.read_request_pressure(
    Duration::from_millis(config::HEADER_PRESSURE_MS),
    under_pressure,
);

/// Заняты больше 3/4 обработчиков (FAILURES С6): недочитанный запрос живёт
/// не дольше `HEADER_PRESSURE_MS`, а не `HEADER_TIMEOUT_MS` — медленные
/// заголовки с нескольких адресов не держат все обработчики.
fn under_pressure() -> bool {
    metrics::CONN_ACTIVE.get() as usize * 4 > config::MAX_CONNECTIONS * 3
}

/// Оставить ли соединение после ответа: нет, если обработчик пора уступить
/// ждущим соединениям (`tcp::should_yield`) — иначе клиент с keep-alive на
/// всех обработчиках не пускал бы остальных, пока сам не замолчит.
fn keep_alive_allowed() -> bool {
    tcp::current_handle().is_none_or(|handle| !tcp::should_yield(handle))
}

pub fn spawn(executor: &mut Executor, site: Option<&'static KernelSite>) {
    crate::limits::init();
    match site {
        Some(site) => spawn_listener(executor, site),
        None => log!("http", "no built-in server in this build"),
    }
    executor.spawn(log_metrics());
    executor.spawn(crate::reclaim::watch());
    executor.spawn(crate::tuning::watch());
    crate::clock::spawn(executor);
    executor.spawn(crate::user::usage::watch());
    executor.spawn(crate::user::huge::watch());
    crate::ssh::spawn();
    crate::user::spawn_init(executor);
}

fn spawn_listener(executor: &mut Executor, site: &'static KernelSite) {
    let app: &'static Router<_> = Box::leak(Box::new(wsos_web::router(
        &metrics::KernelMetrics,
        site,
        &metrics::REQUESTS,
        &metrics::KernelClock,
        &crate::limits::KernelAdmission,
        config::TEST_ROUTES,
    )));
    tcp::init_pool(
        config::MAX_CONNECTIONS + config::ACCEPT_BACKLOG,
        config::HTTP_PORT,
        config::TCP_RX_BUFFER,
        config::TCP_TX_BUFFER,
    );
    for slot in 0..config::MAX_CONNECTIONS {
        executor.spawn(connection_slot(slot, app));
    }
    log!(
        "http",
        "listening on {}:{}, {} slots, accept backlog {}, up to {} KiB buffers per slot",
        crate::net::address().map_or("none".into(), |a| alloc::format!("{a}")),
        config::HTTP_PORT,
        config::MAX_CONNECTIONS,
        config::ACCEPT_BACKLOG,
        config::BUFFERS_PER_CONNECTION / 1024
    );
}

async fn connection_slot<P: PathRouter + 'static>(slot: usize, app: &'static Router<P>) {
    let mut http_buffer = vec![0u8; config::HTTP_BUFFER];
    loop {
        let conn = TcpConn::accept(config::HTTP_PORT).await;
        metrics::CONN_ACCEPTED.inc();
        metrics::CONN_ACTIVE.inc();
        metrics::CONN_PEAK.max(metrics::CONN_ACTIVE.get());
        metrics::BUF_BYTES.add(config::BUFFERS_PER_CONNECTION as u64);
        metrics::BUF_BYTES_PEAK.max(metrics::BUF_BYTES.get());

        let serve = picoserve::Server::custom(app, KernelTimer, &SERVER_CONFIG, &mut http_buffer)
            .serve(conn);
        let result = tcp::with_current(conn.handle(), serve).await;
        match result {
            Ok(_) => {}
            Err(picoserve::Error::ReadTimeout(_) | picoserve::Error::WriteTimeout(_)) => {
                metrics::CONN_TIMEOUT.inc();
            }
            Err(err) => {
                metrics::CONN_RESET.inc();
                log!("http", "slot {slot}: {err:?}");
            }
        }

        conn.release();
        metrics::CONN_ACTIVE.sub(1);
        metrics::BUF_BYTES.sub(config::BUFFERS_PER_CONNECTION as u64);
    }
}

async fn log_metrics() {
    metrics::REQUESTS.rotate(crate::time::uptime_us());
    metrics::GW_STATS.rotate(crate::time::uptime_us());
    loop {
        sleep_ms(config::METRICS_LOG_PERIOD_MS).await;
        metrics::STACK_PEAK.set(crate::stack::peak());
        let window = metrics::REQUESTS.rotate(crate::time::uptime_us());
        // Окно входной точки: прогноз и история (этап 8).
        crate::tuning::window_closed(&metrics::GW_STATS.rotate(crate::time::uptime_us()));
        log!("metrics", "{}", metrics::log_line(&window));
    }
}
