//! HTTP/2 на краю WS-OS (этап 13): терминатор TLS (`userland/tls-rs`)
//! говорит с клиентом на HTTP/2, а с входной точкой ядра — на HTTP/1.1,
//! одно соединение на поток. Ядро HTTP/2 не видит: HPACK, окна и потоки
//! живут в кольце 3, а всё, что работает с запросом (строгий разбор
//! `wsos_http1`, допуск, доля, кэш, отмена брошенных), действует без
//! изменений.
//!
//! Крейт без ввода-вывода ([`Conn`]): байты внутрь, байты наружу. Так его
//! проверяют тесты и фаззер (`fuzz/`, [`check`]): кадры HTTP/2 на входе
//! дают отказ или запрос, который `wsos_http1` принимает с той же длиной
//! тела.
//!
//! Чего нет: server push (`SETTINGS_ENABLE_PUSH = 0`), приоритетов
//! (кадры PRIORITY разбираются и пропускаются), расширенного CONNECT
//! (WebSocket — по HTTP/1.1), h2c (порт входной точки — только HTTP/1.1).

#![no_std]

extern crate alloc;

mod conn;
pub mod hpack;
pub mod request;
mod response;
mod tables;

#[cfg(feature = "check")]
pub mod check;

pub use conn::{Conn, ConnError, Counters, Limits, MAX_CONTINUATIONS, MAX_OUT, PREFACE, Queued, code};
pub use request::{Malformed, ReqBody, ReqInfo, check_trailers, to_http1};
pub use response::{BadGateway, Parsed, Response};
