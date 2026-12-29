//! Домены (этап 14) глазами ядра. Запросы по ним разбирает
//! процесс HTTP (`httpd/src/domains.rs`), а ядро проверяет, до каких программ
//! он может дойти.

use wsos_manifest::files::Last;
use wsos_manifest::server::{Action, Auth, Directives};

/// Порт HTTP входной точки с доменами.
pub const HTTP_PORT: u16 = 80;

/// Есть ли в манифесте секции `server`.
pub fn enabled() -> bool {
    crate::apps::get().is_some_and(|m| !m.servers.is_empty())
}

/// Отдаёт ли какой-нибудь домен запросы программе на порту `port`. Остальные
/// программы снаружи закрыты и от захваченного процесса HTTP.
pub fn serves(port: u16) -> bool {
    let Some(m) = crate::apps::get() else {
        return false;
    };
    let is = |i: usize| m.programs.get(i).is_some_and(|p| p.port == Some(port));
    let asks = |d: &Directives| matches!(d.auth_request, Some(Auth::Ask { program, .. }) if is(program));
    let leads = |d: &Directives| asks(d) || match &d.action {
        Some(Action::Proxy(i)) => is(*i),
        Some(Action::Files(f)) => matches!(f.last, Last::Program(i) if is(i)),
        _ => false,
    };
    m.programs.iter().any(|p| p.acme && p.port == Some(port))
        || m.servers
            .iter()
            .any(|s| leads(&s.directives) || s.locations.iter().any(|l| leads(&l.directives)))
}
