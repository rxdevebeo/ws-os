//! Пути-ловушки (Ск4): известные места чужих систем,
//! которые перебирают сканеры. Путь — сигнал, только если программа ответила
//! на него 404: свой `/actuator/` или `/owa/` приложения сюда не попадает.

/// Начала путей строчными буквами. Не больше 64: номера — биты маски.
pub const TRAPS: [&str; 32] = [
    "/.env",
    "/.git/",
    "/.aws/",
    "/.ssh/",
    "/.vscode/",
    "/.ds_store",
    "/.svn/",
    "/wp-login.php",
    "/wp-admin",
    "/wp-content/",
    "/wp-includes/",
    "/wp-json/",
    "/wordpress/",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/pma/",
    "/phpinfo",
    "/cgi-bin/",
    "/vendor/phpunit/",
    "/actuator/",
    "/boaform/",
    "/hnap1",
    "/owa/",
    "/autodiscover/",
    "/ecp/",
    "/solr/",
    "/geoserver/",
    "/manager/html",
    "/telescope/",
    "/_ignition/",
    "/server-status",
    "/config.json",
];

/// Номер ловушки для пути запроса (без параметров). Повторные `/` в начале —
/// обычная уловка сканеров — не мешают.
pub fn trap(path: &[u8]) -> Option<usize> {
    let slashes = path.iter().take_while(|&&b| b == b'/').count();
    let path = &path[slashes.saturating_sub(1)..];
    TRAPS.iter().position(|t| {
        path.get(..t.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(t.as_bytes()))
    })
}
