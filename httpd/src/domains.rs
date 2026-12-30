//! Домены (этап 14): по `Host` —
//! `server` манифеста, по пути — `location`; затем `ssl_redirect`, доступ
//! (`allow`/`deny`), `limit_conn`, `limit_req` и действие: `return`, файл
//! выпуска (`root`, `assets.rs`) или программа (`proxy_pass`) с настройками
//! блока.
//!
//! С секциями `server` входная точка слушает HTTP на порту 80, порты программ
//! снаружи закрыты, терминатор TLS шлёт расшифрованный поток туда же (PROXY).

use crate::assets::{self, File, Lookup};
use crate::client::State;
use crate::clock;
use crate::counts::count;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::IpAddr;
use wsos_gateway::auth::{self, Identity, Verdict};
use wsos_gateway::neighbours::Neighbours;
use wsos_gateway::ring3::Op;
use wsos_gateway::sessions::Sessions;
use wsos_gateway::{FileReply, Metric, Proxy, Scheme, origin};
use wsos_http1::{Body, Method, Request};
use wsos_httpd::local::Local;
use wsos_manifest::files::{Expires, Last};
use wsos_manifest::server::{self, Action, Certificate, Header, LimitReq, Return, Server};
use wsos_web::admission::{RateTable, Slot, client_key, client_net};

/// Путь проверки HTTP-01.
pub const ACME_CHALLENGE: &[u8] = b"/.well-known/acme-challenge/";
/// Адресов в таблице `limit_req` одного блока сначала. Когда новым адресам не
/// хватает мест (их разом приходят тысячи), таблица растёт вдвое, пока все
/// вместе не займут [`REQ_TABLES`]; дальше новые делят общее ведро.
const REQ_TABLE: usize = 1024;
/// Мест во всех таблицах, по 64 байта: 4 МиБ (память процесса —
/// `http_memory_mib` ядра).
const REQ_TABLES: usize = 65536;
/// Наименьшая таблица: у манифеста с сотнями блоков места делятся поровну.
const REQ_LEAST: usize = 64;

/// Заголовки `security_headers = true`. `Strict-Transport-Security`
/// — только по HTTPS (RFC 6797, 7.2) и без `includeSubDomains`: про
/// поддомены манифест может не знать.
const SECURITY_HEADERS: &[u8] =
    b"X-Content-Type-Options: nosniff\r\nReferrer-Policy: strict-origin-when-cross-origin\r\n";
const SECURITY_HEADERS_HTTPS: &[u8] = b"Strict-Transport-Security: max-age=31536000\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: strict-origin-when-cross-origin\r\n";

pub type Decision = wsos_gateway::Decision<ConnGuard, File>;

/// Номер блока для таблиц лимитов: сервер и `location` (0 — сам сервер).
fn block(server: usize, location: Option<usize>) -> u32 {
    (server as u32) << 16 | location.map_or(0, |l| l as u32 + 1)
}

/// Решение для запроса.
pub async fn decide(
    state: &State,
    port: u16,
    request: &Request,
    head: &[u8],
    scheme: Scheme<'_>,
    client: IpAddr,
) -> Decision {
    let https = scheme != Scheme::Http;
    let m = &state.setup.manifest;
    let (limit_key, trusted) = state.limits();
    let unknown = || {
        count(Metric::DomainUnknown);
        state.about(Op::UnknownHost, client, 0);
        Decision::Respond(
            response(421, "Misdirected Request", &[], &[], request, false),
            false,
        )
    };
    let host_header = request
        .header(head, b"host")
        .and_then(|h| core::str::from_utf8(h).ok());
    let names = &state.setup.names;
    let Some(s) = names.select(host_header) else {
        return unknown();
    };
    let srv = &m.servers[s];
    state.report.borrow_mut().server = srv.tag();
    // Соединение TLS открыто для одного сервера (его сертификат проверял
    // клиент): запрос к другому по `Host` — 421, как у HTTP/2 при чужом
    // имени (RFC 9110, 15.5.20). Без SNI (клиент шёл по адресу) — по `Host`.
    // Сервер с `ssl_certificate = "off"` по HTTPS на этой машине не отвечает:
    // клиент получил бы его страницы с чужим сертификатом.
    let misdirected = match scheme {
        Scheme::Tls(..) if srv.certificate == Certificate::Off => true,
        Scheme::Tls(Some(sni), _) => names.select(Some(sni)) != Some(s),
        _ => false,
    };
    if misdirected {
        count(Metric::DomainMisdirected);
        return Decision::Respond(
            response(421, "Misdirected Request", &[], &[], request, false),
            false,
        );
    }
    // Имя для редиректов: `Host` клиента — только одно из имён сервера; у
    // `default_server` с именами чужое имя заменяется его первым точным, и
    // `Host: evil.com` не попадает в `Location` (аудит 2026-12-16, M9).
    // Сервер без имён — `Host` как есть; пустое имя — 421, а не `https:///`.
    let host = host_header
        .and_then(server::normalize_host)
        .filter(|h| srv.names.is_empty() || srv.names.iter().any(|n| n.matches(h)))
        .unwrap_or_else(|| default_host(srv));
    let target = request.target(head);
    let keep = request.keep_alive && matches!(request.body, Body::None | Body::Length(0));

    // HTTP-01 (RFC 8555, 8.3): ответ клиента ACME, по HTTP, до редиректа и
    // без `allow`/`deny` и лимитов сервера — проверяющие УЦ ходят с разных
    // адресов.
    // Только GET и HEAD токена из символов base64url (RFC 8555, 8.1): иначе
    // ветка без `allow`/`deny` и разбора пути пропускала бы к клиенту ACME
    // что угодно с этим началом (аудит 2026-12-14, п. 1.7).
    let acme_token = |t: &[u8]| {
        t.strip_prefix(ACME_CHALLENGE).is_some_and(|tok| {
            !tok.is_empty()
                && tok
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
    };
    if !https
        && srv.certificate == Certificate::Acme
        && matches!(request.method, Method::Get | Method::Head)
        && acme_token(target)
        && let Some(port) = m.programs.iter().find(|p| p.acme).and_then(|p| p.port)
    {
        return Decision::Proxy(Proxy {
            port,
            cache: false,
            timeout_ms: Some(10_000),
            max_body: Some(0),
            headers: Vec::new(),
            defaults: Vec::new(),
            neighbours: Default::default(),
            sessions: Default::default(),
            identity: Default::default(),
            stale_on_error: 0,
            request_buffer: 0,
            hold: None,
        });
    }

    if srv.ssl_redirect && !https && srv.certificate != Certificate::Off {
        if host.is_empty() {
            return unknown();
        }
        let mut location = alloc::format!("https://{host}");
        if m.tls_port != 443 {
            let _ = write!(location, ":{}", m.tls_port);
        }
        location.push_str(core::str::from_utf8(target).unwrap_or("/"));
        return redirect(308, &location, &[], request, keep);
    }

    // Закрытый сайт — только с ключом из его списка. Список сверяется на
    // каждом запросе: убранный ключ не работает и в открытом соединении. По
    // HTTP и через балансировщик ключа нет.
    if !srv.client_keys.is_empty()
        && !matches!(scheme, Scheme::Tls(_, Some(key)) if srv.client_keys.contains(&key))
    {
        count(Metric::DomainForbidden);
        return Decision::Respond(
            response(403, "Client Certificate Required", &[], &[], request, false),
            false,
        );
    }

    // `//имя/…` шлюз и программа поняли бы по-разному (`normalize_path`).
    // Такие пути дают опечатки в ссылках: повторить запрос с одним `/`.
    // Негодный и с одним `/` — 400 ниже: `/\имя` браузер счёл бы за `//имя`.
    if target.starts_with(b"//") {
        let rest = core::str::from_utf8(target).unwrap_or("/").trim_start_matches('/');
        let location = alloc::format!("/{rest}");
        if server::normalize_path(location.as_bytes()).is_some() {
            return redirect(308, &location, &[], request, keep);
        }
    }

    let Some(path) = server::normalize_path(target) else {
        return Decision::Respond(
            response(400, "Bad Request", &[], &[], request, false),
            false,
        );
    };
    let route = srv.route(&path);
    if let Some(code) = route.location.and_then(|l| srv.locations[l].login_failed)
        && carries_password(request, head)
    {
        state.login_failed.set(Some(code));
    }
    let page = request
        .fields(head)
        .filter(|(n, _)| n.eq_ignore_ascii_case(b"accept"))
        .any(|(_, v)| v.windows(9).any(|w| w.eq_ignore_ascii_case(b"text/html")));
    if page && !route.error_page.is_empty() {
        state.pages.set(Some((s, route.location)));
    }
    let own = |f: fn(&wsos_manifest::server::Directives) -> bool| match route.location {
        Some(l) if f(&srv.locations[l].directives) => block(s, Some(l)),
        _ => block(s, None),
    };
    let security: &[u8] = match (route.security_headers, https) {
        (false, _) => b"",
        (true, false) => SECURITY_HEADERS,
        (true, true) => SECURITY_HEADERS_HTTPS,
    };
    // Готовый ответ входной точки — с теми же заголовками.
    let respond = |mut out: Vec<u8>, keep| {
        wsos_gateway::inject_missing(&mut out, security);
        Decision::Respond(out, keep)
    };

    if route.access.is_some_and(|a| !a.permits(client)) {
        count(Metric::DomainForbidden);
        return respond(
            response(403, "Forbidden", &[], route.add_header, request, keep),
            keep,
        );
    }
    let conn = match route.limit_conn {
        Some(n) if !trusted => match ConnGuard::take(own(|d| d.limit_conn.is_some()), limit_key, n) {
            Some(g) => Some(g),
            None => {
                count(Metric::DomainLimited);
                return Decision::Respond(too_many(request), false);
            }
        },
        _ => None,
    };
    if let Some(limit) = route.limit_req
        && !trusted
        && !limit_req(state, own(|d| d.limit_req.is_some()), limit_key, limit).await
    {
        count(Metric::DomainLimited);
        return Decision::Respond(too_many(request), false);
    }

    let sessions = Sessions { names: route.session_cookies.to_vec(), https };
    let mut identity = Identity { names: route.auth_headers.to_vec(), lines: Vec::new() };
    let mut cookies = Vec::new();
    // До файла и программы, но после лимитов: перебор не грузит программу входа.
    if let Some((program, path)) = route.auth_request
        && !matches!(route.action, Action::Return(_))
    {
        let mut asked = head.to_vec();
        sessions.restore(&mut asked);
        let from = alloc::format!("{client}");
        let question = auth::question(request, &asked, path, &from, https, &identity.names);
        let verdict = match m.programs.get(program).and_then(|p| p.port) {
            Some(to) => crate::auth::ask(port, to, &question, &identity.names).await,
            None => Verdict::Broken,
        };
        match verdict {
            Verdict::Allow { identity: lines, cookies: set } => {
                identity.lines = lines;
                cookies = set;
                sessions.seal(&mut cookies);
            }
            Verdict::Deny { status, mut lines } => {
                count(Metric::DomainForbidden);
                sessions.seal(&mut lines);
                lines.extend_from_slice(b"Cache-Control: no-store\r\n");
                let out = response(status, reason(status), &lines, route.add_header, request, keep);
                return respond(out, keep);
            }
            Verdict::Broken => {
                const WHY: &str = "Login Check Failed";
                let page = match state.pages.get() {
                    Some(block) => assets::error_page(state, block, 503).await,
                    None => None,
                };
                let bodyless = request.method == Method::Head;
                let out = match page {
                    Some(page) => wsos_gateway::write_page(503, WHY, Some(5), keep, bodyless, &page),
                    None => response(503, WHY, b"Retry-After: 5\r\n", &[], request, keep),
                };
                return respond(out, keep);
            }
        }
    }

    let program = match route.action {
        Action::Proxy(i) => *i,
        Action::Files(files) => {
            let accepted = wsos_gateway::files::accepted(request, head);
            let readable = matches!(request.method, Method::Get | Method::Head);
            match assets::find(state, (s, route.location), &path, accepted) {
                // Другой метод — программе, если она указана последней.
                Lookup::File(_) | Lookup::Slash if !readable => match files.last {
                    Last::Program(i) => i,
                    _ => {
                        let allow = b"Allow: GET, HEAD\r\n";
                        return respond(
                            response(405, reason(405), allow, &[], request, keep),
                            keep,
                        );
                    }
                },
                Lookup::Program(i) => i,
                Lookup::File(asset) => {
                    count(Metric::Files);
                    let Some(etag) = asset.etag().await else {
                        return Decision::Close;
                    };
                    // Страница вместо отсутствующего файла не хранится: файл
                    // может появиться в следующем выпуске.
                    let expires = route
                        .expires
                        .filter(|_| !asset.fallback)
                        .unwrap_or(Expires::Epoch)
                        .cache_control();
                    // Файл за проверкой входа не хранит общий кэш (CDN).
                    let expires = match route.auth_request {
                        Some(_) => expires.replace("public", "private"),
                        None => expires,
                    };
                    let mut reply = wsos_gateway::files::reply(
                        request,
                        head,
                        &wsos_gateway::files::Asset {
                            name: &asset.name,
                            len: asset.len,
                            etag: &etag,
                            encoding: asset.encoding,
                            vary: asset.vary,
                            cache_control: &expires,
                        },
                        &header_lines(route.add_header),
                    );
                    wsos_gateway::inject_missing(&mut reply.head, security);
                    let body = (!reply.body.is_empty()).then_some((asset.file, reply.body));
                    return Decision::File(FileReply {
                        head: reply.head,
                        body,
                        keep,
                        hold: conn,
                    });
                }
                Lookup::Slash => {
                    let query = target
                        .iter()
                        .position(|&b| b == b'?')
                        .map_or(&b""[..], |i| &target[i..]);
                    let location = slash(&path, query);
                    return match redirect(301, &location, route.add_header, request, keep) {
                        Decision::Respond(out, keep) => respond(out, keep),
                        other => other,
                    };
                }
                // Без `add_header`, как у nginx: `Cache-Control` файла на
                // отсутствующий не распространяется.
                Lookup::Status(code) => {
                    return respond(response(code, reason(code), &[], &[], request, keep), keep);
                }
            }
        }
        Action::Return(Return::Status(444)) => return Decision::Close,
        Action::Return(Return::Status(code)) => {
            let reason = reason(*code);
            return respond(
                response(*code, reason, &[], route.add_header, request, keep),
                keep,
            );
        }
        Action::Return(Return::Redirect { code, url }) => {
            if host.is_empty() && url.iter().any(|p| matches!(p, server::Part::Host)) {
                return unknown();
            }
            let uri = core::str::from_utf8(target).unwrap_or("/");
            let location = Return::location(url, if https { "https" } else { "http" }, &host, uri);
            return match redirect(*code, &location, route.add_header, request, keep) {
                Decision::Respond(out, keep) => respond(out, keep),
                other => other,
            };
        }
    };
    let Some(port) = m.programs.get(program).and_then(|p| p.port) else {
        return Decision::Close;
    };
    let (below, beside) = state.setup.neighbours(s, program);
    if route.csrf_protection {
        let own = |name: &str| {
            let name = name.to_ascii_lowercase();
            srv.names.iter().any(|n| n.matches(&name))
        };
        if origin::foreign(request, head, https, beside, own) {
            count(Metric::DomainForbidden);
            let why = "Cross-Site Request Refused";
            return respond(response(403, why, &[], route.add_header, request, keep), keep);
        }
    }
    Decision::Proxy(Proxy {
        port,
        // Из кэша ответ ушёл бы и другому посетителю.
        cache: route.proxy_cache && route.auth_request.is_none(),
        timeout_ms: route.proxy_read_timeout_ms,
        // Без `client_max_body_size` — общий предел, `0` — без предела.
        max_body: match route.client_max_body_size {
            None => Some(state.setup.settings.max_body),
            Some(0) => None,
            Some(n) => Some(n),
        },
        headers: [header_lines(route.add_header), cookies].concat(),
        defaults: security.to_vec(),
        neighbours: Neighbours { below, beside },
        sessions,
        identity,
        stale_on_error: route.stale_on_error_s,
        request_buffer: route.request_buffer as usize,
        hold: conn,
    })
}

/// Путь каталога с `/` в конце: из разобранного пути, а не из запроса —
/// `//чужое.имя` в `Location` увело бы на другой сайт.
fn slash(path: &[u8], query: &[u8]) -> String {
    let mut out = String::new();
    for &b in path {
        if b.is_ascii_alphanumeric() || b"/-._~!$&'()*+,;=:@".contains(&b) {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out.push('/');
    out.push_str(core::str::from_utf8(query).unwrap_or(""));
    out
}

/// `$host` без `Host` в запросе (HTTP/1.0): первое точное имя сервера.
fn default_host(srv: &Server) -> String {
    srv.names
        .iter()
        .find_map(|n| match n {
            server::Name::Exact(e) => Some(e.clone()),
            server::Name::Wildcard(_) => None,
        })
        .unwrap_or_default()
}

fn redirect(
    code: u16,
    location: &str,
    headers: &[Header],
    request: &Request,
    keep: bool,
) -> Decision {
    // Адрес из запроса уже проверен разбором (`http1`): без CR/LF.
    let mut extra = Vec::new();
    extra.extend_from_slice(b"Location: ");
    extra.extend_from_slice(location.as_bytes());
    extra.extend_from_slice(b"\r\n");
    Decision::Respond(
        response(code, reason(code), &extra, headers, request, keep),
        keep,
    )
}

/// Строки `add_header` для заголовка ответа.
pub fn header_lines(headers: &[Header]) -> Vec<u8> {
    let mut out = Vec::new();
    for h in headers {
        out.extend_from_slice(h.name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(h.value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// Запрос может нести пароль: форма или `Authorization`. Первый запрос к
/// закрытому пути без них тоже получает 401, но это ещё не попытка входа.
fn carries_password(request: &Request, head: &[u8]) -> bool {
    !matches!(request.method, Method::Get | Method::Head | Method::Options)
        || request.fields(head).any(|(n, _)| n.eq_ignore_ascii_case(b"authorization"))
}

/// Ответ входной точки: короткое тело с причиной (без тела у `HEAD`, 204 и
/// 304).
/// Превышение своей доли (`limit_req`, `limit_conn`) — 429 с `Retry-After`,
/// а не 503, как у nginx (RESILIENCE Т4, решение 13 декабря 2026): 503
/// значит «сервис болен», и балансировщик вывел бы источник.
fn too_many(request: &Request) -> Vec<u8> {
    response(
        429,
        "Too Many Requests",
        b"Retry-After: 1\r\n",
        &[],
        request,
        false,
    )
}

fn response(
    code: u16,
    reason: &str,
    extra: &[u8],
    headers: &[Header],
    request: &Request,
    keep: bool,
) -> Vec<u8> {
    let mut s = String::new();
    let _ = write!(s, "HTTP/1.1 {code} {reason}\r\n");
    let bodyless = matches!(code, 204 | 304);
    let body_len = if bodyless { 0 } else { reason.len() + 1 };
    if !bodyless {
        let _ = write!(
            s,
            "Content-Type: text/plain\r\nContent-Length: {body_len}\r\n"
        );
    }
    let mut out = s.into_bytes();
    out.extend_from_slice(extra);
    out.extend_from_slice(&header_lines(headers));
    out.extend_from_slice(if keep {
        b"Connection: keep-alive\r\n\r\n"
    } else {
        b"Connection: close\r\n\r\n"
    });
    if !bodyless && request.method != Method::Head {
        out.extend_from_slice(reason.as_bytes());
        out.push(b'\n');
    }
    out
}

fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        410 => "Gone",
        421 => "Misdirected Request",
        429 => "Too Many Requests",
        451 => "Unavailable For Legal Reasons",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    }
}

/// Таблицы `limit_req` по блокам (создаются при первом запросе блока).
static REQ: Local<BTreeMap<u32, RateTable>> = Local::new(BTreeMap::new());

/// Адресов в таблице одного блока сначала: все вместе — не больше половины
/// [`REQ_TABLES`], вторая остаётся на рост.
fn req_table(m: &wsos_manifest::Manifest) -> usize {
    let limited = m
        .servers
        .iter()
        .flat_map(|s| s.locations.iter().map(|l| &l.directives).chain([&s.directives]))
        .filter(|d| d.limit_req.is_some())
        .count();
    // Таблица округляет размер вверх до степени двойки.
    let each = REQ_TABLES / 2 / limited.max(1);
    (1 << each.max(REQ_LEAST).ilog2()).min(REQ_TABLE)
}

/// Манифест сменился: номера блоков — другие блоки.
pub fn forget_limits() {
    REQ.get().clear();
}

/// Жетон `limit_req`. Частота — в минуту, поэтому ведро считается во
/// «времени в 60 раз медленнее»: `per_minute` жетонов в такую секунду —
/// столько же в настоящую минуту. С `nodelay` — ведро на `burst + 1`,
/// лишнее — сразу отказ (как nginx); без него — ведро на 1, а запрос сверх
/// частоты ждёт жетона не дольше времени набора `burst` (очередь nginx).
async fn limit_req(state: &State, block: u32, client: IpAddr, limit: LimitReq) -> bool {
    let key = client_key(client);
    let capacity = if limit.nodelay {
        u64::from(limit.burst) + 1
    } else {
        1
    };
    let take = || {
        let mut tables = REQ.get();
        let table = tables.entry(block).or_insert_with(|| {
            RateTable::new(req_table(&state.setup.manifest), state.setup.settings.salt)
        });
        let (now, rate) = (clock::now_us() / 60, u64::from(limit.per_minute));
        let (mut slot, mut taken) = table.take(key, now, rate, capacity);
        if slot == Slot::Overflow {
            let all: usize = tables.values().map(RateTable::capacity).sum();
            if let Some(table) = tables.get_mut(&block)
                && all + table.capacity() <= REQ_TABLES
            {
                table.grow();
                (slot, taken) = table.take(key, now, rate, capacity);
            }
        }
        if slot == Slot::Overflow {
            count(Metric::LimitOverflow);
        }
        taken.is_ok()
    };
    if take() {
        return true;
    }
    if limit.nodelay || limit.burst == 0 {
        return false;
    }
    // Ждущих не больше четверти соединений (С7, этап 18): ожидание занимает
    // соединение, и без предела поток запросов сверх частоты занял бы их все.
    // Сверх предела — 503, как с `nodelay`.
    let Some(_waiter) = Waiter::enter((state.setup.settings.conns as u32 / 4).max(4)) else {
        return false;
    };
    // Шаг ожидания — интервал между запросами при этой частоте.
    let step_ms = (60_000 / u64::from(limit.per_minute)).clamp(1, 1000);
    let give_up =
        clock::now_us() + u64::from(limit.burst) * 60_000_000 / u64::from(limit.per_minute);
    while clock::now_us() < give_up {
        clock::sleep_until(clock::now_us() + step_ms * 1000).await;
        if take() {
            return true;
        }
    }
    false
}

/// Сколько запросов сейчас ждёт жетона `limit_req`.
static REQ_WAITING: Local<u32> = Local::new(0);

/// Место ожидающего `limit_req`; освобождается при выходе.
struct Waiter;

impl Waiter {
    fn enter(max: u32) -> Option<Self> {
        let mut waiting = REQ_WAITING.get();
        (*waiting < max).then(|| {
            *waiting += 1;
            Self
        })
    }
}

impl Drop for Waiter {
    fn drop(&mut self) {
        *REQ_WAITING.get() -= 1;
    }
}

/// Запросы в работе по блоку и клиенту (`limit_conn`): адресу IPv4 или сети
/// /64 IPv6.
static CONNS: Local<Vec<(u32, IpAddr, u32)>> = Local::new(Vec::new());

/// Место `limit_conn`: пока жив, числится за блоком и адресом.
pub struct ConnGuard {
    block: u32,
    client: IpAddr,
}

impl ConnGuard {
    fn take(block: u32, client: IpAddr, max: u32) -> Option<Self> {
        let client = client_net(client);
        let mut conns = CONNS.get();
        match conns.iter_mut().find(|e| e.0 == block && e.1 == client) {
            Some(e) if e.2 >= max => return None,
            Some(e) => e.2 += 1,
            None => conns.push((block, client, 1)),
        }
        Some(Self { block, client })
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut conns = CONNS.get();
        if let Some(i) = conns
            .iter()
            .position(|e| e.0 == self.block && e.1 == self.client)
        {
            conns[i].2 -= 1;
            if conns[i].2 == 0 {
                conns.swap_remove(i);
            }
        }
    }
}
