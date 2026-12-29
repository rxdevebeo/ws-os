//! Домены (этап 14): секции `[server.ИМЯ]` и
//! `[location.ИМЯ]` в модели и терминах nginx.
//!
//! ```toml
//! acme_directory = "https://acme-v02.api.letsencrypt.org/directory"
//!
//! [server.shop]
//! server_name = ["example.com", "www.example.com"]
//! ssl_certificate = "acme"          # "file" (секреты, tls set), "off"
//! ssl_redirect = true               # http → 308 https://$host$request_uri
//! add_header = ["X-Frame-Options: DENY"]
//! security_headers = true           # HSTS (по HTTPS), nosniff, Referrer-Policy:
//!                                   # если программа не поставила своих
//! csrf_protection = true            # чужой сайт не шлёт POST и WebSocket
//! error_page = ["502 503 504 quarantine /app/public/down.html"]
//! proxy_pass = "shop"               # программа манифеста с портом
//! limit_req = "rate=20r/s burst=40 nodelay"
//! limit_conn = 64
//! client_max_body_size = "10m"
//! proxy_read_timeout = "30s"
//! proxy_cache = true
//! allow = ["0.0.0.0/0"]
//! deny = ["198.51.100.0/24"]
//!
//! [location.shop-admin]
//! server = "shop"
//! path = "/admin/"                  # префикс; "= /x" — точное совпадение
//! allow = ["203.0.113.0/24"]
//!
//! [server.old]
//! server_name = ["example.org", "*.example.org"]
//! return = "301 https://example.com$request_uri"
//! default_server = true
//! ```
//!
//! Правила выбора и наследования — как у nginx, без регулярных выражений:
//! `server` — по точному имени, затем по самому длинному `*.суффиксу`, затем
//! `default_server`; `location` — точное (`= /x`), затем самый длинный
//! префикс. Директива `location` заменяет директиву `server` целиком
//! (`allow` и `deny` — вместе, `add_header` — весь список).

use crate::files::{ErrorPage, Expires, Files, Last};
use crate::toml::Error;
use crate::{Cidr, Keys, hostname, nets};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Секций `server` и `location` (всех вместе) в манифесте.
pub const MAX_SERVERS: usize = 256;
pub const MAX_LOCATIONS: usize = 512;
/// Заголовков `add_header` у одного блока.
pub const MAX_HEADERS: usize = crate::fields::most("server", "add_header");
/// Длина пути `location`.
pub const MAX_PATH: usize = 256;

/// Имя `server_name`: точное или `*.суффикс` (любой глубины, но не сам
/// суффикс — как у nginx).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Name {
    Exact(String),
    /// Суффикс без `*.`.
    Wildcard(String),
}

impl Name {
    pub fn parse(s: &str) -> Option<Self> {
        match s.strip_prefix("*.") {
            Some(rest) => hostname(rest).then(|| Name::Wildcard(rest.to_string())),
            None => hostname(s).then(|| Name::Exact(s.to_string())),
        }
    }

    /// Подходит ли имя к `host` (уже [`normalize_host`]).
    pub fn matches(&self, host: &str) -> bool {
        match self {
            Name::Exact(n) => n == host,
            Name::Wildcard(s) => {
                host.len() > s.len() + 1
                    && host.ends_with(s.as_str())
                    && host.as_bytes()[host.len() - s.len() - 1] == b'.'
            }
        }
    }
}

impl core::fmt::Display for Name {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Name::Exact(n) => f.write_str(n),
            Name::Wildcard(s) => write!(f, "*.{s}"),
        }
    }
}

/// Серверы других программ рядом с сервером `s`, запрос к которому обслужила
/// программа `program`: (на его поддоменах, на том же регистрируемом домене).
/// Регистрируемый домен — две последние части имени: списка публичных
/// суффиксов нет, и `a.co.uk` с `b.co.uk` считаются соседями — лишняя
/// осторожность, а не дыра.
pub fn neighbours(servers: &[Server], s: usize, program: usize) -> (bool, bool) {
    fn base(n: &Name) -> &str {
        match n {
            Name::Exact(n) | Name::Wildcard(n) => n,
        }
    }
    fn site(n: &Name) -> &str {
        let n = base(n);
        let dot = n.rfind('.').and_then(|last| n[..last].rfind('.'));
        dot.map_or(n, |i| &n[i + 1..])
    }
    let below = |up: &Name, n: &Name| {
        let (b, u) = (base(n), base(up));
        b.strip_suffix(u).is_some_and(|rest| rest.ends_with('.'))
            || (b == u && matches!((up, n), (Name::Exact(_), Name::Wildcard(_))))
    };
    let foreign = |t: &Server| {
        let mut actions = t
            .locations
            .iter()
            .map(|l| &l.directives)
            .chain([&t.directives])
            .filter_map(|d| d.action.as_ref());
        !actions.all(|a| matches!(a, Action::Proxy(p) if *p == program))
    };
    let own = &servers[s];
    let mut out = (false, false);
    for (_, t) in servers
        .iter()
        .enumerate()
        .filter(|&(i, t)| i != s && foreign(t))
    {
        for n in &t.names {
            // Сервер без имён отвечает на любое.
            out.0 |= own.names.is_empty() || own.names.iter().any(|o| below(o, n));
            out.1 |= own.names.is_empty() || own.names.iter().any(|o| site(o) == site(n));
        }
    }
    out
}

/// Откуда сертификат сервера.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Certificate {
    /// Секреты развёртывания `tls/ИМЯ/` или `tls set ИМЯ` с консоли.
    File,
    /// Выпуск и продление по ACME (HTTP-01).
    Acme,
    /// Только HTTP.
    Off,
}

/// `limit_req`: частота на адрес клиента, запас и `nodelay`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitReq {
    /// Запросов в минуту (`10r/s` — 600).
    pub per_minute: u32,
    pub burst: u32,
    pub nodelay: bool,
}

/// `allow` и `deny`: сначала `deny`, затем, если `allow` не пуст, — только
/// его сети.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    pub allow: Vec<Cidr>,
    pub deny: Vec<Cidr>,
}

impl Access {
    pub fn permits(&self, ip: core::net::IpAddr) -> bool {
        !self.deny.iter().any(|n| n.contains(ip))
            && (self.allow.is_empty() || self.allow.iter().any(|n| n.contains(ip)))
    }
}

/// Часть адреса `return`: текст или переменная nginx.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    Text(String),
    /// `$scheme`: `http` или `https`.
    Scheme,
    /// `$host`: имя из запроса без порта, строчными.
    Host,
    /// `$request_uri`: путь с запросом, как пришёл.
    RequestUri,
}

/// `return`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Return {
    /// 301, 302, 303, 307, 308 с адресом.
    Redirect { code: u16, url: Vec<Part> },
    /// Ответ без тела; 444 — закрыть соединение без ответа.
    Status(u16),
}

impl Return {
    /// Адрес перенаправления для запроса.
    pub fn location(url: &[Part], scheme: &str, host: &str, request_uri: &str) -> String {
        let mut out = String::new();
        for p in url {
            out.push_str(match p {
                Part::Text(t) => t,
                Part::Scheme => scheme,
                Part::Host => host,
                Part::RequestUri => request_uri,
            });
        }
        out
    }
}

/// Что делать с запросом.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Программа (индекс в `Manifest::programs`).
    Proxy(usize),
    Return(Return),
    /// Файлы выпуска (`root`, `alias`).
    Files(Files),
}

/// `auth_request`: проверка входа до приложения.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Auth {
    /// Без проверки, которую задал `server`.
    Off,
    /// Программа (индекс в `Manifest::programs`), её имя и путь.
    Ask { program: usize, name: String, path: String },
}

/// Заголовок `add_header`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub name: String,
    pub value: String,
}

/// Директивы блока `server` или `location`; `None` — не заданы в нём.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Directives {
    pub action: Option<Action>,
    pub access: Option<Access>,
    pub limit_req: Option<LimitReq>,
    pub limit_conn: Option<u32>,
    /// Байт; 0 — без предела.
    pub client_max_body_size: Option<u64>,
    /// Сколько байт тела запроса принять до программы.
    pub request_buffer: Option<u32>,
    pub proxy_read_timeout_ms: Option<u32>,
    pub proxy_cache: Option<bool>,
    /// Копия ответа программы на случай её ошибки, секунды.
    pub stale_on_error_s: Option<u32>,
    pub add_header: Option<Vec<Header>>,
    /// Срок хранения файлов выпуска у клиента.
    pub expires: Option<Expires>,
    /// Набор заголовков безопасности: ставятся, если таких нет ни у
    /// программы, ни в `add_header`.
    pub security_headers: Option<bool>,
    /// Отклонять изменяющие запросы и WebSocket с чужих сайтов.
    pub csrf_protection: Option<bool>,
    /// Страницы выпуска вместо коротких ответов входной точки.
    pub error_page: Option<Vec<ErrorPage>>,
    /// Cookie сеанса: браузер хранит их под именем `__Host-`.
    pub session_cookies: Option<Vec<String>>,
    /// Проверка входа до приложения.
    pub auth_request: Option<Auth>,
    /// Поля о вошедшем: из ответа программы входа, а не от клиента.
    pub auth_headers: Option<Vec<String>>,
}

/// Путь `location`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Path {
    /// `= /x`.
    Exact(String),
    /// `/x` (или `^~ /x`).
    Prefix(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    pub name: String,
    pub path: Path,
    /// Код ответа программы, который значит «пароль неверен».
    pub login_failed: Option<u16>,
    pub directives: Directives,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    pub name: String,
    pub names: Vec<Name>,
    pub default: bool,
    pub certificate: Certificate,
    pub ssl_redirect: bool,
    /// SHA-256 открытых ключей (SPKI, DER), чьим владельцам сайт открыт;
    /// пусто — всем.
    pub client_keys: Vec<[u8; 32]>,
    /// Действие всегда задано (проверка манифеста).
    pub directives: Directives,
    pub locations: Vec<Location>,
}

/// Действующие для запроса директивы: `location`, иначе `server`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route<'a> {
    /// Индекс в `Server::locations`.
    pub location: Option<usize>,
    pub action: &'a Action,
    pub access: Option<&'a Access>,
    pub limit_req: Option<LimitReq>,
    pub limit_conn: Option<u32>,
    pub client_max_body_size: Option<u64>,
    /// 0 — не задано.
    pub request_buffer: u32,
    pub proxy_read_timeout_ms: Option<u32>,
    pub proxy_cache: bool,
    /// 0 — не задано.
    pub stale_on_error_s: u32,
    pub add_header: &'a [Header],
    pub expires: Option<Expires>,
    pub security_headers: bool,
    pub csrf_protection: bool,
    pub error_page: &'a [ErrorPage],
    pub session_cookies: &'a [String],
    /// Программа входа (индекс в `Manifest::programs`) и путь.
    pub auth_request: Option<(usize, &'a str)>,
    pub auth_headers: &'a [String],
}

/// Каталоги `root` и `alias`, из которых входная точка отдаёт файлы.
pub fn folders(servers: &[Server]) -> Vec<&str> {
    let blocks = servers.iter().flat_map(|s| {
        core::iter::once(&s.directives).chain(s.locations.iter().map(|l| &l.directives))
    });
    let mut out: Vec<&str> = blocks
        .filter_map(|d| match d.action.as_ref() {
            Some(Action::Files(files)) => Some(files.root.as_str()),
            _ => None,
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

impl Server {
    /// Метка сервера в записи о запросе: по имени секции, а не по номеру —
    /// запрос может пережить смену манифеста. 0 не бывает.
    pub fn tag(&self) -> u32 {
        let fnv = |h: u32, b: u8| (h ^ u32::from(b)).wrapping_mul(0x0100_0193);
        self.name.bytes().fold(0x811c_9dc5, fnv).max(1)
    }

    /// Имя для показа: первое из `server_name`, без них — имя секции.
    pub fn label(&self) -> String {
        self.names.first().map_or_else(|| self.name.clone(), Name::to_string)
    }

    /// `location` для пути запроса ([`normalize_path`]): точное, затем самый
    /// длинный префикс.
    pub fn location(&self, path: &[u8]) -> Option<usize> {
        if let Some(i) = self
            .locations
            .iter()
            .position(|l| matches!(&l.path, Path::Exact(p) if p.as_bytes() == path))
        {
            return Some(i);
        }
        self.locations
            .iter()
            .enumerate()
            .filter_map(|(i, l)| match &l.path {
                Path::Prefix(p) if path.starts_with(p.as_bytes()) => Some((p.len(), i)),
                _ => None,
            })
            .max_by_key(|&(len, _)| len)
            .map(|(_, i)| i)
    }

    pub fn route(&self, path: &[u8]) -> Route<'_> {
        self.route_of(self.location(path))
    }

    /// Директивы блока: `location` с этим номером или самого сервера.
    pub fn route_of(&self, location: Option<usize>) -> Route<'_> {
        let s = &self.directives;
        let l = location.map(|i| &self.locations[i].directives);
        fn pick<'a, T>(
            l: Option<&'a Directives>,
            s: &'a Directives,
            f: impl Fn(&'a Directives) -> Option<&'a T>,
        ) -> Option<&'a T> {
            l.and_then(&f).or_else(|| f(s))
        }
        Route {
            location,
            action: pick(l, s, |d| d.action.as_ref()).expect("server has an action"),
            access: pick(l, s, |d| d.access.as_ref()),
            limit_req: pick(l, s, |d| d.limit_req.as_ref()).copied(),
            limit_conn: pick(l, s, |d| d.limit_conn.as_ref()).copied(),
            client_max_body_size: pick(l, s, |d| d.client_max_body_size.as_ref()).copied(),
            request_buffer: pick(l, s, |d| d.request_buffer.as_ref()).copied().unwrap_or(0),
            proxy_read_timeout_ms: pick(l, s, |d| d.proxy_read_timeout_ms.as_ref()).copied(),
            proxy_cache: pick(l, s, |d| d.proxy_cache.as_ref())
                .copied()
                .unwrap_or(true),
            stale_on_error_s: pick(l, s, |d| d.stale_on_error_s.as_ref()).copied().unwrap_or(0),
            add_header: pick(l, s, |d| d.add_header.as_ref()).map_or(&[], Vec::as_slice),
            expires: pick(l, s, |d| d.expires.as_ref()).copied(),
            security_headers: pick(l, s, |d| d.security_headers.as_ref())
                .copied()
                .unwrap_or(false),
            csrf_protection: pick(l, s, |d| d.csrf_protection.as_ref())
                .copied()
                .unwrap_or(false),
            error_page: pick(l, s, |d| d.error_page.as_ref()).map_or(&[], Vec::as_slice),
            session_cookies: pick(l, s, |d| d.session_cookies.as_ref()).map_or(&[], Vec::as_slice),
            auth_request: match pick(l, s, |d| d.auth_request.as_ref()) {
                Some(Auth::Ask { program, path, .. }) => Some((*program, path)),
                Some(Auth::Off) | None => None,
            },
            auth_headers: pick(l, s, |d| d.auth_headers.as_ref()).map_or(&[], Vec::as_slice),
        }
    }
}

/// Имя из `Host` (или SNI) для выбора сервера: без порта и точки в конце,
/// строчными. `None` — не имя (пусто, IPv6 в скобках, недопустимые байты).
pub fn normalize_host(host: &str) -> Option<String> {
    let host = match host.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()) => h,
        Some(_) => return None,
        None => host,
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    let ok = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    ok.then(|| host.to_ascii_lowercase())
}

/// Имена `server_name` для поиска: точное, самый длинный `*.суффикс`,
/// `default_server`. Поиск двоичный: перебор всех имён на каждый запрос рос
/// бы с числом доменов.
#[derive(Debug, Default)]
pub struct Names {
    exact: Vec<(String, usize)>,
    /// Суффиксы без `*.`.
    wild: Vec<(String, usize)>,
    default: Option<usize>,
}

impl Names {
    /// `names` — имя (`example.com` или `*.example.com`, строчными) и номер
    /// его сервера; одно имя у двух — первому.
    pub fn new(names: impl Iterator<Item = (String, usize)>, default: Option<usize>) -> Names {
        let (mut exact, mut wild) = (Vec::new(), Vec::new());
        for (name, i) in names {
            match name.strip_prefix("*.") {
                Some(suffix) => wild.push((suffix.to_string(), i)),
                None => exact.push((name, i)),
            }
        }
        for list in [&mut exact, &mut wild] {
            list.sort();
            list.dedup_by(|b, a| a.0 == b.0);
        }
        Names {
            exact,
            wild,
            default,
        }
    }

    pub fn of(servers: &[Server]) -> Names {
        let names = servers
            .iter()
            .enumerate()
            .flat_map(|(i, s)| s.names.iter().map(move |n| (n.to_string(), i)));
        Names::new(names, servers.iter().position(|s| s.default))
    }

    /// Номер сервера для имени строчными, без порта и точки в конце.
    pub fn find(&self, host: Option<&str>) -> Option<usize> {
        fn get(list: &[(String, usize)], name: &str) -> Option<usize> {
            let at = list.binary_search_by(|(n, _)| n.as_str().cmp(name)).ok()?;
            Some(list[at].1)
        }
        let named = host.and_then(|host| {
            get(&self.exact, host).or_else(|| {
                // Суффиксы от длинного к короткому; сам суффикс не подходит.
                host.match_indices('.')
                    .filter(|&(at, _)| at > 0)
                    .find_map(|(at, _)| get(&self.wild, &host[at + 1..]))
            })
        });
        named.or(self.default)
    }

    /// То же для `Host` запроса.
    pub fn select(&self, host: Option<&str>) -> Option<usize> {
        self.find(host.and_then(normalize_host).as_deref())
    }
}

/// Путь запроса для выбора `location`, как у nginx: без `?запроса`,
/// `%XX` раскрыты, повторные `/` склеены, `.` разобраны. `None` — испорченный
/// `%`, NUL, `\`, повторная кодировка (`%25XX`), `#`, сегмент `..` или `//` в
/// начале (400).
/// Иначе `/%61dmin/` и `/.//admin/` обходили бы `allow` у `location /admin/`.
///
/// `..` не сворачивается, а отвергается: программа получает путь как есть и
/// разбирает его сама. `/admin/x/..%2f..%2fpublic` здесь был бы `/public`
/// (мимо правил `/admin/`), а у программы — внутри `/admin/` (`%2f` для
/// неё не разделитель). Фрагмент `#` в запросе не бывает (RFC 9112 §3.2):
/// точное `= /admin` не узнало бы `/admin#x`, а программа отбросила бы `#x`
/// (аудит 2026-12-16, H4 и H5). Браузеры шлют пути уже без `..` и `#`.
///
/// `//имя/admin` здесь был бы `/имя/admin`, а программа, которая разбирает его
/// как ссылку (`new URL(url, base)`, `parse_url`), примет `имя` за сервер и
/// отдаст `/admin`.
pub fn normalize_path(target: &[u8]) -> Option<Vec<u8>> {
    let path = target.split(|&b| b == b'?').next().unwrap_or(&[]);
    if path.first() != Some(&b'/') || target.contains(&b'#') {
        return None;
    }
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut decoded = Vec::with_capacity(path.len());
    let mut i = 0;
    while i < path.len() {
        let b = path[i];
        if b == b'%' {
            let (h, l) = (hex(*path.get(i + 1)?)?, hex(*path.get(i + 2)?)?);
            decoded.push(h << 4 | l);
            i += 3;
        } else {
            decoded.push(b);
            i += 1;
        }
    }
    // `\` многие разборщики URL (WHATWG, роутеры) считают за `/`, а `%XX`
    // после раскрытия — повторная кодировка, которую программа раскроет ещё
    // раз: путь выбора `location` разошёлся бы с путём программы (аудит
    // 2026-12-14, п. 1.4). Такие пути — 400.
    if decoded.starts_with(b"//")
        || decoded.contains(&0)
        || decoded.contains(&b'\\')
        || decoded
            .windows(3)
            .any(|w| w[0] == b'%' && hex(w[1]).is_some() && hex(w[2]).is_some())
    {
        return None;
    }
    let mut segs: Vec<&[u8]> = Vec::new();
    let trailing = decoded.ends_with(b"/") || decoded.ends_with(b"/.");
    for seg in decoded.split(|&b| b == b'/') {
        match seg {
            b"" | b"." => {}
            b".." => return None,
            s => segs.push(s),
        }
    }
    let mut out = Vec::with_capacity(decoded.len());
    for s in &segs {
        out.push(b'/');
        out.extend_from_slice(s);
    }
    if trailing || segs.is_empty() {
        out.push(b'/');
    }
    Some(out)
}

/// `rate=Nr/s|Nr/m [burst=N] [nodelay]`.
pub fn parse_limit_req(s: &str) -> Option<LimitReq> {
    let (mut rate, mut burst, mut nodelay) = (None, None, false);
    for tok in s.split_ascii_whitespace() {
        if let Some(v) = tok.strip_prefix("rate=") {
            let (n, per) = v
                .strip_suffix("r/s")
                .map(|n| (n, 60))
                .or_else(|| v.strip_suffix("r/m").map(|n| (n, 1)))?;
            let n = number(n).filter(|&n| (1..=1_000_000).contains(&n))?;
            if rate.replace(u32::try_from(n * per).ok()?).is_some() {
                return None;
            }
        } else if let Some(v) = tok.strip_prefix("burst=") {
            let n = number(v).filter(|&n| n <= 2_000_000)?;
            if burst.replace(n as u32).is_some() {
                return None;
            }
        } else if tok == "nodelay" && !nodelay {
            nodelay = true;
        } else {
            return None;
        }
    }
    Some(LimitReq {
        per_minute: rate?,
        burst: burst.unwrap_or(0),
        nodelay,
    })
}

/// Размер nginx: `512`, `64k`, `10m`, `1g` (без учёта регистра).
pub fn parse_size(s: &str) -> Option<u64> {
    let (digits, mul) = match s.as_bytes().last()? {
        b'k' | b'K' => (&s[..s.len() - 1], 1u64 << 10),
        b'm' | b'M' => (&s[..s.len() - 1], 1 << 20),
        b'g' | b'G' => (&s[..s.len() - 1], 1 << 30),
        _ => (s, 1),
    };
    number(digits)?.checked_mul(mul).filter(|&n| n <= 1 << 40)
}

/// Время nginx в миллисекундах: `500ms`, `30s`, `30` (секунды), `2m`, `1h`.
pub fn parse_time_ms(s: &str) -> Option<u64> {
    let (digits, mul) = if let Some(d) = s.strip_suffix("ms") {
        (d, 1)
    } else if let Some(d) = s.strip_suffix('s') {
        (d, 1000)
    } else if let Some(d) = s.strip_suffix('m') {
        (d, 60_000)
    } else if let Some(d) = s.strip_suffix('h') {
        (d, 3_600_000)
    } else {
        (s, 1000)
    };
    number(digits)?.checked_mul(mul)
}

/// `CODE` или `301|302|303|307|308 URL` с `$scheme`, `$host`, `$request_uri`.
pub fn parse_return(s: &str) -> Option<Return> {
    let (code, url) = match s.split_once(' ') {
        Some((c, u)) => (c, Some(u.trim_matches(' '))),
        None => (s, None),
    };
    let code = u16::try_from(number(code).filter(|_| code.len() == 3)?).ok()?;
    match (code, url) {
        (301 | 302 | 303 | 307 | 308, Some(url)) => {
            let ok_start = ["http://", "https://", "$scheme://", "/"]
                .iter()
                .any(|p| url.starts_with(p));
            let parts = template(url).filter(|_| ok_start && !url.starts_with("//"))?;
            Some(Return::Redirect { code, url: parts })
        }
        (200..=299 | 400..=599, None) => Some(Return::Status(code)),
        _ => None,
    }
}

fn template(url: &str) -> Option<Vec<Part>> {
    if url.is_empty() || url.len() > 1024 || !url.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let mut out = Vec::new();
    let mut rest = url;
    while !rest.is_empty() {
        match rest.find('$') {
            Some(0) => {
                let name_len = rest[1..]
                    .bytes()
                    .take_while(|b| b.is_ascii_lowercase() || *b == b'_')
                    .count();
                out.push(match &rest[1..1 + name_len] {
                    "scheme" => Part::Scheme,
                    "host" => Part::Host,
                    "request_uri" => Part::RequestUri,
                    _ => return None,
                });
                rest = &rest[1 + name_len..];
            }
            Some(i) => {
                out.push(Part::Text(rest[..i].to_string()));
                rest = &rest[i..];
            }
            None => {
                out.push(Part::Text(rest.to_string()));
                rest = "";
            }
        }
    }
    Some(out)
}

/// `Имя: значение`. Заголовки соединения и границ сообщения задаёт ядро.
pub fn parse_header(s: &str) -> Option<Header> {
    let (name, value) = s.split_once(':')?;
    let value = value.trim_matches([' ', '\t']);
    let tchar = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    if name.is_empty() || name.len() > 64 || !name.bytes().all(tchar) {
        return None;
    }
    if value.is_empty()
        || value.len() > 1024
        || !value
            .bytes()
            .all(|b| b == b'\t' || (0x20..0x7f).contains(&b))
    {
        return None;
    }
    const RESERVED: [&str; 10] = [
        "connection",
        "content-length",
        "transfer-encoding",
        "keep-alive",
        "upgrade",
        "te",
        "trailer",
        "proxy-connection",
        "host",
        "location",
    ];
    if RESERVED.iter().any(|r| name.eq_ignore_ascii_case(r)) {
        return None;
    }
    Some(Header {
        name: name.to_string(),
        value: value.to_string(),
    })
}

/// `= /x`, `^~ /x` или `/x`.
pub fn parse_path(s: &str) -> Option<Path> {
    let (exact, p) = if let Some(p) = s.strip_prefix("= ") {
        (true, p)
    } else if let Some(p) = s.strip_prefix("^~ ") {
        (false, p)
    } else {
        (false, s)
    };
    let ok = p.starts_with('/')
        && p.len() <= MAX_PATH
        && p.bytes()
            .all(|b| b.is_ascii_graphic() && b != b'?' && b != b'#');
    let dots = p.split('/').any(|seg| seg == "." || seg == "..");
    (ok && !dots).then(|| {
        if exact {
            Path::Exact(p.to_string())
        } else {
            Path::Prefix(p.to_string())
        }
    })
}

fn number(s: &str) -> Option<u64> {
    (!s.is_empty() && s.len() <= 12 && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

/// Имя `proxy_pass` и строка, где оно записано: программу найдёт разбор
/// манифеста, когда прочитаны все секции.
pub(crate) type Pending = Option<(String, usize)>;
/// `ssl_certificate` и его строка, если задан.
pub(crate) type CertAt = Option<(Certificate, usize)>;

/// Директивы, общие для `server` и `location`.
pub(crate) fn directives(keys: &mut Keys) -> Result<(Directives, Pending), Error> {
    let err = |line, msg| Error { line, msg };
    let mut d = Directives::default();
    let mut proxy = keys.string("proxy_pass")?;
    if let Some((v, line)) = keys.string("return")? {
        if proxy.is_some() {
            return Err(err(line, "return and proxy_pass exclude each other"));
        }
        let r = parse_return(&v).ok_or(keys.bad("return", line))?;
        d.action = Some(Action::Return(r));
    }
    if proxy.is_some() {
        d.action = Some(Action::Proxy(usize::MAX));
    }
    if let Some((files, program)) = crate::files::files(keys, d.action.is_some())? {
        d.action = Some(Action::Files(files));
        proxy = program;
    }
    if let Some((v, line)) = keys.string("expires")? {
        d.expires = Some(Expires::parse(&v).ok_or(keys.bad("expires", line))?);
    }
    let allow = nets(keys, "allow")?;
    let deny = nets(keys, "deny")?;
    if !allow.is_empty() || !deny.is_empty() {
        d.access = Some(Access { allow, deny });
    }
    if let Some((v, line)) = keys.string("limit_req")? {
        d.limit_req = Some(parse_limit_req(&v).ok_or(keys.bad("limit_req", line))?);
    }
    d.limit_conn = keys.int("limit_conn")?.map(|(v, _)| v);
    if let Some((v, line)) = keys.string("client_max_body_size")? {
        d.client_max_body_size = Some(parse_size(&v).ok_or(keys.bad("client_max_body_size", line))?);
    }
    if let Some((v, line)) = keys.string("request_buffer")? {
        let n = parse_size(&v).filter(|n| (16 << 10..=16 << 20).contains(n));
        d.request_buffer = Some(n.ok_or(keys.bad("request_buffer", line))? as u32);
    }
    if let Some((v, line)) = keys.string("proxy_read_timeout")? {
        let ms = parse_time_ms(&v).filter(|ms| (100..=600_000).contains(ms));
        d.proxy_read_timeout_ms = Some(ms.ok_or(keys.bad("proxy_read_timeout", line))? as u32);
    }
    d.proxy_cache = keys.bool("proxy_cache")?;
    if let Some((v, line)) = keys.string("stale_on_error")? {
        let s = parse_time_ms(&v).filter(|ms| ms % 1000 == 0).map(|ms| ms / 1000);
        let s = s.filter(|s| (1..=168 * 3600).contains(s));
        d.stale_on_error_s = Some(s.ok_or(keys.bad("stale_on_error", line))? as u32);
    }
    d.security_headers = keys.bool("security_headers")?;
    d.csrf_protection = keys.bool("csrf_protection")?;
    if let Some((list, line)) = keys.list("session_cookies")? {
        if !list.iter().all(|n| cookie_name(n)) {
            return Err(err(line, keys.expect("session_cookies")));
        }
        d.session_cookies = Some(list);
    }
    if let Some((v, line)) = keys.string("auth_request")? {
        d.auth_request = Some(parse_auth(&v).ok_or(keys.bad("auth_request", line))?);
    }
    if let Some((list, line)) = keys.list("auth_headers")? {
        // Те же имена, что годятся в `add_header`; `Host` и длину тела так не
        // подменить.
        let good = |n: &String| !n.eq_ignore_ascii_case("cookie") && parse_header(&alloc::format!("{n}: x")).is_some();
        if !list.iter().all(good) {
            return Err(err(line, keys.expect("auth_headers")));
        }
        d.auth_headers = Some(list);
    }
    if let Some((list, line)) = keys.list("error_page")? {
        let msg = keys.expect("error_page");
        let mut pages: Vec<ErrorPage> = Vec::new();
        for p in list {
            let p = crate::files::parse_error_page(&p).ok_or(err(line, msg))?;
            if p.codes.iter().any(|c| pages.iter().any(|x| x.codes.contains(c))) {
                return Err(err(line, "error_page: the code is repeated"));
            }
            pages.push(p);
        }
        d.error_page = Some(pages);
    }
    if let Some((list, line)) = keys.list("add_header")? {
        let msg = keys.expect("add_header");
        let mut headers: Vec<Header> = Vec::new();
        for h in list {
            let h = parse_header(&h).ok_or(err(line, msg))?;
            if headers.iter().any(|x| x.name.eq_ignore_ascii_case(&h.name)) {
                return Err(err(line, "add_header: the header is repeated"));
            }
            headers.push(h);
        }
        d.add_header = Some(headers);
    }
    Ok((d, proxy))
}

/// Ключи секции `server` (кроме директив): имена, сертификат, `default_server`.
pub(crate) fn server(
    name: &str,
    keys: &mut Keys,
    line: usize,
) -> Result<(Server, CertAt, Pending), Error> {
    let err = |line, msg| Error { line, msg };
    let mut names: Vec<Name> = Vec::new();
    if let Some((list, nline)) = keys.list("server_name")? {
        let msg = keys.expect("server_name");
        for n in list {
            let n = Name::parse(&n).ok_or(err(nline, msg))?;
            if names.contains(&n) {
                return Err(err(nline, "server_name: the name is repeated"));
            }
            names.push(n);
        }
    }
    let default = keys.flag("default_server")?;
    if names.is_empty() && !default {
        return Err(err(
            line,
            "server_name is required (or default_server = true)",
        ));
    }
    let certificate = keys.choice("ssl_certificate")?.map(|(v, line)| {
        let from = match v {
            "acme" => Certificate::Acme,
            "off" => Certificate::Off,
            _ => Certificate::File,
        };
        (from, line)
    });
    let ssl_redirect = keys.flag("ssl_redirect")?;
    let client_keys = match keys.list("ssl_client_keys")? {
        Some((list, line)) => list
            .iter()
            .map(|k| crate::tls::set::key_sum(k))
            .collect::<Option<Vec<_>>>()
            .filter(|k| !k.is_empty())
            .ok_or_else(|| err(line, keys.expect("ssl_client_keys")))?,
        None => Vec::new(),
    };
    let (directives, proxy) = directives(keys)?;
    if matches!(&directives.action, Some(Action::Files(f)) if f.strip != 0) {
        return Err(err(line, "alias belongs to a location: server has root"));
    }
    let server = Server {
        name: name.to_string(),
        names,
        default,
        // Уточняется проверкой манифеста: без терминатора — `Off`.
        certificate: Certificate::File,
        ssl_redirect,
        client_keys,
        directives,
        locations: Vec::new(),
    };
    Ok((server, certificate, proxy))
}

/// `off` или `ПРОГРАММА/путь`.
fn parse_auth(s: &str) -> Option<Auth> {
    if s == "off" {
        return Some(Auth::Off);
    }
    let at = s.find('/').filter(|&at| at > 0)?;
    let (name, path) = s.split_at(at);
    let good = path.len() <= 256 && path.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b'#');
    good.then(|| Auth::Ask {
        program: usize::MAX,
        name: name.to_string(),
        path: path.to_string(),
    })
}

/// Имя cookie программы. Приставки ставит входная точка.
fn cookie_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    (1..=64).contains(&name.len())
        && !lower.starts_with("__host-")
        && !lower.starts_with("__secure-")
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Ключи секции `location`: сервер, путь и директивы.
pub(crate) fn location(
    name: &str,
    keys: &mut Keys,
    line: usize,
) -> Result<(String, usize, Location, Pending), Error> {
    let err = |line, msg| Error { line, msg };
    let (server, sline) = keys
        .string("server")?
        .ok_or(err(line, "server = \"name\" is required"))?;
    let (p, pline) = keys.string("path")?.ok_or(err(line, "path is required"))?;
    let path = parse_path(&p).ok_or(keys.bad("path", pline))?;
    let login_failed = keys.int("login_failed")?.map(|(v, _)| v as u16);
    let (mut directives, proxy) = directives(keys)?;
    if let Some(Action::Files(f)) = &mut directives.action
        && f.strip != 0
    {
        f.strip = match &path {
            Path::Prefix(p) if p.ends_with('/') => p.len(),
            _ => return Err(err(pline, "alias needs a path \"/prefix/\"")),
        };
    }
    Ok((
        server,
        sline,
        Location {
            name: name.to_string(),
            path,
            login_failed,
            directives,
        },
        proxy,
    ))
}

/// То, что разбор секций откладывает до конца манифеста: ссылки на
/// программы и серверы, сертификат (зависит от терминатора), строки.
#[derive(Default)]
pub(crate) struct Pend {
    /// Строка секции и `ssl_certificate` каждого сервера.
    pub servers: Vec<(usize, CertAt)>,
    /// Сервер, `location` (номер в нём) и `proxy_pass`.
    pub proxies: Vec<(usize, Option<usize>, String, usize)>,
    /// Сервер по имени, строка ссылки, `location`, `proxy_pass`.
    pub locations: Vec<(String, usize, Location, Pending)>,
}

/// Связывает отложенное и проверяет серверы целиком.
pub(crate) fn finish(m: &mut crate::Manifest, pend: Pend) -> Result<(), Error> {
    let err = |line, msg| Error { line, msg };
    let mut proxies = pend.proxies;
    for (server, sline, loc, proxy) in pend.locations {
        let s = m
            .servers
            .iter()
            .position(|s| s.name == server)
            .ok_or(err(sline, "server: no such server"))?;
        if m.servers[s].locations.iter().any(|l| l.path == loc.path) {
            return Err(err(sline, "location: the path is repeated in this server"));
        }
        if let Some((name, line)) = proxy {
            proxies.push((s, Some(m.servers[s].locations.len()), name, line));
        }
        m.servers[s].locations.push(loc);
    }
    for (s, loc, name, line) in proxies {
        let i = m
            .programs
            .iter()
            .position(|p| p.process.name == name && p.port.is_some());
        let i = i.ok_or(err(
            line,
            "proxy_pass, try_files: no such program with a port",
        ))?;
        let d = match loc {
            Some(l) => &mut m.servers[s].locations[l].directives,
            None => &mut m.servers[s].directives,
        };
        match &mut d.action {
            Some(Action::Files(f)) => f.last = Last::Program(i),
            action => *action = Some(Action::Proxy(i)),
        }
    }
    let programs = &m.programs;
    for s in &mut m.servers {
        let blocks = core::iter::once(&mut s.directives).chain(s.locations.iter_mut().map(|l| &mut l.directives));
        for d in blocks {
            if let Some(Auth::Ask { program, name, .. }) = &mut d.auth_request {
                *program = programs
                    .iter()
                    .position(|p| p.process.name == *name && p.port.is_some())
                    .ok_or(err(0, "auth_request: no such program with a port"))?;
            }
        }
    }
    let terminator = m.programs.iter().any(|p| p.tls);
    let acme_any = pend
        .servers
        .iter()
        .any(|(_, c)| matches!(c, Some((Certificate::Acme, _))));
    for (s, (line, cert)) in pend.servers.into_iter().enumerate() {
        let server = &mut m.servers[s];
        server.certificate = match cert {
            None if terminator => Certificate::File,
            None => Certificate::Off,
            Some((c, l)) if c != Certificate::Off && !terminator => {
                return Err(err(
                    l,
                    "ssl_certificate needs the TLS terminator (a program with tls = true)",
                ));
            }
            Some((c, _)) => c,
        };
        match &server.directives.action {
            None => return Err(err(line, "server needs proxy_pass, root or return")),
            Some(Action::Return(_)) if !server.locations.is_empty() => {
                return Err(err(
                    line,
                    "return in server makes its locations unreachable",
                ));
            }
            _ => {}
        }
        // `expires` без файлов ничего не делает: срок ответов программы —
        // в её `Cache-Control`.
        let files = |d: &Directives| matches!(d.action, Some(Action::Files(_)));
        let own = &server.directives;
        if own.expires.is_some()
            && !files(own)
            && !server.locations.iter().any(|l| files(&l.directives))
            || server.locations.iter().any(|l| {
                l.directives.expires.is_some()
                    && !files(match l.directives.action {
                        Some(_) => &l.directives,
                        None => own,
                    })
            })
        {
            return Err(err(
                line,
                "expires needs root or alias: programs set Cache-Control themselves",
            ));
        }
        if server.ssl_redirect && server.certificate == Certificate::Off {
            return Err(err(line, "ssl_redirect needs a certificate"));
        }
        if !server.client_keys.is_empty() && server.certificate == Certificate::Off {
            return Err(err(line, "ssl_client_keys needs a certificate"));
        }
        if server.certificate == Certificate::Acme {
            if server.names.is_empty()
                || server.names.iter().any(|n| matches!(n, Name::Wildcard(_)))
            {
                return Err(err(
                    line,
                    "ssl_certificate = \"acme\" needs exact names: HTTP-01 does not issue wildcards",
                ));
            }
            if !m.volume {
                return Err(err(
                    line,
                    "ssl_certificate = \"acme\" needs volume = true (account and certificates)",
                ));
            }
        }
    }
    if !m.servers.is_empty() && m.programs.iter().any(|p| !p.allow.is_empty() && !p.tls) {
        return Err(err(
            0,
            "with servers program ports are not public: allow and deny go into server or location",
        ));
    }
    if acme_any && !m.programs.iter().any(|p| p.acme) {
        return Err(err(
            0,
            "ssl_certificate = \"acme\" needs the ACME client (a program with acme = true)",
        ));
    }
    if !acme_any && m.programs.iter().any(|p| p.acme) {
        return Err(err(
            0,
            "acme = true without a server with ssl_certificate = \"acme\"",
        ));
    }
    if m.acme_directory.is_some() && !acme_any {
        return Err(err(
            0,
            "acme_directory without a server with ssl_certificate = \"acme\"",
        ));
    }
    if m.servers.iter().filter(|s| s.default).count() > 1 {
        return Err(err(0, "one default_server at most"));
    }
    let mut names: Vec<&Name> = m.servers.iter().flat_map(|s| &s.names).collect();
    let n = names.len();
    names.sort_unstable_by_key(|n| alloc::format!("{n}"));
    names.dedup();
    if names.len() != n {
        return Err(err(0, "server_name: a name belongs to two servers"));
    }
    Ok(())
}
