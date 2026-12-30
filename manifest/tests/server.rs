//! Домены в манифесте (этап 14).

use wsos_manifest::Manifest;
use wsos_manifest::server::{
    self, Action, Certificate, LimitReq, Name, Part, Path, Return, normalize_host, parse_header,
    parse_limit_req, parse_path, parse_return, parse_size, parse_time_ms,
};

const SITES: &str = r#"
volume = true
acme_directory = "https://acme-staging-v02.api.letsencrypt.org/directory"

[server.shop]
server_name = ["example.com", "www.example.com"]
ssl_certificate = "acme"
ssl_redirect = true
add_header = ["Strict-Transport-Security: max-age=31536000"]
proxy_pass = "shop"
limit_req = "rate=20r/s burst=40 nodelay"
limit_conn = 32
client_max_body_size = "10m"
proxy_read_timeout = "30s"

# location раньше своего сервера и программы: связывается в конце
[location.shop-admin]
server = "shop"
path = "/admin/"
allow = ["203.0.113.0/24"]
proxy_cache = false

[location.shop-health]
server = "shop"
path = "= /health"
return = "204"

[location.shop-api]
server = "shop"
path = "/admin/api/"
proxy_pass = "blog"
add_header = ["X-Api: 1"]

[server.old]
server_name = ["example.org", "*.example.org"]
return = "301 https://example.com$request_uri"

[server.blog]
server_name = ["*.blog.example.com", "*.example.com"]
proxy_pass = "blog"
default_server = true
deny = ["198.51.100.0/24"]

[program.shop]
command = ["/bin/bun", "/app/shop.js"]
profile = "bun"
port = 3000

[program.blog]
command = ["/bin/bun", "/app/blog.js"]
profile = "bun"
port = 3100
instances = 2

[program.tls]
command = ["/bin/wsos-tls"]
profile = "tls"
tls = true
seal = true

[program.acme]
command = ["/bin/wsos-acme"]
profile = "wsos"
port = 3900
acme = true
outbound = ["dns", "acme-staging-v02.api.letsencrypt.org:443"]
"#;

#[test]
fn parses_servers_and_locations() {
    let m = Manifest::parse(SITES).unwrap();
    assert_eq!(m.servers.len(), 3);
    assert_eq!(
        m.acme_directory.as_deref(),
        Some("https://acme-staging-v02.api.letsencrypt.org/directory")
    );
    let shop = &m.servers[0];
    assert_eq!(
        shop.names,
        [
            Name::Exact("example.com".into()),
            Name::Exact("www.example.com".into())
        ]
    );
    assert_eq!(shop.certificate, Certificate::Acme);
    assert!(shop.ssl_redirect && !shop.default);
    assert_eq!(shop.directives.action, Some(Action::Proxy(0)));
    assert_eq!(shop.locations.len(), 3);
    // Сертификат по умолчанию с терминатором — из файлов.
    assert_eq!(m.servers[1].certificate, Certificate::File);
    assert_eq!(m.servers[2].directives.action, Some(Action::Proxy(1)));
    assert!(m.servers[2].default);
    wsos_manifest::check::run(SITES.as_bytes());
}

#[test]
fn security_headers_are_inherited() {
    let text = SITES.replace(
        "add_header = [\"X-Api: 1\"]",
        "add_header = [\"X-Api: 1\"]\nsecurity_headers = true",
    );
    let m = Manifest::parse(&text).unwrap();
    let on = |m: &Manifest| {
        m.servers
            .iter()
            .flat_map(|s| {
                core::iter::once(None)
                    .chain((0..s.locations.len()).map(Some))
                    .map(move |l| (s, l))
            })
            .filter(|(s, l)| {
                l.map_or(&s.directives, |i| &s.locations[i].directives)
                    .security_headers
                    == Some(true)
            })
            .count()
    };
    assert_eq!((on(&Manifest::parse(SITES).unwrap()), on(&m)), (0, 1));
    let shop = &m.servers[0];
    assert!(!shop.route(b"/cart").security_headers);
    let server = SITES.replacen(
        "add_header = [",
        "security_headers = true\nadd_header = [",
        1,
    );
    let m = Manifest::parse(&server).unwrap();
    assert!(m.servers[0].route(b"/cart").security_headers);
    assert!(m.servers[0].route(b"/admin/users").security_headers);
}

#[test]
fn csrf_protection_is_inherited_and_lifted_by_a_location() {
    let base = "[program.app]\ncommand = [\"/bin/bun\", \"/app/a.js\"]\nprofile = \"bun\"\nport = 3000\n\
        [server.site]\ndefault_server = true\nproxy_pass = \"app\"\n";
    let hook = "[location.hook]\nserver = \"site\"\npath = \"/saml/\"\n";
    let m = Manifest::parse(&format!("{base}{hook}")).unwrap();
    assert!(!m.servers[0].route(b"/").csrf_protection);
    let m = Manifest::parse(&format!("{base}csrf_protection = true\n{hook}csrf_protection = false\n")).unwrap();
    assert!(m.servers[0].route(b"/").csrf_protection);
    assert!(!m.servers[0].route(b"/saml/acs").csrf_protection);
}

#[test]
fn a_login_path_names_its_failure() {
    let base = "[program.app]\ncommand = [\"/bin/bun\", \"/app/a.js\"]\nprofile = \"bun\"\nport = 3000\n\
        [server.site]\ndefault_server = true\nproxy_pass = \"app\"\n";
    let login = |code: &str| format!("{base}[location.in]\nserver = \"site\"\npath = \"= /login\"\nlogin_failed = {code}\n");
    let m = Manifest::parse(&login("401")).unwrap();
    assert_eq!(m.servers[0].locations[0].login_failed, Some(401));
    assert!(Manifest::parse(&login("200")).is_err() && Manifest::parse(&login("500")).is_err());
    assert!(Manifest::parse(&format!("{base}login_failed = 401\n")).is_err(), "only a path");
}

#[test]
fn session_cookies() {
    let base = "[program.app]\ncommand = [\"/bin/bun\", \"/app/a.js\"]\nprofile = \"bun\"\nport = 3000\n\
        [server.site]\ndefault_server = true\nproxy_pass = \"app\"\n";
    let m = Manifest::parse(&format!(
        "{base}session_cookies = [\"connect.sid\"]\n[location.b]\nserver = \"site\"\npath = \"/b/\"\nsession_cookies = [\"b\"]\n"
    ))
    .unwrap();
    assert_eq!(m.servers[0].route(b"/").session_cookies, ["connect.sid"]);
    assert_eq!(m.servers[0].route(b"/b/").session_cookies, ["b"]);
    for bad in ["", "a b", "a=b", "a;b", "__Host-sid", "__secure-sid"] {
        assert!(Manifest::parse(&format!("{base}session_cookies = [\"{bad}\"]\n")).is_err(), "{bad}");
    }
}

#[test]
fn auth_request() {
    let program = |name: &str, port| {
        format!("[program.{name}]\ncommand = [\"/bin/bun\", \"/app/a.js\"]\nprofile = \"bun\"\nport = {port}\n")
    };
    let site = |keys: &str| {
        Manifest::parse(&format!(
            "{}{}[server.site]\ndefault_server = true\nproxy_pass = \"app\"\n{keys}\n",
            program("app", 3000),
            program("login", 3100)
        ))
    };
    let m = site(
        "auth_request = \"login/api/verify?x=1\"\nauth_headers = [\"Remote-User\"]\n\
         [location.open]\nserver = \"site\"\npath = \"/open/\"\nauth_request = \"off\"",
    )
    .unwrap();
    let route = m.servers[0].route(b"/");
    assert_eq!(route.auth_request, Some((1, "/api/verify?x=1")));
    assert_eq!(route.auth_headers, ["Remote-User"]);
    let open = m.servers[0].route(b"/open/");
    assert_eq!(open.auth_request, None);
    assert_eq!(open.auth_headers, ["Remote-User"], "a visitor cannot name himself on an open path");
    for bad in ["login", "/verify", "other/verify", "login/a b", ""] {
        assert!(site(&format!("auth_request = \"{bad}\"")).is_err(), "{bad}");
    }
    for bad in ["Cookie", "Host", "Content-Length", "a b", ""] {
        assert!(site(&format!("auth_headers = [\"{bad}\"]")).is_err(), "{bad}");
    }
}

#[test]
fn stale_on_error() {
    let site = |value: &str| {
        Manifest::parse(&format!(
            "[program.app]\ncommand = [\"/bin/bun\", \"/app/a.js\"]\nprofile = \"bun\"\nport = 3000\n\
             [server.site]\ndefault_server = true\nproxy_pass = \"app\"\nstale_on_error = \"{value}\"\n"
        ))
    };
    for (value, seconds) in [("1s", 1), ("10m", 600), ("168h", 604_800)] {
        assert_eq!(site(value).unwrap().servers[0].route(b"/").stale_on_error_s, seconds);
    }
    for bad in ["0", "500ms", "169h", "1d", "x"] {
        assert!(site(bad).is_err(), "{bad}");
    }
}

#[test]
fn request_buffer() {
    let site = |value: &str| {
        Manifest::parse(&format!(
            "[program.app]\ncommand = [\"/bin/bun\", \"/app/a.js\"]\nprofile = \"bun\"\nport = 3000\n\
             [server.site]\ndefault_server = true\nproxy_pass = \"app\"\nrequest_buffer = \"{value}\"\n"
        ))
    };
    for (value, bytes) in [("16k", 16 << 10), ("2m", 2 << 20), ("16m", 16 << 20)] {
        assert_eq!(site(value).unwrap().servers[0].route(b"/").request_buffer, bytes);
    }
    for bad in ["0", "15k", "17m", "x"] {
        assert!(site(bad).is_err(), "{bad}");
    }
}

#[test]
fn error_pages() {
    use wsos_manifest::files::{QUARANTINE, error_page, parse_error_page};
    let base = "[program.app]\ncommand = [\"/bin/bun\", \"/app/a.js\"]\nprofile = \"bun\"\nport = 3000\n\
        [server.site]\ndefault_server = true\nproxy_pass = \"app\"\n";
    let text = format!(
        "{base}error_page = [\"502 503 /app/down.html\", \"429 /app/busy.html\"]\n\
         [location.api]\nserver = \"site\"\npath = \"/api/\"\nerror_page = [\"504 quarantine /app/api.htm\"]\n"
    );
    let m = Manifest::parse(&text).unwrap();
    let page = |path: &[u8], code| error_page(m.servers[0].route(path).error_page, code);
    assert_eq!(page(b"/", 503), Some("/app/down.html"));
    assert_eq!(page(b"/", 429), Some("/app/busy.html"));
    assert_eq!(page(b"/", 504), None);
    assert_eq!(page(b"/", QUARANTINE), Some("/app/down.html"));
    assert_eq!(page(b"/api/x", QUARANTINE), Some("/app/api.htm"));
    assert_eq!(page(b"/api/x", 503), None);
    assert!(Manifest::parse(&format!("{base}error_page = [\"502 /app/a.html\", \"502 /app/b.html\"]\n")).is_err());
    for bad in [
        "/app/a.html", "502", "", "500 /app/a.html", "1 /app/a.html", "502 502 /app/a.html", "502 /a.html",
        "502 /app/../etc/a.html", "502 /app/a.js", "502 /app/.a.html", "502 a.html",
    ] {
        assert_eq!(parse_error_page(bad), None, "{bad}");
    }
}

#[test]
fn routes_like_nginx() {
    let m = Manifest::parse(SITES).unwrap();
    let shop = &m.servers[0];

    let r = shop.route(b"/cart");
    assert_eq!((r.location, r.action), (None, &Action::Proxy(0)));
    assert_eq!(
        r.limit_req,
        Some(LimitReq {
            per_minute: 1200,
            burst: 40,
            nodelay: true
        })
    );
    assert_eq!(
        (
            r.limit_conn,
            r.client_max_body_size,
            r.proxy_read_timeout_ms
        ),
        (Some(32), Some(10 << 20), Some(30_000))
    );
    assert!(r.proxy_cache && r.access.is_none());
    assert_eq!(r.add_header[0].name, "Strict-Transport-Security");

    // Префикс: наследует остальное от server, доступ — свой.
    let r = shop.route(b"/admin/users");
    assert_eq!(r.location, Some(0));
    assert_eq!(r.action, &Action::Proxy(0));
    assert!(!r.proxy_cache);
    let access = r.access.unwrap();
    assert!(access.permits([203, 0, 113, 7].into()) && !access.permits([192, 0, 2, 1].into()));
    // Самый длинный префикс; add_header заменяет список целиком.
    let r = shop.route(b"/admin/api/v1");
    assert_eq!((r.location, r.action), (Some(2), &Action::Proxy(1)));
    assert_eq!(r.add_header.len(), 1);
    assert_eq!(r.add_header[0].name, "X-Api");
    assert!(r.access.is_none() && r.proxy_cache);
    // Точное совпадение — только сам путь.
    assert_eq!(
        shop.route(b"/health").action,
        &Action::Return(Return::Status(204))
    );
    assert_eq!(shop.route(b"/health/x").location, None);
    // Префикс как у nginx — по байтам, а не по сегментам.
    assert_eq!(shop.route(b"/admin").location, None);

    let deny = m.servers[2].route(b"/").access.unwrap();
    assert!(!deny.permits([198, 51, 100, 9].into()) && deny.permits([192, 0, 2, 1].into()));
}

#[test]
fn selects_server_by_host() {
    let m = Manifest::parse(SITES).unwrap();
    let name = |host: Option<&str>| {
        let at = server::Names::of(&m.servers).select(host);
        at.map(|i| m.servers[i].name.as_str())
    };
    assert_eq!(name(Some("example.com")), Some("shop"));
    assert_eq!(name(Some("WWW.Example.COM.:443")), Some("shop"));
    assert_eq!(name(Some("a.example.org")), Some("old"));
    assert_eq!(name(Some("a.b.example.org")), Some("old"));
    // Точное главнее маски, длинная маска главнее короткой.
    assert_eq!(name(Some("x.example.com")), Some("blog"));
    assert_eq!(name(Some("x.blog.example.com")), Some("blog"));
    // Неизвестное, адрес, пустое — default_server.
    assert_eq!(name(Some("unknown.net")), Some("blog"));
    assert_eq!(name(Some("203.0.113.1")), Some("blog"));
    assert_eq!(name(None), Some("blog"));
    assert_eq!(name(Some("[::1]:80")), Some("blog"));

    let no_default = SITES.replace("default_server = true\n", "");
    let m = Manifest::parse(&no_default).unwrap();
    let name = |host| {
        let at = server::Names::of(&m.servers).select(Some(host));
        at.map(|i| m.servers[i].name.as_str())
    };
    assert_eq!(name("unknown.net"), None);
    // Маска не совпадает с самим суффиксом.
    assert_eq!(name("blog.example.com"), Some("blog"));
    assert_eq!(name("example.org"), Some("old"));
}

#[test]
fn holds_256_servers() {
    let many = |n: usize| {
        let one = |i| {
            format!("[server.s{i}]\nserver_name = [\"s{i}.test\"]\nssl_certificate = \"off\"\nreturn = \"204\"\n")
        };
        Manifest::parse(&(0..n).map(one).collect::<String>())
    };
    let m = many(256).unwrap();
    let names = server::Names::of(&m.servers);
    assert_eq!(names.select(Some("S255.test:80")), Some(255));
    assert_eq!(many(257).unwrap_err().msg, "more than 256 servers");
}

/// Таблица имён отвечает то же, что перебор по правилам nginx.
#[test]
fn name_table_agrees_with_a_scan() {
    let labels = ["a", "b", "ab", "x-1"];
    let mut hosts = Vec::new();
    for x in labels {
        for y in labels {
            hosts.push(format!("{x}.{y}"));
            hosts.extend(labels.map(|z| format!("{x}.{y}.{z}")));
            hosts.extend(labels.map(|z| format!("a.{z}.{x}.{y}")));
        }
    }
    let mut seed = 7u32;
    for round in 0..200 {
        let mut names = Vec::new();
        for (i, h) in hosts.iter().enumerate() {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            match seed >> 29 {
                0 => names.push((h.clone(), i)),
                1 => names.push((format!("*.{h}"), i)),
                _ => {}
            }
        }
        let default = (round % 2 == 0).then_some(999);
        let table = server::Names::new(names.iter().cloned(), default);
        for h in &hosts {
            let fit = names
                .iter()
                .filter(|(n, _)| server::Name::parse(n).unwrap().matches(h));
            let want = fit.max_by_key(|(n, _)| (!n.starts_with('*'), n.len()));
            assert_eq!(table.find(Some(h)), want.map(|w| w.1).or(default), "{h}");
        }
        assert_eq!(table.find(None), default);
    }
}

#[test]
fn directive_values() {
    assert_eq!(
        parse_limit_req("rate=10r/s"),
        Some(LimitReq {
            per_minute: 600,
            burst: 0,
            nodelay: false
        })
    );
    assert_eq!(
        parse_limit_req("rate=30r/m burst=5"),
        Some(LimitReq {
            per_minute: 30,
            burst: 5,
            nodelay: false
        })
    );
    for bad in [
        "",
        "burst=5",
        "rate=0r/s",
        "rate=10",
        "rate=10r/s rate=1r/s",
        "rate=10r/s zone=one",
        "rate=10r/s nodelay nodelay",
    ] {
        assert_eq!(parse_limit_req(bad), None, "{bad}");
    }
    assert_eq!(parse_size("0"), Some(0));
    assert_eq!(parse_size("512"), Some(512));
    assert_eq!(parse_size("64k"), Some(64 << 10));
    assert_eq!(parse_size("1G"), Some(1 << 30));
    for bad in ["", "m", "1.5m", "-1", "1t", "2000g"] {
        assert_eq!(parse_size(bad), None, "{bad}");
    }
    assert_eq!(parse_time_ms("500ms"), Some(500));
    assert_eq!(parse_time_ms("30"), Some(30_000));
    assert_eq!(parse_time_ms("2m"), Some(120_000));
    assert_eq!(parse_time_ms("1h"), Some(3_600_000));
    assert_eq!(parse_time_ms("1m30s"), None);

    let r = parse_return("308 $scheme://$host$request_uri").unwrap();
    let Return::Redirect { code, url } = &r else {
        panic!()
    };
    assert_eq!(*code, 308);
    assert_eq!(
        url,
        &[
            Part::Scheme,
            Part::Text("://".into()),
            Part::Host,
            Part::RequestUri
        ]
    );
    assert_eq!(
        Return::location(url, "https", "a.example", "/x?y=1"),
        "https://a.example/x?y=1"
    );
    assert_eq!(parse_return("444"), Some(Return::Status(444)));
    assert_eq!(
        parse_return("301 /new"),
        Some(Return::Redirect {
            code: 301,
            url: vec![Part::Text("/new".into())]
        })
    );
    for bad in [
        "301",
        "404 /x",
        "200 hello",
        "301 //evil.example",
        "301 ftp://x",
        "301 https://x/$uri",
        "301 https://x/ y",
        "99",
        "1000",
        "abc",
    ] {
        assert_eq!(parse_return(bad), None, "{bad}");
    }

    assert_eq!(
        parse_header("X-Frame-Options:  DENY ").map(|h| h.value),
        Some("DENY".into())
    );
    for bad in [
        "NoColon",
        ": v",
        "X Y: v",
        "X: ",
        "Content-Length: 1",
        "connection: close",
        "X: a\r\nY: b",
        "Location: /",
    ] {
        assert_eq!(parse_header(bad), None, "{bad}");
    }

    assert_eq!(parse_path("/a/"), Some(Path::Prefix("/a/".into())));
    assert_eq!(parse_path("^~ /a"), Some(Path::Prefix("/a".into())));
    assert_eq!(parse_path("= /"), Some(Path::Exact("/".into())));
    for bad in ["", "a", "=/x", "~ ^/x", "/a/../b", "/a b", "/x?y", "/./"] {
        assert_eq!(parse_path(bad), None, "{bad}");
    }

    assert_eq!(
        Name::parse("*.example.com"),
        Some(Name::Wildcard("example.com".into()))
    );
    for bad in [
        "*.com",
        "Example.com",
        "*",
        "a.*.com",
        "example",
        ".example.com",
        "1.2.3.4",
    ] {
        assert_eq!(Name::parse(bad), None, "{bad}");
    }
    assert_eq!(
        normalize_host("Example.COM:8443"),
        Some("example.com".into())
    );
    assert_eq!(normalize_host("example.com:"), None);
    assert_eq!(normalize_host("exa mple.com"), None);
}

#[test]
fn normalizes_paths_like_nginx() {
    let n = |t: &str| server::normalize_path(t.as_bytes()).map(|v| String::from_utf8(v).unwrap());
    assert_eq!(n("/a/b?x=/../c").as_deref(), Some("/a/b"));
    assert_eq!(n("/%61dmin/").as_deref(), Some("/admin/"));
    assert_eq!(n("/admin//x").as_deref(), Some("/admin/x"));
    assert_eq!(n("/x/./admin/.").as_deref(), Some("/x/admin/"));
    assert_eq!(n("/a/.").as_deref(), Some("/a/"));
    assert_eq!(n("/").as_deref(), Some("/"));
    // `\` и повторная кодировка (аудит 2026-12-14, п. 1.4).
    for bad in [
        "/..",
        "/a/../..",
        "/%zz",
        "/%4",
        "/a%00",
        "a/b",
        "",
        "/public/..\\admin/x",
        "/public/..%5cadmin/x",
        "/%252e%252e/admin",
        // `..` и `#` (аудит 2026-12-16, H4 и H5).
        "/x/../admin/",
        "/x/%2e%2e/admin",
        "/admin/users/..%2f..%2fpublic",
        "/admin/users/../../public",
        "/admin#x",
        "/admin?q=1#x",
        // Программа сочла бы `x` именем сервера: `new URL("//x/admin", base)`.
        "//x/admin/secret",
        "///x/admin",
        "/%2fx/admin",
        "%2f/x/admin",
        "//",
    ] {
        assert_eq!(n(bad), None, "{bad}");
    }
    // Обход закрытого location через кодирование не проходит.
    let m = Manifest::parse(SITES).unwrap();
    for t in ["/%61dmin/x", "/.//admin/x", "/./admin/x"] {
        let path = server::normalize_path(t.as_bytes()).unwrap();
        assert_eq!(m.servers[0].route(&path).location, Some(0), "{t}");
    }
}

fn err(text: &str) -> (usize, &'static str) {
    let e = Manifest::parse(text).unwrap_err();
    (e.line, e.msg)
}

#[test]
fn rejects_server_mistakes() {
    let app = "[program.app]\ncommand = [\"/bin/x\"]\nprofile = \"bun\"\nport = 3000\n";
    let tls = "[program.tls]\ncommand = [\"/bin/wsos-tls\"]\nprofile = \"bun\"\ntls = true\n";
    let ok = format!("{app}[server.a]\nserver_name = [\"a.example\"]\nproxy_pass = \"app\"\n");
    let m = Manifest::parse(&ok).unwrap();
    // Без терминатора — только HTTP.
    assert_eq!(m.servers[0].certificate, Certificate::Off);

    let cases: Vec<(String, (usize, &str))> = vec![
        (
            format!("{app}[server.a]\nproxy_pass = \"app\"\n"),
            (5, "server_name is required (or default_server = true)"),
        ),
        (
            format!("{app}[server.a]\nserver_name = [\"a.example\"]\n"),
            (5, "server needs proxy_pass, root or return"),
        ),
        (
            format!("{app}[server.a]\nserver_name = [\"a.example\"]\nproxy_pass = \"nope\"\n"),
            (7, "proxy_pass, try_files: no such program with a port"),
        ),
        (
            format!("{app}{tls}[server.a]\nserver_name = [\"a.example\"]\nproxy_pass = \"tls\"\n"),
            (11, "proxy_pass, try_files: no such program with a port"),
        ),
        (
            format!(
                "{app}[server.a]\nserver_name = [\"a.example\"]\nproxy_pass = \"app\"\nreturn = \"404\"\n"
            ),
            (8, "return and proxy_pass exclude each other"),
        ),
        (
            format!(
                "{app}[server.a]\nserver_name = [\"a.example\"]\nproxy_pass = \"app\"\nssl_certificate = \"file\"\n"
            ),
            (
                8,
                "ssl_certificate needs the TLS terminator (a program with tls = true)",
            ),
        ),
        (
            format!(
                "{app}[server.a]\nserver_name = [\"a.example\"]\nproxy_pass = \"app\"\nssl_redirect = true\n"
            ),
            (5, "ssl_redirect needs a certificate"),
        ),
        (
            format!(
                "{app}[server.a]\nserver_name = [\"a.example\"]\nproxy_pass = \"app\"\nssl_client_keys = [\"{}\"]\n",
                "a1".repeat(32)
            ),
            (5, "ssl_client_keys needs a certificate"),
        ),
        (
            format!(
                "{app}{tls}[server.a]\nserver_name = [\"*.a.example\"]\nproxy_pass = \"app\"\nssl_certificate = \"acme\"\n"
            ),
            (
                9,
                "ssl_certificate = \"acme\" needs exact names: HTTP-01 does not issue wildcards",
            ),
        ),
        (
            format!(
                "{app}{tls}[server.a]\nserver_name = [\"a.example\"]\nproxy_pass = \"app\"\nssl_certificate = \"acme\"\n"
            ),
            (
                9,
                "ssl_certificate = \"acme\" needs volume = true (account and certificates)",
            ),
        ),
        (
            format!(
                "volume = true\n{app}{tls}[server.a]\nserver_name = [\"a.example\"]\nproxy_pass = \"app\"\nssl_certificate = \"acme\"\n"
            ),
            (
                0,
                "ssl_certificate = \"acme\" needs the ACME client (a program with acme = true)",
            ),
        ),
        (
            format!(
                "{ok}[program.acme]\ncommand = [\"/bin/wsos-acme\"]\nprofile = \"wsos\"\nport = 3900\nacme = true\n"
            ),
            (
                0,
                "acme = true without a server with ssl_certificate = \"acme\"",
            ),
        ),
        (
            format!(
                "{app}[program.acme]\ncommand = [\"/bin/wsos-acme\"]\nprofile = \"wsos\"\nacme = true\n"
            ),
            (
                5,
                "the ACME client is one instance with a port (for HTTP-01), not tls or control",
            ),
        ),
        (
            format!("acme_directory = \"https://x.example/dir\"\n{ok}"),
            (
                0,
                "acme_directory without a server with ssl_certificate = \"acme\"",
            ),
        ),
        (
            format!("acme_directory = \"http://x.example/dir\"\n{ok}"),
            (1, "acme_directory: \"https://...\" up to 256"),
        ),
        (
            format!("{ok}[server.b]\nserver_name = [\"a.example\"]\nproxy_pass = \"app\"\n"),
            (0, "server_name: a name belongs to two servers"),
        ),
        (
            format!(
                "{ok}default_server = true\n[server.b]\ndefault_server = true\nproxy_pass = \"app\"\n"
            ),
            (0, "one default_server at most"),
        ),
        (
            format!(
                "{app}[server.a]\nserver_name = [\"a.example\", \"a.example\"]\nproxy_pass = \"app\"\n"
            ),
            (6, "server_name: the name is repeated"),
        ),
        (
            format!(
                "{app}[server.a]\nserver_name = [\"a.example\"]\nreturn = \"301 https://b.example\"\n[location.x]\nserver = \"a\"\npath = \"/x\"\n"
            ),
            (5, "return in server makes its locations unreachable"),
        ),
        (
            format!("{ok}[location.x]\nserver = \"b\"\npath = \"/x\"\n"),
            (9, "server: no such server"),
        ),
        (
            format!(
                "{ok}[location.x]\nserver = \"a\"\npath = \"/x\"\n[location.y]\nserver = \"a\"\npath = \"/x\"\n"
            ),
            (12, "location: the path is repeated in this server"),
        ),
        (
            format!("{ok}[location.x]\nserver = \"a\"\n"),
            (8, "path is required"),
        ),
        (
            format!(
                "{ok}[location.x]\nserver = \"a\"\npath = \"/x\"\nserver_name = [\"b.example\"]\n"
            ),
            (11, "unknown key"),
        ),
        (format!("{ok}limit_conn = 0\n"), (8, "limit_conn: 1..64")),
        (
            format!("{ok}proxy_read_timeout = \"50ms\"\n"),
            (
                8,
                "proxy_read_timeout: 100ms..600s (\"500ms\", \"30s\", \"2m\")",
            ),
        ),
        (
            format!("{ok}allow = []\n"),
            (8, "allow: 1..64 networks \"a.b.c.d/n\" or \"2001:db8::/n\""),
        ),
        (
            format!("{ok}add_header = [\"X: 1\", \"x: 2\"]\n"),
            (8, "add_header: the header is repeated"),
        ),
        (
            ok.replace("port = 3000", "port = 3000\nallow = [\"10.0.0.0/8\"]"),
            (
                0,
                "with servers program ports are not public: allow and deny go into server or location",
            ),
        ),
        // С доменами порт 80 — у ядра.
        (
            ok.replace("port = 3000", "port = 80"),
            (
                0,
                "ports overlap (ssh_port, 8080 and with servers 80 belong to the kernel)",
            ),
        ),
    ];
    for (text, want) in cases {
        assert_eq!(err(&text), want, "{text}");
    }
    // Без серверов порт 80 свободен.
    assert!(Manifest::parse(&app.replace("port = 3000", "port = 80")).is_ok());
}

#[test]
fn check_on_cuts() {
    for i in 0..SITES.len() {
        if SITES.is_char_boundary(i) {
            wsos_manifest::check::run(&SITES.as_bytes()[..i]);
        }
    }
}
