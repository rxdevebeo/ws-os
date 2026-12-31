//! Файлы выпуска через входную точку: ключи `root`, `alias`, `index`,
//! `try_files`, `expires` и выбор файла по пути запроса.

use wsos_manifest::Manifest;
use wsos_manifest::files::{Entry, Expires, Files, Found, Last, parse_root, parse_try_files};
use wsos_manifest::server::{Action, normalize_path};

const APP: &str = r#"
[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000

[server.site]
server_name = ["site.test"]
root = "/app/public/"
expires = "1h"

[location.assets]
server = "site"
path = "/assets/"
expires = "max"

[location.next]
server = "site"
path = "/_next/static/"
alias = "/app/.next/static/"

[location.api]
server = "site"
path = "/api/"
proxy_pass = "app"

[location.mixed]
server = "site"
path = "/mixed/"
root = "/app/public"
index = ["index.htm", "index.html"]
try_files = "$uri $uri.html $uri/ @app"

[location.spa]
server = "site"
path = "/spa/"
root = "/app/public"
try_files = "$uri /index.html"
"#;

fn files<'a>(m: &'a Manifest, path: &[u8]) -> &'a Files {
    match m.servers[0].route(path).action {
        Action::Files(f) => f,
        other => panic!("{other:?}"),
    }
}

/// Разбор и выбор, как у ядра: путь раскрыт, файлы — из списка.
fn get(m: &Manifest, target: &str) -> Found {
    const TREE: &[&str] = &[
        "/app/server.js",
        "/app/public/index.html",
        "/app/public/.env",
        "/app/public/.git/config",
        "/app/public/.well-known/security.txt",
        "/app/public/о нас.txt",
        "/app/public/docs/index.html",
        "/app/public/empty/a.txt",
        "/app/public/assets/app.js",
        "/app/public/mixed/about.html",
        "/app/public/mixed/dir/index.htm",
        "/app/.next/static/chunk.js",
    ];
    let path = normalize_path(target.as_bytes()).unwrap();
    files(m, &path).resolve(&path, |p| {
        let dir = format!("{}/", p.trim_end_matches('/'));
        if TREE.contains(&p) {
            Entry::File
        } else if TREE.iter().any(|f| f.starts_with(&dir)) {
            Entry::Dir
        } else {
            Entry::Missing
        }
    })
}

fn file(path: &str) -> Found {
    Found::File {
        path: path.into(),
        fallback: false,
    }
}

#[test]
fn resolves() {
    let m = Manifest::parse(APP).unwrap();
    wsos_manifest::check::run(APP.as_bytes());
    assert_eq!(get(&m, "/"), file("/app/public/index.html"));
    assert_eq!(get(&m, "/index.html?v=1"), file("/app/public/index.html"));
    assert_eq!(
        get(&m, "/%D0%BE%20%D0%BD%D0%B0%D1%81.txt"),
        file("/app/public/о нас.txt")
    );
    assert_eq!(get(&m, "/docs"), Found::Slash);
    assert_eq!(get(&m, "/docs/"), file("/app/public/docs/index.html"));
    // Каталог без index: списка файлов нет.
    assert_eq!(get(&m, "/empty"), Found::Status(404));
    assert_eq!(get(&m, "/empty/"), Found::Status(404));
    assert_eq!(get(&m, "/index.html/"), Found::Status(404));
    assert_eq!(get(&m, "/assets/app.js"), file("/app/public/assets/app.js"));
    assert_eq!(
        get(&m, "/_next/static/chunk.js"),
        file("/app/.next/static/chunk.js")
    );
    assert_eq!(get(&m, "/_next/static/"), Found::Status(404));
}

/// Исходники и настройки не отдаются ни сами, ни копией: запрос достаётся
/// программе или 404.
#[test]
fn sources_are_not_sent() {
    let m = Manifest::parse(APP).unwrap();
    let all = |_: &str| Entry::File;
    let secret = [
        "/index.php",
        "/old.php5",
        "/config.ini",
        "/app.conf",
        "/pyproject.toml",
        "/compose.yml",
        "/compose.yaml.bak",
        "/x/INDEX.PhP",
        "/db.php.bak",
        "/db.php~",
        "/dump.sql.gz",
        "/a.phtml",
        "/prod.env",
        "/app.log",
        "/tls.key",
        "/base.sqlite3",
    ];
    for t in secret {
        assert_eq!(files(&m, b"/").resolve(t.as_bytes(), all), Found::Status(404), "{t}");
        let mixed = format!("/mixed{t}");
        let found = files(&m, b"/mixed/").resolve(mixed.as_bytes(), all);
        assert_eq!(found, Found::Program(0), "{t}");
        let spa = format!("/spa{t}");
        let found = files(&m, b"/spa/").resolve(spa.as_bytes(), all);
        assert_eq!(found, Found::Status(404), "{t}");
    }
    for t in [
        "/a.js", "/a.js.map", "/python", "/php", "/php/a.txt", "/x.php.html", "/keys", "/о.txt", "/a.gz",
    ] {
        assert_eq!(files(&m, b"/").resolve(t.as_bytes(), all), file(&format!("/app/public{t}")));
    }

    let root = "root = \"/app/public/\"";
    let with = |more: &str| Manifest::parse(&APP.replacen(root, &format!("{root}\n{more}"), 1));
    let m = with("serve_files = [\".sql\"]").unwrap();
    let get = |t: &str| files(&m, b"/").resolve(t.as_bytes(), all);
    assert_eq!(get("/dump.sql.gz"), file("/app/public/dump.sql.gz"));
    assert_eq!(get("/dump.sqlite"), Found::Status(404));
    let bad = |more: &str| with(more).expect_err(more).msg;
    assert!(bad("serve_files = [\".html\"]").contains("endings"));
    assert!(bad("index = [\"index.php\"]").contains("not served"));
    assert!(bad("try_files = \"$uri $uri.php =404\"").contains("not served"));
    assert!(bad("try_files = \"$uri /index.php\"").contains("not served"));
    assert!(with("serve_files = [\".php\"]\nindex = [\"index.php\"]").is_ok());
    // Подсказка ключа называет все окончания.
    let expect = bad("serve_files = [\"x\"]");
    let named: Vec<&str> = expect.split(' ').filter(|w| w.starts_with('.')).collect();
    assert_eq!(named, wsos_manifest::files::SOURCES);
}

#[test]
fn hidden_and_outside() {
    let m = Manifest::parse(APP).unwrap();
    for t in [
        "/.env",
        "/%2eenv",
        "/.git/config",
        "/server.js",
        "/spa/.env",
    ] {
        assert_eq!(get(&m, t), Found::Status(404), "{t}");
    }
    assert_eq!(
        get(&m, "/.well-known/security.txt"),
        file("/app/public/.well-known/security.txt")
    );
    for t in [
        "/../server.js",
        "/%2e%2e/server.js",
        "/a/..%2f..%2fserver.js",
    ] {
        assert_eq!(normalize_path(t.as_bytes()), None, "{t}");
    }
    assert_eq!(get(&m, "/%ff"), Found::Status(404));
    assert_eq!(get(&m, "/mixed/.env"), Found::Program(0));
}

#[test]
fn try_files() {
    let m = Manifest::parse(APP).unwrap();
    assert_eq!(
        get(&m, "/mixed/about"),
        file("/app/public/mixed/about.html")
    );
    assert_eq!(
        get(&m, "/mixed/dir/"),
        file("/app/public/mixed/dir/index.htm")
    );
    assert_eq!(get(&m, "/mixed/api"), Found::Program(0));
    assert_eq!(
        get(&m, "/spa/users/7"),
        Found::File {
            path: "/app/public/index.html".into(),
            fallback: true
        }
    );
    assert_eq!(files(&m, b"/mixed/x").last, Last::Program(0));
    assert!(matches!(
        m.servers[0].route(b"/api/x").action,
        Action::Proxy(0)
    ));
    for bad in [
        "$uri",
        "=404",
        "$uri =200",
        "$uri =444",
        "$uri $uri =404",
        "$uri/x =404",
        "/a =404",
        "$uri index.html",
        "$uri /../x",
        "$uri /.env",
        "$uri @",
        "$args =404",
    ] {
        assert_eq!(parse_try_files(bad), None, "{bad}");
    }
}

#[test]
fn roots() {
    assert_eq!(parse_root("/app/public/"), Some("/app/public".into()));
    for bad in [
        "/",
        "/app",
        "/app/",
        "/data/www",
        "/etc",
        "app/public",
        "/app/../etc",
        "/app//x",
        "/app/public//",
        "/application/x",
        "/app/a b",
    ] {
        assert_eq!(parse_root(bad), None, "{bad}");
    }
}

#[test]
fn expires() {
    let m = Manifest::parse(APP).unwrap();
    let cc = |p: &[u8]| m.servers[0].route(p).expires.unwrap().cache_control();
    assert_eq!(cc(b"/x"), "public, max-age=3600");
    assert_eq!(cc(b"/assets/x"), "public, max-age=31536000, immutable");
    assert_eq!(Expires::parse("epoch").unwrap().cache_control(), "no-cache");
    assert_eq!(Expires::parse("30d"), Some(Expires::Seconds(2_592_000)));
    for bad in ["", "0", "off", "500ms", "366d", "-1", "d"] {
        assert_eq!(Expires::parse(bad), None, "{bad}");
    }
}

#[test]
fn refused() {
    let with = |from: &str, to: &str| {
        assert!(APP.contains(from));
        Manifest::parse(&APP.replacen(from, to, 1))
            .expect_err(to)
            .msg
    };
    assert!(
        with(
            "proxy_pass = \"app\"",
            "proxy_pass = \"app\"\nroot = \"/app/x\""
        )
        .contains("excludes")
    );
    assert!(
        with(
            "proxy_pass = \"app\"",
            "proxy_pass = \"app\"\nindex = [\"a\"]"
        )
        .contains("index needs")
    );
    assert!(
        with(
            "proxy_pass = \"app\"",
            "proxy_pass = \"app\"\nexpires = \"1h\""
        )
        .contains("expires needs")
    );
    assert!(with("root = \"/app/public/\"", "alias = \"/app/public/\"").contains("location"));
    assert!(with("\"/_next/static/\"", "\"/_next/static\"").contains("alias needs"));
    assert!(with("\"/app/.next/static/\"", "\"/app/.next/static\"").contains("ends with /"));
    assert!(with("@app\"", "@nobody\"").contains("no such program"));
    assert!(with("root = \"/app/public/\"", "root = \"/data/public\"").contains("inside /app"));
    assert!(with("[\"index.htm\",", "[\"../x\",").contains("index:"));
}
