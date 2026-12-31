//! Команды, которые ходят на серверы: ssh заменён сценарием, база уязвимостей
//! — местным ответчиком. Проверяется то, что при ошибке стоит дорого: на каких
//! серверах команда что изменила и не выдан ли сбой за успех.
#![cfg(unix)]

use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Каталог теста со своим `ssh`.
struct Stand(PathBuf);

impl Stand {
    /// `answers` — ветви `case "$host $cmd"`; ввод команды — в `$in`
    /// (у потоков он открыт, пока их читают), каждый вызов — строкой в `calls`.
    fn new(answers: &str) -> Stand {
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("wsos-servers-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("bin")).unwrap();
        let ssh = format!(
            "#!/bin/sh\nwhile [ \"$1\" != -- ]; do shift; done\nshift; host=$1; shift; cmd=$*\n\
             cd \"$STAND\" || exit 9\nin=stdin.$$\ncase \"$cmd\" in watch*|'trace watch'*|'log -f'*) : > $in ;; *) cat > $in ;; esac\n\
             echo \"$host $cmd\" >> calls\ncase \"$host $cmd\" in\n{answers}\n*) echo \"no answer to $cmd\"; exit 9 ;;\nesac\n"
        );
        let path = dir.join("bin/ssh");
        // Пишет другой процесс: иначе соседний тест мог бы унаследовать файл,
        // открытый на запись, и запуск ответил бы «Text file busy».
        let mut shell = Command::new("/bin/sh")
            .args(["-c", "cat > \"$0\" && chmod 755 \"$0\""])
            .arg(&path)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        shell.stdin.take().unwrap().write_all(ssh.as_bytes()).unwrap();
        assert!(shell.wait().unwrap().success());
        Stand(dir)
    }

    fn write(&self, name: &str, data: impl AsRef<[u8]>) {
        fs::write(self.0.join(name), data).unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_wsos"));
        for (name, _) in std::env::vars_os().filter(|(n, _)| n.to_string_lossy().starts_with("WSOS_")) {
            c.env_remove(name);
        }
        let path = std::env::var("PATH").unwrap();
        c.current_dir(&self.0)
            .env("PATH", format!("{}:{path}", self.0.join("bin").display()))
            .env("STAND", &self.0)
            .args(args);
        // Страницу и мост тест снимает сигналом: счётчики покрытия должны быть на диске.
        if std::env::var_os("WSOS_CONTINUOUS_COVERAGE").is_some()
            && let Some(mut file) = std::env::var_os("LLVM_PROFILE_FILE")
        {
            file.push("%c");
            c.env("LLVM_PROFILE_FILE", file);
        }
        c
    }

    /// Код, вывод, ошибки.
    fn run(&self, args: &[&str]) -> (i32, String, String) {
        said(self.command(args).stdin(Stdio::null()).output().unwrap())
    }

    /// Что спрашивали у серверов с прошлого раза, по порядку.
    fn calls(&self) -> Vec<String> {
        let path = self.0.join("calls");
        let text = fs::read_to_string(&path).unwrap_or_default();
        let _ = fs::remove_file(path);
        text.lines().map(String::from).collect()
    }
}

impl Drop for Stand {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn said(o: Output) -> (i32, String, String) {
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    (o.status.code().unwrap_or(-1), text(&o.stdout), text(&o.stderr))
}

/// Убит вместе с тестом.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Один запрос; код и всё, что пришло.
fn http(port: u16, request: &str) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    s.write_all(request.as_bytes()).unwrap();
    let mut text = String::new();
    s.read_to_string(&mut text).unwrap();
    let code = text.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    (code, text)
}

const FLEET: &str = r#"
'wsos@a.test state diff --json' | 'wsos@b.test state diff --json' | 'wsos@c.test state diff --json')
  h=${host#wsos@}
  [ -f "$h.refuses" ] && { echo '{"schema":1,"ok":false,"error":{"code":"bad-state","text":"line 3: no such key"}}'; exit 1; }
  cmp -s $in "$h.state" || { echo 'not its own file'; exit 1; }
  if [ -f "$h.changed" ]; then echo '{"add":["ban 192.0.2.7"],"del":[],"missing":["key ci"],"extra":[]}'
  else echo '{"add":[],"del":[],"missing":[],"extra":[]}'; fi ;;
'wsos@'*' state apply')
  h=${host#wsos@}
  cmp -s $in "$h.state" || { echo 'not its own file'; exit 1; }
  [ -f "$h.breaks" ] && { echo 'store: no space'; exit 1; }
  echo applied ;;
'wsos@'*' status --json')
  [ "$host" = wsos@d.test ] && { echo 'Permission denied' ; exit 255; }
  echo '{"health":"ok","release":{"running":"a","slots":[{"slot":"a","id":"r7"}]}}' ;;
'wsos@'*' log 5') printf 'line of %s\033[2J\n' "$host" ;;
"#;

fn fleet() -> Stand {
    let s = Stand::new(FLEET);
    s.write("hosts", "a.test a.test.state\nb.test:2222 b.test.state\nc.test c.test.state\n");
    for h in ["a", "b", "c"] {
        s.write(&format!("{h}.test.state"), format!("state of {h}\n"));
    }
    s
}

#[test]
fn fleet_apply_changes_nothing_unless_every_server_takes_its_file() {
    let s = fleet();
    s.write("c.test.refuses", "");
    let (code, out, err) = s.run(&["fleet", "hosts", "apply"]);
    assert_eq!(code, 2, "{out}{err}");
    assert!(err.contains("nothing is applied") && out.contains("c.test: error: line 3"), "{out}{err}");
    let calls = s.calls();
    assert_eq!(calls.len(), 3, "{calls:?}");
    assert!(!calls.iter().any(|c| c.contains("apply")), "{calls:?}");
}

#[test]
fn fleet_apply_goes_in_order_and_stops_at_the_first_failure() {
    let s = fleet();
    s.write("b.test.breaks", "");
    let (code, out, err) = s.run(&["fleet", "hosts", "apply"]);
    assert_eq!(code, 2, "{out}{err}");
    assert!(out.contains("a.test: applied") && out.contains("b.test:2222: error: store: no space"), "{out}");
    assert!(err.contains("stopped at b.test:2222"), "{err}");
    let applied = |s: &Stand| s.calls().into_iter().filter(|c| c.ends_with("apply")).collect::<Vec<_>>();
    assert_eq!(applied(&s), ["wsos@a.test state apply", "wsos@b.test state apply"]);
    fs::remove_file(s.0.join("b.test.breaks")).unwrap();
    assert_eq!(s.run(&["fleet", "hosts", "apply"]).0, 0);
    assert_eq!(applied(&s).len(), 3);
}

#[test]
fn fleet_tells_a_difference_from_a_failure() {
    let s = fleet();
    let (code, out, err) = s.run(&["fleet", "hosts", "diff"]);
    assert_eq!((code, out.matches("no differences").count()), (0, 3), "{out}{err}");
    s.write("b.test.changed", "");
    let (code, out, _) = s.run(&["fleet", "hosts", "diff"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("+ ban 192.0.2.7") && out.contains("! key ci (not on the server)"), "{out}");
    let (code, out, _) = s.run(&["fleet", "hosts", "status"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("a.test: ok, release r7, state as in the file"), "{out}");
    assert!(out.contains("differs: 1 settings, 1 keys and secrets"), "{out}");
    // Сервер без ответа — сбой, даже если остальные в порядке.
    s.write("hosts", "a.test\nd.test\n");
    let (code, out, _) = s.run(&["fleet", "hosts", "status"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("d.test: error: Permission denied"), "{out}");
}

#[test]
fn fleet_run_sends_words_not_shell() {
    let s = fleet();
    let (code, out, _) = s.run(&["fleet", "hosts", "run", "log", "5"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("a.test: line of wsos@a.test?[2J") && !out.contains('\u{1b}'), "{out:?}");
    s.calls();
    let (code, _, err) = s.run(&["fleet", "hosts", "run", "log", "5; reboot"]);
    assert_eq!(code, 2, "{err}");
    assert_eq!(s.calls(), [""; 0]);
}

/// База уязвимостей: ответ на каждый запрос выбирает `answer` (путь, тело).
fn database(answer: impl Fn(&str, &str) -> (u16, String) + Send + 'static) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = asked.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut input = BufReader::new(stream.try_clone().unwrap());
            let (mut first, mut len) = (String::new(), 0);
            input.read_line(&mut first).unwrap();
            loop {
                let mut line = String::new();
                if input.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = n.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; len];
            input.read_exact(&mut body).unwrap();
            let path = first.split(' ').nth(1).unwrap_or_default().to_string();
            let body = String::from_utf8(body).unwrap();
            let (code, text) = answer(&path, &body);
            log.lock().unwrap().push(format!("{path} {body}"));
            let head = format!("HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", text.len());
            let _ = stream.write_all((head + &text).as_bytes());
        }
    });
    (url, asked)
}

const AUDITED: &str = r#"
'good release components') printf 'components 1\napp npm left 1.0.0\napp npm right 2.0.0\napp npm @own/secret 3.0.0\n' ;;
'clean release components') printf 'components 1\napp npm left 1.0.0\n' ;;
'old release components') echo 'release: no such command'; exit 1 ;;
'odd release components') printf 'components 1\napp npm\n' ;;
"#;

fn audit(s: &Stand, url: &str, args: &[&str]) -> (i32, String, String) {
    said(s.command(&[&["audit"], args].concat()).env("WSOS_OSV_URL", url).output().unwrap())
}

#[test]
fn audit_reads_every_page_of_the_answer() {
    let s = Stand::new(AUDITED);
    // Уязвимость второго пакета — только на второй странице.
    let (url, asked) = database(|path, body| {
        let text = match path {
            "/v1/querybatch" if body.contains("page_token") => r#"{"results":[{"vulns":[{"id":"GHSA-2"}]}]}"#,
            "/v1/querybatch" => r#"{"results":[{},{"next_page_token":"more"}]}"#,
            "/v1/vulns/GHSA-2" => {
                r#"{"aliases":["CVE-2026-2"],"summary":"reads files","affected":[{"package":{"ecosystem":"npm","name":"right"},"ranges":[{"type":"SEMVER","events":[{"fixed":"2.0.1"}]}]}]}"#
            }
            _ => return (404, String::new()),
        };
        (200, text.into())
    });
    let (code, out, err) = audit(&s, &url, &["good", "--private", "@own/"]);
    assert_eq!(code, 1, "{out}{err}");
    assert!(out.contains("2 components checked, 1 vulnerabilities (1 with a fix)"), "{out}");
    assert!(out.contains("CVE-2026-2") && out.contains("fixed in 2.0.1"), "{out}");
    // Скрытое имя наружу не ушло, но в отчёте названо.
    let asked = asked.lock().unwrap().join("\n");
    assert!(asked.contains("\"left\"") && !asked.contains("secret"), "{asked}");
    assert!(out.contains("not checked, --private: @own/secret"), "{out}");

    s.write("accept", "CVE-2026-2 right 2999-12-31 not reachable\n");
    let (code, out, err) = audit(&s, &url, &["good", "--private", "@own/", "--accept", "accept"]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("0 vulnerabilities (0 with a fix), 1 accepted"), "{out}");
}

/// Состав из файла выпуска; обрезанный файл или файл без состава — не «чисто».
#[test]
fn audit_reads_a_release_file() {
    let s = Stand::new("none) ;;");
    fs::create_dir(s.0.join("base")).unwrap();
    s.write("base/file", "x");
    let bundle = |out: &str| assert_eq!(s.run(&["bundle", out, "--base", "base"]).0, 0);
    bundle("bare.img");
    s.write("base.components", "components 1\nbase npm left 1.0.0\n");
    bundle("release.img");
    let release = fs::read(s.0.join("release.img")).unwrap();
    s.write("cut.img", &release[..600]);
    s.write("other.img", "not a release");
    let (url, asked) = database(|_, _| (200, r#"{"results":[{}]}"#.into()));
    let (code, out, err) = audit(&s, &url, &["--release", "release.img"]);
    assert!(code == 0 && out.contains("1 components checked, 0 vulnerabilities"), "{out}{err}");
    assert!(asked.lock().unwrap().join("\n").contains("\"left\""));
    for (file, why) in [
        ("bare.img", "does not list its components"),
        ("cut.img", "cut off"),
        ("other.img", "not a release file"),
        ("none.img", "No such file"),
    ] {
        let (code, out, err) = audit(&s, &url, &["--release", file]);
        assert!(code == 2 && err.contains(why), "{file}: {out}{err}");
    }
}

#[test]
fn audit_never_calls_a_failure_clean() {
    let s = Stand::new(AUDITED);
    let none = || r#"{"results":[{}]}"#.to_string();
    let (url, _) = database(move |_, _| (200, none()));
    let (code, out, err) = audit(&s, &url, &["clean"]);
    assert_eq!(code, 0, "{out}{err}");
    // Сервер, который состава не показал или показал непонятный.
    for host in ["old", "odd"] {
        let (code, out, err) = audit(&s, &url, &["clean", host]);
        assert_eq!(code, 2, "{host}: {out}{err}");
        assert!(out.contains(&format!("{host}: not checked")), "{out}");
        assert!(err.contains(&format!("{host}: ")), "{err}");
    }
    let bad: [(&str, u16, &str); 6] = [
        ("refused", 400, ""),
        ("not JSON", 200, "<html>"),
        ("fewer answers than questions", 200, r#"{"results":[]}"#),
        ("endless pages", 200, r#"{"results":[{"next_page_token":"again"}]}"#),
        ("a name that is a path", 200, r#"{"results":[{"vulns":[{"id":"../../x"}]}]}"#),
        ("no name", 200, r#"{"results":[{"vulns":[{}]}]}"#),
    ];
    for (what, status, answer) in bad {
        let (url, asked) = database(move |_, _| (status, answer.into()));
        let (code, out, err) = audit(&s, &url, &["clean"]);
        assert_eq!(code, 2, "{what}: {out}{err}");
        assert!(!out.contains("0 vulnerabilities"), "{what}: {out}");
        assert!(asked.lock().unwrap().iter().all(|a| a.starts_with("/v1/querybatch ")), "{what}");
    }
    let (code, out, _) = audit(&s, "http://127.0.0.1:1", &["clean"]);
    assert_eq!(code, 2, "{out}");
}

const DATA: &str = r#"
'box volume ls .apps') printf '0755          dir shop\n' ;;
'box volume ls .apps/shop'*) case "$cmd" in
  */none*) echo 'no such file'; exit 1 ;;
  */huge*) echo '0600   2147483648 huge' ;;
  */note*) echo '0600            4 note' ;;
  */raw*) echo '0600            3 raw' ;;
  */lost*) echo '0600            4 lost' ;;
  *) printf '0600            4 note\n0755          dir sub\n' ;; esac ;;
'box volume snapshot view-'*) echo "$cmd" >> made ;;
'box volume drop view-'*) [ -f keep ] && { echo busy; exit 1; }; echo "$cmd" >> dropped ;;
'box volume get .apps/shop/note '*) printf 'a\033b' ;;
'box volume get .apps/shop/raw '*) printf '\001\000\377' ;;
'box volume get .apps/shop/lost '*) echo 'read error'; exit 1 ;;
"#;

#[test]
fn data_removes_its_own_snapshot_even_after_an_error() {
    let s = Stand::new(DATA);
    let taken = |s: &Stand| {
        let read = |n: &str| fs::read_to_string(s.0.join(n)).unwrap_or_default();
        let (made, dropped) = (read("made"), read("dropped"));
        let _ = (fs::remove_file(s.0.join("made")), fs::remove_file(s.0.join("dropped")));
        (made.replace("snapshot", "drop"), dropped)
    };
    let (code, out, _) = s.run(&["data", "box"]);
    assert!(code == 0 && out.contains("  shop\n"), "{out}");
    let (code, out, _) = s.run(&["data", "box", "shop"]);
    assert!(code == 0 && out.contains("dir sub"), "{out}");
    assert_eq!(taken(&s), Default::default());
    // Не на экран — байт в байт. Путь — и как его видит программа.
    for path in ["raw", "/data/raw"] {
        let out = s.command(&["data", "box", "shop", path]).output().unwrap();
        assert_eq!(out.stdout, [1, 0, 255], "{path}");
        let (made, dropped) = taken(&s);
        assert!(!made.is_empty() && made == dropped, "{made} {dropped}");
    }
    for (args, why) in [
        (&["data", "box", "shop", "lost"][..], "read error"),
        (&["data", "box", "shop", "note", "--table", "t"], "not an SQLite database"),
    ] {
        let (code, _, err) = s.run(args);
        assert!(code == 1 && err.contains(why), "{err}");
        let (made, dropped) = taken(&s);
        assert!(!made.is_empty() && made == dropped, "{made} {dropped}");
    }
    // Слишком большой файл не читается вовсе.
    let (code, _, err) = s.run(&["data", "box", "shop", "huge"]);
    assert!(code == 1 && err.contains("2048 MiB is too much"), "{err}");
    assert_eq!(taken(&s), Default::default());
    // Снимок владельца остаётся.
    s.calls();
    assert_eq!(s.run(&["data", "box", "shop", "raw", "--snapshot", "daily"]).0, 0);
    let calls = s.calls();
    assert!(calls.contains(&"box volume get .apps/shop/raw daily".into()), "{calls:?}");
    assert!(!calls.iter().any(|c| c.contains("drop") || c.contains("volume snapshot")), "{calls:?}");
    // Не удалился — сказано, какой.
    s.write("keep", "");
    let (code, _, err) = s.run(&["data", "box", "shop", "raw"]);
    assert!(code == 0 && err.contains("the snapshot view-") && err.contains("volume drop view-"), "{err}");
    assert_eq!(s.run(&["data", "box", "shop", "a b"]).0, 1);
}

/// Последние строки базы лежат в журнале рядом: без него видно старое.
#[test]
fn data_reads_a_database_with_its_journal() {
    let s = Stand::new(
        r#"'box volume ls .apps/shop/app.db '*) echo "0600 $(wc -c < app.db) app.db" ;;
'box volume ls .apps/shop/app.db') echo "0600 $(wc -c < app.db) app.db" ;;
'box volume ls .apps/shop view-'*) for f in app.db app.db-wal; do [ -f $f ] && echo "0600 $(wc -c < $f) $f"; done; true ;;
'box volume snapshot '* | 'box volume drop '*) ;;
'box volume get .apps/shop/app.db view-'*) cat app.db ;;
'box volume get .apps/shop/app.db-wal view-'*) cat app.db-wal ;;"#,
    );
    let make = "import os, shutil, sqlite3\n\
        c = sqlite3.connect('live.db')\n\
        c.execute('pragma journal_mode=wal')\n\
        c.execute('create table orders(id integer primary key, name text)')\n\
        c.execute(\"insert into orders values(1, 'first')\")\n\
        c.commit()\n\
        c.execute('pragma wal_checkpoint(truncate)')\n\
        c.execute(\"insert into orders values(2, 'second')\")\n\
        c.commit()\n\
        for t in ('', '-wal'): shutil.copy('live.db' + t, 'app.db' + t)\n";
    let made = Command::new("python3").current_dir(&s.0).args(["-c", make]).output().unwrap();
    assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
    let args = ["data", "box", "shop", "app.db", "--table", "orders"];
    let (code, out, err) = s.run(&args);
    assert!(code == 0 && out.contains("first") && out.contains("second"), "{out}{err}");
    fs::remove_file(s.0.join("app.db-wal")).unwrap();
    let (code, out, err) = s.run(&args);
    assert!(code == 0 && out.contains("first") && !out.contains("second"), "{out}{err}");
}

/// Запрос к базе программы идёт к копии на этом компьютере.
#[test]
fn sql_reads_a_copy_of_the_database_of_a_program() {
    let s = Stand::new(
        r#"'box volume ls .apps/shop/app.db') echo "0600 $(wc -c < app.db) app.db" ;;
'box volume ls .apps/shop view-'*) echo "0600 $(wc -c < app.db) app.db" ;;
'box volume ls .apps/shop/note') echo '0600 4 note' ;;
'box volume get .apps/shop/note '*) printf note ;;
'box volume snapshot '* | 'box volume drop '*) ;;
'box volume get .apps/shop/app.db view-'*) cat app.db ;;"#,
    );
    let make = "import sqlite3\n\
        c = sqlite3.connect('app.db')\n\
        c.execute('create table orders(id integer primary key, name text)')\n\
        c.execute(\"insert into orders values(1, 'first')\")\n\
        c.commit()\n";
    let made = Command::new("python3").current_dir(&s.0).args(["-c", make]).output().unwrap();
    assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
    let before = fs::read(s.0.join("app.db")).unwrap();
    let (code, out, err) = s.run(&["sql", "box", "shop", "--db", "app.db", "SELECT name FROM orders"]);
    assert!(code == 0 && out.contains("first"), "{out}{err}");
    let calls = s.calls();
    assert!(calls.iter().any(|c| c.contains("volume drop view-")) && !calls.iter().any(|c| c.contains("SELECT")), "{calls:?}");
    for (path, query, why) in [("app.db", "SELECT nothing FROM orders", "nothing"), ("note", "SELECT 1", "not an SQLite database")] {
        let (code, _, err) = s.run(&["sql", "box", "shop", "--db", path, query]);
        assert!(code == 1 && err.contains(why), "{err}");
    }
    s.calls();
    // Запись в копию ничего бы не изменила: об этом сказано до вопроса.
    let (code, _, err) = s.run(&["sql", "box", "shop", "--db", "app.db", "DELETE FROM orders", "--write"]);
    assert!(code != 0 && err.contains("does nothing to the server"), "{err}");
    assert_eq!(s.calls(), [""; 0]);
    assert_eq!(fs::read(s.0.join("app.db")).unwrap(), before);
}

#[test]
fn rights_are_compared_with_the_running_release() {
    let s = Stand::new("'box release manifest') cat old.toml ;;\n'mute release manifest') echo 'no'; exit 1 ;;");
    let app = "[program.app]\ncommand = [\"/app/a\"]\nprofile = \"native\"\n";
    s.write("old.toml", app);
    s.write("new.toml", format!("{app}outbound = [\"203.0.113.5:443\"]\n"));
    let (code, out, _) = s.run(&["rights", "box", "--manifest", "old.toml"]);
    assert_eq!((code, out.as_str()), (0, "rights: the same\n"));
    let (code, out, _) = s.run(&["rights", "box", "--manifest", "new.toml"]);
    assert!(code == 0 && out.contains("203.0.113.5:443"), "{out}");
    let (code, out, err) = s.run(&["rights", "mute", "--manifest", "new.toml"]);
    assert!(code == 1 && out.is_empty() && err.contains("mute does not show its manifest"), "{out}{err}");
}

const SQL: &str = r#"
'box jobs') cat jobs ;;
'box sql ask' | 'box sql write fix') cp $in query; echo "$cmd" ;;
'box sql bad') printf 'ERROR \033[2J near FROM\n'; exit 1 ;;
"#;

#[test]
fn sql_writes_only_when_told_to() {
    let s = Stand::new(SQL);
    s.write("jobs", "ask daily (sql)\nfix (sql write)\nbackup nightly\n");
    let (code, out, _) = s.run(&["sql", "box"]);
    assert_eq!((code, out.as_str()), (0, "ask daily (sql)\nfix (sql write)\n"));
    let (code, out, err) = s.run(&["sql", "box", "ask", "SELECT 'a b'; -- $HOME"]);
    assert_eq!((code, out.as_str()), (0, "sql ask\n"), "{err}");
    // Запрос идёт вводом: ни оболочка, ни строка команды его не видят.
    assert_eq!(fs::read_to_string(s.0.join("query")).unwrap(), "SELECT 'a b'; -- $HOME");
    assert!(!s.calls().iter().any(|c| c.contains("SELECT")));
    let (code, out, _) = s.run(&["sql", "box", "fix", "DELETE FROM t", "--write"]);
    assert_eq!((code, out.as_str()), (0, "sql write fix\n"));

    let from_stdin = |query: &[u8]| {
        let mut c = s.command(&["sql", "box", "ask"]);
        let mut child = c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let _ = child.stdin.take().unwrap().write_all(query);
        said(child.wait_with_output().unwrap())
    };
    assert_eq!(from_stdin(b"SELECT 2").0, 0);
    assert_eq!(fs::read(s.0.join("query")).unwrap(), b"SELECT 2");
    s.calls();
    let (code, _, err) = from_stdin(&[b' '; 65 * 1024]);
    assert!(code == 1 && err.contains("longer than 64 KiB"), "{err}");
    assert_eq!(s.calls(), [""; 0]);

    let (code, _, err) = s.run(&["sql", "box", "bad", "SELECT"]);
    assert!(code == 1 && err.contains("near FROM") && !err.contains('\u{1b}'), "{err:?}");
    assert_eq!(s.run(&["sql", "box", "a b", "SELECT"]).0, 1);
    s.write("jobs", "backup nightly\n");
    let (code, _, err) = s.run(&["sql", "box"]);
    assert!(code == 1 && err.contains("no job with sql"), "{err}");
}

#[test]
fn prometheus_gets_numbers_of_the_right_server_or_an_error() {
    let s = Stand::new(
        r#"'wsos@a watch 1 --json') while [ ! -f gone ]; do echo '{"schema":1,"metrics":{"metrics":{"up_a":1}}}'; sleep 0.2; done; echo 'link lost' >&2; exit 255 ;;
'wsos@b watch 1 --json') echo 'Permission denied (publickey).' >&2; exit 255 ;;"#,
    );
    let (code, _, err) = s.run(&["prometheus", "wsos@a", "ssh://wsos@a"]);
    assert!(code == 1 && err.contains("named twice"), "{err}");
    let mut c = s.command(&["prometheus", "wsos@a", "wsos@b", "--port", "0", "--interval", "1"]);
    let mut bridge = Running(c.stderr(Stdio::piped()).spawn().unwrap());
    let mut lines = BufReader::new(bridge.0.stderr.take().unwrap()).lines();
    // Отказ второго сервера бывает напечатан раньше адреса.
    let first = lines.by_ref().map(Result::unwrap).find(|l| l.contains("127.0.0.1:")).unwrap();
    let port: u16 = first.split("127.0.0.1:").nth(1).unwrap().split('.').next().unwrap().parse().unwrap();
    std::thread::spawn(move || lines.for_each(drop));
    let ask = |method: &str, path: &str, host: &str| http(port, &format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"));
    let get = |path: &str| ask("GET", path, "127.0.0.1:1");
    let until = |path: &str, want: u16, text: &str| {
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            let (code, body) = get(path);
            if code == want && body.contains(text) {
                return;
            }
            assert!(Instant::now() < end, "{path}: {code} {body}");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    until("/metrics/1", 200, "\r\n\r\nup_a 1\n");
    until("/metrics/2", 503, "Permission denied");
    assert!(get("/targets").1.contains("/metrics/2"));
    for path in ["/metrics/0", "/metrics/3", "/metrics/x", "/"] {
        assert_eq!(get(path).0, 404, "{path}");
    }
    assert_eq!(ask("POST", "/targets", "127.0.0.1:1").0, 403);
    // Чужая страница через подменённый DNS чисел не прочтёт.
    assert_eq!(ask("GET", "/metrics/1", "evil.example").0, 403);
    // Связь пропала — старых чисел нет.
    s.write("gone", "");
    until("/metrics/1", 503, "");
}

#[test]
fn the_page_answers_only_its_own_browser_and_stops_what_it_started() {
    let s = Stand::new("'box release' | 'box ps') echo \"$cmd\" ;;\n'slow release') echo $$ > slow.pid; sleep 100 ;;");
    let mut c = s.command(&["ui", ".", "--port", "0"]);
    let mut page = Running(c.stdout(Stdio::piped()).spawn().unwrap());
    let mut lines = BufReader::new(page.0.stdout.take().unwrap()).lines();
    let link = lines.by_ref().map(Result::unwrap).find(|l| l.starts_with("open ")).unwrap();
    std::thread::spawn(move || lines.for_each(drop));
    let (at, token) = link.trim_start_matches("open http://").split_once("/#").unwrap();
    let port: u16 = at.split_once(':').unwrap().1.parse().unwrap();

    let (code, body) = http(port, &format!("GET / HTTP/1.1\r\nHost: {at}\r\n\r\n"));
    assert!(code == 200 && body.contains("Content-Security-Policy: default-src 'none'"), "{body}");
    assert!(!body.contains(token));
    for file in ["/page.js", "/page.css"] {
        assert_eq!(http(port, &format!("GET {file} HTTP/1.1\r\nHost: {at}\r\n\r\n")).0, 200);
    }
    let post = |path: &str, origin: &str, session: &str, kind: &str, body: &str| {
        http(
            port,
            &format!(
                "POST {path} HTTP/1.1\r\nHost: {at}\r\nOrigin: {origin}\r\nX-Wsos-Session: {session}\r\n\
                 Content-Type: {kind}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
    };
    let (own, json) = (format!("http://{at}"), "application/json");
    let login = format!("{{\"token\":\"{token}\"}}");
    // Чужая страница ссылку не потратит.
    assert_eq!(post("/api/login", "http://evil.example", "", json, &login).0, 403);
    let (code, body) = post("/api/login", &own, "", json, &login);
    assert_eq!(code, 200, "{body}");
    let session = body.split("\"session\":\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    let run = |host: &str| format!("{{\"what\":\"status\",\"host\":\"{host}\"}}");
    assert_eq!(post("/api/run", &own, "", json, &run("box")).0, 401);
    assert_eq!(post("/api/run", &own, &session, "text/plain", &run("box")).0, 400);
    assert_eq!(post("/api/run", "http://evil.example", &session, json, &run("box")).0, 403);
    assert_eq!(post("/api/nothing", &own, &session, json, "{}").0, 404);
    assert_eq!(s.calls(), [""; 0]);

    let state = || http(port, &format!("GET /api/state HTTP/1.1\r\nHost: {at}\r\nX-Wsos-Session: {session}\r\n\r\n")).1;
    let until = |what: &str, done: &dyn Fn() -> bool| {
        let end = Instant::now() + Duration::from_secs(20);
        while !done() {
            assert!(Instant::now() < end, "{what}: {}", state());
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    assert_eq!(post("/api/run", &own, &session, json, &run("box")).0, 200);
    until("the end", &|| state().contains("\"running\":false,\"code\":0"));
    assert_eq!(s.calls(), ["box release", "box ps"]);

    let pid = || fs::read_to_string(s.0.join("slow.pid")).ok().filter(|p| p.ends_with('\n'));
    let alive = |pid: &str| Command::new("kill").args(["-0", pid.trim()]).stderr(Stdio::null()).status().unwrap().success();
    assert_eq!(post("/api/run", &own, &session, json, &run("slow")).0, 200);
    until("a start", &|| pid().is_some());
    let first = pid().unwrap();
    // Вторая команда рядом с работающей не запускается.
    assert_eq!(post("/api/run", &own, &session, json, &run("box")).0, 400);
    assert_eq!(post("/api/stop", &own, &session, json, "{\"slot\":1}").0, 200);
    until("a stop", &|| state().contains("\"code\":-1") && !alive(&first));

    // Остановлена сама страница: её команда не остаётся работать.
    fs::remove_file(s.0.join("slow.pid")).unwrap();
    assert_eq!(post("/api/run", &own, &session, json, &run("slow")).0, 200);
    until("a start", &|| pid().is_some());
    let second = pid().unwrap();
    let ended = Command::new("kill").args(["-TERM", &page.0.id().to_string()]).status().unwrap();
    assert!(ended.success());
    page.0.wait().unwrap();
    let end = Instant::now() + Duration::from_secs(10);
    while alive(&second) {
        assert!(Instant::now() < end, "the command outlived the page");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Страница `wsos ui` с открытым сеансом; список серверов — в каталоге стенда.
struct Page {
    _process: Running,
    port: u16,
    session: String,
}

impl Page {
    fn open(s: &Stand) -> Page {
        let mut c = s.command(&["ui", ".", "--port", "0"]);
        c.env("XDG_CONFIG_HOME", s.0.join("config"));
        let mut process = Running(c.stdout(Stdio::piped()).spawn().unwrap());
        let mut lines = BufReader::new(process.0.stdout.take().unwrap()).lines();
        let link = lines.by_ref().map(Result::unwrap).find(|l| l.starts_with("open ")).unwrap();
        std::thread::spawn(move || lines.for_each(drop));
        let (at, token) = link.split_once("/#").unwrap();
        let port = at.rsplit(':').next().unwrap().parse().unwrap();
        let mut page = Page { _process: process, port, session: String::new() };
        let said = page.ok("/api/login", &format!("{{\"token\":\"{token}\"}}"));
        page.session = said.split("\"session\":\"").nth(1).unwrap().split('"').next().unwrap().into();
        page
    }

    /// Код и тело ответа.
    fn ask(&self, method: &str, path: &str, body: &str) -> (u16, String) {
        let at = format!("127.0.0.1:{}", self.port);
        let (code, text) = http(
            self.port,
            &format!(
                "{method} {path} HTTP/1.1\r\nHost: {at}\r\nOrigin: http://{at}\r\nX-Wsos-Session: {}\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                self.session,
                body.len()
            ),
        );
        (code, text.split_once("\r\n\r\n").unwrap().1.to_string())
    }

    fn ok(&self, path: &str, body: &str) -> String {
        let (code, text) = self.ask("POST", path, body);
        assert_eq!(code, 200, "{path} {body}: {text}");
        text
    }

    /// Отказ со словами `why`.
    fn refuses(&self, path: &str, body: &str, why: &str) {
        let (code, text) = self.ask("POST", path, body);
        assert!(code == 400 && text.contains(why), "{path} {body}: {code} {text}");
    }

    /// Спрашивает, пока в ответе нет всех слов.
    fn until(&self, method: &str, path: &str, body: &str, words: &[&str]) -> String {
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            let (code, text) = self.ask(method, path, body);
            if code == 200 && words.iter().all(|w| text.contains(w)) {
                return text;
            }
            assert!(Instant::now() < end, "{path} {body}: no {words:?} in {code} {text}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn servers(&self, words: &[&str]) -> String {
        self.until("GET", "/api/servers", "", words)
    }
}

/// Замер `watch`: `app` заняла `used` мкс процессора к `uptime` мкс.
fn sample(uptime: u64, used: u64, requests: u64) -> String {
    let text = format!(
        r#"{{"schema":1,"status":{{"boot_id":"x","health":"ok","version":"0.9","uptime_s":100,"build":{{"commit":"abc"}},
"release":{{"running":"A","enabled":true,"trial":false,"slots":[{{"slot":"A","state":"good","id":"r7","sha256":"ff","kib":9}}]}},
"problems":[{{"code":"crashed","program":"app","text":"it \u001b[2Jcrashed","next":"log"}}]}},
"ps":{{"uptime_us":{uptime},"cpus":2,"memory":{{"total_kib":1048576,"free_kib":524288}},
"cpu":[{{"name":"app","used_us":{used},"throttled_us":0,"limit_percent":180}},
{{"name":"front","used_us":1000,"throttled_us":0,"limit_percent":0}}],
"programs":[{{"name":"app","state":"running","instances":1,"running":1,"port":3000}},
{{"name":"front","state":"running","instances":1,"running":1,"port":443}}],
"processes":[{{"pid":7,"name":"app","threads":3,"heap_kib":9,"budgets":[{{"budget":"memory_mib","used":46080,"limit":51200}}]}}]}},
"metrics":{{"schema":1,"metrics":{{"gw_requests":{requests},"gw_responses_5xx":0,"breaches":{requests}}}}}}}"#
    );
    text.replace('\n', "") + "\n"
}

const PANEL: &str = r#"
'wsos@shop watch 5 --json') cat first; sleep 0.2; cat second
  while [ -f first ] && [ ! -f gone ]; do sleep 0.05; done
  rm -f gone; echo 'link lost' >&2; exit 255 ;;
'wsos@shop release manifest') cat manifest ;;
'wsos@shop history 360') printf 'window,uptime_ms,rps,p50_us,p95_us,p99_us\n1,40000,2.5,10,20,30\n' ;;
'wsos@shop trace watch 3 --json') cat old new; while [ -f first ]; do sleep 0.05; done ;;
'wsos@shop log -f 200 --program app --json') echo '{"msg":"one"}'; echo '{"msg":"two"}'
  while [ -f first ]; do sleep 0.05; done ;;
'wsos@shop log -f 200 --program torn --json') echo 'not a record' ;;
'wsos@shop log -f 200 --program none --json') echo '{"schema":1,"ok":false,"error":{"code":"unknown","text":"no such program"}}' ;;
'wsos@shop log 5 --json') printf '{"msg":"kept"}\na torn line\n' ;;
'wsos@shop log 6 --json') echo '{"schema":1,"ok":false,"error":{"code":"denied","text":"no right to read"}}'; exit 1 ;;
'wsos@shop bans') printf '192.0.2.7\t1h\033[2J\n' ;;
'wsos@shop volume ls .apps') printf '0755          dir shop\n' ;;
'wsos@shop volume ls .apps/shop') printf '0600            4 note\n0755          dir sub\n0777 link -> /etc\n' ;;
'wsos@shop volume ls .apps/shop view-'*) for f in app.db app.db-wal; do echo "0600 $(wc -c < $f) $f"; done ;;
'wsos@shop volume ls .apps/shop/app.db') echo "0600 $(wc -c < app.db) app.db" ;;
'wsos@shop volume ls .apps/shop/note') echo '0600            4 note' ;;
'wsos@shop volume ls .apps/shop/raw') echo '0600            3 raw' ;;
'wsos@shop volume ls .apps/shop/huge') echo '0600    104857600 huge' ;;
'wsos@shop volume snapshot '* | 'wsos@shop volume drop '*) ;;
'wsos@shop volume get .apps/shop/note '*) printf 'a\033b' ;;
'wsos@shop volume get .apps/shop/raw '*) printf '\001\000\377' ;;
'wsos@shop volume get .apps/shop/app.db view-'*) cat app.db ;;
'wsos@shop volume get .apps/shop/app.db-wal view-'*) cat app.db-wal ;;
'locked watch 5 --json') echo 'Permission denied (publickey).' >&2; exit 255 ;;
'old watch 5 --json') echo '{"schema":1,"ok":false,"error":{"code":"unknown-command","text":"watch"}}'; sleep 1 ;;
"#;

fn panel() -> Stand {
    let s = Stand::new(PANEL);
    s.write("first", sample(100_000_000, 500_000, 10));
    s.write("second", sample(102_000_000, 2_900_000, 210));
    s.write(
        "manifest",
        "[program.front]\ncommand = [\"/bin/wsos-tls\"]\nprofile = \"tls\"\ntls = true\n\
         [program.app]\ncommand = [\"/app/app\"]\nprofile = \"native\"\n",
    );
    s
}

const SHOP: &str = r#""name":"wsos@shop""#;

#[test]
fn the_panel_follows_a_server_and_comes_back_to_it() {
    let s = panel();
    let page = Page::open(&s);
    assert!(page.servers(&["\"servers\":[]"]).contains("config/wsos/servers"));
    page.ok("/api/servers/change", &format!("{{\"op\":\"add\",{SHOP}}}"));
    // Две строки потока — уже доли. Программа WS-OS узнана по манифесту.
    let seen = page.servers(&["\"cpu\":120", "HTTPS of the sites", "\"roles\":true", "\"spark\":[null,120]"]);
    for word in ["\"error\":null", "\"health\":\"ok\"", "\"commit\":\"abc\"", "\"id\":\"r7\"", "\"near_what\":\"memory\"", "\"pid\":7"] {
        assert!(seen.contains(word), "{word}: {seen}");
    }
    assert!(seen.contains("crashed") && !seen.contains("\\u001b"), "{seen}");
    // Прошлая минута — из истории сервера, раньше первого замера.
    let ask = |from: u64| page.ok("/api/servers/history", &format!("{{{SHOP},\"from\":{from}}}"));
    let all = ask(0);
    let (past, live) = (all.find("\"rps\":2.5").expect("the past"), all.find("\"rps\":100").expect("the present"));
    assert!(past < live && all.contains("forbidden actions of programs: 200"), "{all}");
    let next: u64 = all.split("\"next\":").nth(1).unwrap().split(',').next().unwrap().parse().unwrap();
    assert!(ask(next).contains("\"points\":[],\"events\":[]"), "{}", ask(next));

    // Связь пропала: числа остаются, причина названа, соединение — снова.
    s.write("gone", "");
    let lost = page.servers(&["\"error\":\"link lost\""]);
    assert!(lost.contains("\"refused\":false") && lost.contains("\"health\":\"ok\""), "{lost}");
    page.servers(&["\"error\":null"]);
    let all = ask(next);
    assert!(all.contains("connection lost: link lost") && all.contains("connected again"), "{all}");
    // Один вход на соединение; манифест и история — один раз на выпуск.
    let calls = s.calls();
    let times = |what: &str| calls.iter().filter(|c| c.as_str() == format!("wsos@shop {what}")).count();
    assert_eq!((times("watch 5 --json"), times("release manifest"), times("history 360")), (2, 1, 1), "{calls:?}");
}

#[test]
fn the_panel_does_not_knock_again_where_it_was_refused() {
    let s = panel();
    let page = Page::open(&s);
    for name in ["locked", "old"] {
        page.ok("/api/servers/change", &format!("{{\"op\":\"add\",\"name\":\"{name}\"}}"));
    }
    let seen = page.servers(&["Permission denied", "no `watch` command"]);
    assert_eq!(seen.matches("\"refused\":true").count(), 2, "{seen}");
    assert!(seen.contains("\"now\":null") && seen.contains("\"age_s\":null"), "{seen}");
    // За повторные входы сервер закрыл бы этот адрес: сам — ни разу. Список
    // вызовов не удаляется: вход идёт рядом, и его запись пропала бы.
    let logins = || {
        let calls = fs::read_to_string(s.0.join("calls")).unwrap();
        calls.lines().filter(|c| c.starts_with("locked ")).count()
    };
    for _ in 0..5 {
        page.servers(&[]);
    }
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(logins(), 1);
    // По просьбе — ещё раз.
    page.ok("/api/servers/change", r#"{"op":"retry","name":"locked"}"#);
    let end = Instant::now() + Duration::from_secs(20);
    while logins() < 2 {
        assert!(Instant::now() < end, "no second login");
        page.servers(&[]);
        std::thread::sleep(Duration::from_millis(20));
    }
    page.servers(&["Permission denied"]);
}

#[test]
fn the_panel_streams_requests_and_the_log() {
    let s = panel();
    let line = |uptime: u64, path: &str, n: u64| {
        format!(
            r#"{{"schema":1,"uptime_us":{uptime},"span_us":3000000,"requests":{n},"counted":{n},"paths":[{{"method":"GET","port":80,"path":"{path}","requests":{n},"errors":0,"refused":0,"hits":0,"total_us":900,"max_us":100,"phases_us":{{"queue":10,"app":90}},"latency_us":[[128,{n}]]}}]}}"#
        ) + "\n"
    };
    s.write("old", line(100_000_000, "/before", 9));
    s.write("new", line(103_000_000, "/now", 3));
    let page = Page::open(&s);
    page.ok("/api/servers/change", &format!("{{\"op\":\"add\",{SHOP}}}"));
    let live = "/api/servers/live";
    let ask = |rest: &str| format!("{{{SHOP},{rest}}}");
    // Прежние запросы — только в «всём», новые — и там, и там.
    let seen = page.until("POST", live, &ask(r#""what":"requests""#), &["\"ready\":true", "/now"]);
    let (recent, all) = seen.split_once("\"all\":{\"seconds\"").expect("both windows");
    assert!(recent.contains("/now") && !recent.contains("/before"), "{seen}");
    assert!(all.contains("/now") && all.contains("/before"), "{seen}");

    let log = r#""what":"log","program":"app""#;
    let seen = page.until("POST", live, &ask(log), &["\"next\":2", "\"ended\":null"]);
    assert!(seen.contains(r#"{"msg":"one"}"#) && seen.contains(r#"{"msg":"two"}"#), "{seen}");
    let id = seen.split("\"id\":").nth(1).unwrap().split(',').next().unwrap();
    // Уже показанное не повторяется; номер чужого потока ничего не скрывает.
    let rest = page.ok(live, &ask(&format!("{log},\"id\":{id},\"from\":1")));
    assert!(!rest.contains("one") && rest.contains("two"), "{rest}");
    let rest = page.ok(live, &ask(&format!("{log},\"id\":0,\"from\":2")));
    assert!(rest.contains("one"), "{rest}");
    let again = page.ok(live, &ask(&format!("{log},\"again\":true")));
    assert!(!again.contains(&format!("\"id\":{id},")), "{again}");

    page.until("POST", live, &ask(r#""what":"log","program":"torn""#), &["\"ended\":\"not a record\""]);
    page.until("POST", live, &ask(r#""what":"log","program":"none""#), &["\"ended\":\"no such program\""]);
    page.refuses(live, &ask(r#""what":"reboot""#), "no such stream");
    assert!(!s.calls().iter().any(|c| c.contains("reboot")));
}

#[test]
fn the_panel_reads_answers_and_files_and_nothing_else() {
    let s = panel();
    let make = "import shutil, sqlite3\n\
        c = sqlite3.connect('live.db')\n\
        c.execute('pragma journal_mode=wal')\n\
        c.execute('create table orders(id integer primary key, name text)')\n\
        c.execute('pragma wal_checkpoint(truncate)')\n\
        c.execute(\"insert into orders values(2, 'second')\")\n\
        c.commit()\n\
        for t in ('', '-wal'): shutil.copy('live.db' + t, 'app.db' + t)\n";
    let made = Command::new("python3").current_dir(&s.0).args(["-c", make]).output().unwrap();
    assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
    fs::create_dir_all(s.0.join("config/wsos")).unwrap();
    s.write("config/wsos/servers", "wsos@shop # mine\n");
    let page = Page::open(&s);
    let ask = |rest: &str| page.ok("/api/servers/ask", &format!("{{{SHOP},{rest}}}"));
    let refuses = |rest: &str, why: &str| page.refuses("/api/servers/ask", &format!("{{{SHOP},{rest}}}"), why);
    let data = |path: &str| format!(r#""what":"data","program":"shop","path":"{path}""#);

    let said = ask(r#""what":"log","lines":5"#);
    assert!(said.contains(r#"{"msg":"kept"}"#) && !said.contains("torn"), "{said}");
    refuses(r#""what":"log","lines":6"#, "no right to read");
    let said = ask(r#""what":"text","text":"bans""#);
    assert!(said.contains("192.0.2.7") && !said.contains("\\u001b["), "{said}");
    refuses(r#""what":"text","text":"tls""#, "no answer to tls");
    assert!(ask(r#""what":"programs""#).contains(r#""programs":["shop"]"#));

    let said = ask(&data(""));
    assert!(said.contains(r#"{"what":"dir","name":"sub"}"#) && said.contains(r#""what":"link""#), "{said}");
    assert!(ask(&data("note")).contains("\"text\":\"a\\\\u{1b}b\""), "{}", ask(&data("note")));
    assert!(ask(&data("raw")).contains("\"binary\":3"));
    refuses(&data("huge"), "100 MiB is too much");
    refuses(&(data("note") + r#","table":"t""#), "not an SQLite database");
    let said = ask(&data("app.db"));
    assert!(said.contains(r#"{"name":"orders","rows":"1","columns":["id","name"]}"#), "{said}");
    // Строка ещё в журнале базы — и всё равно видна.
    assert!(ask(&(data("app.db") + r#","table":"orders""#)).contains("second"));

    // Файл — байт в байт; база — одним файлом, журнал уже внутри.
    let file = |path: &str| {
        let body = format!("{{{SHOP},\"program\":\"shop\",\"path\":\"{path}\"}}");
        let mut c = TcpStream::connect(("127.0.0.1", page.port)).unwrap();
        let at = format!("127.0.0.1:{}", page.port);
        let head = format!(
            "POST /api/servers/file HTTP/1.1\r\nHost: {at}\r\nOrigin: http://{at}\r\nX-Wsos-Session: {}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            page.session,
            body.len()
        );
        c.write_all(head.as_bytes()).unwrap();
        let mut all = Vec::new();
        c.read_to_end(&mut all).unwrap();
        let at = all.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        assert!(all.starts_with(b"HTTP/1.1 200 "), "{}", String::from_utf8_lossy(&all));
        all.split_off(at + 4)
    };
    assert_eq!(file("raw"), [1, 0, 255]);
    fs::write(s.0.join("got.db"), file("app.db")).unwrap();
    let read = "import sqlite3; print(sqlite3.connect('got.db').execute('select name from orders').fetchall())";
    let out = Command::new("python3").current_dir(&s.0).args(["-c", read]).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "[('second',)]");
    let files = "/api/servers/file";
    page.refuses(files, &format!("{{{SHOP},\"program\":\"shop\",\"path\":\"\"}}"), "not a file");
    page.refuses(files, r#"{"name":"other","program":"shop","path":"raw"}"#, "no such server");

    // Снимки сняты и убраны, остальное — только чтение.
    let calls = s.calls();
    let count = |what: &str| calls.iter().filter(|c| c.starts_with(&format!("wsos@shop volume {what} view-"))).count();
    assert!(count("snapshot") > 0 && count("snapshot") == count("drop"), "{calls:?}");
}

const DOCTOR: &str = r#"
'box status --json') echo '{"schema":1,"health":"ok"}' ;;
'box ps --json') echo '{"schema":1,"uptime_us":60000000,"processes":[{"pid":7,"name":"app","budgets":[{"budget":"memory_mib","used":480,"limit":512}]}]}' ;;
'box boot') echo 'health: ok, token=in-the-boot' ;;
'box log --since 1h --json')
  t='"time":"2026-12-24T10:00:00.000000Z","level":"info","uptime_ms":5'
  echo "{$t,\"subsystem\":\"user\",\"source\":\"program\",\"msg\":\"app: signed in with password=from-the-program\"}"
  echo "{$t,\"subsystem\":\"audit\",\"source\":\"kernel\",\"msg\":\"command session=1 SHA256:abc env set app MODE=in-the-setting\"}"
  echo 'a torn line' ;;
'box net') echo 'net: not for this key'; exit 3 ;;
'box params') echo 'db=postgres://shop:in-the-address@10.0.0.2/shop' ;;
'box '*) echo "$cmd" ;;
"#;

/// Архив отправляют посторонним: в нём не должно быть ни одного секрета.
#[test]
fn doctor_saves_an_archive_without_secrets() {
    let s = Stand::new(DOCTOR);
    let (code, out, err) = s.run(&["doctor", "box", "--save", "seen.tar"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("app is close to its limit now: memory_mib 94%"), "{out}");
    let path = s.0.join("seen.tar");
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    let tar = |file: &str, args: &[&str]| {
        let out = Command::new("tar").arg("-f").arg(s.0.join(file)).args(args).output().unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap()
    };
    let names = tar("seen.tar", &["-t"]);
    for name in ["report.txt", "log.jsonl", "boot.txt", "status.json", "ps.json", "metrics.txt", "volume-status.txt"] {
        assert!(names.contains(&format!("wsos-doctor/{name}\n")), "{name}: {names}");
    }
    assert!(!names.contains("net.txt"), "{names}");
    let all = tar("seen.tar", &["-x", "-O"]);
    for secret in ["in-the-boot", "from-the-program", "in-the-setting", "in-the-address"] {
        assert!(!all.contains(secret), "{secret}: {all}");
    }
    assert!(all.contains("env set app MODE=...") && all.contains("postgres://...@10.0.0.2/shop"), "{all}");
    // Чего не удалось спросить, в отчёте сказано.
    let report = tar("seen.tar", &["-x", "-O", "wsos-doctor/report.txt"]);
    assert!(report.contains("not for this key"), "{report}");
    // Вывод программ — только по просьбе, и всё равно без паролей.
    assert!(!all.contains("signed in"), "{all}");
    assert_eq!(s.run(&["doctor", "box", "--save", "more.tar", "--programs"]).0, 0);
    let all = tar("more.tar", &["-x", "-O"]);
    assert!(all.contains("signed in with password=...") && !all.contains("from-the-program"), "{all}");
    // Прежний файл не затирается, и сервер ради него не спрашивают.
    let before = fs::read(&path).unwrap();
    s.calls();
    let (code, _, err) = s.run(&["doctor", "box", "--save", "seen.tar"]);
    assert!(code == 1 && err.contains("already exists"), "{err}");
    assert_eq!((fs::read(&path).unwrap(), s.calls().len()), (before, 0));
}
