//! Хостовые сценарии `wsos-out`: ошибки настройки завершают процесс с
//! сообщением и кодом 1, запущенный шлюз отвечает и шлёт.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

/// Профилировка llvm-cov: дочерний процесс получает тот же файл счётчиков
/// (после `env_clear`), иначе оставляет `default_*.profraw` в рабочем каталоге.
fn command(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wsos-out"));
    cmd.env_clear()
        .env("OUT_STATE", dir.join("state"))
        .env("OUT_SECRETS", dir)
        .env("OUT_LOG", dir.join("log"))
        .env("OUT_OWNER", dir.join("owner"))
        .env("OUT_HOST", "edge");
    if let Some(mut path) = std::env::var_os("LLVM_PROFILE_FILE") {
        // Процесс снимают SIGKILL: счётчики должны быть на диске.
        if std::env::var_os("WSOS_TLS_CONTINUOUS_COVERAGE").is_some() {
            path.push("%c");
        }
        cmd.env("LLVM_PROFILE_FILE", path);
    }
    cmd
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("wsos-out-run-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn mistakes_in_the_setup_are_told_and_stop_the_program() {
    let dir = scratch("setup");
    let rules = dir.join("out.toml");
    let fails = |text: Option<&str>, want: &str| {
        let mut cmd = command(&dir);
        if let Some(text) = text {
            std::fs::write(&rules, text).unwrap();
            cmd.arg(&rules);
        }
        let output = cmd.output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains(want), "{want}: {stdout}");
    };
    fails(None, "usage: wsos-out");
    fails(Some("[channel.a]\nto = 1\n"), "to is a string");
    let kernel = "[channel.a]\nto = \"secret:u\"\noverflow = \"merge\"\nfrom = \"kernel\"\n";
    fails(Some(kernel), "needs notify = true");
    let busy = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = busy.local_addr().unwrap().port();
    let mail = format!(
        "[app.a]\nlisten = {port}\nchannels = [\"m\"]\n[channel.m]\nto = \"secret:u\"\noverflow = \"queue\"\n"
    );
    fails(Some(&mail), &format!("port {port}:"));
    // Без решений владельца адреса программы некому было бы запретить.
    let hooks = "[app.a]\nlisten = 7001\nchannels = [\"h\"]\n[channel.h]\nto = \"dynamic\"\noverflow = \"queue\"\nsign = \"k\"\nnew_per_day = 2\ntotal = 5\nper_target_day = 5\n";
    fails(Some(hooks), "owner: ");
    let missing = command(&dir).arg(dir.join("none.toml")).output().unwrap();
    assert!(String::from_utf8_lossy(&missing.stdout).contains("none.toml: "));
    let ca = |file: &Path| {
        let output = command(&dir)
            .arg(&rules)
            .env("OUT_CA_FILE", file)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        String::from_utf8(output.stdout).unwrap()
    };
    std::fs::write(&rules, &mail).unwrap();
    assert!(ca(&dir.join("none.pem")).contains("OUT_CA_FILE "));
    let broken = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    std::fs::write(dir.join("bad.pem"), broken).unwrap();
    assert!(ca(&dir.join("bad.pem")).contains("root certificate: "));
    std::fs::remove_dir_all(dir.join("state")).unwrap();
    std::fs::write(dir.join("state"), "a file").unwrap();
    fails(Some(&mail), "need a volume");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Алерты приложения и ядра и сообщение очереди доходят до получателя.
#[test]
fn alerts_and_messages_reach_the_receiver() {
    let dir = scratch("run");
    let receiver = TcpListener::bind("127.0.0.1:0").unwrap();
    let to = receiver.local_addr().unwrap();
    std::fs::write(dir.join("u"), format!("http://{to}/in")).unwrap();
    let port = free_port();
    let rules = dir.join("out.toml");
    std::fs::write(
        &rules,
        format!(
            "[app.shop]\nlisten = {port}\nchannels = [\"alerts\", \"mail\"]\n[channel.alerts]\nto = \"secret:u\"\noverflow = \"merge\"\n[channel.mail]\nto = \"secret:u\"\noverflow = \"queue\"\n"
        ),
    )
    .unwrap();
    let child = command(&dir)
        .arg(&rules)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut child = Running(child);
    let mut out = BufReader::new(child.0.stdout.take().unwrap()).lines();
    let line = out.next().unwrap().unwrap();
    assert_eq!(line, format!("wsos-out: shop: port {port}"));
    let mut app = TcpStream::connect(("127.0.0.1", port)).unwrap();
    app.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    for path in ["mail", "alerts"] {
        write!(
            app,
            "POST /{path} HTTP/1.1\r\nHost: out\r\nContent-Length: 5\r\n\r\nhello"
        )
        .unwrap();
        let mut answer = [0u8; 12];
        app.read_exact(&mut answer).unwrap();
        assert_eq!(&answer, b"HTTP/1.1 202");
        // Остаток ответа — до конца тела.
        let mut byte = [0u8; 1];
        while byte[0] != b'}' {
            app.read_exact(&mut byte).unwrap();
        }
        app.read_exact(&mut byte).unwrap();
    }
    let started = Instant::now();
    let mut seen = Vec::new();
    while seen.len() < 2 {
        let (mut stream, _) = receiver.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut data = String::new();
        let mut chunk = [0u8; 4096];
        while !data.ends_with("hello") && !data.ends_with("]}") {
            let n = stream.read(&mut chunk).unwrap();
            assert!(n > 0, "{data}");
            data.push_str(std::str::from_utf8(&chunk[..n]).unwrap());
        }
        stream.write_all(b"HTTP/1.1 204 -\r\n\r\n").unwrap();
        seen.push(data);
    }
    assert!(started.elapsed() < Duration::from_secs(30));
    assert!(seen[0].contains("Idempotency-Key: m"), "{}", seen[0]);
    assert!(
        seen[1].contains("WS-OS edge, program shop\\u000a[shop] hello"),
        "{}",
        seen[1]
    );
    drop(child);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Порт для программы. Не из тех, что система раздаёт сама (с 32768): такой до
/// запуска программы успевал занять соседний тест.
fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let base = 20_000 + (std::process::id() % 120) as u16 * 100;
    loop {
        let port = base + NEXT.fetch_add(1, Ordering::Relaxed) % 100;
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

/// Запрос программы на новом соединении; весь ответ.
fn ask(port: u16, path: &str, body: &str) -> String {
    let mut app = TcpStream::connect(("127.0.0.1", port)).unwrap();
    app.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(
        app,
        "POST {path} HTTP/1.1\r\nHost: out\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut answer = String::new();
    app.read_to_string(&mut answer).unwrap();
    answer
}

/// Запись лога ядра.
fn record(level: wsos_logrec::Level, text: &str) -> Vec<u8> {
    let mut buf = [0u8; wsos_logrec::MAX_RECORD];
    let meta = wsos_logrec::Meta {
        level: Some(level),
        uptime_us: 1_500,
        unix_us: 2_500,
        subsystem: "kernel",
    };
    let n = wsos_logrec::encode(&mut buf, &meta, format_args!("{text}"), &[]);
    buf[..n].to_vec()
}

/// Файл лога, как его отдаёт ядро: следующая позиция, потеряно, загрузка,
/// адрес машины — и записи.
fn snapshot(path: &Path, next: u64, data: &[u8]) {
    let address = u64::from(u32::from(std::net::Ipv4Addr::new(10, 0, 0, 5)));
    let head = [next, 0, 0, address].into_iter().flat_map(u64::to_le_bytes);
    let bytes: Vec<u8> = head.chain(data.iter().copied()).collect();
    std::fs::write(path, bytes).unwrap();
}

/// Лог ядра уходит в свой канал, предупреждение из него — ещё и алертом;
/// решение владельца об адресе действует, состояние он видит.
#[test]
fn the_log_and_the_decisions_of_the_owner_are_read() {
    use wsos_logrec::Level;
    let dir = scratch("kernel");
    let receiver = TcpListener::bind("127.0.0.1:0").unwrap();
    let to = receiver.local_addr().unwrap();
    std::fs::write(dir.join("alerts"), format!("http://{to}/alerts")).unwrap();
    std::fs::write(dir.join("logs"), format!("http://{to}/logs")).unwrap();
    std::fs::write(dir.join("k"), "master").unwrap();
    std::fs::write(dir.join("owner"), "").unwrap();
    let data = [
        record(Level::Info, "boot ok"),
        record(Level::Warning, "disk full"),
    ];
    snapshot(&dir.join("log"), 42, &data.concat());
    snapshot(&dir.join("log.42"), 42, b"");
    let port = free_port();
    let rules = dir.join("out.toml");
    std::fs::write(
        &rules,
        format!(
            "[app.shop]\nlisten = {port}\nchannels = [\"hooks\", \"api\"]\n\
             [channel.alerts]\nto = \"secret:alerts\"\nfrom = \"kernel\"\noverflow = \"merge\"\n\
             [channel.logs]\nto = \"secret:logs\"\nfrom = \"log\"\noverflow = \"merge\"\n\
             [channel.hooks]\nto = \"dynamic\"\noverflow = \"queue\"\nsign = \"k\"\nnew_per_day = 2\ntotal = 5\nper_target_day = 5\nhold = \"10m\"\n\
             [token.t]\ngrant = \"client_credentials\"\nclient_id = \"a\"\nurl = \"http://{to}/token\"\nsecret = \"k\"\n\
             [channel.api]\nto = \"http://{to}/api\"\ntoken = \"t\"\noverflow = \"refuse\"\nper_day = 1\n"
        ),
    )
    .unwrap();
    let child = command(&dir)
        .arg(&rules)
        .env("OUT_HOST", "")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut child = Running(child);
    let mut out = BufReader::new(child.0.stdout.take().unwrap()).lines();
    let line = out.next().unwrap().unwrap();
    assert_eq!(line, format!("wsos-out: shop: port {port}"));
    let line = out.next().unwrap().unwrap();
    assert!(line.starts_with("wsos-out: channels: "), "{line}");

    // Имя не задано: машину называет адрес из лога.
    let mut seen = std::collections::HashMap::new();
    while seen.len() < 2 {
        let (mut stream, _) = receiver.accept().unwrap();
        let wait = Some(Duration::from_secs(10));
        stream.set_read_timeout(wait).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let (mut head, mut length) = (String::new(), 0);
        while !head.ends_with("\r\n\r\n") {
            let at = head.len();
            assert!(reader.read_line(&mut head).unwrap() > 0, "{head}");
            if let Some(n) = head[at..].to_lowercase().strip_prefix("content-length:") {
                length = n.trim().parse().unwrap();
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        stream.write_all(b"HTTP/1.1 204 -\r\n\r\n").unwrap();
        let path = head.split(' ').nth(1).unwrap().to_string();
        seen.insert(path, String::from_utf8(body).unwrap());
    }
    let (logs, alerts) = (&seen["/logs"], &seen["/alerts"]);
    assert_eq!(logs.lines().count(), 2, "{logs}");
    assert!(
        logs.contains("\"host\":\"10.0.0.5\"") && logs.contains("boot ok"),
        "{logs}"
    );
    assert!(
        alerts.contains("WS-OS 10.0.0.5") && alerts.contains("disk full"),
        "{alerts}"
    );
    assert!(!alerts.contains("boot ok"), "{alerts}");

    let hook = |path: &str| {
        let url = format!("{{\"url\":\"https://a.example.com/{path}\"}}");
        ask(port, "/hooks/targets", &url)
    };
    let added = hook("x");
    assert!(added.starts_with("HTTP/1.1 201 "), "{added}");
    // Файл владельца здесь обычный, и состояние пишется поверх решения:
    // решение повторяется, пока его не прочтут.
    let owner = dir.join("owner");
    let until = Instant::now() + Duration::from_secs(20);
    let mut told = false;
    loop {
        told |= std::fs::read_to_string(&owner)
            .unwrap()
            .contains("status\n");
        std::fs::write(&owner, "7 deny hooks a.example.com\n").unwrap();
        std::thread::sleep(Duration::from_millis(1500));
        if hook("x").starts_with("HTTP/1.1 403 ") {
            break;
        }
        assert!(Instant::now() < until, "the decision was not read");
    }
    let last = std::fs::read_to_string(&owner).unwrap();
    assert!(told || last.contains("status\n"), "{last}");
    drop(child);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Без тома алерты уходят; то, что шлюз прочитать не смог, он называет.
#[test]
fn a_gateway_without_a_volume_tells_what_is_broken() {
    let dir = scratch("broken");
    std::fs::write(dir.join("state"), "a file, not a directory").unwrap();
    std::fs::write(dir.join("log"), "short").unwrap();
    std::fs::write(dir.join("u"), "http://127.0.0.1:1/").unwrap();
    let port = free_port();
    let rules = dir.join("out.toml");
    std::fs::write(
        &rules,
        format!(
            "[app.a]\nlisten = {port}\nchannels = [\"m\"]\n\
             [channel.m]\nto = \"secret:u\"\nfrom = \"kernel\"\noverflow = \"merge\"\n\
             [channel.l]\nto = \"secret:u\"\nfrom = \"log\"\noverflow = \"merge\"\n"
        ),
    )
    .unwrap();
    let child = command(&dir)
        .arg(&rules)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut child = Running(child);
    let mut out = BufReader::new(child.0.stdout.take().unwrap()).lines();
    let mut text = String::new();
    // Обе читающие лог части: алерты и сам лог.
    while text.matches("no header").count() < 2 {
        text.push_str(&out.next().unwrap().unwrap());
        text.push('\n');
    }
    assert!(text.contains("quotas cannot be read"), "{text}");
    let answer = ask(port, "/m", "{\"text\":\"hello\"}");
    assert!(answer.starts_with("HTTP/1.1 202 "), "{answer}");
    drop(child);
    std::fs::remove_dir_all(&dir).unwrap();
}
