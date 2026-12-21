//! Хостовые сценарии `wsos-out`: ошибки настройки завершают процесс с
//! сообщением и кодом 1, запущенный шлюз отвечает и шлёт.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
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
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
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
