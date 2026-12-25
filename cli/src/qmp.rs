//! Монитор QEMU (QMP) — как `tools/qmp.py`, без Python: сбои машины вносятся
//! снаружи, в немодифицированное ядро (этап 19).
//!
//! В Linux и macOS это сокет Unix в каталоге только для владельца: порт на
//! 127.0.0.1 открыт каждому пользователю компьютера, а через 10.0.2.2 — и
//! программе внутри машины, которой манифест это разрешил. В Windows — порт.
//!
//! Протокол — по строке JSON: приветствие, `qmp_capabilities`, команда;
//! между ответами QEMU шлёт события (`"event"`) — их пропускаем.

use std::io::{BufRead, BufReader, Write};
#[cfg(not(unix))]
use std::net::TcpStream as Stream;
#[cfg(unix)]
use std::os::unix::net::UnixStream as Stream;
use std::time::{Duration, Instant};

/// Где слушает монитор одной машины. Каталог сокета удаляется вместе с ним.
pub struct Monitor {
    #[cfg(unix)]
    socket: std::path::PathBuf,
    #[cfg(not(unix))]
    port: u16,
}

impl Monitor {
    /// Место для монитора: QEMU откроет его при запуске.
    #[cfg(unix)]
    pub fn new() -> Result<Monitor, String> {
        use std::os::unix::fs::DirBuilderExt;
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        // Путь проекта может не войти в адрес сокета (около 100 байт).
        for _ in 0..1000 {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("wsos-qmp-{}-{n}", std::process::id()));
            match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => return Ok(Monitor { socket: dir.join("s") }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(format!("QMP {}: {e}", dir.display())),
            }
        }
        Err("QMP: no free name for the socket directory".into())
    }

    #[cfg(not(unix))]
    pub fn new() -> Result<Monitor, String> {
        let l = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| format!("QMP port: {e}"))?;
        let port = l.local_addr().map_err(|e| e.to_string())?.port();
        Ok(Monitor { port })
    }

    /// Адрес для `-qmp`.
    pub fn address(&self) -> String {
        #[cfg(unix)]
        // Запятая в значении параметра QEMU удваивается.
        return format!("unix:{}", self.socket.display().to_string().replace(',', ",,"));
        #[cfg(not(unix))]
        return format!("tcp:127.0.0.1:{}", self.port);
    }

    fn connect(&self) -> std::io::Result<Stream> {
        #[cfg(unix)]
        return Stream::connect(&self.socket);
        #[cfg(not(unix))]
        return Stream::connect(("127.0.0.1", self.port));
    }
}

#[cfg(unix)]
impl Drop for Monitor {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket);
        if let Some(dir) = self.socket.parent() {
            let _ = std::fs::remove_dir(dir);
        }
    }
}

/// Выполнить команду `execute` с аргументами `args` (объект JSON или пусто).
/// Возвращает строку ответа (`{"return": …}`).
pub fn command(monitor: &Monitor, execute: &str, args: Option<&str>) -> Result<String, String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let stream = loop {
        match monitor.connect() {
            Ok(s) => break s,
            Err(e) if Instant::now() >= deadline => {
                return Err(format!("QMP {}: {e}", monitor.address()));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| e.to_string())?;
    let mut out = stream.try_clone().map_err(|e| e.to_string())?;
    let mut lines = BufReader::new(stream).lines();
    let mut next = || -> Result<String, String> {
        loop {
            let line = lines
                .next()
                .ok_or("QMP: connection closed")?
                .map_err(|e| format!("QMP: {e}"))?;
            if !line.contains("\"event\"") {
                return Ok(line);
            }
        }
    };
    let greeting = next()?;
    if !greeting.contains("\"QMP\"") {
        return Err(format!("QMP: not a greeting: {greeting}"));
    }
    let mut send = |text: String| -> Result<String, String> {
        out.write_all(text.as_bytes())
            .and_then(|()| out.write_all(b"\n"))
            .map_err(|e| format!("QMP: {e}"))?;
        let reply = next()?;
        if reply.contains("\"error\"") {
            return Err(format!("QMP {execute}: {reply}"));
        }
        Ok(reply)
    };
    send(r#"{"execute": "qmp_capabilities"}"#.into())?;
    let text = match args {
        Some(a) => format!(r#"{{"execute": "{execute}", "arguments": {a}}}"#),
        None => format!(r#"{{"execute": "{execute}"}}"#),
    };
    send(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(unix))]
    use std::net::TcpListener as Listener;
    #[cfg(unix)]
    use std::os::unix::net::UnixListener as Listener;

    fn listen() -> (Monitor, Listener) {
        let monitor = Monitor::new().unwrap();
        #[cfg(unix)]
        let listener = Listener::bind(&monitor.socket).unwrap();
        #[cfg(not(unix))]
        let listener = Listener::bind(("127.0.0.1", monitor.port)).unwrap();
        (monitor, listener)
    }

    #[cfg(unix)]
    #[test]
    fn the_socket_is_private_and_goes_away() {
        use std::os::unix::fs::PermissionsExt;
        let (monitor, _listener) = listen();
        let dir = monitor.socket.parent().unwrap().to_path_buf();
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(monitor.address(), format!("unix:{}/s", dir.display()));
        drop(monitor);
        assert!(!dir.exists());
    }

    fn monitor(reply: &str, execute: &str, args: Option<&str>) -> Result<String, String> {
        let (place, listener) = listen();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
                writeln!(stream, r#"{{"QMP":{{}}}}"#).unwrap();
                assert_eq!(
                    lines.next().unwrap().unwrap(),
                    r#"{"execute": "qmp_capabilities"}"#
                );
                writeln!(stream, r#"{{"return":{{}}}}"#).unwrap();
                let expected = match args {
                    Some(args) => format!(r#"{{"execute": "{execute}", "arguments": {args}}}"#),
                    None => format!(r#"{{"execute": "{execute}"}}"#),
                };
                assert_eq!(lines.next().unwrap().unwrap(), expected);
                writeln!(stream, r#"{{"event":"RESET"}}"#).unwrap();
                writeln!(stream, "{reply}").unwrap();
            });
            command(&place, execute, args)
        })
    }

    #[test]
    fn command_waits_for_reply_after_event() {
        let reply = r#"{"return":{}}"#;
        assert_eq!(monitor(reply, "system_reset", None), Ok(reply.into()));
        assert_eq!(
            monitor(
                reply,
                "human-monitor-command",
                Some(r#"{"command-line":"info status"}"#)
            ),
            Ok(reply.into())
        );
    }

    #[test]
    fn command_reports_monitor_error() {
        let reply = r#"{"error":{"class":"GenericError","desc":"failed"}}"#;
        assert_eq!(
            monitor(reply, "quit", None),
            Err(format!("QMP quit: {reply}"))
        );
    }

    #[test]
    fn command_rejects_bad_greeting_or_closed_socket() {
        for (greeting, expected) in [
            (Some("not QMP"), "QMP: not a greeting: not QMP"),
            (None, "QMP: connection closed"),
        ] {
            let (place, listener) = listen();
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    let (mut stream, _) = listener.accept().unwrap();
                    if let Some(greeting) = greeting {
                        writeln!(stream, "{greeting}").unwrap();
                    }
                });
                assert_eq!(command(&place, "quit", None), Err(expected.into()));
            });
        }
    }
}
