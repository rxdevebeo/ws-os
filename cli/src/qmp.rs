//! Монитор QEMU (QMP) по TCP на 127.0.0.1 — как `tools/qmp.py`, без Python:
//! сбои машины вносятся снаружи, в немодифицированное ядро (этап 19).
//!
//! Протокол — по строке JSON: приветствие, `qmp_capabilities`, команда;
//! между ответами QEMU шлёт события (`"event"`) — их пропускаем.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// Выполнить команду `execute` с аргументами `args` (объект JSON или пусто).
/// Возвращает строку ответа (`{"return": …}`).
pub fn command(port: u16, execute: &str, args: Option<&str>) -> Result<String, String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let stream = loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(s) => break s,
            Err(e) if Instant::now() >= deadline => {
                return Err(format!("QMP 127.0.0.1:{port}: {e}"));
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

/// Свободный порт на 127.0.0.1 для монитора.
pub fn free_port() -> Result<u16, String> {
    let l = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| format!("QMP port: {e}"))?;
    Ok(l.local_addr().map_err(|e| e.to_string())?.port())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn monitor(reply: &str, execute: &str, args: Option<&str>) -> Result<String, String> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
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
            command(port, execute, args)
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
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    let (mut stream, _) = listener.accept().unwrap();
                    if let Some(greeting) = greeting {
                        writeln!(stream, "{greeting}").unwrap();
                    }
                });
                assert_eq!(command(port, "quit", None), Err(expected.into()));
            });
        }
    }
}
