//! `wsos fleet`: несколько серверов сразу — сводка, сверка с желаемым
//! состоянием и его применение по SSH.
//!
//! Список — файл, строка на сервер, `#` — комментарий:
//!
//! ```text
//! АДРЕС[:ПОРТ] [ФАЙЛ_СОСТОЯНИЯ]     путь — от каталога списка
//! ```
//!
//! Применение — в два прохода: сначала `state diff` по всем, и только если
//! каждый сервер принял свой файл — `state apply` по одному. Ошибка на первом
//! не доходит до остальных.

use crate::console::{Console, Refusal, console_word};
use crate::json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Серверов одновременно.
const AT_ONCE: usize = 16;

/// Итог по серверу; наибольший — код выхода команды.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Outcome {
    Same,
    Differs,
    Failed,
}

#[derive(Debug, PartialEq)]
struct Server {
    /// Как написано в списке.
    shown: String,
    address: String,
    port: u16,
    state: Option<PathBuf>,
}

/// Адрес идёт в `ssh`: ведущий `-` стал бы его ключом.
pub fn address(word: &str) -> Option<(String, u16)> {
    let (name, rest) = match word.strip_prefix('[') {
        Some(v6) => {
            let (name, rest) = v6.split_once(']')?;
            let ok = !name.is_empty() && name.chars().all(|c| c.is_ascii_hexdigit() || ":.".contains(c));
            (ok.then_some(name)?, rest)
        }
        None => word.split_at(word.find(':').unwrap_or(word.len())),
    };
    let plain = |c: char| c.is_ascii_alphanumeric() || ".-:".contains(c);
    if !name.starts_with(|c: char| c.is_ascii_alphanumeric() || c == ':') || !name.chars().all(plain) {
        return None;
    }
    let port = match rest.strip_prefix(':') {
        Some(p) => p.parse().ok().filter(|p| *p != 0)?,
        None if rest.is_empty() => 22,
        None => return None,
    };
    Some((name.into(), port))
}

fn servers(path: &Path) -> Result<Vec<Server>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = Vec::new();
    for (line, n) in text.lines().zip(1..) {
        let words: Vec<&str> = line.split('#').next().unwrap_or_default().split_whitespace().collect();
        let (word, state) = match words[..] {
            [] => continue,
            [word] => (word, None),
            [word, state] => (word, Some(path.parent().unwrap_or(Path::new("")).join(state))),
            _ => return Err(format!("{}:{n}: expected ADDRESS[:PORT] [STATE_FILE]", path.display())),
        };
        let (address, port) = address(word)
            .ok_or_else(|| format!("{}:{n}: not an address: {word}", path.display()))?;
        if let Some(state) = state.as_ref().filter(|s| !s.is_file()) {
            return Err(format!("{}:{n}: no file {}", path.display(), state.display()));
        }
        out.push(Server { shown: word.into(), address, port, state });
    }
    if out.is_empty() {
        return Err(format!("{}: no servers", path.display()));
    }
    Ok(out)
}

/// Ответ сервера — данные: управляющие знаки в терминал не идут.
fn clean(text: &str) -> String {
    let turns = |c| matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    let hidden = |c: char| c.is_control() && !matches!(c, '\n' | '\t') || turns(c);
    text.trim_end().chars().map(|c| if hidden(c) { '?' } else { c }).collect::<String>().replace('\n', "\n  ")
}

fn failed(e: impl std::fmt::Display) -> (Outcome, String) {
    (Outcome::Failed, format!("error: {e}"))
}

impl Server {
    fn console(&self) -> Console {
        Console::unattended(&format!("wsos@{}", self.address), Some(self.port))
    }

    fn state(&self) -> Option<Result<Vec<u8>, String>> {
        let path = self.state.as_ref()?;
        Some(fs::read(path).map_err(|e| format!("{}: {e}", path.display())))
    }

    /// `state diff --json` со своим файлом; `None` — файла у сервера нет.
    fn compare(&self) -> Option<Result<Value, Refusal>> {
        let file = match self.state()? {
            Ok(file) => file,
            Err(e) => return Some(Err(e.into())),
        };
        Some(self.console().ask_with(&["state", "diff"], &mut file.as_slice()))
    }

    fn status(&self) -> (Outcome, String) {
        let v = match self.console().ask(&["status"]) {
            Ok(v) => v,
            Err(e) => return failed(e),
        };
        let mut text = summary(&v);
        match self.compare() {
            None => (Outcome::Same, text),
            Some(Err(e)) => (Outcome::Failed, format!("{text}, state: error: {e}")),
            Some(Ok(d)) => {
                let count = |a, b| d.get(a).items().len() + d.get(b).items().len();
                let (settings, keys) = (count("add", "del"), count("missing", "extra"));
                if settings + keys == 0 {
                    text += ", state as in the file";
                    return (Outcome::Same, text);
                }
                text += &format!(", differs: {settings} settings, {keys} keys and secrets");
                (Outcome::Differs, text)
            }
        }
    }

    fn diff(&self) -> (Outcome, String) {
        match self.compare() {
            None => (Outcome::Same, "no state file".into()),
            Some(Err(e)) => failed(e),
            Some(Ok(d)) => {
                let lines = differences(&d);
                if lines.is_empty() {
                    return (Outcome::Same, "no differences".into());
                }
                (Outcome::Differs, lines.join("\n"))
            }
        }
    }

    fn apply(&self) -> (Outcome, String) {
        let file = match self.state() {
            None => return (Outcome::Same, "no state file".into()),
            Some(Err(e)) => return failed(e),
            Some(Ok(file)) => file,
        };
        match self.console().feed(&["state", "apply"], &mut file.as_slice()) {
            Ok(text) => (Outcome::Same, text),
            Err(e) => failed(e),
        }
    }
}

fn summary(v: &Value) -> String {
    let release = v.get("release");
    let running = release.get("slots").items().iter().find(|s| s.get("slot") == release.get("running"));
    let id = running.and_then(|s| s.get("id").str()).filter(|id| !id.is_empty());
    let trial = if release.get("trial").is_true() { " (trial)" } else { "" };
    format!("{}, release {}{trial}", v.get("health").str().unwrap_or("?"), id.unwrap_or("of the image"))
}

fn differences(d: &Value) -> Vec<String> {
    let part = |key: &str, sign: &str, tail: &str| -> Vec<String> {
        let texts = d.get(key).items().iter().filter_map(Value::str);
        texts.map(|t| format!("{sign} {t}{tail}")).collect()
    };
    [
        part("del", "-", ""),
        part("add", "+", ""),
        part("missing", "!", " (not on the server)"),
        part("extra", "!", " (not in the file)"),
    ]
    .concat()
}

/// `f` на всех сразу; вывод — в порядке списка. Худший итог.
fn every(list: &[Server], f: impl Fn(&Server) -> (Outcome, String) + Sync) -> Outcome {
    let next = AtomicUsize::new(0);
    let done: Vec<Mutex<Option<(Outcome, String)>>> = list.iter().map(|_| Mutex::new(None)).collect();
    std::thread::scope(|s| {
        for _ in 0..AT_ONCE.min(list.len()) {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(server) = list.get(i) else { break };
                    *done[i].lock().expect("fleet") = Some(f(server));
                }
            });
        }
    });
    let mut worst = Outcome::Same;
    for (server, slot) in list.iter().zip(done) {
        let (outcome, text) = slot.into_inner().expect("fleet").expect("every server is asked");
        println!("{}: {}", server.shown, clean(&text));
        worst = worst.max(outcome);
    }
    worst
}

pub fn fleet(hosts: &str, action: &str, command: &[&str]) -> Result<Outcome, String> {
    let list = servers(Path::new(hosts))?;
    match (action, command) {
        ("status", []) => Ok(every(&list, Server::status)),
        ("diff", []) => Ok(every(&list, Server::diff)),
        ("run", [_, ..]) => {
            for word in command {
                console_word("COMMAND", word)?;
            }
            Ok(every(&list, |s| match s.console().output(command) {
                Ok(text) => (Outcome::Same, text),
                Err(e) => failed(e),
            }))
        }
        ("apply", []) => {
            if every(&list, Server::diff) == Outcome::Failed {
                return Err("nothing is applied: not every server accepts its file".into());
            }
            for s in &list {
                let (outcome, text) = s.apply();
                println!("{}: {}", s.shown, clean(&text));
                if outcome == Outcome::Failed {
                    return Err(format!("stopped at {}: the servers after it are not changed", s.shown));
                }
            }
            Ok(Outcome::Same)
        }
        _ => Err("expected fleet HOSTS status|diff|apply or fleet HOSTS run COMMAND".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        let ok = |w, name: &str, port| assert_eq!(address(w), Some((name.into(), port)), "{w}");
        ok("a.example.com", "a.example.com", 22);
        ok("192.0.2.1:2222", "192.0.2.1", 2222);
        ok("[2001:db8::1]:2222", "2001:db8::1", 2222);
        ok("[::1]", "::1", 22);
        for bad in ["-oProxyCommand=x", "a:0", "a:99999", "a:x", "[::1", "[]", "[::1]2", "a b", "u@a", "a;b", "a:1:2"] {
            assert_eq!(address(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_list_of_servers() {
        let dir = std::env::temp_dir().join(format!("wsos-fleet-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let list = dir.join("hosts");
        let read = |text: &str| {
            fs::write(&list, text).unwrap();
            servers(&list)
        };
        fs::write(dir.join("web.state"), "").unwrap();
        let got = read("# все\n\na.test web.state # сайт\nb.test:23\n").unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].state, Some(dir.join("web.state")));
        assert_eq!((got[1].port, &got[1].state), (23, &None));
        assert!(read("a.test none.state\n").unwrap_err().contains(":1: no file"));
        assert!(read("a.test\n-x\n").unwrap_err().contains(":2: not an address"));
        assert!(read("a b c\n").is_err());
        assert!(read("# пусто\n").unwrap_err().contains("no servers"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn answers() {
        let v = Value::parse(
            r#"{"health":"ok","release":{"running":"b","trial":true,"slots":[{"slot":"a","id":"x"},{"slot":"b","id":"y1"}]}}"#,
        );
        assert_eq!(summary(&v.unwrap()), "ok, release y1 (trial)");
        let d = Value::parse(r#"{"add":["a"],"del":["d"],"missing":["key k"],"extra":[]}"#).unwrap();
        assert_eq!(differences(&d), ["- d", "+ a", "! key k (not on the server)"]);
        assert_eq!(clean("a\u{1b}[2J\nb\u{202e}\n"), "a?[2J\n  b?");
    }

    #[test]
    fn every_server_once_in_order() {
        let list: Vec<Server> = (0..50)
            .map(|i| Server { shown: i.to_string(), address: String::new(), port: 22, state: None })
            .collect();
        let asked = AtomicUsize::new(0);
        let worst = every(&list, |s| {
            asked.fetch_add(1, Ordering::Relaxed);
            (if s.shown == "7" { Outcome::Differs } else { Outcome::Same }, String::new())
        });
        assert_eq!((worst, asked.into_inner()), (Outcome::Differs, 50));
    }
}
