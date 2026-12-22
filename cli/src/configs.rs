//! `wsos config edit`: конфиг программы с сервера — в редактор и обратно.
//! Что изменилось, видно до отправки; сервер сам проверяет файл и
//! перезапускает программу (`config set`).

use crate::console::{Console, console_word};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Скачать, открыть в редакторе, показать разницу, отправить.
pub fn edit(host: &str, program: &str, path: &str) -> Result<(), String> {
    let (program, path) = (
        console_word("PROGRAM", program)?,
        console_word("PATH", path)?,
    );
    let console = Console::new(host);
    let old = console.bytes(&["config", "get", program, path])?;
    let old = String::from_utf8(old).map_err(|_| format!("{path}: not UTF-8 text"))?;
    let from = crate::bundle::hex(&Sha256::digest(old.as_bytes()));
    let dir = Private::new()?;
    let name = path
        .rsplit('/')
        .next()
        .filter(|n| !n.is_empty())
        .unwrap_or("config");
    let file = dir.0.join(name);
    fs::write(&file, &old).map_err(|e| format!("{}: {e}", file.display()))?;
    loop {
        open(&file)?;
        let text = fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        let new = same_ends(&old, text);
        if new == old {
            println!("no changes");
            return Ok(());
        }
        print!("{}", diff(&old, &new));
        if !ask(&format!("send to {host} and restart {program}? [y/N] "))? {
            return Err("not sent".into());
        }
        let args = ["config", "set", program, path, "--from", &from];
        match console.feed(&args, &mut new.as_bytes()) {
            Ok(out) => {
                println!("{out}");
                return Ok(());
            }
            Err(e) => {
                eprintln!("{e}");
                if !ask("edit again? [y/N] ")? {
                    return Err("the server keeps the previous file".into());
                }
            }
        }
    }
}

/// Каталог только для владельца: в конфиге бывают пароли. Уходит вместе с
/// файлами, и при ошибке тоже.
struct Private(PathBuf);

impl Private {
    fn new() -> Result<Private, String> {
        let name = format!(
            "wsos-config-{}",
            crate::bundle::hex(&crate::openssh::random::<8>()?)
        );
        let dir = std::env::temp_dir().join(name);
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
            .create(&dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        Ok(Private(dir))
    }
}

impl Drop for Private {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Редактор — `VISUAL` или `EDITOR` (можно с ключами: `code --wait`).
fn open(file: &Path) -> Result<(), String> {
    let set = ["VISUAL", "EDITOR"]
        .iter()
        .find_map(|v| std::env::var(v).ok().filter(|e| !e.trim().is_empty()));
    let editor = set.unwrap_or_else(|| if cfg!(windows) { "notepad" } else { "vi" }.into());
    // Путь с пробелами целиком — тоже программа.
    let mut words: Vec<&str> = if Path::new(&editor).is_file() {
        vec![&editor]
    } else {
        editor.split_whitespace().collect()
    };
    let program = words.remove(0);
    let status = Command::new(program)
        .args(words)
        .arg(file)
        .status()
        .map_err(|e| format!("editor {program}: {e} (set EDITOR)"))?;
    status
        .success()
        .then_some(())
        .ok_or_else(|| format!("editor {program}: {status}"))
}

fn ask(question: &str) -> Result<bool, String> {
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        return Err(
            "config edit needs a terminal; for scripts: ssh HOST config set PROGRAM PATH < FILE"
                .into(),
        );
    }
    print!("{question}");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    stdin
        .lock()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes"))
}

/// Редактор Windows мог заменить концы строк: в файле с сервера их не было —
/// не должно быть и в новом.
fn same_ends(old: &str, new: String) -> String {
    if old.contains('\r') {
        new
    } else {
        new.replace("\r\n", "\n")
    }
}

/// Строки, которые ушли (`-`) и пришли (`+`), с номером места.
fn diff(old: &str, new: &str) -> String {
    let (a, b): (Vec<&str>, Vec<&str>) = (old.lines().collect(), new.lines().collect());
    let head = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let tail = a[head..]
        .iter()
        .rev()
        .zip(b[head..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (x, y) = (&a[head..a.len() - tail], &b[head..b.len() - tail]);
    // Длина общей подпоследовательности хвостов.
    let w = y.len() + 1;
    let big = x.len().saturating_mul(y.len()) > 25_000_000;
    let mut common = vec![0u32; if big { 0 } else { (x.len() + 1) * w }];
    if !big {
        for i in (0..x.len()).rev() {
            for j in (0..y.len()).rev() {
                common[i * w + j] = if x[i] == y[j] {
                    common[(i + 1) * w + j + 1] + 1
                } else {
                    common[(i + 1) * w + j].max(common[i * w + j + 1])
                };
            }
        }
    }
    let (mut i, mut j, mut out, mut inside) = (0, 0, String::new(), false);
    while i < x.len() || j < y.len() {
        if !big && i < x.len() && j < y.len() && x[i] == y[j] {
            (i, j, inside) = (i + 1, j + 1, false);
            continue;
        }
        if !inside {
            out.push_str(&format!("@ line {}\n", head + i + 1));
            inside = true;
        }
        let del = j == y.len()
            || i < x.len() && (big || common[(i + 1) * w + j] >= common[i * w + j + 1]);
        if del {
            out.push_str(&format!("-{}\n", x[i]));
            i += 1;
        } else {
            out.push_str(&format!("+{}\n", y[j]));
            j += 1;
        }
    }
    if out.is_empty() {
        out.push_str("only the end of the file or line ends differ\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn differences() {
        assert_eq!(diff("a\nb\nc\n", "a\nx\nc\n"), "@ line 2\n-b\n+x\n");
        assert_eq!(
            diff("a\nb\nc\nd\n", "b\nc\ne\nd\n"),
            "@ line 1\n-a\n@ line 4\n+e\n"
        );
        assert_eq!(diff("", "a\n"), "@ line 1\n+a\n");
        assert_eq!(
            diff("a\n", "a"),
            "only the end of the file or line ends differ\n"
        );
    }

    #[test]
    fn line_ends_follow_the_server() {
        assert_eq!(same_ends("a\n", "a\r\nb\r\n".into()), "a\nb\n");
        assert_eq!(same_ends("a\r\n", "b\r\n".into()), "b\r\n");
    }
}
