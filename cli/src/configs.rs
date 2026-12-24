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
        print!("{}", wsos_manifest::configs::diff(&old, &new, 25_000_000));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_ends_follow_the_server() {
        assert_eq!(same_ends("a\n", "a\r\nb\r\n".into()), "a\nb\n");
        assert_eq!(same_ends("a\r\n", "b\r\n".into()), "b\r\n");
    }
}
