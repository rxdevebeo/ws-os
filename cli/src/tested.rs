//! Что проверил сеанс `wsos dev` или `wsos dev test`: `wsos deploy` до
//! подписи требует, чтобы этот же код с этими же профилями уже работал в
//! WS-OS и ядро не отказало ни в одном вызове. На сервере такой отказ —
//! завершённый процесс.
//!
//! Сеанс отмечает в `<run>/tested` каждый выпуск, который включает: с какого
//! байта `console.log` он работает, SHA-256 слоя приложения (без времени файлов) и файл с
//! манифестом. Отказы ищутся только в своих отрезках лога: исправленное по
//! ходу сеанса выкатке не мешает.

use crate::{bundle, report};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use wsos_manifest::{Manifest, Program};

const FILE: &str = "tested";

pub fn app_hash(layer: &[u8]) -> String {
    bundle::hex(&bundle::undated_digest(layer))
}

/// Каталоги сеансов `wsos dev` и `wsos dev test`.
pub fn sessions(dir: &Path) -> [PathBuf; 2] {
    [dir.join("run"), dir.join("test")]
}

/// Новый сеанс: прежние отметки — о другом логе.
pub fn start(run: &Path) {
    let _ = fs::remove_file(run.join(FILE));
}

/// С этого места лога работает выпуск с приложением `app` и манифестом.
pub fn mark(run: &Path, app: &str, manifest: &str) -> Result<(), String> {
    let at = fs::metadata(run.join("console.log"))
        .map(|m| m.len())
        .unwrap_or(0);
    let name = format!(
        "tested-{}.toml",
        &bundle::hex(&Sha256::digest(manifest.as_bytes()))[..16]
    );
    let write = || -> std::io::Result<()> {
        crate::safefs::place(&run.join(&name), &[manifest.as_bytes()], false)?;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(run.join(FILE))?;
        writeln!(f, "{at} {app} {name}")
    };
    write().map_err(|e| format!("{}: {e}", run.join(FILE).display()))
}

/// Программы приложения: терминатор TLS и помощники — из базы.
fn own(m: &Manifest) -> impl Iterator<Item = &Program> {
    m.programs
        .iter()
        .filter(|p| !p.tls && !p.acme && !p.notify)
}

/// Чем отличаются права на вызовы: `None` — ничем.
fn calls_differ(tested: &Manifest, new: &Manifest) -> Option<String> {
    own(new).find_map(|n| {
        let name = &n.process.name;
        let Some(o) = own(tested).find(|p| p.process.name == *name) else {
            return Some(format!("program {name} was not in it"));
        };
        let what = if o.process.command != n.process.command {
            "command"
        } else if o.process.profile != n.process.profile {
            "profile"
        } else if o.seal != n.seal || o.seal_keep != n.seal_keep {
            "seal"
        } else {
            return None;
        };
        Some(format!("{what} of {name} was different"))
    })
}

/// Отказы и запущенные программы отрезка лога.
fn problems(log: &str, tested: &Manifest, new: &Manifest, out: &mut BTreeSet<String>) {
    let s = report::parse(log);
    for (name, p) in &s.programs {
        // Экземпляр `web.1` — программа `web`.
        let of = |m: &Manifest| {
            own(m)
                .find(|q| {
                    let n = &q.process.name;
                    n == name || name.strip_prefix(n.as_str()).is_some_and(|r| r.starts_with('.'))
                })
                .map(|q| q.process.outbound.clone())
        };
        for d in &p.denied {
            out.insert(format!("{name}: syscall {} -> {}", d.call, d.outcome));
        }
        // Адреса на машине разработчика и на сервере бывают разными.
        if of(tested) == of(new) {
            for to in &p.outbound {
                out.insert(format!("{name}: outbound {to} is not in the manifest"));
            }
        }
    }
}

/// Программа запускалась: в логе есть её процесс.
fn ran(log: &str, p: &Program) -> bool {
    let name = &p.process.name;
    log.lines().any(|l| {
        l.split_once("user: ").is_some_and(|(_, r)| {
            let r = r.strip_prefix("WARNING: ").unwrap_or(r);
            r.strip_prefix(name.as_str())
                .is_some_and(|r| r.starts_with('[') || r.starts_with('.'))
        })
    })
}

/// Проверен ли выпуск сеансами из `runs`. Ошибка — почему нет.
pub fn check(runs: &[PathBuf], app: &str, new: &Manifest) -> Result<(), String> {
    let mut why = String::from("no wsos dev or wsos dev test session has run this code");
    for run in runs {
        let Ok(marks) = fs::read_to_string(run.join(FILE)) else {
            continue;
        };
        let Ok(log) = fs::read(run.join("console.log")) else {
            continue;
        };
        let marks: Vec<(usize, &str, &str)> = marks
            .lines()
            .filter_map(|l| {
                let mut w = l.split_whitespace();
                Some((w.next()?.parse().ok()?, w.next()?, w.next()?))
            })
            .collect();
        let mut found = BTreeSet::new();
        let mut seen = String::new();
        for (i, (from, hash, file)) in marks.iter().enumerate() {
            if *hash != app {
                continue;
            }
            let tested = fs::read_to_string(run.join(file))
                .ok()
                .and_then(|t| Manifest::parse(&t).ok());
            let Some(tested) = tested else { continue };
            if let Some(diff) = calls_differ(&tested, new) {
                why = format!("the last session ran this code, but {diff}");
                continue;
            }
            let end = marks.get(i + 1).map_or(log.len(), |m| m.0).min(log.len());
            let part = String::from_utf8_lossy(log.get(*from..end).unwrap_or(&[]));
            problems(&part, &tested, new, &mut found);
            seen.push_str(&part);
            seen.push('\n');
        }
        if !found.is_empty() {
            let list: Vec<String> = found.into_iter().map(|p| format!("  {p}")).collect();
            return Err(format!(
                "the kernel refused what this code asked for in {}:\n{}\nadd it to the manifest if the program needs it",
                run.display(),
                list.join("\n")
            ));
        }
        if !seen.is_empty() {
            match own(new).find(|p| !ran(&seen, p)) {
                None => return Ok(()),
                Some(p) => {
                    why = format!(
                        "program {} did not run in the session {}",
                        p.process.name,
                        run.display()
                    );
                }
            }
        }
    }
    Err(why)
}

#[cfg(test)]
mod tests {
    use super::*;

    const M: &str = "[program.web]\ncommand = [\"/bin/bun\", \"/app/a.js\"]\nprofile = \"bun\"\nport = 3000\ninstances = 2\n";

    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn tmp(name: &str) -> Tmp {
        let d = std::env::temp_dir().join(format!("wsos-tested-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        Tmp(d)
    }
    fn log(run: &Path, text: &str) {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(run.join("console.log"))
            .unwrap();
        writeln!(f, "{text}").unwrap();
    }
    const UP: &str = "[ 1] user: web.0[3]: listening: calls after start are logged";
    const DENIED: &str =
        "[ 2] user: web.1[4]: syscall 141 (setpriority) is outside profile bun: killed";

    #[test]
    fn only_the_same_clean_code_passes() {
        let t = tmp("same");
        let runs = [t.0.clone()];
        let m = Manifest::parse(M).unwrap();
        assert!(check(&runs, "aa", &m).unwrap_err().contains("no wsos dev"));
        log(&t.0, "[ 0] boot");
        mark(&t.0, "aa", M).unwrap();
        // Отмечен, но программа ещё не поднялась.
        assert!(check(&runs, "aa", &m).unwrap_err().contains("did not run"));
        log(&t.0, UP);
        check(&runs, "aa", &m).unwrap();
        assert!(check(&runs, "bb", &m).is_err());
        log(&t.0, DENIED);
        let e = check(&runs, "aa", &m).unwrap_err();
        assert!(e.contains("web.1: syscall setpriority -> killed"), "{e}");
        // Исправленный код: отказ остался в отрезке прежнего.
        mark(&t.0, "bb", M).unwrap();
        log(&t.0, UP);
        check(&runs, "bb", &m).unwrap();
        assert!(check(&runs, "aa", &m).is_err());
        start(&t.0);
        assert!(check(&runs, "bb", &m).is_err());
    }

    #[test]
    fn rights_must_be_the_tested_ones() {
        let t = tmp("rights");
        let runs = [t.0.clone()];
        mark(&t.0, "aa", M).unwrap();
        log(&t.0, UP);
        log(
            &t.0,
            "[ 3] user: web.0[3]: outbound 203.0.113.5:443 is not in the manifest: EACCES",
        );
        let at = |more: &str| Manifest::parse(&format!("{M}{more}")).unwrap();
        // Терминатор и адреса сервера — не предмет проверки.
        let prod = at(
            "outbound = [\"203.0.113.5:443\"]\n[program.tls]\ncommand = [\"/bin/wsos-tls\"]\nprofile = \"tls\"\ntls = true\n",
        );
        check(&runs, "aa", &prod).unwrap();
        assert!(check(&runs, "aa", &at("")).unwrap_err().contains("outbound"));
        let sealed = check(&runs, "aa", &at("seal = true\n")).unwrap_err();
        assert!(sealed.contains("seal of web was different"), "{sealed}");
        let more = at("[program.b]\ncommand = [\"/bin/bun\"]\nprofile = \"bun\"\n");
        let e = check(&runs, "aa", &more).unwrap_err();
        assert!(e.contains("program b was not in it"), "{e}");
    }
}
