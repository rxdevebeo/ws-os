//! Проверка манифеста при сборке образа (`tools/build.sh`): тот же разбор,
//! что в ядре. `cargo run -p wsos-manifest --example check -- ФАЙЛ [БАЗА] [ROOTFS]`:
//! с каталогами файлов образа (по порядку слоёв) — и настройки PHP в них.

use std::path::{Path, PathBuf};

/// Файлы настроек PHP каталога `root` ([`wsos_manifest::php`]).
fn php_configs(root: &Path, out: &mut Vec<(String, String)>) {
    let mut dirs: Vec<PathBuf> = vec![root.join("etc")];
    while let Some(dir) = dirs.pop() {
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = e.path();
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                dirs.push(path);
                continue;
            }
            let Some(rel) = path.strip_prefix(root).ok().and_then(Path::to_str) else {
                continue;
            };
            let rel = rel.replace('\\', "/");
            if wsos_manifest::php::is_config(&rel) {
                let text = std::fs::read(&path).unwrap_or_default();
                out.push((rel, String::from_utf8_lossy(&text).into_owned()));
            }
        }
    }
}

fn main() {
    let path = std::env::args().nth(1).expect("usage: check MANIFEST");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        eprintln!("{path}: {e}");
        std::process::exit(2);
    });
    match wsos_manifest::Manifest::parse(&text) {
        Ok(m) => {
            for p in &m.programs {
                let port = p
                    .port
                    .map_or(String::new(), |port| format!(", port {port}"));
                let inst = if p.instances > 1 {
                    format!(", {} instances", p.instances)
                } else {
                    String::new()
                };
                let tls = if p.tls {
                    format!(", TLS on {}", m.tls_port)
                } else {
                    String::new()
                };
                eprintln!(
                    "manifest: program {} (profile {}{port}{inst}{tls})",
                    p.process.name, p.process.profile.name
                );
            }
            for name in m.exposed_code() {
                eprintln!("manifest: WARNING: {name}: no code = [...]: other programs can read its files in the release");
            }
            let mut php = Vec::new();
            let roots: Vec<String> = std::env::args().skip(2).collect();
            for root in &roots {
                php_configs(Path::new(root), &mut php);
            }
            if !roots.is_empty() {
                for (name, settings) in wsos_manifest::php::idle_opcache(&m, &php) {
                    eprintln!("manifest: {}", wsos_manifest::php::warning(name, &settings));
                }
            }
            let open = m.may_run_written();
            if !open.is_empty() {
                eprintln!(
                    "manifest: no noexec = true, files written to /data and /tmp can run as code: {}",
                    open.join(", ")
                );
            }
            for j in &m.jobs {
                eprintln!("manifest: job {}", j.process.name);
            }
        }
        Err(e) => {
            eprintln!("{path}:{}: {}", e.line, e.msg);
            std::process::exit(1);
        }
    }
}
