//! Проверка манифеста при сборке образа (`tools/build.sh`): тот же разбор,
//! что в ядре. `cargo run -p wsos-manifest --example check -- ФАЙЛ`.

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
            for warning in m.cut_answers() {
                eprintln!("manifest: WARNING: {warning}");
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
