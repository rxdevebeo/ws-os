//! Файлы программ WS-OS (`src/gateway.rs`).

use wsos_manifest::{Manifest, configs, gateway};

fn manifest(command: &str, env: &str) -> Manifest {
    Manifest::parse(&format!(
        "volume = true\n[program.app]\ncommand = [\"/bin/bun\", \"/app/a.js\"]\nprofile = \"bun\"\nport = 3000\n\
         [program.out]\ncommand = [{command}]\nprofile = \"wsos\"\nlisten = [\"7001\"]\nenv = [{env}]\n"
    ))
    .unwrap()
}

#[test]
fn files_of_the_gateway() {
    let m = manifest("\"/bin/wsos-out\", \"/app/out.toml\"", "\"OUT_CA_FILE=/app/ca.pem\", \"OUT_HOST=web\", \"X=/app/x\"");
    assert_eq!(gateway::paths(&m), ["/bin/wsos-out", "/app/out.toml", "/app/ca.pem"]);
    assert_eq!(gateway::rules(&m), ["/app/out.toml"]);
    // Относительный путь — тоже правила.
    let m = manifest("\"/usr/bin/wsos-out\", \"app/out.toml\"", "");
    assert_eq!(gateway::paths(&m), ["/usr/bin/wsos-out", "app/out.toml"]);
    let m = manifest("\"/bin/bun\", \"/app/out.toml\"", "");
    assert!(gateway::paths(&m).is_empty() && gateway::rules(&m).is_empty());
}

#[test]
fn files_of_the_terminator_and_the_acme_client() {
    let m = Manifest::parse(
        "volume = true\n[program.app]\ncommand = [\"/bin/bun\", \"/app/a.js\"]\nprofile = \"bun\"\nport = 3000\n\
         [program.tls]\ncommand = [\"/bin/wsos-tls\"]\nprofile = \"tls\"\ntls = true\n\
         [program.acme]\ncommand = [\"/bin/wsos-acme\"]\nprofile = \"wsos\"\nport = 3900\n\
         env = [\"ACME_CA_FILE=/app/ca.pem\", \"ACME_EMAIL=a@example.com\", \"OUT_X=/app/x\"]\n",
    )
    .unwrap();
    assert_eq!(gateway::paths(&m), ["/bin/wsos-tls", "/bin/wsos-acme", "/app/ca.pem"]);
    assert!(gateway::rules(&m).is_empty());
    assert!(gateway::is_program("/bin/wsos-acme") && !gateway::is_program("/app/ca.pem"));
}

#[test]
fn a_changed_added_or_lost_file_is_named() {
    let of = |list: &[(&str, u8)]| -> Vec<(String, configs::Sha)> {
        list.iter().map(|(p, b)| (p.to_string(), [*b; 32])).collect()
    };
    let old = of(&[("/bin/wsos-out", 1), ("/app/out.toml", 2), ("/run/secrets/ca", 0)]);
    assert!(gateway::changed(&old, &old).is_empty());
    // Неназванный файл — то же, что отсутствующий.
    assert!(gateway::changed(&old, &of(&[("/bin/wsos-out", 1), ("/app/out.toml", 2)])).is_empty());
    assert_eq!(gateway::changed(&old, &of(&[("/bin/wsos-out", 1), ("/app/out.toml", 3)])), ["/app/out.toml"]);
    assert_eq!(gateway::changed(&old, &[]), ["/bin/wsos-out", "/app/out.toml"]);
    assert_eq!(gateway::changed(&[], &of(&[("/app/ca.pem", 4)])), ["/app/ca.pem"]);
    let text = configs::section(&old);
    assert_eq!(configs::parse_section(text.as_bytes()), Some(old));
}
