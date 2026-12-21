//! Ключи `health` и `ready`: живость и готовность экземпляра.
use wsos_manifest::Manifest;

fn program(more: &str) -> String {
    format!("[program.app]\ncommand = [\"/bin/x\"]\nprofile = \"bun\"\n{more}")
}

#[test]
fn ready_and_health_are_separate_paths() {
    let m = Manifest::parse(&program(
        "port = 3000\nhealth = \"/live\"\nready = \"/ready\"\n",
    ))
    .unwrap();
    assert_eq!(m.programs[0].health.as_deref(), Some("/live"));
    assert_eq!(m.programs[0].ready.as_deref(), Some("/ready"));
    let m = Manifest::parse(&program("port = 3000\nready = \"/ready\"\n")).unwrap();
    assert_eq!(m.programs[0].health, None);
}

#[test]
fn ready_needs_a_port_and_a_path() {
    for bad in [
        "ready = \"/ready\"\nrestart = true\n",
        "port = 3000\nready = \"ready\"\n",
        "port = 3000\nready = \"/a b\"\n",
    ] {
        let e = Manifest::parse(&program(bad)).unwrap_err();
        assert!(format!("{e:?}").contains("ready"), "{bad}: {e:?}");
    }
    let long = format!("port = 3000\nready = \"/{}\"\n", "x".repeat(128));
    assert!(Manifest::parse(&program(&long)).is_err());
}
