use wsos_manifest::needs::{self, Needs, Version, of_with};

const V13: Version = Version { major: 1, minor: 3 };
fn since(section: &str, key: &str) -> u32 {
    match (section, key) {
        ("", "ssh_port") => 1,
        ("program", "http2") => 3,
        _ => 0,
    }
}

fn v(text: &str) -> Version {
    Version::parse(text).unwrap()
}

#[test]
fn version_comes_from_keys() {
    let of = |text| of_with(text, V13, since).unwrap();
    assert_eq!((of("volume = true\n").os, of("").why), (v("1.0"), None));
    let n = of("ssh_port = 2222\n[program.a]\nhttp2 = true\n[program.b]\nhttp2 = true\n");
    assert_eq!((n.os, n.why.as_deref()), (v("1.3"), Some("program.http2")));
    // Тот же ключ в другой секции — другой ключ.
    assert_eq!(of("[job.a]\nhttp2 = true\n").os, v("1.0"));
}

#[test]
fn wsos_only_raises() {
    let n = of_with("wsos = \"1.7\"\nssh_port = 1\n", V13, since).unwrap();
    assert_eq!((n.os, n.why.as_deref()), (v("1.7"), Some("wsos")));
    assert_eq!(of_with("ssh_port = 1\nwsos = \"1.0\"\n", V13, since).unwrap_err().line, 2);
    let same = of_with("wsos = \"1.1\"\nssh_port = 1\n", V13, since).unwrap();
    assert_eq!(same.why.as_deref(), Some("ssh_port"));
}

#[test]
fn refuses_other_systems() {
    let need = |os: &str| Needs { os: v(os), ..of_with("", V13, since).unwrap() };
    assert_eq!(need("1.0").refusal(V13), None);
    assert_eq!(need("1.3").refusal(V13), None);
    assert!(need("1.4").refusal(V13).unwrap().contains("needs WS-OS 1.4"));
    assert!(need("2.0").refusal(V13).unwrap().contains("another major version"));
    assert!(need("0.9").refusal(V13).unwrap().contains("another major version"));
    let mut n = need("1.0");
    n.contracts[1] += 1;
    assert!(n.refusal(V13).unwrap().contains("manifest contract"));
}

#[test]
fn section_text() {
    let n = of_with("[program.a]\nhttp2 = true\n", V13, since).unwrap();
    assert_eq!(Needs::parse(n.text().as_bytes()), Some(n.clone()));
    let later = format!("{}later 5 words\n", n.text());
    assert_eq!(Needs::parse(later.as_bytes()), Some(n.clone()));
    for bad in ["", "wsos 1.0\n", "wsos 1\nrelease 1\nmanifest 1\nprofiles 1\n"] {
        assert_eq!(Needs::parse(bad.as_bytes()), None, "{bad:?}");
    }
    let kernel = Needs { epoch: Some(7), ..n.clone() };
    assert_eq!(Needs::parse(kernel.text().as_bytes()), Some(kernel.clone()));
    let test = Needs { test_kernel: true, ..kernel.clone() };
    assert_eq!(Needs::parse(test.text().as_bytes()), Some(test));
    let drivers = Needs { seals_drivers: true, ..kernel.clone() };
    assert!(drivers.text().ends_with("epoch 7\nseals-drivers 1\n"));
    assert_eq!(Needs::parse(drivers.text().as_bytes()), Some(drivers));
    assert_eq!(Needs::parse(format!("{}epoch 1\n", kernel.text()).as_bytes()), None);
    let twice = format!("{}wsos 1.0\n", n.text());
    assert_eq!(Needs::parse(twice.as_bytes()), None);
    let odd = n.text().replace("program.http2", "a\u{1b}[2J");
    assert_eq!(Needs::parse(odd.as_bytes()), None);
    assert!(needs::refusal(Some(b"junk"), None).is_some());
}

/// Каждая строка списка — настоящий ключ не новее этой сборки.
#[test]
fn list_is_not_ahead_of_the_version() {
    for f in wsos_manifest::fields::FIELDS {
        assert!(f.since <= Version::ours().minor, "{:?}.{}", f.sections, f.key);
    }
}

/// Выпуск без раздела `needs` судят по манифесту.
#[test]
fn a_release_without_the_section_is_judged_by_its_manifest() {
    let ours = Version::ours();
    let next = format!("{}.{}", ours.major, ours.minor + 1);
    let refusal = |wsos: &str| {
        let m = wsos_manifest::Manifest::parse(&format!("{wsos}[program.a]\nprofile = \"bun\"\ncommand = [\"/a\"]\n")).unwrap();
        needs::refusal(None, Some(&m))
    };
    assert_eq!(refusal(""), None);
    assert_eq!(refusal(&format!("wsos = \"{}.{}\"\n", ours.major, ours.minor)), None);
    let why = refusal(&format!("wsos = \"{next}\"\n")).unwrap();
    assert!(why.contains(&next) && why.contains("deploy a newer kernel first"), "{why}");
    assert_eq!(needs::refusal(None, None), None);
}
