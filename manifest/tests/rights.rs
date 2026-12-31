//! Настройки машины, которых нет в новом манифесте (`rights::lost_settings`).

use wsos_manifest::{Manifest, rights::lost_settings};

const INSTALLED: &str = "\
volume = true
audit = true
encrypt = false
ssh_allow = [\"203.0.113.0/24\"]   # office
ipv4_address = \"203.0.113.10/32\"
dhcp = false
gateway_rate_per_ip = 50

[network.private]
mac = \"02:00:00:00:00:01\"
ipv4_address = \"10.0.0.2/24\"

[program.old]
command = [\"/bin/old\"]
";

#[test]
fn settings_the_new_manifest_does_not_name_are_lost() {
    let app = "volume = true\naudit = false\ndhcp = true\n[program.app]\ncommand = [\"/bin/app\"]\n";
    // `audit` и `dhcp` заменены явно, `encrypt = false` и так по умолчанию,
    // лимиты шлюза и программы — дело приложения.
    assert_eq!(
        lost_settings(INSTALLED, app).unwrap(),
        [
            "ssh_allow = [\"203.0.113.0/24\"]   # office",
            "ipv4_address = \"203.0.113.10/32\"",
            "[network.private]",
            "mac = \"02:00:00:00:00:01\"",
            "ipv4_address = \"10.0.0.2/24\"",
        ]
    );
}

#[test]
fn settings_that_stay_or_change_are_not_lost() {
    assert!(lost_settings(INSTALLED, INSTALLED).unwrap().is_empty());
    let other = INSTALLED.replace("203.0.113.0/24", "198.51.100.0/24").replace("10.0.0.2", "10.0.0.3");
    assert!(lost_settings(INSTALLED, &other).unwrap().is_empty());
    assert!(lost_settings("", INSTALLED).unwrap().is_empty());
    // Ключ с тем же именем внутри раздела настройкой машины не считается.
    let inner = "[network.other]\nipv4_address = \"10.0.0.2/24\"\n";
    assert_eq!(lost_settings("ipv4_address = \"203.0.113.10/32\"\n", inner).unwrap().len(), 1);
    assert_eq!(lost_settings("not a manifest", INSTALLED), None);
}

#[test]
fn ports_and_the_epoch_are_settings_of_the_machine() {
    let app = "[program.app]\ncommand = [\"/bin/app\"]\n";
    for line in ["ssh_port = 2222", "tls_port = 8443", "release_epoch = 3"] {
        assert_eq!(lost_settings(&format!("{line}\n"), app).unwrap(), [line]);
    }
    assert!(lost_settings("ssh_port = 22\ntls_port = 443\n", app).unwrap().is_empty());
    assert!(lost_settings("ssh_port = 2222\n", "ssh_port = 22\n").unwrap().is_empty());
}

#[test]
fn a_network_that_stays_may_lose_a_key() {
    let without = INSTALLED.replace("ipv4_address = \"10.0.0.2/24\"\n", "");
    assert_eq!(
        lost_settings(INSTALLED, &without).unwrap(),
        ["[network.private]", "ipv4_address = \"10.0.0.2/24\""]
    );
}

#[test]
fn settings_are_compared_past_a_key_this_version_does_not_know() {
    let newer = "future_key = 1\nssh_port = 2222\n";
    assert!(Manifest::parse(newer).is_err());
    assert_eq!(lost_settings(newer, "volume = true\n").unwrap(), ["ssh_port = 2222"]);
}

#[test]
fn jit_and_file_locks_are_shown_each_by_itself() {
    let program = |profile: &str, keys: &str| {
        Manifest::parse(&format!("[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"{profile}\"\n{keys}")).unwrap()
    };
    let plain = program("python", "");
    let (jit, locks) = ("+ jit app: it can make executable memory", "+ file_locks app: it can lock files");
    let both = program("python", "jit = true\nfile_locks = true\n");
    assert_eq!(plain.rights_diff(&both), [jit, locks]);
    assert_eq!(plain.rights_diff(&program("python", "file_locks = true\n")), [locks]);
    assert_eq!(
        both.rights_diff(&plain),
        ["- jit app: it cannot make executable memory", "- file_locks app: it cannot lock files"]
    );
    // Вместе с новым профилем и у новой программы.
    let go = program("go", "");
    assert_eq!(go.rights_diff(&program("python", "jit = true\n")), ["~ profile app: go -> python", jit]);
    assert_eq!(program("python", "jit = true\n").rights_diff(&go), ["~ profile app: python -> go"]);
    let new = Manifest::parse("").unwrap().rights_diff(&both);
    assert!(new.iter().any(|l| l == jit), "{new:?}");
}
