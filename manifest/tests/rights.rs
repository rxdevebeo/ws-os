//! Настройки машины, которых нет в новом манифесте (`rights::lost_settings`).

use wsos_manifest::rights::lost_settings;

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
