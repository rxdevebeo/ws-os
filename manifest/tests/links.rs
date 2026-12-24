//! Частные сети `[network.ИМЯ]` (`manifest/src/links.rs`).

use std::net::IpAddr;
use wsos_manifest::links::{machine, merge, of};
use wsos_manifest::{Manifest, Rule};

const PRIVATE: &str = r#"
[network.private]
mac = "86:00:00:12:34:56"
mtu = 1450
ipv4_address = "10.0.0.2/32"
ipv4_gateway = "10.0.0.1"
ipv6_address = "fd00:1::2/64"
ipv6_gateway = "fd00:1::1"
routes = ["10.0.0.0/16", "fd00:2::/48"]
"#;

fn manifest(outbound: &str, tail: &str) -> Result<Manifest, &'static str> {
    Manifest::parse(&format!(
        "{tail}\n[program.app]\ncommand = [\"/app\"]\nprofile = \"bun\"\noutbound = [{outbound}]\n"
    ))
    .map_err(|e| e.msg)
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn addresses_belong_to_one_network() {
    let m = manifest("", PRIVATE).unwrap();
    assert_eq!(m.links.len(), 1);
    let l = &m.links[0];
    assert_eq!((l.name.as_str(), l.mtu), ("private", Some(1450)));
    assert_eq!(l.mac, Some([0x86, 0, 0, 0x12, 0x34, 0x56]));
    for inside in ["10.0.0.1", "10.0.0.2", "10.0.200.5", "fd00:1::9", "fd00:2:0:7::1"] {
        assert_eq!(of(&m.links, ip(inside)), Some(0), "{inside}");
    }
    for outside in ["10.1.0.1", "8.8.8.8", "127.0.0.1", "fd00:3::1", "fe80::1"] {
        assert_eq!(of(&m.links, ip(outside)), None, "{outside}");
    }
    assert!(manifest("", "").unwrap().links.is_empty());
}

/// Широкая частная сеть не забирает метаданные облака и link-local.
#[test]
fn service_addresses_stay_in_the_main_network() {
    let wide = r#"
[network.private]
ipv4_address = "10.0.0.2/24"
ipv4_gateway = "10.0.0.1"
ipv6_address = "fd00::2/16"
routes = ["100.64.0.0/10", "168.0.0.0/8", "169.0.0.0/8"]
"#;
    let m = manifest("", wide).unwrap();
    for service in [
        "100.100.100.200",
        "168.63.129.16",
        "169.254.169.254",
        "fd00:ec2::254",
        "fd00:c1::a9fe:a9fe",
    ] {
        assert_eq!(of(&m.links, ip(service)), None, "{service}");
        assert!(!m.links[0].contains(ip(service)), "{service}");
    }
    assert_eq!(of(&m.links, ip("100.100.100.201")), Some(0));
    // Правило о таком адресе — без имени сети.
    assert!(manifest(r#""100.100.100.200:80""#, wide).is_ok());
    assert!(manifest(r#""100.100.100.200:80@private""#, wide).is_err());
    assert!(manifest(r#""100.100.100.0/24:80@private""#, wide).is_ok());
    // Себе такой адрес не взять.
    let own = "[network.private]\nipv4_address = \"100.100.100.200/24\"\n";
    assert!(manifest("", own).is_err());
}

#[test]
fn rules_name_their_network() {
    let r = Rule::parse("10.0.0.5:5432@private").unwrap();
    assert_eq!(r.to_string(), "10.0.0.5:5432@private");
    assert_eq!(r.network(), Some("private"));
    let none = |_: &str, _: IpAddr| false;
    assert!(r.allows_on(Some("private"), ip("10.0.0.5"), 5432, &[], &none));
    assert!(!r.allows_on(None, ip("10.0.0.5"), 5432, &[], &none));
    assert!(!r.allows_on(Some("private"), ip("10.0.0.6"), 5432, &[], &none));
    // Имя с `@`: по тому же имени адрес основной сети не подходит.
    let name = Rule::parse("db.internal.example:5432@private").unwrap();
    let any = |n: &str, _: IpAddr| n == "db.internal.example";
    assert!(name.allows_on(Some("private"), ip("10.0.0.5"), 5432, &[], &any));
    assert!(!name.allows_on(None, ip("203.0.113.5"), 5432, &[], &any));
    assert!(Rule::may_ask(&[name], "db.internal.example"));
    // Правило без `@` — только основная сеть, и широкое тоже.
    for wide in ["*:5432", "0.0.0.0/0:5432", "10.0.0.0/8:*"] {
        let r = Rule::parse(wide).unwrap();
        assert!(!r.allows_on(Some("private"), ip("10.0.0.5"), 5432, &[], &none));
        assert!(r.allows_on(None, ip("10.200.0.5"), 5432, &[], &none) || wide != "10.0.0.0/8:*");
    }
    // DNS-сервер машины — в любой сети.
    let dns = [ip("10.0.0.3")];
    assert!(Rule::Dns.allows_on(Some("private"), dns[0], 53, &dns, &none));
    for bad in ["dns@private", "10.0.0.5:5432@", "10.0.0.5:5432@A", "a:1@b@c", "@private"] {
        assert!(Rule::parse(bad).is_none(), "{bad}");
    }
}

#[test]
fn manifest_checks_rules_against_networks() {
    for good in [
        r#""10.0.0.5:5432@private""#,
        r#""[fd00:2::5]:5432@private""#,
        r#""*:5432@private""#,
        r#""db.example.com:5432@private", "dns", "*:443""#,
        r#""10.0.0.0/8:443""#,
    ] {
        manifest(good, PRIVATE).unwrap_or_else(|e| panic!("{good}: {e}"));
    }
    for (bad, why) in [
        (r#""10.0.0.5:5432""#, "add its name"),
        (r#""[fd00:1::5]:5432""#, "add its name"),
        (r#""10.9.0.5:5432@private""#, "not in the network"),
        (r#""10.0.0.0/8:5432@private""#, "not in the network"),
        (r#""10.0.0.5:5432@other""#, "no [network.*]"),
    ] {
        let e = manifest(bad, PRIVATE).unwrap_err();
        assert!(e.contains(why), "{bad}: {e}");
    }
    assert!(manifest(r#""10.0.0.5:5432@private""#, "").is_err());
}

#[test]
fn bad_networks() {
    let section = |name: &str, keys: &str| manifest("", &format!("[network.{name}]\n{keys}"));
    assert!(section("private", "ipv4_address = \"10.0.0.2/24\"").is_ok());
    for (name, keys) in [
        ("main", "ipv4_address = \"10.0.0.2/24\""),
        ("private", ""),
        ("private", "mtu = 1450"),
        ("private", "ipv4_address = \"10.0.0.2\""),
        ("private", "ipv4_address = \"127.0.0.2/24\""),
        ("private", "ipv4_address = \"169.254.1.2/24\""),
        ("private", "ipv4_address = \"10.0.0.2/24\"\nroutes = [\"10.1.0.0/16\"]"),
        ("private", "ipv4_address = \"10.0.0.2/24\"\nipv4_gateway = \"10.0.0.1\"\nroutes = [\"0.0.0.0/0\"]"),
        ("private", "ipv4_address = \"10.0.0.2/24\"\nmac = \"01:00:00:00:00:01\""),
        ("private", "ipv4_address = \"10.0.0.2/24\"\ndhcp = true"),
    ] {
        assert!(section(name, keys).is_err(), "{name}: {keys}");
    }
    let two = |second: &str| {
        manifest("", &format!("[network.a]\nipv4_address = \"10.0.0.2/24\"\n[network.b]\nipv4_address = \"{second}\"\n"))
    };
    assert!(two("10.0.1.2/24").is_ok());
    assert!(two("10.0.0.3/16").is_err());
    // Основная сеть внутри частной: ответы клиентам ушли бы в частную.
    assert!(manifest("", &format!("ipv4_address = \"10.0.3.4/24\"\n{PRIVATE}")).is_err());
}

#[test]
fn secret_gives_addresses_of_one_machine() {
    let m = manifest(
        r#""10.0.0.5:5432@private""#,
        "[network.private]\nipv4_gateway = \"10.0.0.1\"\nroutes = [\"10.0.0.0/16\"]\n",
    )
    .unwrap();
    let (main, links) = machine("[network.private]\nipv4_address = \"10.0.0.7/32\"\n").unwrap();
    assert!(main.is_none());
    let merged = merge(&m.links, &links).unwrap();
    assert_eq!(merged[0].address, Some(([10, 0, 0, 7], 32)));
    assert_eq!(merged[0].gateway, Some([10, 0, 0, 1]));
    assert_eq!(merged[0].routes.len(), 1);
    let (main, links) =
        machine("ipv4_address = \"203.0.113.10/32\"\n[network.other]\nipv4_address = \"10.0.0.7/32\"\n")
            .unwrap();
    assert!(main.is_some());
    assert!(merge(&m.links, &links).is_err());
    for bad in ["", "dhcp = true\n", "[program.app]\nport = 1\n", "dhcp = true\n[network.a]\nipv4_address = \"10.0.0.7/32\"\n"] {
        assert!(machine(bad).is_err(), "{bad}");
    }
}
