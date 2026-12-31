use std::net::IpAddr;
use wsos_manifest::profile::{self, Profile, Verdict};

use wsos_manifest::{Cidr, Manifest, Network, Rule, When};

const FULL: &str = r#"
# пример из документации крейта
tls_port = 443

[program.app]
command = ["/bin/bun", "/app/load.js"]
profile = "bun"
port = 3000
instances = 2
outbound = ["dns", "203.0.113.5:443", "127.0.0.1:6379", "*:80"]
env = ["NODE_ENV=production"]
memory_mib = 1024
threads = 64

[program.tls]
command = ["/bin/wsos-tls"]
profile = "bun"
tls = true

[job.migrate]
command = ["/bin/bun", "/app/migrate.js"]
profile = "bun"
before = "app"

[job.admin]
command = ["/bin/bun", "/app/admin.js"]
profile = "bun"
console = true
"#;

#[test]
fn gateway_trace_sampling() {
    assert_eq!(Manifest::parse("").unwrap().trace_sample, None);
    assert_eq!(
        Manifest::parse("trace_sample = 0").unwrap().trace_sample,
        Some(0)
    );
    assert_eq!(
        Manifest::parse("trace_sample = 1000").unwrap().trace_sample,
        Some(1000)
    );
    assert!(Manifest::parse("trace_sample = 1001").is_err());
}

#[test]
fn parses_full_example() {
    let m = Manifest::parse(FULL).unwrap();
    assert_eq!(m.programs.len(), 2);
    let app = &m.programs[0];
    assert_eq!(app.process.name, "app");
    assert_eq!(app.process.command, ["/bin/bun", "/app/load.js"]);
    assert_eq!((app.port, app.instances), (Some(3000), 2));
    assert_eq!(m.instance_of(3001), Some((0, 1)));
    assert!(app.may_listen(3001, 443) && !app.may_listen(3002, 443) && !app.may_listen(443, 443));
    assert!(m.programs[1].may_listen(443, 443));
    assert_eq!(app.process.budget.memory_mib, 1024);
    assert_eq!(app.process.budget.threads, 64);
    assert_eq!(app.process.budget.fds, 1024);
    assert_eq!(m.jobs[0].when, When::Before(0));
    assert_eq!(m.jobs[1].when, When::Console);
    assert!(app.restart);
}

#[test]
fn outbound_rules() {
    let dns = [IpAddr::from([10, 0, 2, 3])];
    let none = |_: &str, _: IpAddr| false;
    assert!(Rule::Dns.allows([10, 0, 2, 3].into(), 53, &dns, &none));
    assert!(!Rule::Dns.allows([10, 0, 2, 3].into(), 80, &dns, &none));
    assert!(!Rule::Dns.allows([8, 8, 8, 8].into(), 53, &dns, &none));
    let r = Rule::parse("203.0.113.5:443").unwrap();
    assert!(
        r.allows([203, 0, 113, 5].into(), 443, &dns, &none)
            && !r.allows([203, 0, 113, 5].into(), 80, &dns, &none)
    );
    assert!(
        Rule::parse("*:80")
            .unwrap()
            .allows([1, 2, 3, 4].into(), 80, &dns, &none)
    );
    assert!(
        Rule::parse("10.0.0.1:*")
            .unwrap()
            .allows([10, 0, 0, 1].into(), 9, &dns, &none)
    );
    let net = Rule::parse("10.1.0.0/16:5432").unwrap();
    assert!(net.allows([10, 1, 200, 7].into(), 5432, &dns, &none));
    assert!(
        !net.allows([10, 2, 0, 1].into(), 5432, &dns, &none)
            && !net.allows([10, 1, 0, 1].into(), 5433, &dns, &none)
    );
    assert!(
        Rule::parse("0.0.0.0/0:443")
            .unwrap()
            .allows([8, 8, 8, 8].into(), 443, &dns, &none)
    );
    let name = Rule::parse("api.example.com:443").unwrap();
    assert_eq!(
        name,
        Rule::Name {
            host: "api.example.com".into(),
            port: Some(443)
        }
    );
    let resolves =
        |h: &str, ip: IpAddr| h == "api.example.com" && ip == IpAddr::from([93, 184, 216, 34]);
    assert!(name.allows([93, 184, 216, 34].into(), 443, &dns, &resolves));
    assert!(
        !name.allows([93, 184, 216, 35].into(), 443, &dns, &resolves)
            && !name.allows([93, 184, 216, 34].into(), 80, &dns, &resolves)
    );
    for bad in [
        "*:*",
        "1.2.3:80",
        "1.2.3.4:0",
        "1.2.3.4:70000",
        "01.2.3.4:80",
        "host:80",
        "",
        "1.2.3.4",
        "10.0.0.1/8:80",
        "10.0.0.0/33:80",
        "10.0.0.0/:80",
        "10.0.0.0/08:80",
        "api.example.com:*",
        "API.example.com:443",
        "-a.example.com:443",
        "1.2.3.400:80",
        "*/8:80",
    ] {
        assert_eq!(Rule::parse(bad), None, "{bad}");
    }
}

/// Широкие правила и имена не ведут к петле и link-local (разбор атак
/// 2026-12-15, п. 1): только правило, чья сеть целиком внутри области.
#[test]
fn outbound_scoped_addresses() {
    let dns = [IpAddr::from([10, 0, 2, 3])];
    let none = |_: &str, _: IpAddr| false;
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let allows =
        |rule: &str, to: &str, port| Rule::parse(rule).unwrap().allows(ip(to), port, &dns, &none);
    for (rule, to, port) in [
        ("*:443", "127.0.0.1", 443),
        ("*:80", "169.254.169.254", 80),
        ("0.0.0.0/0:*", "127.0.0.1", 8080),
        ("0.0.0.0/0:*", "169.254.169.254", 80),
        ("0.0.0.0/0:*", "224.0.0.1", 9),
        ("0.0.0.0/0:*", "255.255.255.255", 67),
        ("[::/0]:*", "::1", 5432),
        ("[::/0]:*", "fe80::1", 80),
        ("[::/0]:*", "ff02::1", 80),
        ("*:443", "::ffff:127.0.0.1", 443),
        ("*:80", "::ffff:169.254.169.254", 80),
        ("112.0.0.0/4:*", "127.0.0.1", 80),
        ("169.0.0.0/8:80", "169.254.169.254", 80),
    ] {
        assert!(!allows(rule, to, port), "{rule} -> {to}:{port}");
    }
    for (rule, to, port) in [
        ("*:443", "8.8.8.8", 443),
        ("127.0.0.1:6379", "127.0.0.1", 6379),
        ("127.0.0.0/8:*", "127.0.0.1", 80),
        ("169.254.169.254:80", "169.254.169.254", 80),
        ("[::1]:4100", "::1", 4100),
        ("[fe80::/64]:*", "fe80::1", 80),
        ("127.0.0.1:6379", "::ffff:127.0.0.1", 6379),
    ] {
        assert!(allows(rule, to, port), "{rule} -> {to}:{port}");
    }
    assert!(wsos_manifest::scope(ip("169.254.169.254")).is_some());
    assert!(wsos_manifest::scope(ip("8.8.8.8")).is_none());
    assert!(wsos_manifest::scope(ip("10.0.0.1")).is_none());
    // Метаданные облака вне link-local (аудит 2026-12-16, H9).
    for meta in [
        "fd00:ec2::254",
        "100.100.100.200",
        "168.63.129.16",
        "fd20:ce::254",
        "fd00:c1::a9fe:a9fe",
    ] {
        assert!(wsos_manifest::scope(ip(meta)).is_some(), "{meta}");
        assert!(!allows("*:80", meta, 80), "*:80 -> {meta}");
    }
    assert!(allows("[fd00:ec2::254]:80", "fd00:ec2::254", 80));
    assert!(wsos_manifest::scope(ip("fd00:ec2::253")).is_none());
}

/// Широкие правила — это интернет, а не частная сеть машины: к соседям по ней
/// ведёт только правило, которое их назвало.
#[test]
fn wide_rules_do_not_lead_into_private_networks() {
    let named = |host: &str, _: IpAddr| host == "db.internal.example";
    let allows = |rule: &str, to: &str| {
        Rule::parse(rule).unwrap().allows(to.parse().unwrap(), 443, &[], &named)
    };
    for to in [
        "10.0.0.5",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "100.64.0.1",
        "100.127.255.255",
        "fd00:7::1",
        "fc00::1",
        "::ffff:10.0.0.5",
        // Те же адреса через шлюз NAT64 и 6to4.
        "64:ff9b::a00:5",
        "2002:a00:5::1",
        "2002:c0a8:101::1",
    ] {
        for wide in ["*:443", "0.0.0.0/0:443", "[::/0]:443", "[2000::/3]:443", "[64:ff9b::/96]:443"] {
            assert!(!allows(wide, to), "{wide} -> {to}");
        }
        assert!(allows("db.internal.example:443", to), "{to}");
    }
    for (rule, to) in [
        ("10.0.0.5:443", "10.0.0.5"),
        ("10.0.0.0/8:443", "10.200.0.5"),
        ("10.0.0.0/8:443", "::ffff:10.200.0.5"),
        ("[fd00:7::/64]:443", "fd00:7::1"),
        ("[64:ff9b::a00:5]:443", "64:ff9b::a00:5"),
        ("*:443", "172.32.0.1"),
        ("*:443", "100.128.0.1"),
        ("*:443", "192.169.0.1"),
        ("*:443", "64:ff9b::808:808"),
        ("*:443", "2001:db8::5"),
        ("0.0.0.0/0:443", "8.8.8.8"),
    ] {
        assert!(allows(rule, to), "{rule} -> {to}");
    }
    // Метаданные облака не видны и через шлюз.
    for meta in ["64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1"] {
        assert!(!allows("[::/0]:443", meta) && !allows("db.example.com:443", meta), "{meta}");
        assert!(wsos_manifest::scope(meta.parse().unwrap()).is_some(), "{meta}");
    }
    // Правило, назвавшее свою частную сеть, в ней и широкое.
    let any = Rule::parse("*:443@private").unwrap();
    let to = "10.0.0.5".parse().unwrap();
    assert!(any.allows_on(Some("private"), to, 443, &[], &named));
    assert!(!any.allows_on(None, to, 443, &[], &named));
}

#[test]
fn allow_lists() {
    let m = Manifest::parse(
        "ssh_allow = [\"203.0.113.0/24\", \"198.51.100.7\"]\nhttp_allow = [\"10.0.0.0/8\"]\n\
         [program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\nport = 3000\nallow = [\"0.0.0.0/0\"]\n",
    )
    .unwrap();
    assert_eq!(m.ssh_allow.len(), 2);
    assert!(
        m.ssh_allow[0].contains([203, 0, 113, 77].into())
            && !m.ssh_allow[0].contains([203, 0, 114, 1].into())
    );
    assert!(
        m.ssh_allow[1].contains([198, 51, 100, 7].into())
            && !m.ssh_allow[1].contains([198, 51, 100, 8].into())
    );
    assert_eq!(m.ssh_allow[1].to_string(), "198.51.100.7/32");
    assert!(m.http_allow[0].contains([10, 9, 8, 7].into()));
    assert!(m.programs[0].allow[0].contains([1, 2, 3, 4].into()));
    assert_eq!(
        err("[program.w]\ncommand = [\"/bin/w\"]\nprofile = \"bun\"\nallow = [\"10.0.0.0/8\"]\n"),
        (
            1,
            "allow is for a program with a port or the TLS terminator"
        )
    );
    assert_eq!(
        err("ssh_allow = [\"10.0.0.1/8\"]\n"),
        (
            1,
            "ssh_allow: 1..64 networks \"a.b.c.d/n\" or \"2001:db8::/n\""
        )
    );
    assert_eq!(
        err("http_allow = []\n"),
        (
            1,
            "http_allow: 1..64 networks \"a.b.c.d/n\" or \"2001:db8::/n\""
        )
    );
}

fn err(text: &str) -> (usize, &'static str) {
    let e = Manifest::parse(text).unwrap_err();
    (e.line, e.msg)
}

#[test]
fn rejects_mistakes_with_line_numbers() {
    let base = "[program.app]\ncommand = [\"/bin/x\"]\nprofile = \"bun\"\n";
    assert_eq!(err(&format!("{base}colour = \"red\"\n")).0, 4);
    assert_eq!(
        err(&format!("{base}port = 8080\n")).1,
        "ports overlap (ssh_port, 8080 and with servers 80 belong to the kernel)"
    );
    assert_eq!(err(&format!("{base}instances = 3\n")).0, 1);
    assert_eq!(err(&format!("{base}port = 70000\n")).0, 4);
    // Конец диапазона экземпляров — тоже u16 (было: переполнение при разборе).
    assert_eq!(
        err(&format!("{base}port = 65535\n")).1,
        "port + instances beyond 65535"
    );
    assert_eq!(
        err(&format!("{base}port = 65530\ninstances = 6\n")).1,
        "port + instances beyond 65535"
    );
    assert!(Manifest::parse(&format!("{base}port = 65530\ninstances = 5\n")).is_ok());
    assert_eq!(err(&format!("{base}env = [\"PORT=1\"]\n")).0, 4);
    assert_eq!(err(&format!("{base}profile2 = 1\n")).0, 4);
    assert_eq!(
        err("[program.app]\ncommand = [\"bin/x\"]\nprofile = \"bun\"\n").0,
        2
    );
    assert_eq!(
        err("[program.app]\ncommand = [\"/bin/x\"]\nprofile = \"redis\"\n").1,
        "unknown profile"
    );
    assert_eq!(err("[program.app]\ncommand = [\"/bin/x\"]\n").0, 1);
    assert_eq!(
        err("[job.m]\ncommand = [\"/x\"]\nprofile = \"bun\"\nbefore = \"nope\"\n").1,
        "before: no such program"
    );
    assert_eq!(err("[job.m]\ncommand = [\"/x\"]\nprofile = \"bun\"\n").0, 1);
    assert_eq!(err("[thing.x]\n").0, 1);
    assert_eq!(err("[program.App]\n").0, 1);
    assert_eq!(err("x = \"unclosed\n").0, 1);
    assert_eq!(err("x = 1\nx = 2\n").1, "duplicate key");
    assert!(Manifest::parse(&format!("{base}[program.app]\n")).is_err());
    // Два терминатора, пересечение экземпляров с портом другой программы.
    let two_tls = "[program.a]\ncommand=[\"/a\"]\nprofile=\"bun\"\ntls=true\n[program.b]\ncommand=[\"/b\"]\nprofile=\"bun\"\ntls=true\n";
    assert_eq!(err(two_tls).1, "one TLS terminator at most");
    let overlap = "[program.a]\ncommand=[\"/a\"]\nprofile=\"bun\"\nport=3000\ninstances=2\n[program.b]\ncommand=[\"/b\"]\nprofile=\"bun\"\nlisten=[\"3001\"]\n";
    assert!(err(overlap).1.starts_with("ports overlap"));
    let same_name = "[program.a]\ncommand=[\"/a\"]\nprofile=\"bun\"\n[job.a]\ncommand=[\"/a\"]\nprofile=\"bun\"\nconsole=true\n";
    assert_eq!(err(same_name).1, "program and job names must differ");
    // Программа с портом или терминатор TLS перезапускается всегда (FAILURES П3, П4).
    let always = "a program with a port or tls is always restarted: restart = false is for programs without one";
    assert_eq!(
        err(&format!("{base}port = 3000\nrestart = false\n")),
        (1, always)
    );
    assert_eq!(
        err("[program.t]\ncommand=[\"/t\"]\nprofile=\"bun\"\ntls=true\nrestart=false\n"),
        (1, always)
    );
    assert!(
        !Manifest::parse(&format!("{base}restart = false\n"))
            .unwrap()
            .programs[0]
            .restart
    );
    let worker = |keys: &str| Manifest::parse(&format!("{base}{keys}")).map(|m| m.programs[0].restart_always);
    assert!(!worker("").unwrap());
    assert!(worker("restart_always = true\n").unwrap());
    assert_eq!(
        err(&format!("{base}restart = false\nrestart_always = true\n")).1,
        "restart_always = true contradicts restart = false"
    );
    // Срок задания (FAILURES П2).
    let job = "[program.app]\ncommand=[\"/a\"]\nprofile=\"bun\"\n[job.m]\ncommand=[\"/m\"]\nprofile=\"bun\"\nbefore=\"app\"\n";
    assert_eq!(
        Manifest::parse(job).unwrap().jobs[0].timeout_s,
        wsos_manifest::JOB_TIMEOUT_S
    );
    assert_eq!(
        Manifest::parse(&format!("{job}timeout_s = 30\n"))
            .unwrap()
            .jobs[0]
            .timeout_s,
        30
    );
    assert_eq!(
        err(&format!("{job}timeout_s = 0\n")),
        (8, "timeout_s: 1..86400")
    );
    assert_eq!(
        err(&format!("{job}timeout_s = 86401\n")).1,
        "timeout_s: 1..86400"
    );
    // Срок мягкой остановки (FAILURES П14).
    assert_eq!(
        Manifest::parse(&format!("{base}port = 3000\n"))
            .unwrap()
            .programs[0]
            .stop_timeout_s,
        wsos_manifest::STOP_TIMEOUT_S
    );
    assert_eq!(
        Manifest::parse(&format!("{base}port = 3000\nstop_timeout_s = 60\n"))
            .unwrap()
            .programs[0]
            .stop_timeout_s,
        60
    );
    assert_eq!(
        err(&format!("{base}stop_timeout_s = 0\n")).1,
        "stop_timeout_s: 1..300"
    );
    assert_eq!(
        err(&format!("{base}stop_timeout_s = 301\n")).1,
        "stop_timeout_s: 1..300"
    );
}

#[test]
fn control_process() {
    use wsos_manifest::ControlMode;
    let m = Manifest::parse("[program.c]\ncommand=[\"/c\"]\nprofile=\"bun\"\ncontrol=\"shadow\"\n")
        .unwrap();
    assert_eq!(m.programs[0].control, Some(ControlMode::Shadow));
    assert_eq!(
        err("[program.c]\ncommand=[\"/c\"]\nprofile=\"bun\"\ncontrol=\"on\"\n").0,
        4
    );
    let two = "[program.a]\ncommand=[\"/a\"]\nprofile=\"bun\"\ncontrol=\"shadow\"\n[program.b]\ncommand=[\"/b\"]\nprofile=\"bun\"\ncontrol=\"active\"\n";
    assert_eq!(err(two).1, "one control process at most");
    assert!(
        Manifest::parse(
            "[program.a]\ncommand=[\"/a\"]\nprofile=\"bun\"\ntls=true\ncontrol=\"shadow\"\n"
        )
        .is_err()
    );
}

#[test]
fn strings_and_comments() {
    let m = Manifest::parse("[program.app] # c\ncommand = [\"/bin/a b\", \"x\\\"y\", \"#not comment\"] # c\nprofile = \"bun\"\n").unwrap();
    assert_eq!(
        m.programs[0].process.command,
        ["/bin/a b", "x\"y", "#not comment"]
    );
}

#[test]
fn bun_profile_follows_admission_rules() {
    let p = Profile::named("bun", false).unwrap();
    for n in profile::NEVER {
        assert!(!p.contains(u64::from(profile::number(n).unwrap())), "{n}");
    }
    for (n, owner) in profile::EXCLUSIVE {
        assert!(
            !p.contains(u64::from(profile::number(n).unwrap())),
            "{n} belongs to {owner}"
        );
    }
    // Вызовы трассы Bun — в профиле; блокировки — только с file_locks.
    for n in [
        "read",
        "epoll_pwait2",
        "clone3",
        "accept4",
        "getrandom",
        "futex",
        "memfd_create",
    ] {
        assert_eq!(
            p.check(u64::from(profile::number(n).unwrap()), [0, 0]),
            Verdict::Allow,
            "{n}"
        );
    }
    assert_eq!(
        p.check(72, [3, 6]),
        Verdict::Deny,
        "F_SETLK without file_locks"
    );
    assert_eq!(p.check(72, [3, 4]), Verdict::Allow, "F_SETFL");
    // Запечатанный процесс: блокировку запретила не печать, а профиль.
    assert!(!p.dropped_by_seal(72, [3, 6]), "F_SETLK");
    let listen = u64::from(profile::number("listen").unwrap());
    assert!(p.dropped_by_seal(listen, [3, 6]), "listen");
    assert!(!p.dropped_by_seal(57, [0, 0]), "fork");
    assert_eq!(p.check(73, [0, 0]), Verdict::Deny, "flock");
    // Процесс SSH разбирает пакеты анонима: ни файлов, ни сети, ни памяти.
    let ssh = Profile::ssh();
    assert_eq!(ssh.count(), Some(6));
    assert!(!ssh.exec && !ssh.is_unrestricted());
    assert!(Profile::named("ssh", false).is_none());
    let locks = Profile::named("bun", true).unwrap();
    assert_eq!(locks.check(72, [3, 6]), Verdict::Allow);
    assert_eq!(locks.check(73, [0, 0]), Verdict::Allow);
    assert_eq!(p.check(57, [0, 0]), Verdict::Deny, "fork");
    assert_eq!(p.check(9999, [0, 0]), Verdict::Deny);
    assert_eq!(Profile::unrestricted().check(57, [0, 0]), Verdict::Allow);
}

#[test]
fn http_profile_has_only_its_own_calls() {
    let p = Profile::http(500);
    assert_eq!(p.name, "http");
    assert_eq!(p.count(), Some(6));
    assert!(p.contains(500));
    assert!(!p.exec && !p.file_locks);
    for n in ["write", "epoll_wait", "mmap", "munmap", "exit_group"] {
        assert!(p.contains(u64::from(profile::number(n).unwrap())), "{n}");
    }
    // Каналы процесс читает вызовом ядра, которое следит за ответами.
    assert!(!p.contains(u64::from(profile::number("read").unwrap())));
    assert_eq!(
        p.check(u64::from(profile::number("socket").unwrap()), [0, 0]),
        Verdict::Deny
    );
    // У профиля нет стартовых вызовов: запечатывание ничего не снимает.
    assert!(p.startup_only().is_empty());
    let sealed = p.sealed().unwrap();
    assert_eq!(sealed.count(), p.count());
    assert_eq!(Profile::unrestricted().startup_only().len(), 0);
}

#[test]
fn python_profile_follows_admission_rules() {
    let p = Profile::named("python", false).unwrap();
    let nr = |n: &str| u64::from(profile::number(n).unwrap());
    assert!(!p.exec && p.exec_files, "код — только из файлов выпуска");
    let with = |profile: &str| {
        Manifest::parse(&format!("[program.a]\ncommand = [\"/bin/a\"]\nprofile = \"{profile}\"\njit = true\n"))
    };
    assert!(with("python").unwrap().programs[0].process.profile.exec);
    assert!(with("bun").is_err());
    for n in profile::NEVER {
        assert!(!p.contains(nr(n)), "{n}");
    }
    // Исключительные вызовы — только те, где python среди владельцев.
    for (n, _) in profile::EXCLUSIVE {
        let owned = profile::EXCLUSIVE
            .iter()
            .any(|(m, owner)| m == n && *owner == "python");
        assert_eq!(p.contains(nr(n)), owned, "{n}");
    }
    for n in [
        "socketpair",
        "pipe2",
        "clone3",
        "epoll_pwait",
        "accept4",
        "getrandom",
        "fdatasync",
        "statfs",
    ] {
        assert_eq!(p.check(nr(n), [0, 0]), Verdict::Allow, "{n}");
    }
    // Попытки запустить программу и io_uring — тихий ENOSYS, а не
    // завершение; прочее вне профиля — завершение.
    // Не красные линии тихо отклоняются по одной, с причиной в списке: пробы,
    // без которых библиотека работает дальше.
    let probes = [
        "mseal",
        "pidfd_open",
        "alarm",
        "mbind",
        "memfd_create",
    ];
    for n in profile::PYTHON_QUIET {
        assert!(
            profile::NEVER.contains(n) || probes.contains(n),
            "{n}: тихий отказ — красным линиям и перечисленным пробам"
        );
        assert_eq!(p.check(nr(n), [0, 0]), Verdict::Quiet, "{n}");
    }
    // За файлами выпуска следить можно каждой программе.
    for name in ["bun", "node", "php", "python", "ruby", "go", "cgo", "native", "frankenphp", "mariadb"] {
        let p = Profile::named(name, false).unwrap();
        for n in ["inotify_init", "inotify_init1", "inotify_add_watch", "inotify_rm_watch"] {
            assert_eq!(p.check(nr(n), [0, 0]), Verdict::Allow, "{name}: {n}");
        }
    }
    for n in ["fanotify_init", "ptrace", "mount", "flock"] {
        assert_eq!(p.check(nr(n), [0, 0]), Verdict::Deny, "{n}");
    }
    assert_eq!(
        p.check(72, [3, 6]),
        Verdict::Deny,
        "F_SETLK without file_locks"
    );
    let locks = Profile::named("python", true).unwrap();
    assert_eq!(locks.check(72, [3, 6]), Verdict::Allow);
    // Печать снимает стартовые вызовы, тихий отказ остаётся.
    let sealed = p.sealed().unwrap();
    assert_eq!(
        sealed.count().unwrap() + profile::PYTHON_STARTUP_ONLY.len() as u32,
        p.count().unwrap()
    );
    assert_eq!(sealed.check(nr("listen"), [0, 0]), Verdict::Deny);
    assert_eq!(sealed.check(nr("ioctl"), [0, 0]), Verdict::Allow);
    assert_eq!(sealed.check(nr("vfork"), [0, 0]), Verdict::Quiet);
    // У других профилей тихих отказов нет.
    let bun = Profile::named("bun", false).unwrap();
    assert_eq!(bun.check(nr("io_uring_setup"), [0, 0]), Verdict::Deny);
    assert!(!Profile::unrestricted().is_quiet(nr("vfork")));
    // Манифест с профилем python разбирается.
    let m = Manifest::parse(
        "[program.api]\ncommand = [\"/usr/bin/python3.12\", \"/app/serve.py\"]\nprofile = \"python\"\nport = 3000\nfile_locks = true\nseal = true\n",
    )
    .unwrap();
    assert_eq!(m.programs[0].process.profile.name, "python");
}

#[test]
fn tls_profile_is_narrow() {
    let p = Profile::named("tls", false).unwrap();
    let bun = Profile::named("bun", false).unwrap();
    assert!(!p.exec && bun.exec, "исполняемую память создаёт только JIT");
    for n in p.numbers() {
        assert!(bun.contains(n), "{:?} не из профиля bun", profile::name(n));
    }
    let nr = |n: &str| u64::from(profile::number(n).unwrap());
    // Ни записи в дерево файлов, ни потоков, ни анонимных файлов.
    for n in [
        "link",
        "linkat",
        "symlink",
        "symlinkat",
        "rename",
        "renameat2",
        "unlink",
        "mkdir",
        "truncate",
        "ftruncate",
        "pwrite64",
        "clone",
        "clone3",
        "memfd_create",
        "kill",
    ] {
        assert!(!p.contains(nr(n)), "{n}");
    }
    let sealed = p.sealed().unwrap();
    assert!(!sealed.exec);
    for n in ["bind", "listen"] {
        assert!(p.contains(nr(n)) && !sealed.contains(nr(n)), "{n}");
    }
    for n in ["accept4", "connect", "openat", "rt_sigreturn", "getrandom"] {
        assert!(sealed.contains(nr(n)), "{n}");
    }
}

/// Программы WS-OS с потоками и файлами: без исполняемой памяти, процессов и
/// анонимных файлов.
#[test]
fn wsos_profile_has_threads_and_files_but_no_code() {
    let p = Profile::named("wsos", false).unwrap();
    let tls = Profile::named("tls", false).unwrap();
    assert!(!p.exec && !p.exec_files);
    assert!(tls.numbers().all(|n| p.contains(n)));
    let nr = |n: &str| u64::from(profile::number(n).unwrap());
    for n in profile::WSOS {
        assert!(p.contains(nr(n)) && !tls.contains(nr(n)), "{n}");
    }
    for n in ["execve", "fork", "vfork", "memfd_create", "ptrace", "kill", "pwrite64", "symlink", "link", "io_uring_setup"] {
        assert!(!p.contains(nr(n)), "{n}");
    }
    let sealed = p.sealed().unwrap();
    assert!(!sealed.exec && !sealed.contains(nr("listen")));
    for n in ["clone3", "rseq", "set_robust_list", "bind", "poll", "rename"] {
        assert!(sealed.contains(nr(n)), "{n}: нужен и после старта");
    }
}

#[test]
fn names_table_is_consistent() {
    let mut seen = std::collections::HashSet::new();
    for (n, s) in profile::NAMES {
        assert!(seen.insert(*n), "duplicate number {n}");
        assert_eq!(profile::number(s), Some(*n));
    }
    assert_eq!(profile::name(0), Some("read"));
    assert_eq!(profile::name(441), Some("epoll_pwait2"));
    assert_eq!(profile::number("socketpair"), Some(53));
    assert_eq!(profile::number("pipe2"), Some(293));
}

/// На Linux номер процессора отдаёт vDSO, и трассы вызова не видят, а
/// нативные модули (uvloop, gRPC, InnoDB) зовут его в любой среде.
#[test]
fn every_runtime_may_ask_for_its_cpu() {
    let nr = |n: &str| u64::from(profile::number(n).unwrap());
    for name in ["bun", "python", "node", "php", "cgo", "native", "frankenphp", "ruby", "mariadb"] {
        let p = Profile::named(name, false).unwrap();
        assert!(p.contains(nr("getcpu")), "{name}");
        assert!(p.sealed().unwrap().contains(nr("getcpu")), "{name}, под печатью");
    }
}

#[test]
fn check_on_samples() {
    wsos_manifest::check::run(FULL.as_bytes());
    for i in 0..FULL.len() {
        wsos_manifest::check::run(&FULL.as_bytes()[..i]);
    }
}

#[test]
fn response_cache_budget() {
    let app = "[program.app]\ncommand = [\"/bin/x\"]\nprofile = \"bun\"\nport = 3000\n";
    assert_eq!(Manifest::parse(app).unwrap().cache_mib, None);
    assert_eq!(
        Manifest::parse(&format!("cache_mib = 0\n{app}"))
            .unwrap()
            .cache_mib,
        Some(0)
    );
    assert_eq!(
        Manifest::parse(&format!("cache_mib = 64\n{app}"))
            .unwrap()
            .cache_mib,
        Some(64)
    );
    assert_eq!(
        err(&format!("cache_mib = 5000\n{app}")),
        (1, "cache_mib: 0..4096")
    );
}

#[test]
fn data_format_label() {
    let app = "[program.app]\ncommand = [\"/bin/x\"]\nprofile = \"bun\"\nport = 3000\n";
    assert_eq!(Manifest::parse(app).unwrap().data_format, None);
    assert_eq!(
        Manifest::parse(&format!("data_format = 3\n{app}"))
            .unwrap()
            .data_format,
        Some(3)
    );
    assert_eq!(
        err(&format!("data_format = 0\n{app}")),
        (1, "data_format: 1..4294967294")
    );
    assert_eq!(
        err(&format!("data_format = 4294967296\n{app}")),
        (1, "data_format: 1..4294967294")
    );
    assert_eq!(
        err(&format!("data_format = \"2\"\n{app}")),
        (1, "expected an integer")
    );
}

#[test]
fn release_target_names_servers() {
    let app = "[program.a]\ncommand = [\"/bin/a\"]\nprofile = \"unrestricted\"\n";
    assert!(Manifest::parse(app).unwrap().release_target.is_empty());
    let m = Manifest::parse(&format!("release_target = [\"web-1\", \"prod\"]\n{app}")).unwrap();
    for bad in ["[]", "[\"a b\"]", "[\"\"]"] {
        let e = err(&format!("release_target = {bad}\n{app}"));
        assert_eq!(e.0, 1, "{bad}");
    }
    let refused = |own, target| wsos_manifest::target_refusal(own, target);
    assert_eq!(refused(None, &[]), None);
    assert_eq!(refused(Some("db-1 prod\n"), &m.release_target), None);
    let why = refused(Some("staging"), &m.release_target).unwrap();
    assert_eq!(why, "the release is for web-1, prod, and this server is staging");
    // Не сказано, чей сервер или чей выпуск, — отказ, если сказала вторая сторона.
    assert!(refused(None, &m.release_target).unwrap().contains("has no name"));
    assert!(refused(Some(" \n"), &m.release_target).is_some());
    assert!(refused(Some("prod"), &[]).unwrap().contains("names no server"));
}

#[test]
fn release_epoch_label() {
    let app = "[program.app]\ncommand = [\"/bin/x\"]\nprofile = \"bun\"\nport = 3000\n";
    assert_eq!(Manifest::parse(app).unwrap().release_epoch, None);
    assert_eq!(
        Manifest::parse(&format!("release_epoch = 3\n{app}"))
            .unwrap()
            .release_epoch,
        Some(3)
    );
    assert_eq!(
        err(&format!("release_epoch = 0\n{app}")),
        (1, "release_epoch: 1..4294967294")
    );
    assert_eq!(
        err(&format!("release_epoch = 4294967295\n{app}")),
        (1, "release_epoch: 1..4294967294")
    );
    assert_eq!(
        err(&format!("release_epoch = 4294967296\n{app}")),
        (1, "release_epoch: 1..4294967294")
    );
    assert_eq!(
        err(&format!("release_epoch = \"2\"\n{app}")),
        (1, "expected an integer")
    );
}

#[test]
fn gateway_limits() {
    let app = "[program.app]\ncommand = [\"/bin/x\"]\nprofile = \"bun\"\nport = 3000\n";
    assert_eq!(
        Manifest::parse(app).unwrap().gateway,
        wsos_manifest::GatewayLimits::default()
    );
    let m = Manifest::parse(&format!(
        "gateway_rate_per_ip = 50\ngateway_burst_per_ip = 100\ngateway_conns_per_ip = 8\ngateway_limit_max = 16\n\
         gateway_queue_wait_ms = 500\ngateway_deadline_ms = 3000\n{app}"
    ))
    .unwrap();
    let g = m.gateway;
    assert_eq!(
        (
            g.rate_per_ip,
            g.burst_per_ip,
            g.conns_per_ip,
            g.limit_max,
            g.queue_wait_ms,
            g.deadline_ms
        ),
        (
            Some(50),
            Some(100),
            Some(8),
            Some(16),
            Some(500),
            Some(3000)
        )
    );
    assert_eq!(
        Manifest::parse(&format!("gateway_deadline_ms = 0\n{app}"))
            .unwrap()
            .gateway
            .deadline_ms,
        Some(0)
    );
    assert_eq!(
        err(&format!("gateway_deadline_ms = 50\n{app}")),
        (1, "gateway_deadline_ms: 0 (off) or 100..600000")
    );
    assert_eq!(
        err(&format!("gateway_limit_max = 5000\n{app}")),
        (1, "gateway_limit_max: 4..4096")
    );
    assert_eq!(
        err(&format!("gateway_rate_per_ip = 5\n{app}")),
        (1, "gateway_rate_per_ip: 20..1000000")
    );
    assert_eq!(
        err(&format!("gateway_conns_per_ip = 0\n{app}")),
        (1, "gateway_conns_per_ip: 1..4096")
    );
    assert_eq!(
        err(&format!(
            "gateway_rate_per_ip = 500\ngateway_burst_per_ip = 100\n{app}"
        )),
        (0, "gateway_burst_per_ip below gateway_rate_per_ip")
    );
}

/// Ответ DNS: вопрос `name`, записи (владелец, тип, данные), TTL 300.
fn dns_reply(name: &str, records: &[(&str, u16, Vec<u8>)], flags: u16) -> Vec<u8> {
    fn enc(n: &str) -> Vec<u8> {
        let mut v = Vec::new();
        for l in n.split('.') {
            v.push(l.len() as u8);
            v.extend_from_slice(l.as_bytes());
        }
        v.push(0);
        v
    }
    let mut m = vec![0x12, 0x34];
    m.extend_from_slice(&flags.to_be_bytes());
    m.extend_from_slice(&[0, 1]);
    m.extend_from_slice(&(records.len() as u16).to_be_bytes());
    m.extend_from_slice(&[0, 0, 0, 0]);
    m.extend(enc(name));
    m.extend_from_slice(&[0, 1, 0, 1]);
    for (owner, rtype, data) in records {
        if *owner == name {
            m.extend_from_slice(&[0xC0, 12]); // сжатие: имя вопроса
        } else {
            m.extend(enc(owner));
        }
        m.extend_from_slice(&rtype.to_be_bytes());
        m.extend_from_slice(&[0, 1, 0, 0, 1, 44]);
        m.extend_from_slice(&(data.len() as u16).to_be_bytes());
        m.extend_from_slice(data);
    }
    m
}

#[test]
fn dns_answers() {
    use wsos_manifest::dns::answers;
    let cname = {
        let mut v = Vec::new();
        for l in ["edge", "cdn", "net"] {
            v.push(l.len() as u8);
            v.extend_from_slice(l.as_bytes());
        }
        v.push(0);
        v
    };
    let m = dns_reply(
        "API.Example.com",
        &[
            ("API.Example.com", 5, cname),
            ("edge.cdn.net", 1, vec![93, 184, 216, 34]),
            ("other.net", 1, vec![6, 6, 6, 6]),
            ("other.net", 28, vec![6; 16]),
            ("edge.cdn.net", 16, vec![0; 16]),
        ],
        0x8180,
    );
    assert_eq!(
        answers(&m).unwrap(),
        vec![(
            "api.example.com".to_string(),
            [93, 184, 216, 34].into(),
            300
        )]
    );
    // Запись чужого класса — не адрес; вопрос ответа связывается с запросом.
    let mut chaos = dns_reply(
        "a.example.com",
        &[("a.example.com", 1, vec![1, 2, 3, 4])],
        0x8180,
    );
    let at = chaos.len() - 4 - 2 - 4 - 1;
    assert_eq!(answers(&chaos).unwrap().len(), 1);
    chaos[at] = 3;
    assert_eq!(answers(&chaos).unwrap(), vec![]);
    {
        use wsos_manifest::dns::question;
        let ask = dns_reply("A.example.com", &[], 0x0100);
        let reply = dns_reply("a.Example.com", &[], 0x8180);
        let q = question(&ask, false).unwrap();
        assert_eq!(q.name, "a.example.com");
        assert_eq!(question(&reply, true), Some(q.clone()));
        assert_eq!(question(&ask, true), None);
        assert_eq!(question(&reply, false), None);
        let mut other = reply.clone();
        other[1] ^= 1;
        assert_ne!(question(&other, true), Some(q));
        for n in 0..ask.len() {
            let _ = question(&ask[..n], false);
        }
    }
    // AAAA; испорченная длина не принимается за адрес.
    let v6: std::net::Ipv6Addr = "2001:db8::5".parse().unwrap();
    let six = dns_reply(
        "a.example.com",
        &[
            ("a.example.com", 28, v6.octets().to_vec()),
            ("a.example.com", 28, vec![1, 2, 3, 4]),
        ],
        0x8180,
    );
    assert_eq!(
        answers(&six).unwrap(),
        vec![("a.example.com".to_string(), v6.into(), 300)]
    );
    // Не ответ (QR = 0), ошибка (NXDOMAIN), обрезанное сообщение.
    let a = dns_reply(
        "a.example.com",
        &[("a.example.com", 1, vec![1, 2, 3, 4])],
        0x0100,
    );
    assert_eq!(answers(&a), None);
    let a = dns_reply(
        "a.example.com",
        &[("a.example.com", 1, vec![1, 2, 3, 4])],
        0x8183,
    );
    assert_eq!(answers(&a), None);
    let a = dns_reply(
        "a.example.com",
        &[("a.example.com", 1, vec![1, 2, 3, 4])],
        0x8180,
    );
    for n in 0..a.len() {
        let _ = answers(&a[..n]);
    }
    assert_eq!(answers(&a[..a.len() - 1]), None);
    // Петля сжатия не зацикливает разбор.
    let mut l = a.clone();
    l[12] = 0xC0;
    l[13] = 12;
    assert_eq!(answers(&l), None);
}

/// Сделанное с консоли, пока том был заперт, ложится поверх прочитанного с
/// тома: повтор не удваивается, а неподтверждённое отделимо.
#[test]
fn overlay_carries_console_changes() {
    use wsos_manifest::overlay::{Change, Lists, MAX_CHANGES, Target};
    let m = Manifest::parse(
        "ssh_allow = [\"203.0.113.0/24\"]\n\
         [program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\nport = 3000\n",
    )
    .unwrap();
    let change = |line: &str| Change::parse(line).unwrap();
    let stored = change("allow app add 192.0.2.0/24");
    let confirmed = [stored.clone(), change("allow app add 192.0.2.7")];
    let waiting = [confirmed.as_slice(), &[change("allow ssh add 198.51.100.7")]].concat();

    let base = Lists::from_manifest(&m);
    let mut lists = base.clone();
    lists.apply(&stored).unwrap();
    let mut changes = vec![stored.clone()];
    assert!(!lists.clone().carry(&base, &mut changes, &[stored]), "уже есть");
    assert!(lists.carry(&base, &mut changes, &confirmed));
    assert_eq!(changes, confirmed);

    let before = lists.clone();
    assert!(lists.carry(&base, &mut changes, &waiting));
    assert_eq!(changes, waiting);
    let new = [198, 51, 100, 7].into();
    assert!(lists.admits(&Target::Ssh, new) && !before.admits(&Target::Ssh, new));

    // Больше предела список не растёт: лишнее при загрузке не прочлось бы.
    let toggle = [change("allow app add 192.0.2.9"), change("allow app del 192.0.2.9")];
    let many = vec![toggle; MAX_CHANGES / 2].concat();
    let full = lists.clone();
    assert!(lists.carry(&base, &mut changes, &many));
    assert!(changes.len() <= MAX_CHANGES && lists == full);
    let mut again = base.clone();
    assert!(!again.carry(&base, &mut Vec::new(), &[]));
    assert!(changes.iter().all(|c| again.apply(c).is_ok()) && again == full);
}

#[test]
fn overlay_changes() {
    use wsos_manifest::overlay::{Change, Lists, NOT_IN_MANIFEST, Target, render};
    let m = Manifest::parse(
        "ssh_allow = [\"203.0.113.0/24\"]\n\
         [program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\nport = 3000\noutbound = [\"dns\", \"10.1.0.5:5432\", \"10.2.0.5:5432\"]\n\
         [program.worker]\ncommand = [\"/bin/w\"]\nprofile = \"bun\"\n\
         [job.migrate]\ncommand = [\"/bin/m\"]\nprofile = \"bun\"\nbefore = \"app\"\noutbound = [\"10.1.0.5:5432\", \"10.2.0.5:5432\"]\n",
    )
    .unwrap();
    let mut l = Lists::from_manifest(&m);
    let base = l.fingerprint();
    // Консоль сужает исходящие (оба адреса БД — в манифесте) и возвращает
    // удалённое правило манифеста; белые списки портов — в обе стороны.
    let lines = "outbound app del 10.1.0.5:5432\noutbound app del 10.2.0.5:5432\noutbound app add 10.2.0.5:5432\n\
                 outbound migrate del 10.1.0.5:5432\n\
                 allow ssh add 198.51.100.7\nallow app add 192.0.2.0/24\n";
    let mut applied = Vec::new();
    for line in lines.lines() {
        let c = Change::parse(line).unwrap();
        l.apply(&c).unwrap();
        applied.push(c);
    }
    assert_eq!(
        l.outbound("app").unwrap(),
        &vec![Rule::Dns, Rule::parse("10.2.0.5:5432").unwrap()]
    );
    assert_eq!(
        l.outbound("migrate").unwrap(),
        &vec![Rule::parse("10.2.0.5:5432").unwrap()]
    );
    assert!(
        l.admits(&Target::Ssh, [198, 51, 100, 7].into())
            && l.admits(&Target::Ssh, [203, 0, 113, 9].into())
    );
    assert!(!l.admits(&Target::Ssh, [198, 51, 100, 8].into()));
    // Консоль не открывает порт всем (аудит 2026-12-14, п. 3.4).
    for wide in [
        "allow ssh add 0.0.0.0/0",
        "allow ssh add 128.0.0.0/1",
        "allow http add ::/0",
        "allow app add 2000::/3",
    ] {
        let c = Change::parse(wide).unwrap();
        assert!(l.clone().apply(&c).is_err(), "{wide}");
    }
    l.clone()
        .apply(&Change::parse("allow ssh add 10.0.0.0/8").unwrap())
        .unwrap();
    // Порт приложения был открыт всем, теперь — только сеть из изменения.
    assert!(
        l.admits(&Target::Program("app".into()), [192, 0, 2, 1].into())
            && !l.admits(&Target::Program("app".into()), [1, 2, 3, 4].into())
    );
    // Файл изменений: после перезагрузки с тем же манифестом — те же списки.
    let text = render(base, None, &applied);
    let mut again = Lists::from_manifest(&m);
    let (applied2, skipped2) = again.replay(&text, None);
    assert!(skipped2.is_empty(), "{skipped2:?}");
    assert_eq!(applied2, applied);
    assert_eq!(again, l);

    // Отказы: список не меняется.
    let before = l.clone();
    let mut no = |line: &str| l.apply(&Change::parse(line).unwrap()).unwrap_err();
    assert_eq!(no("allow ssh add 198.51.100.7"), "already in the list");
    assert_eq!(no("allow ssh del 10.0.0.0/8"), "not in the list");
    assert_eq!(
        no("allow worker add 10.0.0.0/8"),
        "no such program with an external port in the manifest"
    );
    assert_eq!(
        no("outbound nobody add 10.0.0.1:80"),
        "no such program or job in the manifest"
    );
    // Новое исходящее правило — только выпуском, у программы и у задания.
    assert_eq!(no("outbound app add 10.3.0.5:5432"), NOT_IN_MANIFEST);
    assert_eq!(no("outbound app add *:443"), NOT_IN_MANIFEST);
    assert_eq!(no("outbound worker add dns"), NOT_IN_MANIFEST);
    // Правило другой программы — не своё.
    assert_eq!(no("outbound migrate add dns"), NOT_IN_MANIFEST);
    assert_eq!(l, before);
    // Последнюю сеть не удалить: порт открылся бы всем.
    l.apply(&Change::parse("allow ssh del 203.0.113.0/24").unwrap())
        .unwrap();
    assert_eq!(
        l.apply(&Change::parse("allow ssh del 198.51.100.7").unwrap()),
        Err("the last network: without a list the port is open to everyone; add another one first")
    );
    // Разбор.
    assert!(
        Change::parse("allow ssh add 10.0.0.1/8").is_err(),
        "host bits"
    );
    assert!(Change::parse("outbound app add *:*").is_err());
    assert!(
        Change::parse("outbound app add db.example").is_err(),
        "name without a port"
    );
    assert!(Change::parse("allow ssh put 10.0.0.0/8").is_err());
    assert!(Change::parse("allow ssh add").is_err());
    // Новый манифест: строки, которым там не место, пропускаются; SSH и
    // сервер ядра — из манифеста (развёртывание возвращает доступ).
    let m2 = Manifest::parse("[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\nport = 3000\noutbound = [\"dns\"]\n").unwrap();
    let mut l2 = Lists::from_manifest(&m2);
    let (_, skipped) = l2.replay(&text, None);
    let reasons: Vec<&str> = skipped.iter().map(|(_, r)| *r).collect();
    assert_eq!(
        reasons,
        [
            "not in the list",
            "not in the list",
            NOT_IN_MANIFEST,
            "no such program or job in the manifest",
            "the manifest changed: SSH and HTTP lists come from it"
        ]
    );
    assert_eq!(l2.outbound("app").unwrap(), &vec![Rule::Dns]);
    assert!(l2.ssh.is_empty());
    assert!(!l2.admits(&Target::Program("app".into()), [1, 2, 3, 4].into()));
}

#[test]
fn overlay_console_only_narrows_outbound() {
    use wsos_manifest::overlay::{Lists, NOT_IN_MANIFEST, render};
    let m = Manifest::parse(
        "ssh_allow = [\"203.0.113.0/24\"]\n[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\nport = 3000\noutbound = [\"dns\", \"db.internal:5432\"]\n",
    )
    .unwrap();
    let l = Lists::from_manifest(&m);
    // Отпечаток — как у прежней структуры из четырёх списков: файлы,
    // записанные до поля manifest_outbound, считаются сделанными для того же
    // манифеста (изменения SSH не теряются).
    let old = format!(
        "Lists {{ ssh: {:?}, http: {:?}, programs: {:?}, outbound: {:?} }}",
        l.ssh, l.http, l.programs, l.outbound
    );
    let fnv = old.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    assert_eq!(l.fingerprint(), fnv);
    // Файл со старой строкой add нового адреса (сделан до решения или
    // украденным ключом): при загрузке пропускается, остальное действует.
    let text = format!(
        "# base {:016x}\noutbound app add 198.51.100.66:443\nallow ssh add 198.51.100.7\noutbound app del dns\noutbound app add dns\n",
        l.fingerprint()
    );
    let mut again = l.clone();
    let (applied, skipped) = again.replay(&text, None);
    assert_eq!(
        skipped,
        vec![(
            String::from("outbound app add 198.51.100.66:443"),
            NOT_IN_MANIFEST
        )]
    );
    assert_eq!(applied.len(), 3);
    assert_eq!(
        again.outbound("app").unwrap(),
        &vec![Rule::parse("db.internal:5432").unwrap(), Rule::Dns]
    );
    assert!(again.admits(
        &wsos_manifest::overlay::Target::Ssh,
        [198, 51, 100, 7].into()
    ));
    // То, что применилось, снова записывается без пропущенной строки.
    assert!(!render(l.fingerprint(), None, &applied).contains("198.51.100.66"));
}

#[test]
fn overlay_reset_label() {
    use wsos_manifest::overlay::{Change, Lists, render};
    let m = Manifest::parse(
        "rules_reset = \"2026-12-05\"\n[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\nport = 3000\noutbound = [\"dns\"]\n",
    )
    .unwrap();
    assert_eq!(m.rules_reset.as_deref(), Some("2026-12-05"));
    let l = Lists::from_manifest(&m);
    let c = vec![Change::parse("outbound app del dns").unwrap()];
    // Та же метка — изменения действуют.
    let text = render(l.fingerprint(), m.rules_reset.as_deref(), &c);
    let mut same = l.clone();
    assert_eq!(same.replay(&text, Some("2026-12-05")).0, c);
    // Новая метка в образе — все изменения отброшены.
    let mut fresh = l.clone();
    let (applied, skipped) = fresh.replay(&text, Some("2026-12-06"));
    assert!(applied.is_empty());
    assert_eq!(
        skipped,
        vec![(
            String::from("outbound app del dns"),
            "rules_reset of the manifest is new: changes dropped"
        )]
    );
    assert_eq!(fresh, l);
    // Метка появилась в манифесте позже, чем сделаны изменения, — тоже сброс.
    let old = render(l.fingerprint(), None, &c);
    assert!(l.clone().replay(&old, Some("2026-12-05")).0.is_empty());
    // Без метки в манифесте — как раньше.
    assert_eq!(l.clone().replay(&old, None).0, c);
    assert_eq!(
        err("rules_reset = \"a b\"\n"),
        (1, "rules_reset: 1..64 printable characters without spaces")
    );
}

#[test]
fn rule_display_roundtrip() {
    for r in [
        "dns",
        "10.1.0.5:5432",
        "10.1.0.0/16:5432",
        "10.1.0.0/16:*",
        "*:443",
        "api.example.com:443",
        "1.2.3.4:*",
    ] {
        let rule = Rule::parse(r).unwrap();
        assert_eq!(rule.to_string(), r);
        assert_eq!(Rule::parse(&rule.to_string()), Some(rule));
    }
}

#[test]
fn signal_thresholds() {
    use wsos_manifest::signals::{Change, Policy, apply, render, replay};
    let m = Manifest::parse("[signal.login-failed]\nsoft_at = 5\nhard_at = 20\nwindow_s = 300\n")
        .unwrap();
    let p = m.signals.get("login-failed").unwrap();
    assert_eq!(
        (p.window_s, p.soft_at, p.hard_at, p.soft_ttl_s),
        (300, 5, 20, 600)
    );
    assert_eq!(*m.signals.get("bad-request").unwrap(), Policy::DEFAULT);
    for bad in [
        "[signal.nope]\nsoft_at = 1\n",
        "[signal.login-failed]\nhard_at = 5\n",
        "[signal.login-failed]\nwindow_s = 5\n",
        "[signal.login-failed]\nsoft_ttl_s = 0\n",
        "[signal.login-failed]\nfoo = 1\n",
    ] {
        assert!(Manifest::parse(bad).is_err(), "{bad}");
    }
    // 0 — порог выключен.
    let off = Manifest::parse("[signal.bad-request]\nsoft_at = 0\nhard_at = 0\n").unwrap();
    assert_eq!(off.signals.get("bad-request").unwrap().hard_at, 0);

    // С консоли: изменение поверх манифеста, файл, перезагрузка.
    let base = &m.signals;
    let mut p = base.clone();
    let mut changes = Vec::new();
    apply(
        &mut p,
        &mut changes,
        Change::parse("signal login-failed soft_at 8", base).unwrap(),
    )
    .unwrap();
    apply(
        &mut p,
        &mut changes,
        Change::parse("signal login-failed soft_at 9", base).unwrap(),
    )
    .unwrap();
    assert_eq!(
        changes.len(),
        1,
        "a later change of the same key replaces the earlier"
    );
    assert!(
        apply(
            &mut p,
            &mut changes,
            Change::parse("signal login-failed soft_at 30", base).unwrap()
        )
        .is_err()
    );
    assert!(Change::parse("signal login-failed nope 1", base).is_err());
    // Назад к значению манифеста — изменения нет.
    let mut q = p.clone();
    let mut c2 = changes.clone();
    apply(
        &mut q,
        &mut c2,
        Change::parse("signal login-failed soft_at 5", base).unwrap(),
    )
    .unwrap();
    assert!(c2.is_empty());
    let text = render(Some("r1"), &changes);
    let (again, applied, skipped) = replay(base, &text, Some("r1"));
    assert_eq!(
        (again.clone(), applied.len(), skipped.len()),
        (p.clone(), 1, 0)
    );
    // Новый образ поменял это значение сам — его значение действует.
    let m2 = Manifest::parse("[signal.login-failed]\nsoft_at = 6\nhard_at = 20\nwindow_s = 300\n")
        .unwrap();
    let (newer, applied, skipped) = replay(&m2.signals, &text, Some("r1"));
    assert_eq!(
        (
            newer.get("login-failed").unwrap().soft_at,
            applied.len(),
            skipped.len()
        ),
        (6, 0, 1)
    );
    // Новая метка — всё отброшено.
    let (fresh, applied, _) = replay(base, &text, Some("r2"));
    assert_eq!((fresh, applied.len()), (base.clone(), 0));
}

#[test]
fn static_network() {
    let m = Manifest::parse("ipv4_address = \"203.0.113.10/32\"\nipv4_gateway = \"172.31.1.1\"\ndns = [\"185.12.64.1\", \"185.12.64.2\"]\ndhcp = false\n").unwrap();
    assert_eq!(m.network.address, Some(([203, 0, 113, 10], 32)));
    assert_eq!(m.network.gateway, Some([172, 31, 1, 1]));
    assert_eq!(m.network.dns.len(), 2);
    assert!(!m.network.dhcp);
    let d = Manifest::parse("").unwrap();
    assert!(d.network.dhcp && d.network.address.is_none());
    // Адрес с битами узла — это адрес машины, не сеть.
    assert_eq!(
        Manifest::parse("ipv4_address = \"10.1.2.3/24\"\n")
            .unwrap()
            .network
            .address,
        Some(([10, 1, 2, 3], 24))
    );
    for bad in [
        "dhcp = false\n",
        "ipv4_gateway = \"10.0.0.1\"\n",
        "ipv4_address = \"10.1.2.3\"\n",
        "ipv4_address = \"10.1.2.3/33\"\n",
        "ipv4_address = \"10.1.2.3/024\"\n",
        "ipv4_address = \"10.1.2.3/0\"\n",
        "ipv4_address = \"10.1.2.3/24\"\ndns = []\n",
        "ipv4_address = \"10.1.2.3/24\"\ndns = [\"1.1.1.1\", \"1.1.1.2\", \"1.1.1.3\", \"1.1.1.4\", \"1.1.1.5\"]\n",
    ] {
        assert!(Manifest::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn ipv6_networks_and_rules() {
    let net = Cidr::parse("2001:db8::/32").unwrap();
    assert!(
        net.contains("2001:db8:ffff::1".parse().unwrap())
            && !net.contains("2001:db9::1".parse().unwrap())
    );
    // Семейства не смешиваются; адрес IPv4 в записи IPv6 — адрес IPv4.
    let (all4, all6) = (
        Cidr::parse("0.0.0.0/0").unwrap(),
        Cidr::parse("::/0").unwrap(),
    );
    assert!(all6.contains("2001:db8::1".parse().unwrap()) && !all6.contains([1, 2, 3, 4].into()));
    assert!(all4.contains([1, 2, 3, 4].into()) && !all4.contains("2001:db8::1".parse().unwrap()));
    assert!(
        all4.contains("::ffff:1.2.3.4".parse().unwrap())
            && !all6.contains("::ffff:1.2.3.4".parse().unwrap())
    );
    for bad in [
        "2001:db8::1/64",
        "::/129",
        "::/064",
        "::/",
        "fe80::1%eth0",
        "[::1]",
        "::ffff:1.2.3.4",
        "1::2::3",
    ] {
        assert!(Cidr::parse(bad).is_none(), "{bad}");
    }
    // Отпечаток сохранённых на томе изменений считается от этого текста:
    // для IPv4 он не должен измениться.
    assert_eq!(
        format!("{:?}", Cidr::parse("10.1.0.0/16").unwrap()),
        "Cidr { addr: [10, 1, 0, 0], prefix: 16 }"
    );

    let none = |_: &str, _: IpAddr| false;
    let dns: [IpAddr; 1] = ["fec0::3".parse().unwrap()];
    assert!(Rule::Dns.allows("fec0::3".parse().unwrap(), 53, &dns, &none));
    for (text, ip, port, ok) in [
        ("[2001:db8::5]:443", "2001:db8::5", 443, true),
        ("[2001:db8::5]:443", "2001:db8::6", 443, false),
        ("[2001:db8::5]:443", "2001:db8::5", 80, false),
        ("[2001:db8::/32]:*", "2001:db8:1::7", 5432, true),
        ("*:80", "2001:db8::5", 80, true),
        ("0.0.0.0/0:80", "2001:db8::5", 80, false),
    ] {
        let r = Rule::parse(text).unwrap();
        assert_eq!(
            r.allows(ip.parse().unwrap(), port, &[], &none),
            ok,
            "{text} {ip}"
        );
        assert_eq!(Rule::parse(&r.to_string()).unwrap(), r);
    }
    for bad in [
        "2001:db8::5:443",
        "2001:db8::/32:443",
        "[2001:db8::5]",
        "[2001:db8::5:443",
        "[1.2.3.4]:80",
        "[]:80",
        "[2001:db8::]/32:80",
    ] {
        assert_eq!(Rule::parse(bad), None, "{bad}");
    }
}

#[test]
fn network_ipv6_and_extra() {
    let m = Manifest::parse(
        "ipv4_address = \"203.0.113.10/24\"\nipv4_extra = [\"198.51.100.7\", \"203.0.113.11/24\"]\n\
         ipv6_address = \"2001:db8::1/64\"\nipv6_gateway = \"fe80::1\"\nipv6_extra = [\"2001:db8::2\"]\ndns = [\"185.12.64.1\", \"2a01:4ff:ff00::add:1\"]\n",
    )
    .unwrap()
    .network;
    assert_eq!(m.extra, [([198, 51, 100, 7], 32), ([203, 0, 113, 11], 24)]);
    assert_eq!(m.address6, Some(("2001:db8::1".parse().unwrap(), 64)));
    assert_eq!(m.gateway6, Some("fe80::1".parse().unwrap()));
    assert_eq!(m.extra6, [("2001:db8::2".parse().unwrap(), 128)]);
    assert!(m.ipv6() && !m.slaac && m.dns[1].is_ipv6());
    // SLAAC — по умолчанию, пока нет своего адреса; без всего IPv6 выключен.
    let net = |t: &str| Manifest::parse(t).unwrap().network;
    assert!(net("").slaac && net("").ipv6());
    assert!(!net("slaac = false\n").ipv6());
    assert!(net("ipv6_address = \"2001:db8::1/64\"\nslaac = true\n").slaac);
    // Маршрутизатор SLAAC: link-local, только вместе со SLAAC.
    assert_eq!(net("").slaac_router, None);
    assert_eq!(
        net("slaac_router = \"fe80::1\"\n").slaac_router,
        Some("fe80::1".parse().unwrap())
    );
    // Дополнительный адрес не требует статического основного.
    assert!(net("ipv4_extra = [\"198.51.100.7\"]\n").dhcp);
    // Машина только с IPv6.
    assert!(!net("ipv6_address = \"2001:db8::1/64\"\ndhcp = false\n").dhcp);
    assert!(!net("slaac = true\ndhcp = false\n").dhcp);
    for bad in [
        "slaac = false\ndhcp = false\n",
        "ipv6_gateway = \"fe80::1\"\n",
        "ipv6_address = \"2001:db8::1\"\n",
        "ipv6_address = \"2001:db8::1/0\"\n",
        "ipv6_address = \"fe80::1/64\"\n",
        "ipv6_address = \"::1/128\"\n",
        "ipv6_address = \"::ffff:1.2.3.4/96\"\n",
        "ipv6_address = \"2001:db8::1/64\"\nipv6_gateway = \"ff02::1\"\n",
        "ipv6_address = \"2001:db8::1/64\"\nipv6_extra = [\"2001:db8::1\"]\n",
        "ipv6_extra = []\n",
        "ipv4_extra = [\"127.0.0.1\"]\n",
        "ipv4_extra = [\"224.0.0.1\"]\n",
        "ipv4_extra = [\"1.2.3.4\", \"1.2.3.4\"]\n",
        "ipv4_extra = [\"1.1.1.1\", \"1.1.1.2\", \"1.1.1.3\", \"1.1.1.4\", \"1.1.1.5\"]\n",
        "ipv4_address = \"1.2.3.4/24\"\nipv4_extra = [\"1.2.3.4/24\"]\n",
        "slaac_router = \"2001:db8::1\"\n",
        "slaac_router = \"ff02::2\"\n",
        "slaac = false\nslaac_router = \"fe80::1\"\n",
        "ipv6_address = \"2001:db8::1/64\"\nslaac_router = \"fe80::1\"\n",
    ] {
        assert!(Manifest::parse(bad).is_err(), "{bad}");
    }
    let s = Network::parse(
        "ipv6_address = \"2001:db8::1/64\"\nipv6_gateway = \"fe80::1\"\ndhcp = false\n",
    )
    .unwrap();
    assert!(s.address.is_none() && s.address6.is_some());
    assert!(Network::parse("slaac = true\n").is_err());
}

#[test]
fn network_secret() {
    let n = Network::parse("ipv4_address = \"203.0.113.10/32\"\nipv4_gateway = \"172.31.1.1\"\ndns = [\"185.12.64.1\"]\ndhcp = false\n").unwrap();
    assert_eq!(
        (n.address, n.gateway, n.dns.len(), n.dhcp),
        (
            Some(([203, 0, 113, 10], 32)),
            Some([172, 31, 1, 1]),
            1,
            false
        )
    );
    // Без dhcp = false — запасной адрес, DHCP спрашивается.
    assert!(
        Network::parse("ipv4_address = \"10.1.2.3/24\"\n")
            .unwrap()
            .dhcp
    );
    for bad in [
        "",
        "dhcp = false\n",
        "ipv4_gateway = \"10.0.0.1\"\n",
        "ipv4_address = \"10.1.2.3/24\"\nvolume = true\n",
        "ipv4_address = \"10.1.2.3/24\"\n[program.a]\ncommand = [\"/x\"]\n",
        "ipv4_address = \"10.1.2.3\"\n",
    ] {
        assert!(Network::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn program_secrets() {
    let m = Manifest::parse(
        "[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\nsecrets = [\"db_password\", \"api.token\"]\nsecret_env = [\"DB_PASSWORD=db_password\"]\n",
    )
    .unwrap();
    let p = &m.programs[0].process;
    assert_eq!(p.secrets, ["db_password", "api.token"]);
    assert_eq!(
        p.secret_env,
        [("DB_PASSWORD".to_string(), "db_password".to_string())]
    );
    let head = "[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\n";
    for bad in [
        "secrets = []\n",
        "secrets = [\"../x\"]\n",
        "secrets = [\".hidden\"]\n",
        "secrets = [\"Upper\"]\n",
        "secrets = [\"a\", \"a\"]\n",
        "secrets = [\"a\"]\nsecret_env = [\"X=b\"]\n",
        "secrets = [\"a\"]\nsecret_env = [\"x=a\"]\n",
        "secrets = [\"a\"]\nenv = [\"X=1\"]\nsecret_env = [\"X=a\"]\n",
        "secret_env = [\"X=a\"]\n",
        // Переменные ядра и дубли (аудит 2026-12-14, п. 3.4).
        "secrets = [\"a\"]\nsecret_env = [\"PORT=a\"]\n",
        "secrets = [\"a\"]\nsecret_env = [\"TLS_SET=a\"]\n",
        "env = [\"X=1\", \"X=2\"]\n",
    ] {
        assert!(Manifest::parse(&format!("{head}{bad}")).is_err(), "{bad}");
    }
}

#[test]
fn seal_narrows_the_profile() {
    let bun = Profile::named("bun", false).unwrap();
    let sealed = bun.sealed().unwrap();
    assert_eq!(
        sealed.count().unwrap() + profile::BUN_STARTUP_ONLY.len() as u32,
        bun.count().unwrap()
    );
    let nr = |n: &str| u64::from(profile::number(n).unwrap());
    // Новый слушающий порт после старта — нет; bind (резолвер DNS musl) — да.
    assert_eq!(sealed.check(nr("listen"), [0, 0]), Verdict::Deny);
    assert_eq!(sealed.check(nr("bind"), [0, 0]), Verdict::Allow);
    assert_eq!(sealed.check(nr("epoll_pwait2"), [0, 0]), Verdict::Allow);
    // Блокировки fcntl — как у исходного профиля.
    assert_eq!(sealed.file_locks, bun.file_locks);
    assert!(Profile::unrestricted().sealed().is_none());

    let m = Manifest::parse(
        "[program.app]\ncommand = [\"/bin/bun\"]\nprofile = \"bun\"\nport = 3000\nseal = true\n",
    )
    .unwrap();
    assert!(m.programs[0].seal);
    assert_eq!(
        err("[program.app]\ncommand = [\"/bin/bun\"]\nprofile = \"bun\"\nseal = true\n").1,
        "seal needs a port or tls: the program is sealed once it listens"
    );
    assert_eq!(
        err("[program.app]\ncommand = [\"/bin/x\"]\nprofile = \"unrestricted\"\nport = 3000\nseal = true\n").1,
        "seal needs a profile (not unrestricted)"
    );
}

#[test]
fn envset_console_values() {
    use wsos_manifest::envset::{Change, Entry, apply, env, render, replay};
    let m = Manifest::parse(
        "[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\nport = 3000\n\
         env = [\"NODE_ENV=production\", \"LOG_LEVEL=info\"]\nsecrets = [\"db\"]\nsecret_env = [\"DB_PASSWORD=db\"]\n\
         [job.migrate]\ncommand = [\"/bin/m\"]\nprofile = \"bun\"\nbefore = \"app\"\n",
    )
    .unwrap();
    let app = &m.programs[0].process;
    let mut e: Vec<Entry> = Vec::new();
    let set = |l: &str| Change::parse(l).unwrap();
    apply(&m, &mut e, &set("set app LOG_LEVEL=debug")).unwrap();
    apply(&m, &mut e, &set("set app FEATURE_X=on and off")).unwrap();
    apply(&m, &mut e, &set("set migrate BATCH=")).unwrap();
    // Значение консоли — на месте значения манифеста, новые — в конце.
    assert_eq!(
        env(app, &e),
        [
            "NODE_ENV=production",
            "LOG_LEVEL=debug",
            "FEATURE_X=on and off"
        ]
    );
    assert_eq!(env(&m.jobs[0].process, &e), ["BATCH="]);
    // Повторный set меняет значение, а не добавляет второе.
    apply(&m, &mut e, &set("set app LOG_LEVEL=warn")).unwrap();
    assert_eq!(e.len(), 3);
    // Отказы: список не меняется.
    let before = e.clone();
    assert_eq!(
        apply(&m, &mut e, &set("set app PORT=1")),
        Err("set by the kernel: PORT, TLS_*, UPSTREAM_*, WSOS_INSTANCE")
    );
    assert_eq!(
        apply(&m, &mut e, &set("set app WSOS_INSTANCE=1"))
            .unwrap_err()
            .split(':')
            .next(),
        Some("set by the kernel")
    );
    assert_eq!(
        apply(&m, &mut e, &set("set app DB_PASSWORD=x")),
        Err("set from a secret (secret_env): change it with secret set")
    );
    // Подгрузка кода и корней доверия — только манифестом (аудит
    // 2026-12-16, H12).
    for var in [
        "LD_PRELOAD",
        "ld_library_path",
        "LD_AUDIT",
        "NODE_OPTIONS",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PERL5OPT",
        "RUBYOPT",
        "GCONV_PATH",
        "GLIBC_TUNABLES",
        "SSL_CERT_FILE",
        "NODE_EXTRA_CA_CERTS",
        "PATH",
        "GIT_CONFIG_COUNT",
        "GIT_SSH_COMMAND",
        "MARIADB_PLUGIN_DIR",
        "PGSSLMODE",
        "AWS_CA_BUNDLE",
        "AWS_CONFIG_FILE",
        "ACME_CA_FILE",
        "OUT_CA_FILE",
        "OUT_SECRETS",
        "CLASSPATH",
    ] {
        assert!(
            apply(&m, &mut e, &set(&format!("set app {var}=/data/x.so")))
                .unwrap_err()
                .starts_with("loads code"),
            "{var}"
        );
    }
    assert!(!wsos_manifest::envset::loads_code("LOG_LEVEL"));
    assert!(!wsos_manifest::envset::loads_code("DATABASE_PATH"));
    assert!(!wsos_manifest::envset::loads_code("GIT_COMMIT"));
    assert_eq!(
        apply(&m, &mut e, &set("set nobody A=1")),
        Err("no such program or job in the manifest")
    );
    assert_eq!(
        apply(&m, &mut e, &set("del app NODE_ENV")),
        Err("no value from the console")
    );
    assert_eq!(e, before);
    // Разбор.
    assert!(Change::parse("set app 1A=x").is_err());
    assert!(Change::parse("set app A-B=x").is_err());
    assert!(Change::parse("set app A").is_err());
    assert!(Change::parse("set app A=x\ny").is_err());
    assert!(Change::parse(&format!("set app A={}", "x".repeat(4097))).is_err());
    assert!(Change::parse("put app A=1").is_err());
    // del — снова значение манифеста.
    apply(&m, &mut e, &set("del app LOG_LEVEL")).unwrap();
    assert_eq!(
        env(app, &e),
        [
            "NODE_ENV=production",
            "LOG_LEVEL=info",
            "FEATURE_X=on and off"
        ]
    );
    // Файл: после перезагрузки — те же значения.
    let text = render(None, &e);
    assert_eq!(replay(&m, &text, None), (e.clone(), Vec::new()));
    // Новый манифест: задания нет, FEATURE_X стал секретом — пропуск.
    let m2 = Manifest::parse(
        "[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\nport = 3000\nsecrets = [\"f\"]\nsecret_env = [\"FEATURE_X=f\"]\n",
    )
    .unwrap();
    let (kept, skipped) = replay(&m2, &text, None);
    assert!(kept.is_empty());
    let reasons: Vec<&str> = skipped.iter().map(|(_, r)| *r).collect();
    assert_eq!(
        reasons,
        [
            "set from a secret (secret_env): change it with secret set",
            "no such program or job in the manifest"
        ]
    );
    // Новая метка rules_reset — все значения отброшены.
    let text = render(Some("a"), &e);
    assert_eq!(replay(&m, &text, Some("a")).0, e);
    let (kept, skipped) = replay(&m, &text, Some("b"));
    assert!(kept.is_empty() && skipped.len() == 2);
}

/// Ключом только для кода нельзя сменить ничего, что значит манифест.
#[test]
fn code_only_key_needs_the_same_manifest() {
    use wsos_manifest::rights::code_only;
    let check = |old: &str, new: &str| {
        code_only(Some(old.as_bytes()), &Manifest::parse(new).unwrap())
    };
    assert_eq!(check(FULL, FULL), Ok(()));
    // Другой текст с тем же смыслом — тот же манифест.
    assert_eq!(check(FULL, &format!("# comment\n\n{FULL}\n")), Ok(()));
    let wider = FULL.replace("memory_mib = 1024", "memory_mib = 2048");
    let why = check(FULL, &wider).unwrap_err();
    assert!(why.contains("+ memory_mib app: 1024 -> 2048"), "{why}");
    // Сужение — тоже решение человека.
    assert!(check(&wider, FULL).is_err());
    // Эпоха закрыла бы откат, формат — тоже.
    let base = "[program.a]\ncommand = [\"/bin/a\"]\nprofile = \"unrestricted\"\n";
    for (line, change) in [
        ("release_epoch = 9\n", "~ release_epoch: None -> Some(9)"),
        ("data_format = 2\n", "~ data_format: None -> Some(2)"),
    ] {
        let why = check(base, &format!("{line}{base}")).unwrap_err();
        assert_eq!(why, format!("the manifest changes rights:\n  {change}"));
    }
    let new = Manifest::parse(FULL).unwrap();
    for unreadable in [None, Some(&b"\xff"[..]), Some(b"[program")] {
        assert!(code_only(unreadable, &new).is_err());
    }
}

#[test]
fn rights_diff_marks_widening() {
    let old = Manifest::parse(FULL).unwrap();
    assert!(old.rights_diff(&old).is_empty());
    let new_text = FULL
        .replace("\"*:80\"]", "\"*:80\", \"api.stripe.com:443\"]")
        .replace("memory_mib = 1024", "memory_mib = 2048");
    let new = Manifest::parse(&new_text).unwrap();
    let d = old.rights_diff(&new);
    assert!(
        d.iter().any(|s| s == "+ outbound app: api.stripe.com:443"),
        "{d:?}"
    );
    assert!(
        d.iter().any(|s| s == "+ memory_mib app: 1024 -> 2048"),
        "{d:?}"
    );
    // Обратно — сужение.
    let back = new.rights_diff(&old);
    assert!(
        back.iter()
            .any(|s| s == "- outbound app: api.stripe.com:443"),
        "{back:?}"
    );
}

#[test]
fn rights_diff_reports_job_changes() {
    let before = Manifest::parse(FULL).unwrap();
    let after = Manifest::parse(
        &FULL
            .replace("/app/migrate.js", "/app/migrate-v2.js")
            .replace("[job.admin]", "[job.maintenance]"),
    )
    .unwrap();
    assert_eq!(
        before.rights_diff(&after),
        ["~ command migrate", "+ job maintenance", "+ profile maintenance: bun", "- job admin"]
    );
}

#[test]
fn rights_diff_reports_network_policy_changes() {
    let before = Manifest::parse(FULL).unwrap();
    let after = Manifest::parse(&format!(
        "ssh_allow = [\"192.0.2.0/24\"]\n\
         http_allow = [\"198.51.100.0/24\"]\n\
         trusted_proxies = [\"203.0.113.0/24\"]\n{FULL}"
    ))
    .unwrap();
    assert_eq!(
        before.rights_diff(&after),
        ["~ ssh_allow", "~ http_allow", "~ trusted_proxies"]
    );
}

/// Общие ключи машины, что меняют защиту (аудит 2026-12-16, M14).
#[test]
fn rights_diff_reports_machine_keys() {
    let before = Manifest::parse(FULL).unwrap();
    let after = Manifest::parse(&format!(
        "rules_reset = \"2026-12-16\"\naudit = true\n{}",
        FULL.replace("tls_port = 443", "tls_port = 8443")
    ))
    .unwrap();
    let d = before.rights_diff(&after);
    for want in ["~ rules_reset", "+ audit", "~ tls_port"] {
        assert!(d.iter().any(|s| s.starts_with(want)), "{want}: {d:?}");
    }
}

/// `tpm = "required"`: только с томом; права показывают, на ходу не меняется.
#[test]
fn tpm_required_needs_a_volume() {
    let sealed = Manifest::parse("volume = true\ntpm = \"required\"\n").unwrap();
    assert!(sealed.tpm_required);
    let plain = Manifest::parse("volume = true\n").unwrap();
    assert!(!plain.tpm_required);
    for bad in [
        "tpm = \"required\"\n",
        "volume = false\ntpm = \"required\"\n",
        "volume = true\ntpm = \"optional\"\n",
        "volume = true\ntpm = true\n",
    ] {
        assert!(Manifest::parse(bad).is_err(), "{bad}");
    }
    assert_eq!(plain.rights_diff(&sealed), ["+ tpm = \"required\""]);
    assert_eq!(sealed.rights_diff(&plain), ["~ tpm = \"required\" is removed: the machine starts without the TPM"]);
    assert!(
        plain
            .live_obstacles(&sealed)
            .iter()
            .any(|s| s.contains("tpm"))
    );
}

/// `encrypt = true`: ключ дисков держит TPM, без него — отказ с объяснением.
#[test]
fn encryption_needs_the_tpm() {
    let with = |more: &str| Manifest::parse(&format!("volume = true\ntpm = \"required\"\n{more}"));
    let (plain, encrypted) = (with("").unwrap(), with("encrypt = true\n").unwrap());
    assert!(encrypted.encrypt && !plain.encrypt && !with("encrypt = false\n").unwrap().encrypt);
    let e = Manifest::parse("volume = true\nencrypt = true\n").unwrap_err();
    assert!(e.line == 2 && e.msg.contains("needs tpm"), "{e:?}");
    assert!(with("encrypt = 1\n").is_err());
    assert!(Manifest::parse("volume = true\nencrypt = false\n").is_ok());
    let [added] = &plain.rights_diff(&encrypted)[..] else { panic!() };
    let [removed] = &encrypted.rights_diff(&plain)[..] else { panic!() };
    assert!(added.starts_with("+ encrypt = true") && removed.contains("stay encrypted"));
    assert!(plain.live_obstacles(&encrypted).iter().any(|s| s.contains("encrypt")));
}

#[test]
fn rights_diff_treats_default_cpu_budget_as_wider() {
    let default = Manifest::parse(FULL).unwrap();
    let limited =
        Manifest::parse(&FULL.replace("threads = 64", "threads = 32\ncpu_percent = 25")).unwrap();
    assert_eq!(
        default.rights_diff(&limited),
        [
            "- threads app: 64 -> 32",
            "- cpu_percent app: default -> 25"
        ]
    );
    assert_eq!(
        limited.rights_diff(&default),
        [
            "+ threads app: 32 -> 64",
            "+ cpu_percent app: 25 -> default"
        ]
    );
}

#[test]
fn rights_diff_reports_port_seal_and_resource_changes() {
    let program = "[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\n";
    let old = Manifest::parse(program).unwrap();
    let with_port = format!("{program}port = 3000\n");
    let with_seal = format!("{with_port}seal = true\n");
    assert_eq!(
        old.rights_diff(&Manifest::parse(&with_port).unwrap()),
        [
            "~ port app: None -> Some(3000)",
            "+ kernel_heap_kib app: 2048 -> 8192"
        ]
    );
    for (change, expected) in [
        ("allow = [\"192.0.2.0/24\"]", "~ allow app"),
        (
            "seal_keep = [\"chdir\"]",
            "+ seal_keep app: chdir after start",
        ),
        (
            "kernel_heap_kib = 4096",
            "- kernel_heap_kib app: 8192 -> 4096",
        ),
        ("fds = 512", "- fds app: 1024 -> 512"),
    ] {
        let fixture = if change.starts_with("seal_keep") {
            &with_seal
        } else {
            &with_port
        };
        let before = Manifest::parse(fixture).unwrap();
        let new = Manifest::parse(&format!("{fixture}{change}\n")).unwrap();
        assert_eq!(before.rights_diff(&new), [expected], "{change}");
    }
    // Свой порт — ещё и прежний процесс до нового не доживает.
    let old = Manifest::parse(&with_port).unwrap();
    let listening = Manifest::parse(&format!("{with_port}listen = [\"3200\"]\n")).unwrap();
    assert_eq!(
        old.rights_diff(&listening),
        ["~ stop_first app: false -> true", "+ listen app: 3200"]
    );
    let routed = Manifest::parse(&format!(
        "{with_port}[server.app]\nserver_name = [\"app.test\"]\nproxy_pass = \"app\"\n"
    ))
    .unwrap();
    assert_eq!(
        old.rights_diff(&routed),
        ["~ servers, locations, proxy_pass"]
    );
    let scaled = Manifest::parse(&format!("{with_port}instances = 2\n")).unwrap();
    assert_eq!(old.rights_diff(&scaled), ["~ instances app: 1 -> 2"]);
}

#[test]
fn rights_diff_reports_program_process_changes() {
    let app = "[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\n";
    let diff = |old: &str, new: &str| {
        Manifest::parse(old)
            .unwrap()
            .rights_diff(&Manifest::parse(new).unwrap())
    };
    let extra = "[program.extra]\ncommand = [\"/bin/extra\"]\nprofile = \"bun\"\n";
    assert_eq!(diff(app, &format!("{app}{extra}")), ["+ program extra", "+ profile extra: bun"]);
    assert_eq!(diff(&format!("{app}{extra}"), app), ["- program extra"]);
    assert_eq!(
        diff(app, &app.replace("/bin/app", "/bin/app-v2")),
        ["~ command app"]
    );
    assert_eq!(
        diff(
            &format!("{app}env = [\"A=1\"]\n"),
            &format!("{app}env = [\"A=2\"]\n")
        ),
        ["~ env app"]
    );
    let with_secret = format!("{app}secrets = [\"db\"]\n");
    let with_two = format!("{app}secrets = [\"db\", \"token\"]\nsecret_env = [\"TOKEN=token\"]\n");
    assert_eq!(
        diff(&with_secret, &with_two),
        ["+ secret app: token", "~ secret_env app"]
    );
    assert_eq!(
        diff(&with_two, &with_secret),
        ["- secret app: token", "~ secret_env app"]
    );
    let bun = "[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\n";
    let python = "[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"python\"\n";
    assert_eq!(diff(bun, python), ["~ profile app: bun -> python"]);
}

#[test]
fn rights_diff_reports_job_add_remove_and_schedule() {
    let app = "[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\n";
    let job = "[job.cleanup]\ncommand = [\"/bin/cleanup\"]\nprofile = \"bun\"\nconsole = true\n";
    let with_job = format!("{app}{job}");
    let diff = |old: &str, new: &str| {
        Manifest::parse(old)
            .unwrap()
            .rights_diff(&Manifest::parse(new).unwrap())
    };
    assert_eq!(diff(app, &with_job), ["+ job cleanup", "+ profile cleanup: bun"]);
    assert_eq!(diff(&with_job, app), ["- job cleanup"]);
    let scheduled = format!("{with_job}schedule = \"0 3 * * *\"\n");
    // Новое задание сразу говорит, что ходит по часам и пишет в базу.
    assert!(diff(app, &scheduled).contains(&"+ schedule cleanup: 0 3 * * *".into()), "{:?}", diff(app, &scheduled));
    let sql = format!("{with_job}sql = \"write\"\n");
    assert!(diff(app, &sql).contains(&"+ sql cleanup: write".into()), "{:?}", diff(app, &sql));
    assert_eq!(
        diff(&with_job, &scheduled),
        ["~ schedule cleanup: none -> 0 3 * * *"]
    );
    assert_eq!(
        diff(&scheduled, &with_job),
        ["~ schedule cleanup: 0 3 * * * -> none"]
    );
    let moved = format!("{with_job}schedule = \"0 4 * * *\"\n");
    assert_eq!(
        diff(&scheduled, &moved),
        ["~ schedule cleanup: 0 3 * * * -> 0 4 * * *"]
    );
}

#[test]
fn rights_diff_reports_all_program_flags_and_port_rights() {
    let app = "[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\n";
    let port = format!("{app}port = 3000\n");
    let tls = format!("{app}tls = true\n");
    let shadow = format!("{app}control = \"shadow\"\n");
    let active = format!("{app}control = \"active\"\n");
    let sealed = format!("{port}seal = true\n");
    let kept = format!("{sealed}seal_keep = [\"chdir\"]\n");
    let notify = format!("{app}notify = true\n");
    let listen = format!("{port}listen = [\"3200\"]\n");
    let allow = format!("{port}allow = [\"192.0.2.0/24\"]\n");
    let scaled = format!("{port}instances = 2\n");
    let diff = |old: &str, new: &str| {
        Manifest::parse(old)
            .unwrap()
            .rights_diff(&Manifest::parse(new).unwrap())
    };

    // С портом или TLS больше и куча ядра по умолчанию.
    assert_eq!(
        diff(app, &tls),
        [
            "+ tls app",
            "+ kernel_heap_kib app: 2048 -> 49152",
            "+ fds app: 1024 -> 4096"
        ]
    );
    assert_eq!(
        diff(&tls, app),
        [
            "~ tls app: turned off",
            "- kernel_heap_kib app: 49152 -> 2048",
            "- fds app: 4096 -> 1024"
        ]
    );
    assert_eq!(diff(app, &shadow), ["+ control app"]);
    assert_eq!(diff(&shadow, &active), ["~ control app"]);
    assert_eq!(diff(&active, app), ["- control app"]);
    assert_eq!(diff(&port, &sealed), ["- seal off app"]);
    assert_eq!(diff(&sealed, &port), ["+ seal off app"]);
    assert_eq!(diff(&sealed, &kept), ["+ seal_keep app: chdir after start"]);
    assert_eq!(diff(&kept, &sealed), ["- seal_keep app: chdir"]);
    assert_eq!(diff(app, &notify), ["+ notify app: reads the whole log"]);
    assert_eq!(diff(&notify, app), ["- notify app: reads the whole log"]);
    assert_eq!(
        diff(&port, app),
        [
            "~ port app: Some(3000) -> None",
            "- kernel_heap_kib app: 8192 -> 2048"
        ]
    );
    assert_eq!(
        diff(app, &port),
        [
            "~ port app: None -> Some(3000)",
            "+ kernel_heap_kib app: 2048 -> 8192"
        ]
    );
    assert_eq!(
        diff(&port, &listen),
        ["~ stop_first app: false -> true", "+ listen app: 3200"]
    );
    assert_eq!(diff(&port, &allow), ["~ allow app"]);
    assert_eq!(diff(&port, &scaled), ["~ instances app: 1 -> 2"]);
    assert_eq!(diff(&scaled, &port), ["~ instances app: 2 -> 1"]);
}

#[test]
fn rights_diff_reports_all_budgets() {
    let port = "[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\nport = 3000\n";
    let with = |extra: &str| format!("{port}{extra}");
    let diff = |old: &str, new: &str| {
        Manifest::parse(old)
            .unwrap()
            .rights_diff(&Manifest::parse(new).unwrap())
    };
    let cases = [
        (
            with("memory_mib = 1024\n"),
            with("memory_mib = 2048\n"),
            "+ memory_mib app: 1024 -> 2048",
        ),
        (
            with("memory_mib = 2048\n"),
            with("memory_mib = 1024\n"),
            "- memory_mib app: 2048 -> 1024",
        ),
        (
            with("kernel_heap_kib = 4096\n"),
            with("kernel_heap_kib = 8192\n"),
            "+ kernel_heap_kib app: 4096 -> 8192",
        ),
        (
            with("kernel_heap_kib = 8192\n"),
            with("kernel_heap_kib = 4096\n"),
            "- kernel_heap_kib app: 8192 -> 4096",
        ),
        (
            with("threads = 32\n"),
            with("threads = 64\n"),
            "+ threads app: 32 -> 64",
        ),
        (
            with("threads = 64\n"),
            with("threads = 32\n"),
            "- threads app: 64 -> 32",
        ),
        (
            with("fds = 512\n"),
            with("fds = 1024\n"),
            "+ fds app: 512 -> 1024",
        ),
        (
            with("fds = 1024\n"),
            with("fds = 512\n"),
            "- fds app: 1024 -> 512",
        ),
        (
            with("cpu_percent = 25\n"),
            with("cpu_percent = 50\n"),
            "+ cpu_percent app: 25 -> 50",
        ),
        (
            with("cpu_percent = 50\n"),
            with("cpu_percent = 25\n"),
            "- cpu_percent app: 50 -> 25",
        ),
        (
            with("cpu_percent = 25\n"),
            with(""),
            "+ cpu_percent app: 25 -> default",
        ),
        (
            with(""),
            with("cpu_percent = 25\n"),
            "- cpu_percent app: default -> 25",
        ),
    ];
    for (old, new, expected) in cases {
        assert_eq!(diff(&old, &new), [expected]);
    }
}

#[test]
fn rights_diff_reports_acme_toggle_and_global_lists() {
    let diff = |old: &str, new: &str| {
        Manifest::parse(old)
            .unwrap()
            .rights_diff(&Manifest::parse(new).unwrap())
    };
    let global = "[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\n";
    assert_eq!(
        diff(
            &format!("ssh_allow = [\"203.0.113.0/24\"]\n{global}"),
            &format!("ssh_allow = [\"198.51.100.0/24\"]\n{global}")
        ),
        ["~ ssh_allow"]
    );
    assert_eq!(
        diff(
            &format!("http_allow = [\"203.0.113.0/24\"]\n{global}"),
            &format!("http_allow = [\"198.51.100.0/24\"]\n{global}")
        ),
        ["~ http_allow"]
    );
    assert_eq!(
        diff(
            &format!("trusted_proxies = [\"203.0.113.0/24\"]\n{global}"),
            &format!("trusted_proxies = [\"198.51.100.0/24\"]\n{global}")
        ),
        ["~ trusted_proxies"]
    );
    let server = "[server.site]\nserver_name = [\"example.com\"]\nssl_certificate = \"acme\"\nreturn = \"204\"\n";
    let terminator = "[program.tls]\ncommand = [\"/bin/tls\"]\nprofile = \"bun\"\ntls = true\n";
    let with_acme =
        "[program.acme]\ncommand = [\"/bin/acme\"]\nprofile = \"bun\"\nport = 3900\nacme = true\n";
    let without_acme =
        "[program.acme]\ncommand = [\"/bin/acme\"]\nprofile = \"bun\"\nport = 3900\n";
    let moved = "[program.other]\ncommand = [\"/bin/other\"]\nprofile = \"bun\"\nport = 3901\nacme = true\n";
    let old = format!("volume = true\n{server}{terminator}{with_acme}");
    let new = format!("volume = true\n{server}{terminator}{without_acme}{moved}");
    assert_eq!(
        diff(&old, &new),
        [
            "- acme acme",
            "+ program other",
            "+ profile other: bun",
            "+ acme other",
            "~ port other: None -> Some(3901)"
        ]
    );
    assert_eq!(diff(&new, &old), ["+ acme acme", "- program other"]);
}

#[test]
fn overlay_compact_keeps_the_lists() {
    use wsos_manifest::overlay::{Change, Lists, MAX_CHANGES, Target, compact, render};
    fn same<T: PartialEq>(a: &[T], b: &[T]) -> bool {
        a.len() == b.len() && a.iter().all(|x| b.contains(x))
    }
    let m = Manifest::parse(
        "ssh_allow = [\"203.0.113.0/24\"]\n\
         [program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\nport = 3000\noutbound = [\"dns\", \"10.1.0.5:5432\"]\n",
    )
    .unwrap();
    let base = Lists::from_manifest(&m);
    let mut cur = base.clone();
    let mut n = 0;
    let mut step = |cur: &mut Lists, line: &str| {
        cur.apply(&Change::parse(line).unwrap()).unwrap();
        n += 1;
    };
    for _ in 0..MAX_CHANGES / 2 {
        step(&mut cur, "allow ssh add 198.51.100.7");
        step(&mut cur, "allow ssh del 198.51.100.7");
    }
    // Итог: сеть SSH заменена (удалить последнюю можно только после
    // добавления), порт приложения закрыт сетью, исходящее сужено.
    step(&mut cur, "allow ssh add 192.0.2.0/24");
    step(&mut cur, "allow ssh del 203.0.113.0/24");
    step(&mut cur, "allow app add 198.51.100.0/24");
    step(&mut cur, "outbound app del 10.1.0.5:5432");
    assert!(n > MAX_CHANGES);

    let short = compact(&base, &cur).unwrap();
    assert_eq!(short.len(), 4, "{short:?}");
    let mut again = Lists::from_manifest(&m);
    let (applied, skipped) = again.replay(&render(base.fingerprint(), None, &short), None);
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(applied, short);
    assert!(same(&again.ssh, &cur.ssh) && same(&again.http, &cur.http));
    assert!(
        same(&again.programs[0].1, &cur.programs[0].1)
            && same(&again.outbound[0].1, &cur.outbound[0].1)
    );
    assert!(
        again.admits(&Target::Ssh, [192, 0, 2, 9].into())
            && !again.admits(&Target::Ssh, [203, 0, 113, 9].into())
    );
    assert_eq!(compact(&base, &base).unwrap(), vec![]);
}

#[test]
fn ntp_servers() {
    let ntp = |text: &str| Manifest::parse(text).map(|m| m.ntp);
    assert_eq!(ntp("volume = true\n").unwrap(), None);
    assert_eq!(ntp("ntp = []\n").unwrap(), Some(vec![]));
    let list = ntp(
        "ntp = [\"ntp1.example.com\", \"192.0.2.1:1123\", \"2001:db8::1\", \"[2001:db8::1]:99\"]\n",
    )
    .unwrap()
    .unwrap();
    let got: Vec<_> = list.iter().map(|s| (s.host.as_str(), s.port)).collect();
    assert_eq!(
        got,
        [
            ("ntp1.example.com", 123),
            ("192.0.2.1", 1123),
            ("2001:db8::1", 123),
            ("2001:db8::1", 99)
        ]
    );
    for bad in [
        "localhost",
        "ntp.example.com:0",
        "a b.c",
        "",
        "[192.0.2.1]:1",
        "x.y:",
    ] {
        assert!(ntp(&format!("ntp = [\"{bad}\"]\n")).is_err(), "{bad}");
    }
    let five = "\"a.b\",".repeat(5);
    assert!(ntp(&format!("ntp = [{five}]\n")).is_err());
}

#[test]
fn dns_query_round_trip() {
    use wsos_manifest::dns;
    let q = dns::query(77, "pool.ntp.org", 1).unwrap();
    let asked = dns::question(&q, false).unwrap();
    assert_eq!(
        (asked.id, asked.name.as_str(), asked.qtype),
        (77, "pool.ntp.org", 1)
    );
    assert!(dns::query(1, "a..b", 1).is_none() && dns::query(1, "", 1).is_none());
    // 127 меток по одной букве — запрос строится и разбирается (аудит
    // 2026-12-16, M5).
    let many = vec!["a"; 127].join(".");
    let q = dns::query(5, &many, 1).unwrap();
    assert_eq!(dns::question(&q, false).unwrap().name, many);
}

#[test]
fn one_notifier() {
    let program = |name: &str, more: &str| {
        format!("[program.{name}]\ncommand = [\"/bin/x\"]\nprofile = \"bun\"\n{more}")
    };
    let on = program("a", "notify = true\n");
    let off = Manifest::parse(&program("a", "")).unwrap();
    let parsed = Manifest::parse(&on).unwrap();
    assert!(parsed.programs[0].notify && !off.programs[0].notify);
    assert_eq!(
        off.rights_diff(&parsed),
        ["+ notify a: reads the whole log"]
    );
    for bad in [
        on.clone() + &program("b", "notify = true\n"),
        program("a", "notify = true\nport = 3000\ninstances = 2\n"),
        program("a", "notify = true\ncontrol = \"shadow\"\n"),
    ] {
        assert!(Manifest::parse(&bad).is_err(), "{bad}");
    }
}

#[test]
fn after_and_health() {
    let program = |name: &str, more: &str| {
        format!("[program.{name}]\ncommand = [\"/bin/x\"]\nprofile = \"bun\"\n{more}")
    };
    let db = program("db", "listen = [\"3100\"]\n");
    let ok = db.clone()
        + &program(
            "app",
            "port = 3000\nafter = [\"db\"]\nhealth = \"/healthz\"\n",
        )
        + "[job.migrate]\ncommand = [\"/bin/x\"]\nprofile = \"bun\"\nbefore = \"app\"\nafter = [\"db\"]\n";
    let m = Manifest::parse(&ok).unwrap();
    assert_eq!(m.programs[1].process.after, ["db"]);
    assert_eq!(m.programs[1].health.as_deref(), Some("/healthz"));
    assert_eq!(m.jobs[0].process.after, ["db"]);
    for bad in [
        // нет такой программы, сама себя, без порта
        program("app", "port = 3000\nafter = [\"nope\"]\n"),
        program("app", "port = 3000\nafter = [\"app\"]\n"),
        program("db", "restart = true\n") + &program("app", "port = 3000\nafter = [\"db\"]\n"),
        // цикл, в том числе через задание before
        program("a", "port = 3000\nafter = [\"b\"]\n")
            + &program("b", "port = 3100\nafter = [\"a\"]\n"),
        program("a", "port = 3000\n")
            + &program("b", "port = 3100\nafter = [\"a\"]\n")
            + "[job.m]\ncommand = [\"/bin/x\"]\nprofile = \"bun\"\nbefore = \"a\"\nafter = [\"b\"]\n",
        // health — только с портом и путь с /
        db.clone() + &program("app", "health = \"/h\"\nrestart = true\n"),
        program("app", "port = 3000\nhealth = \"h\"\n"),
    ] {
        assert!(Manifest::parse(&bad).is_err(), "{bad}");
    }
}

/// `data`: чей `/data` видит процесс; по умолчанию свой, у задания
/// `before` — той программы.
#[test]
fn data_areas() {
    let program = |name: &str, more: &str| {
        format!("[program.{name}]\ncommand = [\"/bin/x\"]\nprofile = \"bun\"\n{more}")
    };
    let job = |name: &str, more: &str| {
        format!("[job.{name}]\ncommand = [\"/bin/x\"]\nprofile = \"bun\"\n{more}")
    };
    let ok = program("app", "port = 3000\n")
        + &program("backup", "data = \"app\"\nrestart = true\n")
        + &program("acme", "restart = true\n")
        + &job("migrate", "before = \"app\"\n")
        + &job("seed", "before = \"backup\"\n")
        + &job("report", "console = true\n")
        + &job("vacuum", "console = true\ndata = \"app\"\n");
    let m = Manifest::parse(&ok).unwrap();
    let programs: Vec<&str> = m.programs.iter().map(|p| p.process.area.as_str()).collect();
    assert_eq!(programs, ["app", "app", "acme"]);
    let jobs: Vec<&str> = m.jobs.iter().map(|j| j.process.area.as_str()).collect();
    assert_eq!(jobs, ["app", "app", "report", "app"]);
    assert_eq!(m.areas(), ["app", "acme", "report"]);
    for bad in [
        program("app", "port = 3000\ndata = \"app\"\n"),
        program("app", "port = 3000\ndata = \"nope\"\n"),
        program("app", "port = 3000\ndata = \"Bad/x\"\n"),
        program("app", "port = 3000\n") + &job("j", "console = true\ndata = \"j\"\n"),
        // цепочка
        program("a", "port = 3000\n")
            + &program("b", "data = \"a\"\nrestart = true\n")
            + &program("c", "data = \"b\"\nrestart = true\n"),
    ] {
        assert!(Manifest::parse(&bad).is_err(), "{bad}");
    }
}

#[test]
fn tmp_quota() {
    let with = |v: &str| {
        Manifest::parse(&format!(
            "[program.app]\ncommand = [\"/bin/x\"]\nprofile = \"bun\"\nport = 3000\n{v}"
        ))
    };
    assert_eq!(with("").unwrap().programs[0].process.budget.tmp_mib, 0);
    assert_eq!(
        with("tmp_mib = 64\n").unwrap().programs[0]
            .process
            .budget
            .tmp_mib,
        64
    );
    assert!(with("tmp_mib = 0\n").is_err());
    assert!(with("tmp_mib = 65537\n").is_err());
}

#[test]
fn data_quota_is_shared_by_the_area() {
    let text = |app: &str, job: &str| {
        format!(
            "[program.app]\ncommand = [\"/bin/x\"]\nprofile = \"bun\"\nport = 3000\n{app}\
             [program.other]\ncommand = [\"/bin/x\"]\nprofile = \"bun\"\n\
             [job.migrate]\ncommand = [\"/bin/x\"]\nprofile = \"bun\"\nbefore = \"app\"\n{job}"
        )
    };
    let limits = |b: &wsos_manifest::Budget| (b.data_mib, b.data_files);
    let m = Manifest::parse(&text("data_mib = 64\n", "data_files = 100\n")).unwrap();
    assert_eq!(limits(&m.programs[0].process.budget), (64, 100));
    assert_eq!(limits(&m.jobs[0].process.budget), (64, 100));
    assert_eq!(limits(&m.programs[1].process.budget), (0, 0));
    for bad in [
        "data_mib = 0\n",
        "data_mib = 65537\n",
        "data_files = 15\n",
        "data_files = 1000001\n",
    ] {
        assert!(Manifest::parse(&text(bad, "")).is_err(), "{bad}");
    }
}

#[test]
fn seal_keep() {
    let with = |more: &str| {
        Manifest::parse(&format!(
            "[program.app]\ncommand = [\"/bin/x\"]\nprofile = \"bun\"\nport = 3000\n{more}"
        ))
    };
    let kept = with("seal = true\nseal_keep = [\"ioctl\"]\n").unwrap();
    assert_eq!(kept.programs[0].seal_keep, ["ioctl"]);
    let sealed = kept.programs[0]
        .process
        .profile
        .sealed_keeping(&kept.programs[0].seal_keep)
        .unwrap();
    let ioctl = u64::from(wsos_manifest::profile::number("ioctl").unwrap());
    let listen = u64::from(wsos_manifest::profile::number("listen").unwrap());
    assert!(sealed.contains(ioctl) && !sealed.contains(listen));
    // Без seal, вызов, который печать не снимает, повтор.
    for bad in [
        "seal_keep = [\"ioctl\"]\n",
        "seal = true\nseal_keep = [\"read\"]\n",
        "seal = true\nseal_keep = [\"ioctl\", \"ioctl\"]\n",
    ] {
        assert!(with(bad).is_err(), "{bad}");
    }
    let plain = with("seal = true\n").unwrap();
    assert!(
        plain
            .rights_diff(&kept)
            .iter()
            .any(|l| l == "+ seal_keep app: ioctl after start")
    );
}

#[test]
fn trusted_proxies() {
    let m = Manifest::parse("trusted_proxies = [\"10.0.0.0/16\", \"2001:db8::/32\"]\n").unwrap();
    assert_eq!(m.trusted_proxies.len(), 2);
    assert!(m.trusted_proxies[0].contains("10.0.3.4".parse().unwrap()));
    assert!(!m.trusted_proxies[0].contains("10.1.0.1".parse().unwrap()));
    assert!(Manifest::parse("trusted_proxies = [\"nonsense\"]\n").is_err());
    assert!(Manifest::parse("").unwrap().trusted_proxies.is_empty());
}

#[test]
fn gateway_keepalive() {
    let m = Manifest::parse("gateway_keepalive_s = 90\n").unwrap();
    assert_eq!(m.gateway.keepalive_s, Some(90));
    assert!(Manifest::parse("gateway_keepalive_s = 0\n").is_err());
    assert!(Manifest::parse("gateway_keepalive_s = 3601\n").is_err());
    assert_eq!(Manifest::parse("").unwrap().gateway.keepalive_s, None);
}

#[test]
fn job_migration_mode() {
    let job = |extra: &str| {
        Manifest::parse(&format!(
            "[program.app]\ncommand = [\"/bin/bun\"]\nprofile = \"bun\"\nport = 3000\n\n[job.migrate]\ncommand = [\"/bin/bun\"]\nprofile = \"bun\"\nbefore = \"app\"\n{extra}"
        ))
    };
    assert!(!job("").unwrap().jobs[0].exclusive);
    assert!(!job("mode = \"compatible\"").unwrap().jobs[0].exclusive);
    assert!(job("mode = \"exclusive\"").unwrap().jobs[0].exclusive);
    assert!(job("mode = \"stop\"").is_err());
    // Режим — только у задания перед программой.
    assert!(
        Manifest::parse(
            "[job.admin]\ncommand = [\"/bin/bun\"]\nprofile = \"bun\"\nconsole = true\nmode = \"exclusive\""
        )
        .is_err()
    );
}

#[test]
fn timezone_becomes_tz() {
    let base = "[program.app]\ncommand = [\"/bin/bun\", \"/app/a.js\"]\nprofile = \"bun\"\n";
    let m = Manifest::parse(&format!(
        "{base}timezone = \"Europe/Moscow\"\nenv = [\"A=1\"]\n"
    ))
    .unwrap();
    assert_eq!(m.programs[0].process.env, ["A=1", "TZ=Europe/Moscow"]);
    for ok in [
        "UTC",
        "Etc/GMT+3",
        "America/Argentina/Buenos_Aires",
        "Etc/GMT-14",
    ] {
        assert!(wsos_manifest::timezone_ok(ok), "{ok}");
    }
    for bad in [
        "",
        "/UTC",
        "Europe/../etc/passwd",
        "Europe//Moscow",
        "./UTC",
        "Europe/",
        "UTC 1",
        "MSK-3,M3",
        ":UTC",
        "+3",
    ] {
        assert!(!wsos_manifest::timezone_ok(bad), "{bad}");
        assert!(
            Manifest::parse(&format!("{base}timezone = \"{bad}\"\n")).is_err(),
            "{bad}"
        );
    }
    // Дважды через env и timezone — ошибка.
    assert!(Manifest::parse(&format!("{base}timezone = \"UTC\"\nenv = [\"TZ=UTC\"]\n")).is_err());
    // У задания тоже.
    let j = Manifest::parse(&format!("{base}[job.m]\ncommand = [\"/bin/true\"]\nprofile = \"bun\"\nbefore = \"app\"\ntimezone = \"UTC\"\n")).unwrap();
    assert_eq!(j.jobs[0].process.env, ["TZ=UTC"]);
}

#[test]
fn go_profile_follows_admission_rules() {
    let p = Profile::named("go", false).unwrap();
    let nr = |n: &str| u64::from(profile::number(n).unwrap());
    assert!(
        !p.exec,
        "статическая программа без cgo: исполняемая память не нужна"
    );
    for n in profile::NEVER {
        assert!(!p.contains(nr(n)), "{n}");
    }
    for (n, _) in profile::EXCLUSIVE {
        let owned = profile::EXCLUSIVE
            .iter()
            .any(|(m, owner)| m == n && *owner == "go");
        assert_eq!(p.contains(nr(n)), owned, "{n}");
    }
    // Вызовы рантайма Go: потоки, вытеснение горутин, netpoll, куча.
    for n in [
        "clone",
        "tgkill",
        "sigaltstack",
        "futex",
        "epoll_pwait",
        "eventfd2",
        "madvise",
        "prctl",
        "statfs",
        "fstatfs",
        "sendfile",
        "splice",
        "accept4",
    ] {
        assert_eq!(p.check(nr(n), [0, 0]), Verdict::Allow, "{n}");
    }
    for n in profile::GO_QUIET {
        assert!(
            profile::NEVER.contains(n) || ["mseal"].contains(n),
            "{n}: тихий отказ — только красным линиям"
        );
        assert_eq!(p.check(nr(n), [0, 0]), Verdict::Quiet, "{n}");
    }
    // SQLite на чистом Go и пакет `syscall`: вызовы без `*at`.
    for n in ["access", "unlink", "rename", "umask", "mremap", "pipe2"] {
        assert_eq!(p.check(nr(n), [0, 0]), Verdict::Allow, "{n}");
    }
    for n in [
        "memfd_create",
        "mprotect",
        "io_uring_setup",
        "flock",
        "socketpair",
    ] {
        assert_eq!(p.check(nr(n), [0, 0]), Verdict::Deny, "{n}");
    }
    assert_eq!(
        p.check(72, [3, 6]),
        Verdict::Deny,
        "F_SETLK without file_locks"
    );
    assert_eq!(
        Profile::named("go", true).unwrap().check(72, [3, 6]),
        Verdict::Allow
    );
    let sealed = p.sealed().unwrap();
    assert_eq!(
        sealed.count().unwrap() + profile::GO_STARTUP_ONLY.len() as u32,
        p.count().unwrap()
    );
    assert_eq!(sealed.check(nr("listen"), [0, 0]), Verdict::Deny);
    assert_eq!(sealed.check(nr("arch_prctl"), [0, 0]), Verdict::Deny);
    assert_eq!(sealed.check(nr("clone"), [0, 0]), Verdict::Allow);
    assert_eq!(sealed.check(nr("execve"), [0, 0]), Verdict::Quiet);
    let m = Manifest::parse(
        "[program.nats]\ncommand = [\"/bin/nats-server\"]\nprofile = \"go\"\nport = 8222\nseal = true\n",
    )
    .unwrap();
    assert_eq!(m.programs[0].process.profile.name, "go");
}

/// Go с cgo: рантайм Go и libc вместе, но новый исполняемый код — нет.
#[test]
fn cgo_profile_runs_dynamic_go_programs() {
    let p = Profile::named("cgo", false).unwrap();
    let nr = |n: &str| u64::from(profile::number(n).unwrap());
    assert!(!p.exec && p.exec_files, "код — только из файлов выпуска");
    assert!(!Profile::named("go", false).unwrap().exec_files);
    for n in profile::NEVER {
        assert!(!p.contains(nr(n)), "{n}");
    }
    for n in profile::GO.iter().chain(profile::NATIVE).chain(profile::CGO) {
        assert_eq!(p.check(nr(n), [0, 0]), Verdict::Allow, "{n}");
    }
    for n in profile::GO_QUIET.iter().chain(profile::NATIVE_QUIET) {
        assert_eq!(p.check(nr(n), [0, 0]), Verdict::Quiet, "{n}");
    }
    for n in ["memfd_create", "io_uring_register", "setitimer", "flock", "timer_create"] {
        assert_ne!(p.check(nr(n), [0, 0]), Verdict::Allow, "{n}");
    }
    let sealed = p.sealed().unwrap();
    assert!(!sealed.exec && sealed.exec_files);
    assert_eq!(sealed.check(nr("listen"), [0, 0]), Verdict::Deny);
    assert_eq!(sealed.check(nr("mprotect"), [0, 0]), Verdict::Allow);
}

/// `data_read_only`: чужая область только для чтения, и только вместе с
/// `data`; снятие запрета — расширение прав.
#[test]
fn data_of_another_program_read_only() {
    let text = |more: &str| {
        format!(
            "[program.db]\ncommand = [\"/bin/db\"]\nprofile = \"native\"\nrestart = true\n[job.report]\ncommand = [\"/bin/report\"]\nprofile = \"native\"\nconsole = true\n{more}"
        )
    };
    let m = Manifest::parse(&text("data = \"db\"\ndata_read_only = true\n")).unwrap();
    assert!(m.jobs[0].process.data_read_only && !m.programs[0].process.data_read_only);
    assert_eq!(m.jobs[0].process.area, "db");
    assert!(Manifest::parse(&text("data_read_only = true\n")).is_err());
    let writes = Manifest::parse(&text("data = \"db\"\n")).unwrap();
    let wider = m.rights_diff(&writes);
    assert_eq!(wider, ["+ data report: can change /data, /files and /db of db"]);
    let back = writes.rights_diff(&m);
    assert_eq!(back, ["- data report: only reads /data, /files and /db of db"]);
}

/// `code`, `writable`, `machine_stats`: чей код кому не виден, что
/// отклоняется и что видно в сравнении прав.
#[test]
fn release_files_of_programs() {
    let program = |name: &str, file: &str, more: &str| {
        format!(
            "[program.{name}]\ncommand = [\"/bin/bun\", \"{file}\"]\nprofile = \"bun\"\nrestart = true\n{more}"
        )
    };
    let shop = program(
        "shop",
        "/app/shop/main.js",
        "code = [\"/app/shop\"]\nwritable = [\"/app/shop/cache\"]\n",
    );
    let blog = program(
        "blog",
        "/app/blog.js",
        "code = [\"/app/blog.js\"]\nmachine_stats = true\n",
    );
    let text = format!(
        "{shop}{blog}{}[job.migrate]\ncommand = [\"/bin/bun\", \"/app/shop/migrate.js\"]\nprofile = \"bun\"\nbefore = \"shop\"\n",
        program("old", "/app/old.js", "")
    );
    let m = Manifest::parse(&text).unwrap();
    let foreign = |i: usize| m.programs[i].process.foreign_code.clone();
    assert_eq!(foreign(0), ["/app/blog.js"]);
    assert_eq!(foreign(1), ["/app/shop"]);
    assert_eq!(foreign(2), ["/app/shop", "/app/blog.js"]);
    assert_eq!(
        m.jobs[0].process.code,
        ["/app/shop"],
        "код программы — и заданию before"
    );
    assert_eq!(m.jobs[0].process.foreign_code, ["/app/blog.js"]);
    assert_eq!(m.exposed_code(), ["old"]);
    assert_eq!(m.programs[0].process.writable, ["/app/shop/cache"]);
    assert!(m.programs[1].process.machine_stats && !m.programs[0].process.machine_stats);
    // Одной программе скрывать не от кого.
    let one = Manifest::parse(&program("old", "/app/old.js", "")).unwrap();
    assert!(one.exposed_code().is_empty());

    // Команда или writable в чужом коде.
    for bad in [
        program("x", "/app/shop/main.js", ""),
        program("x", "/app/x.js", "writable = [\"/app/shop/cache\"]\n"),
    ] {
        assert!(Manifest::parse(&format!("{shop}{bad}")).is_err(), "{bad}");
    }
    // Правка конфига с консоли не меняет код соседа.
    let config = "config = [\"/app/shop/a.cnf\"]\nconfig_check = [\"/bin/bun\", \"/app/x.js\"]\n";
    let bad = Manifest::parse(&format!("{shop}{}", program("x", "/app/x.js", config))).unwrap_err();
    assert_eq!(bad.msg, "config: a file in the code of another program");
    // Тот же каталог у двух программ — общий для них.
    let both = program("x", "/app/shop/main.js", "code = [\"/app/shop\"]\n");
    let m2 = Manifest::parse(&format!("{shop}{both}")).unwrap();
    assert!(
        m2.programs
            .iter()
            .all(|p| p.process.foreign_code.is_empty())
    );
    for key in ["code", "writable"] {
        for paths in [
            "[]",
            "[\"/\"]",
            "[\"app\"]",
            "[\"/app/\"]",
            "[\"/app/../etc\"]",
            "[\"/data/x\"]",
            "[\"/tmp\"]",
            "[\"/proc/self\"]",
            "[\"/app/a\", \"/app/a\"]",
        ] {
            let text = program("x", "/bin/x.js", &format!("{key} = {paths}\n"));
            assert!(Manifest::parse(&text).is_err(), "{key} = {paths}");
        }
    }
    let nested = program("x", "/bin/x.js", "writable = [\"/app/a\", \"/app/a/b\"]\n");
    assert!(Manifest::parse(&nested).is_err());

    let bare = Manifest::parse(
        &text
            .replace(
                "code = [\"/app/shop\"]\nwritable = [\"/app/shop/cache\"]\n",
                "",
            )
            .replace("machine_stats = true\n", ""),
    )
    .unwrap();
    let widening = bare.rights_diff(&m);
    for want in [
        "+ writable shop: /app/shop/cache (own copy)",
        "- code shop: /app/shop is hidden from other programs",
        "+ machine_stats blog: counters, journal and bans of the machine",
    ] {
        assert!(widening.iter().any(|s| s == want), "{want}: {widening:?}");
    }
    let back = m.rights_diff(&bare);
    assert!(
        back.iter()
            .any(|s| s == "+ code shop: /app/shop is visible to other programs"),
        "{back:?}"
    );
}

/// `noexec`: кому можно запускать записанные файлы; с консоли — только
/// запретить.
#[test]
fn noexec_only_narrows() {
    use wsos_manifest::overlay::{Change, Lists, compact, render};
    let text = "[program.a]\ncommand = [\"/bin/bun\", \"/app/a.js\"]\nprofile = \"bun\"\nnoexec = true\n\
                [program.b]\ncommand = [\"/bin/bun\", \"/app/b.js\"]\nprofile = \"bun\"\n\
                [program.c]\ncommand = [\"/app/c\"]\nprofile = \"go\"\n";
    let m = Manifest::parse(text).unwrap();
    assert!(m.programs[0].process.noexec && !m.programs[1].process.noexec);
    // У профиля go исполняемой памяти нет и без ключа.
    assert_eq!(m.may_run_written(), ["b"]);
    let without = Manifest::parse(&text.replace("noexec = true\n", "")).unwrap();
    assert!(
        m.rights_diff(&without)
            .iter()
            .any(|s| s == "+ exec a: files it writes can run as code")
    );
    assert!(
        without
            .rights_diff(&m)
            .iter()
            .any(|s| s == "- exec a: files it writes cannot run as code")
    );
    for dir in ["/data", "/tmp"] {
        let bad = text.replacen("/bin/bun", &format!("{dir}/bun"), 1);
        assert!(Manifest::parse(&bad).is_err());
    }

    let base = Lists::from_manifest(&m);
    let mut lists = base.clone();
    let set = Change::parse("noexec b").unwrap();
    assert_eq!(set.to_string(), "noexec b");
    lists.apply(&set).unwrap();
    assert_eq!(lists.noexec, ["a", "b"]);
    assert_eq!(lists.fingerprint(), base.fingerprint());
    assert!(lists.apply(&set).is_err());
    assert!(lists.apply(&Change::NoExec { name: "x".into() }).is_err());
    assert!(Change::parse("noexec b del").is_err());
    assert_eq!(compact(&base, &lists).unwrap(), std::slice::from_ref(&set));
    let (applied, skipped) = base
        .clone()
        .replay(&render(base.fingerprint(), None, std::slice::from_ref(&set)), None);
    assert_eq!((applied, skipped.len()), (vec![set], 0));
}

/// Чьи серверы стоят на поддоменах и на том же домене.
#[test]
fn neighbours_on_the_domain() {
    use wsos_manifest::server::neighbours;
    let m = Manifest::parse(
        "[program.shop]\ncommand = [\"/bin/bun\", \"/app/a.js\"]\nprofile = \"bun\"\nport = 3000\n\
         [program.blog]\ncommand = [\"/bin/bun\", \"/app/b.js\"]\nprofile = \"bun\"\nport = 3100\n\
         [server.top]\nserver_name = [\"example.com\"]\nproxy_pass = \"shop\"\n\
         [server.www]\nserver_name = [\"www.example.com\"]\nproxy_pass = \"shop\"\n\
         [server.blog]\nserver_name = [\"blog.example.com\"]\nproxy_pass = \"blog\"\n\
         [server.far]\nserver_name = [\"notexample.com\"]\nproxy_pass = \"shop\"\n",
    )
    .unwrap();
    let at = |name: &str| m.servers.iter().position(|s| s.name == name).unwrap();
    assert_eq!(neighbours(&m.servers, at("top"), 0), (true, true));
    assert_eq!(neighbours(&m.servers, at("www"), 0), (false, true));
    assert_eq!(neighbours(&m.servers, at("blog"), 1), (false, true));
    assert_eq!(neighbours(&m.servers, at("far"), 0), (false, false));
}

/// Раздел памяти: процессы без `memory_mib` делят остаток поровну; пределы
/// больше памяти — малые входят целиком, недостачу делят большие.
#[test]
fn memory_plan_shares_the_rest() {
    let parse = |keys: [&str; 2], tail: &str| {
        Manifest::parse(&format!(
            "[program.app]\nprofile = \"go\"\ncommand = [\"/a\"]\nport = 3000\ninstances = 2\n{}\n\
             [program.db]\nprofile = \"go\"\ncommand = [\"/b\"]\n{}\n{tail}",
            keys[0], keys[1]
        ))
        .unwrap()
    };
    let m = parse(["", "memory_mib = 200"], "");
    let plan = m.memory_plan(1000);
    assert_eq!((plan.default_mib, plan.claims_mib()), (400, 1000));
    assert_eq!(plan.fair_mib(1), None);
    // Два поколения разом: по 500 МиБ на каждое.
    assert_eq!(plan.fair_mib(2), Some(166));
    // Задания без ключа — ещё один процесс, сколько бы их ни было.
    let jobs = "[job.x]\nprofile = \"go\"\ncommand = [\"/x\"]\nconsole = true\n[job.y]\nprofile = \"go\"\ncommand = [\"/y\"]\nconsole = true\n";
    let plan = parse(["", "memory_mib = 100"], jobs).memory_plan(1000);
    assert_eq!((plan.default_mib, plan.claims_mib()), (300, 1000));
    // Ключи больше памяти: db со своими 100 МиБ не страдает.
    let plan = parse(["memory_mib = 700", "memory_mib = 100"], "").memory_plan(500);
    assert_eq!(plan.fair_mib(1), Some(200));
    // Задания по расписанию могут совпасть: умолчание прежнее, а доля, которую
    // процесс получит наверняка, их считает.
    let night = jobs.replace("console = true", "schedule = \"0 3 * * *\"");
    let plan = parse(["", "memory_mib = 100"], &night).memory_plan(1000);
    assert_eq!((plan.default_mib, plan.claims_mib(), plan.most_mib()), (300, 1000, 1300));
    assert_eq!(plan.fair_mib(1), Some(225));
    // Памяти почти нет — всё равно наименьший предел.
    assert_eq!(m.memory_plan(0).default_mib, 64);
    // Одному процессу делить не с кем.
    let one =
        Manifest::parse("[program.a]\nprofile = \"go\"\ncommand = [\"/a\"]\nmemory_mib = 256")
            .unwrap();
    assert_eq!(one.memory_plan(100).fair_mib(1), None);
}

#[test]
fn background_programs_and_jobs_get_a_smaller_kernel_heap() {
    let heap = |keys: &str| {
        let m = Manifest::parse(&format!(
            "[program.app]\nprofile = \"go\"\ncommand = [\"/a\"]\n{keys}"
        ))
        .unwrap();
        m.programs[0].process.budget.kernel_heap_kib
    };
    assert_eq!(heap(""), 2048);
    assert_eq!(heap("port = 3000\n"), 8192);
    assert_eq!(heap("listen = [\"3306\"]\n"), 8192);
    // Шлюз исходящего HTTP: порт на приложение, по 32 запроса на каждом, и
    // мегабайт на свои потоки.
    assert_eq!(heap("listen = [\"7001\", \"7002\", \"7003\"]\n"), 3 * 4608 + 1024);
    assert_eq!(heap("tls = true\n"), 49152);
    let fds = |keys: &str| {
        let text = format!("[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"native\"\n{keys}");
        Manifest::parse(&text).unwrap().programs[0].process.budget.fds
    };
    assert_eq!(fds("tls = true\n"), 4096);
    assert_eq!(fds("tls = true\nfds = 1024\n"), 1024);
    assert_eq!(fds("port = 3000\n"), 1024);
    assert_eq!(heap("kernel_heap_kib = 8192\n"), 8192);
    assert_eq!(heap("port = 3000\nkernel_heap_kib = 512\n"), 512);
    let m = Manifest::parse(
        "[job.a]\nprofile = \"go\"\ncommand = [\"/a\"]\nconsole = true\n\
         [job.b]\nprofile = \"go\"\ncommand = [\"/a\"]\nconsole = true\nkernel_heap_kib = 4096\n\
         [job.c]\nprofile = \"go\"\ncommand = [\"/a\"]\nbefore = \"app\"\n\
         [program.app]\nprofile = \"go\"\ncommand = [\"/a\"]\nport = 3000\n",
    )
    .unwrap();
    let jobs: Vec<u32> = m.jobs.iter().map(|j| j.process.budget.kernel_heap_kib).collect();
    assert_eq!(jobs, [2048, 4096, 8192]);
    // Не больше половины кучи — заданиям, остальное — программе.
    assert_eq!(m.jobs_heap_kib(), 2048 + 4096 + 8192);
    assert_eq!(m.heap_shares(12 * 1024).0, 6 * 1024);
    assert_eq!(m.heap_shares(24 * 1024).0, 8192);
}

#[test]
fn programs_with_a_port_share_the_heap_of_a_small_machine() {
    let parse = |text: &str| Manifest::parse(text).unwrap();
    let many = |n: usize| {
        (0..n)
            .map(|i| {
                format!(
                    "[program.p{i}]\nprofile = \"go\"\ncommand = [\"/a\"]\nport = {}\n",
                    3000 + i
                )
            })
            .collect::<String>()
    };
    let mib = 1024;
    assert_eq!(parse(&many(1)).heap_shares(120 * mib).0, 8192);
    assert_eq!(parse(&many(32)).heap_shares(120 * mib).0, 120 * 1024 / 32);
    assert_eq!(parse(&many(32)).heap_shares(12 * mib).0, 1024);
    // Своё значение и фоновые программы вычитаются.
    let own = many(3)
        + "kernel_heap_kib = 16384\n[program.back]\nprofile = \"go\"\ncommand = [\"/a\"]\n";
    assert_eq!(parse(&own).heap_shares(30 * mib).0, (30 - 16 - 2) * 1024 / 2);
    // Терминатору — до четверти кучи, программы делят остаток.
    let tls = |n: usize| {
        parse(&(many(n) + "[program.tls]\nprofile = \"tls\"\ncommand = [\"/t\"]\ntls = true\n"))
    };
    // На большой машине — до 1/16 кучи, но не больше предела ключа.
    assert_eq!(parse(&many(1)).heap_shares(1600 * mib).0, 100 * 1024);
    assert_eq!(parse(&many(1)).heap_shares(1 << 40).0, 1 << 20);
    assert_eq!(tls(1).heap_shares(1000 * mib), (1000 * 1024 / 16, 49152));
    assert_eq!(tls(1).heap_shares(120 * mib), (8192, 30 * 1024));
    assert_eq!(tls(30).heap_shares(120 * mib), (90 * 1024 / 30, 30 * 1024));
    assert_eq!(tls(1).heap_shares(28 * mib), (8192, 8192));
    // Предел числа программ и заданий.
    let error = Manifest::parse(&many(33)).unwrap_err();
    assert_eq!(error.msg, "more than 32 programs");
    assert_eq!(error.line, 32 * 4 + 1);
    let jobs: String = (0..33)
        .map(|i| {
            format!("[job.j{i}]\nprofile = \"go\"\ncommand = [\"/a\"]\nconsole = true\n")
        })
        .collect();
    assert_eq!(Manifest::parse(&jobs).unwrap_err().msg, "more than 32 jobs");
}

/// Программе только с `listen` — от того, что осталось в куче: у программ с
/// портом не убывает, а вместе они кучу не превышают.
#[test]
fn a_program_for_neighbours_gets_what_is_left_of_the_heap() {
    let mib = 1024;
    let parse = |key: &str| {
        Manifest::parse(&format!(
            "[program.app]\nprofile = \"go\"\ncommand = [\"/a\"]\nport = 3000\n\
             [program.mq]\nprofile = \"go\"\ncommand = [\"/m\"]\nlisten = [\"5672\"]\n{key}"
        ))
        .unwrap()
    };
    let m = parse("");
    let mq = m.programs[1].process.budget;
    assert!(mq.kernel_heap_grows && !m.programs[0].process.budget.kernel_heap_grows);
    let of = |heap: u64| {
        let (share, front) = m.heap_shares(heap);
        (share, mq.grown_heap_kib(m.listen_extra_kib(heap, share, front), heap))
    };
    // Малая куча — прежнее умолчание, большая — до 1/16.
    assert_eq!(of(12 * mib), (6 * 1024, 8192));
    assert_eq!(of(120 * mib), (8192, 8192));
    assert_eq!(of(1600 * mib), (100 * 1024, 100 * 1024));
    // Свой ключ — предел, как он задан.
    assert!(!parse("kernel_heap_kib = 4096").programs[1].process.budget.kernel_heap_grows);
}

#[test]
fn ssh_port_key() {
    let app = |top: &str| {
        Manifest::parse(&format!(
            "{top}\n[program.app]\nprofile = \"go\"\ncommand = [\"/a\"]\nport = 3000\nlisten = [\"22\"]\n"
        ))
    };
    // Порт по умолчанию — за ядром, а с другим портом SSH свободен.
    assert!(app("").unwrap_err().msg.contains("overlap"));
    let moved = app("ssh_port = 2222").unwrap();
    assert_eq!(moved.ssh_port, 2222);
    for bad in ["ssh_port = 0", "ssh_port = 3000", "ssh_port = 8080", "ssh_port = 49152"] {
        assert!(app(bad).is_err(), "{bad}");
    }
    let other = app("ssh_port = 2200").unwrap();
    assert_eq!(moved.rights_diff(&other), ["~ ssh_port: 2222 -> 2200"]);
    assert_eq!(moved.live_obstacles(&other), ["ssh_port changed"]);
}

/// Бюджет сети: ключи, границы и знак в сравнении прав (без ключа — без
/// предела, то есть больше любого числа).
#[test]
fn net_budget_keys() {
    let parse = |keys: &str| {
        Manifest::parse(&format!(
            "[program.app]\nprofile = \"go\"\ncommand = [\"/a\"]\nport = 3000\n{keys}"
        ))
    };
    let free = parse("").unwrap();
    let m = parse(
        "outbound_kib_s = 1024\nresponse_kib_s = 8192\noutbound_conns = 32\noutbound_conns_min = 120\n",
    )
    .unwrap();
    let b = m.programs[0].process.budget;
    assert_eq!(
        (b.outbound_kib_s, b.response_kib_s, b.outbound_conns, b.outbound_conns_min),
        (1024, 8192, 32, 120)
    );
    let narrower = free.rights_diff(&m);
    assert!(
        narrower.contains(&"- outbound_kib_s app: no limit -> 1024".into()),
        "{narrower:?}"
    );
    let wider = m.rights_diff(&free);
    assert!(
        wider.contains(&"+ outbound_conns app: 32 -> no limit".into()),
        "{wider:?}"
    );
    let more = parse("outbound_kib_s = 2048\n").unwrap();
    assert!(
        m.rights_diff(&more)
            .contains(&"+ outbound_kib_s app: 1024 -> 2048".into())
    );
    for bad in [
        "outbound_kib_s = 0\n",
        "response_kib_s = 15\n",
        "outbound_conns = 0\n",
        "outbound_conns_min = 16777217\n",
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
}

/// Предел соединений по правилу `outbound`.
#[test]
fn connection_limit_per_rule() {
    let parse = |extra: &str| {
        Manifest::parse(&format!(
            "[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\nport = 3000\n\
             outbound = [\"dns\", \"127.0.0.1:3306\", \"*:443\"]\n{extra}"
        ))
    };
    let free = parse("").unwrap();
    let m = parse("outbound_conns_to = [\"127.0.0.1:3306=8\"]\n").unwrap();
    assert_eq!(
        m.programs[0].process.outbound_conns_to,
        [(Rule::parse("127.0.0.1:3306").unwrap(), 8)]
    );
    assert!(
        m.rights_diff(&free)
            .contains(&"+ outbound_conns_to app 127.0.0.1:3306: 8 -> no limit".into())
    );
    assert!(
        free.rights_diff(&m)
            .contains(&"- outbound_conns_to app 127.0.0.1:3306: no limit -> 8".into())
    );
    for bad in [
        "127.0.0.1:3306",
        "127.0.0.1:3306=0",
        "127.0.0.1:3307=8",
        "dns=8",
        "127.0.0.1:3306=8\", \"127.0.0.1:3306=9",
    ] {
        assert!(
            parse(&format!("outbound_conns_to = [\"{bad}\"]\n")).is_err(),
            "{bad}"
        );
    }
}

/// `dns` пускает к серверу только с обычным вопросом об имени из правил
/// программы; остальное — через `dns:*`.
#[test]
fn dns_only_for_listed_names() {
    use wsos_manifest::dns::{plain_question, query};
    let rules = |list: &[&str]| -> Vec<Rule> {
        list.iter().map(|r| Rule::parse(r).unwrap()).collect()
    };
    let listed = rules(&["dns", "api.example.com:443", "*:80"]);
    assert!(Rule::may_ask(&listed, "api.example.com"));
    for other in [
        "secret.api.example.com",
        "example.com",
        "api.example.com.evil.net",
    ] {
        assert!(!Rule::may_ask(&listed, other), "{other}");
    }
    assert!(Rule::may_ask(&rules(&["dns:*"]), "anything.test"));
    assert_eq!(Rule::parse("dns:*").unwrap().to_string(), "dns:*");

    // Вопросы настоящих резолверов: musl и glibc (AD), Go (OPT), c-ares
    // (OPT с cookie, регистр букв вперемешку).
    let ask = |qtype| query(7, "API.example.com", qtype).unwrap();
    let opt = |data: &[u8]| {
        let mut m = ask(1);
        m[11] = 1;
        m.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, data.len() as u8]);
        m.extend_from_slice(data);
        m
    };
    let name = Some("api.example.com".to_string());
    for qtype in [1, 5, 28, 65] {
        assert_eq!(plain_question(&ask(qtype)), name);
    }
    let mut ad = ask(1);
    ad[3] = 0x20;
    assert_eq!(plain_question(&ad), name);
    assert_eq!(plain_question(&opt(&[])), name);
    assert_eq!(plain_question(&opt(&[0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8])), name);

    // Место для данных — отказ.
    let mut tail = ask(1);
    tail.extend_from_slice(b"secret");
    let mut two = ask(1);
    two[5] = 2;
    let mut opcode = ask(1);
    opcode[2] |= 0x28;
    let mut answer = ask(1);
    answer[2] |= 0x80;
    let mut records = ask(1);
    records[7] = 1;
    let mut class = ask(1);
    *class.last_mut().unwrap() = 3;
    let mut dotted = ask(1);
    dotted[14] = b'.';
    // Сжатие: имя продолжается указателем на свою же метку.
    let mut packed = ask(1);
    packed.truncate(16);
    packed.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1]);
    for (what, bad) in [
        ("хвост", tail),
        ("два вопроса", two),
        ("opcode", opcode),
        ("ответ", answer),
        ("записи", records),
        ("класс", class),
        ("точка в метке", dotted),
        ("сжатие", packed),
        ("TXT", ask(16)),
        ("NULL", ask(10)),
        ("чужая опция EDNS", opt(&[0, 12, 0, 4, 1, 2, 3, 4])),
        ("две опции", opt(&[0, 10, 0, 1, 1, 0, 12, 0, 0])),
        ("обрыв", ask(1)[..20].to_vec()),
        ("не DNS", b"GET / HTTP/1.1\r\n\r\n".to_vec()),
        ("пусто", Vec::new()),
    ] {
        assert_eq!(plain_question(&bad), None, "{what}");
    }
}

/// Что раньше менялось молча (аудит 21 декабря 2026, П-3).
#[test]
fn rights_diff_reports_data_signals_and_restart() {
    let app = "[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\n";
    let db = "[program.db]\ncommand = [\"/bin/db\"]\nprofile = \"bun\"\n";
    let base = format!("{db}{app}");
    let diff = |old: &str, new: &str| {
        Manifest::parse(old)
            .unwrap()
            .rights_diff(&Manifest::parse(new).unwrap())
    };
    let shared = format!("{base}data = \"db\"\n");
    assert_eq!(
        diff(&base, &shared),
        ["+ data app: /data, /files and /db of app -> db"]
    );
    assert_eq!(
        diff(&shared, &base),
        ["- data app: /data, /files and /db of db -> app"]
    );
    // У новой программы — тоже.
    assert_eq!(
        diff(db, &shared),
        [
            "+ program app",
            "+ profile app: bun",
            "+ data app: /data, /files and /db of app -> db"
        ]
    );
    assert_eq!(
        diff(&base, &format!("{base}restart = false\n")),
        ["~ restart app: true -> false"]
    );
    assert_eq!(
        diff(
            &format!("{db}port = 3100\n{app}"),
            &format!("{db}port = 3100\n{app}after = [\"db\"]\n")
        ),
        ["~ after app: [] -> [\"db\"]"]
    );
    assert_eq!(
        diff(
            &base,
            &format!("{base}[signal.login-failed]\nsoft_at = 0\nhard_at = 0\n")
        ),
        [
            "~ signal login-failed: soft_at 10 -> 0",
            "~ signal login-failed: hard_at 50 -> 0"
        ]
    );
    assert_eq!(
        diff(&base, &format!("release_epoch = 3\n{base}")),
        ["~ release_epoch: None -> Some(3)"]
    );
}

#[test]
fn console_env_refuses_config_and_proxy_names() {
    use wsos_manifest::envset::loads_code;
    for name in [
        "PHPRC",
        "PHP_INI_SCAN_DIR",
        "OPENSSL_CONF",
        "OPENSSL_MODULES",
        "GODEBUG",
        "HTTPS_PROXY",
        "https_proxy",
        "all_proxy",
        "NODE_OPTIONS",
        "NODE_COMPILE_CACHE",
        "UVICORN_APP",
        "ODBCSYSINI",
        "ODBCINI",
        "KRB5_CONFIG",
        "RUBYOPT",
        "GEM_HOME",
        "GEM_PATH",
        "BUNDLE_GEMFILE",
        "BUNDLER_SETUP",
        "BOOTSNAP_CACHE_DIR",
        "MYSQL_HOME",
        "MARIADB_HOME",
        "DOTNET_STARTUP_HOOKS",
        "CORECLR_PROFILER_PATH",
        "COMPlus_ReadyToRun",
        "COR_PROFILER",
        "ERL_AFLAGS",
        "ELIXIR_ERL_OPTIONS",
        "LUA_INIT",
        "MAGICK_CODER_MODULE_PATH",
        "GUNICORN_CMD_ARGS",
        "SSLKEYLOGFILE",
        "RES_OPTIONS",
        "GIO_EXTRA_MODULES",
        "GIT_SSH_COMMAND",
        "PGSERVICEFILE",
        "ASPNETCORE_HOSTINGSTARTUPASSEMBLIES",
    ] {
        assert!(loads_code(name), "{name}");
    }
    for name in [
        "DATABASE_URL",
        "PORT",
        "LOG_LEVEL",
        "NO_PROXY",
        "APP_PROXY_NAME",
        "MYSQL_HOST",
        "ASPNETCORE_ENVIRONMENT",
        "CORS_ORIGIN",
        "PGHOST",
        "WEB_CONCURRENCY",
    ] {
        assert!(!loads_code(name), "{name}");
    }
}

/// Подсказки о чтении файла есть в каждом профиле программ: на отказ
/// VictoriaMetrics завершается, geth и Zcash ядро останавливало.
#[test]
fn file_hint_is_allowed_everywhere() {
    use wsos_manifest::profile::{number, Profile, Verdict};
    for hint in ["fadvise64", "readahead"] {
        let nr = u64::from(number(hint).unwrap());
        for name in [
            "bun", "python", "node", "php", "go", "cgo", "native", "frankenphp", "ruby", "mariadb",
        ] {
            let p = Profile::named(name, false).unwrap();
            assert_eq!(p.check(nr, [3, 0]), Verdict::Allow, "{hint} {name}");
            assert!(!p.is_quiet(nr), "{hint} {name}");
        }
    }
}

/// Срок ответа больше срока остановки — предупреждение; умолчания — нет.
#[test]
fn answers_longer_than_the_stop_are_reported() {
    let program = "[program.app]\ncommand = [\"/bin/a\"]\nprofile = \"bun\"\nport = 3000\n";
    let cut = |text: String| Manifest::parse(&text).unwrap().cut_answers();
    assert!(cut(program.into()).is_empty());
    assert!(cut(format!("gateway_deadline_ms = 10000\n{program}")).is_empty());
    let long = cut(format!("gateway_deadline_ms = 90000\n{program}"));
    assert!(long.len() == 1 && long[0].contains("90 s") && long[0].contains("stop_timeout_s = 10"), "{long:?}");
    assert_eq!(cut(format!("gateway_deadline_ms = 0\n{program}")).len(), 1);
    assert!(cut(format!("gateway_deadline_ms = 90000\n{program}stop_timeout_s = 90\n")).is_empty());
    let server = "[server.a]\nserver_name = [\"a.test\"]\nproxy_pass = \"app\"\n";
    assert!(cut(format!("{program}{server}")).is_empty());
    let long = cut(format!("{program}{server}proxy_read_timeout = \"2m\"\n"));
    assert!(long.len() == 1 && long[0].contains("120 s"), "{long:?}");
}

/// Срок готовности: умолчание, свой и границы.
#[test]
fn start_timeout() {
    let base = "[program.app]\ncommand = [\"/bin/a\"]\nprofile = \"bun\"\nport = 3000\n";
    let of = |text: &str| Manifest::parse(text).map(|m| m.programs[0].start_timeout_s);
    assert_eq!(of(base).unwrap(), 60);
    assert_eq!(of(&format!("{base}start_timeout_s = 300\n")).unwrap(), 300);
    assert!(of(&format!("{base}start_timeout_s = 0\n")).is_err());
    assert!(of(&format!("{base}start_timeout_s = 601\n")).is_err());
}

/// Рабочий каталог — свой код, `/data` или `/tmp`: не чужое и не системное.
#[test]
fn workdir_is_an_own_directory() {
    let of = |key: &str| {
        Manifest::parse(&format!(
            "[program.a]\ncommand = [\"/bin/a\"]\nprofile = \"go\"\nport = 3000\n{key}\n[program.b]\ncommand = [\"/bin/b\"]\nprofile = \"go\"\nport = 3001\ncode = [\"/app/b\"]\n"
        ))
    };
    let dir = |key: &str| of(key).unwrap().programs[0].process.workdir.clone();
    assert_eq!(dir(""), None);
    for good in ["/app", "/app/a", "/data", "/tmp"] {
        assert_eq!(dir(&format!("workdir = {good:?}")).as_deref(), Some(good));
    }
    for bad in ["", "app", "/app/../data", "/app/", "/data/x", "/tmp/x", "/run/secrets", "/proc", "/app//a"] {
        assert!(of(&format!("workdir = {bad:?}")).is_err(), "{bad}");
    }
    let hidden = of("workdir = \"/app/b\"").unwrap_err();
    assert!(hidden.msg.contains("another program"), "{}", hidden.msg);
}
