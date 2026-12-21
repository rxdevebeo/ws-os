//! Профиль `frankenphp`: правила допуска и печать.

use wsos_manifest::profile::{self, Profile, Verdict};

fn nr(name: &str) -> u64 {
    u64::from(profile::number(name).unwrap())
}

#[test]
fn frankenphp_profile_follows_admission_rules() {
    let p = Profile::named("frankenphp", true).unwrap();
    assert!(p.exec, "JIT регулярных выражений");
    for n in profile::NEVER {
        assert!(!p.contains(nr(n)), "{n}");
    }
    for (n, _) in profile::EXCLUSIVE {
        let owned = profile::EXCLUSIVE.contains(&(*n, "frankenphp"));
        assert_eq!(p.contains(nr(n)), owned, "{n}");
    }
    for n in profile::FRANKENPHP_QUIET {
        assert_eq!(p.check(nr(n), [0, 0]), Verdict::Quiet, "{n}");
    }
    for n in ["ptrace", "mount", "timer_gettime"] {
        assert_eq!(p.check(nr(n), [0, 0]), Verdict::Deny, "{n}");
    }
    // Таймеры — только у него.
    for other in ["bun", "python", "node", "php", "go", "native", "mariadb"] {
        let o = Profile::named(other, true).unwrap();
        assert_eq!(
            o.check(nr("timer_create"), [0, 0]),
            Verdict::Deny,
            "{other}"
        );
    }
}

#[test]
fn sealed_frankenphp_serves_requests() {
    let p = Profile::named("frankenphp", true).unwrap();
    let sealed = p.sealed().unwrap();
    assert_eq!(
        sealed.count().unwrap() + profile::FRANKENPHP_STARTUP_ONLY.len() as u32,
        p.count().unwrap()
    );
    assert_eq!(sealed.check(nr("listen"), [0, 0]), Verdict::Deny);
    // Обычный режим заводит таймер на запросах, а не только при старте.
    for n in ["accept4", "clone", "timer_create", "timer_settime", "mmap"] {
        assert_eq!(sealed.check(nr(n), [0, 0]), Verdict::Allow, "{n}");
    }
}
