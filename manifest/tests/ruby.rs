//! Профиль `ruby`: правила допуска и печать.

use wsos_manifest::profile::{self, Profile, Verdict};

fn nr(name: &str) -> u64 {
    u64::from(profile::number(name).unwrap())
}

#[test]
fn ruby_profile_follows_admission_rules() {
    let p = Profile::named("ruby", false).unwrap();
    assert!(p.exec, "YJIT и расширения на C");
    for n in profile::NEVER {
        assert!(!p.contains(nr(n)), "{n}");
    }
    for (n, _) in profile::EXCLUSIVE {
        let owned = profile::EXCLUSIVE.contains(&(*n, "ruby"));
        assert_eq!(p.contains(nr(n)), owned, "{n}");
    }
    for n in profile::RUBY_QUIET {
        assert_eq!(p.check(nr(n), [0, 0]), Verdict::Quiet, "{n}");
    }
    for n in ["ptrace", "mount", "flock", "timer_create", "setitimer"] {
        assert_eq!(p.check(nr(n), [0, 0]), Verdict::Deny, "{n}");
    }
    // Блокировки — только с file_locks.
    assert_eq!(p.check(nr("fcntl"), [3, 6]), Verdict::Deny);
    let locks = Profile::named("ruby", true).unwrap();
    assert_eq!(locks.check(nr("fcntl"), [3, 6]), Verdict::Allow);
    assert_eq!(locks.check(nr("flock"), [0, 0]), Verdict::Allow);
}

#[test]
fn sealed_ruby_serves_requests() {
    let p = Profile::named("ruby", true).unwrap();
    let sealed = p.sealed().unwrap();
    assert_eq!(
        sealed.count().unwrap() + profile::RUBY_STARTUP_ONLY.len() as u32,
        p.count().unwrap()
    );
    // Puma повторяет `listen` на уже слушающем сокете.
    assert_eq!(sealed.check(nr("listen"), [0, 0]), Verdict::Allow);
    // Puma добавляет потоки по нагрузке, YJIT дописывает код на ходу.
    for n in ["accept4", "clone", "mmap", "mprotect", "fcntl", "eventfd2"] {
        assert_eq!(sealed.check(nr(n), [0, 0]), Verdict::Allow, "{n}");
    }
    assert_eq!(sealed.check(nr("vfork"), [0, 0]), Verdict::Quiet);
}
