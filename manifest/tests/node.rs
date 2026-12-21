//! Профиль `node`: правила допуска и печать.

use wsos_manifest::profile::{self, Profile, Verdict};

fn nr(name: &str) -> u64 {
    u64::from(profile::number(name).unwrap())
}

#[test]
fn node_profile_follows_admission_rules() {
    let p = Profile::named("node", false).unwrap();
    assert!(p.exec, "JIT, загрузчик и нативные модули");
    for n in profile::NEVER {
        assert!(!p.contains(nr(n)), "{n}");
    }
    for (n, _) in profile::EXCLUSIVE {
        let owned = profile::EXCLUSIVE
            .iter()
            .any(|(m, owner)| m == n && *owner == "node");
        assert_eq!(p.contains(nr(n)), owned, "{n}");
    }
    for n in profile::NODE_QUIET {
        assert_eq!(p.check(nr(n), [0, 0]), Verdict::Quiet, "{n}");
    }
    for n in ["memfd_create", "ptrace", "mount", "flock", "setitimer"] {
        assert_eq!(p.check(nr(n), [0, 0]), Verdict::Deny, "{n}");
    }
    assert_eq!(p.check(72, [3, 6]), Verdict::Deny, "F_SETLK");
    let locks = Profile::named("node", true).unwrap();
    assert_eq!(locks.check(72, [3, 6]), Verdict::Allow);
}

#[test]
fn sealed_node_loses_only_startup_calls() {
    let p = Profile::named("node", false).unwrap();
    let sealed = p.sealed().unwrap();
    assert_eq!(
        sealed.count().unwrap() + profile::NODE_STARTUP_ONLY.len() as u32,
        p.count().unwrap()
    );
    for n in ["listen", "chdir"] {
        assert_eq!(sealed.check(nr(n), [0, 0]), Verdict::Deny, "{n}");
    }
    // Новый поток `worker_threads` и новое соединение после печати.
    for n in ["clone", "prlimit64", "ioctl", "accept4", "connect"] {
        assert_eq!(sealed.check(nr(n), [0, 0]), Verdict::Allow, "{n}");
    }
    assert_eq!(sealed.check(nr("fork"), [0, 0]), Verdict::Quiet);
}
