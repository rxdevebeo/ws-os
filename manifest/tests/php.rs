//! Профиль `php`: правила допуска и печать.

use wsos_manifest::profile::{self, Profile, Verdict};

fn nr(name: &str) -> u64 {
    u64::from(profile::number(name).unwrap())
}

#[test]
fn php_profile_follows_admission_rules() {
    let p = Profile::named("php", true).unwrap();
    for n in profile::NEVER {
        assert!(!p.contains(nr(n)), "{n}");
    }
    for (n, _) in profile::EXCLUSIVE {
        let owned = profile::EXCLUSIVE
            .iter()
            .any(|(m, owner)| m == n && *owner == "php");
        assert_eq!(p.contains(nr(n)), owned, "{n}");
    }
    for n in profile::PHP_QUIET {
        assert_eq!(p.check(nr(n), [0, 0]), Verdict::Quiet, "{n}");
    }
    for n in ["ptrace", "mount", "chroot"] {
        assert_eq!(p.check(nr(n), [0, 0]), Verdict::Deny, "{n}");
    }
    // OPcache держит блокировку `fcntl`, сессии — `flock`.
    assert_eq!(p.check(72, [3, 7]), Verdict::Allow, "F_SETLKW");
    let bare = Profile::named("php", false).unwrap();
    assert_eq!(bare.check(72, [3, 7]), Verdict::Deny);
}

#[test]
fn sealed_php_serves_requests() {
    let p = Profile::named("php", true).unwrap();
    let sealed = p.sealed().unwrap();
    assert_eq!(
        sealed.count().unwrap() + profile::PHP_STARTUP_ONLY.len() as u32,
        p.count().unwrap()
    );
    assert_eq!(sealed.check(nr("listen"), [0, 0]), Verdict::Deny);
    for n in ["accept", "setitimer", "clone", "connect", "open"] {
        assert_eq!(sealed.check(nr(n), [0, 0]), Verdict::Allow, "{n}");
    }
}
