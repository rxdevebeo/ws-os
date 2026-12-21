//! Профиль `mariadb`: правила допуска, как у остальных профилей.
use wsos_manifest::Manifest;
use wsos_manifest::profile::{self, Profile, Verdict};

fn nr(name: &str) -> u64 {
    u64::from(profile::number(name).unwrap())
}

#[test]
fn mariadb_profile_follows_admission_rules() {
    let p = Profile::named("mariadb", false).unwrap();
    for n in profile::NEVER {
        assert!(!p.contains(nr(n)), "{n}");
    }
    for (n, _) in profile::EXCLUSIVE {
        let owned = profile::EXCLUSIVE.contains(&(*n, "mariadb"));
        assert_eq!(p.contains(nr(n)), owned, "{n}");
    }
    for n in profile::MARIADB_QUIET {
        assert_eq!(p.check(nr(n), [0, 0]), Verdict::Quiet, "{n}");
    }
    for n in ["rt_sigtimedwait", "pselect6", "shutdown", "fdatasync", "pwrite64"] {
        assert_eq!(p.check(nr(n), [0, 0]), Verdict::Allow, "{n}");
    }
    for n in ["memfd_create", "socketpair", "ptrace"] {
        assert_eq!(p.check(nr(n), [0, 0]), Verdict::Deny, "{n}");
    }
    assert_eq!(p.check(nr("fcntl"), [3, 6]), Verdict::Deny);
    let locks = Profile::named("mariadb", true).unwrap();
    assert_eq!(locks.check(nr("fcntl"), [3, 6]), Verdict::Allow);
    let sealed = p.sealed().unwrap();
    assert_eq!(sealed.check(nr("listen"), [0, 0]), Verdict::Deny);
    assert_eq!(sealed.check(nr("clone3"), [0, 0]), Verdict::Allow);
}

#[test]
fn repository_manifest_uses_the_profile() {
    let m = Manifest::parse(include_str!("../../manifests/mariadb.toml")).unwrap();
    let db = m
        .programs
        .iter()
        .find(|p| p.process.name == "mariadb")
        .unwrap();
    assert_eq!(db.process.profile.name, "mariadb");
}
