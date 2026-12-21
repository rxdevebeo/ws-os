//! Профиль `native`: правила допуска и печать.

use wsos_manifest::Manifest;
use wsos_manifest::profile::{self, Profile, Verdict};

fn nr(name: &str) -> u64 {
    u64::from(profile::number(name).unwrap())
}

#[test]
fn native_profile_follows_admission_rules() {
    let p = Profile::named("native", false).unwrap();
    assert!(
        !p.exec,
        "статическая программа: исполняемая память не нужна"
    );
    for n in profile::NEVER {
        assert!(!p.contains(nr(n)), "{n}");
    }
    for (n, _) in profile::EXCLUSIVE {
        let owned = profile::EXCLUSIVE.contains(&(*n, "native"));
        assert_eq!(p.contains(nr(n)), owned, "{n}");
    }
    // Чем musl отличается от Go: старые формы, `brk`, `pwritev2` перед `pwrite64`.
    // Java и C#: канал для сигналов .NET, поиск cgroup v2, `sched_getcpu`.
    for n in [
        "open", "unlink", "rename", "brk", "mprotect", "pwritev2", "mremap", "pipe2", "statfs",
        "getcpu",
    ] {
        assert_eq!(p.check(nr(n), [0, 0]), Verdict::Allow, "{n}");
    }
    for n in profile::NATIVE_QUIET {
        assert_eq!(p.check(nr(n), [0, 0]), Verdict::Quiet, "{n}");
    }
    // Запуск программы с каналом перед ним отказывает на `clone`/`fork`.
    assert_eq!(p.check(nr("fork"), [0, 0]), Verdict::Quiet);
    for n in [
        "memfd_create",
        "setitimer",
        "sched_setaffinity",
        "flock",
        "ptrace",
        "mount",
    ] {
        assert_eq!(p.check(nr(n), [0, 0]), Verdict::Deny, "{n}");
    }
    assert_eq!(p.check(72, [3, 6]), Verdict::Deny, "F_SETLK без file_locks");
    let locks = Profile::named("native", true).unwrap();
    assert_eq!(locks.check(72, [3, 6]), Verdict::Allow);
    assert_eq!(locks.check(nr("flock"), [0, 0]), Verdict::Allow);
}

#[test]
fn sealed_native_serves_requests() {
    let p = Profile::named("native", true).unwrap();
    let sealed = p.sealed().unwrap();
    assert!(!sealed.exec);
    assert_eq!(
        sealed.count().unwrap() + profile::NATIVE_STARTUP_ONLY.len() as u32,
        p.count().unwrap()
    );
    assert_eq!(sealed.check(nr("listen"), [0, 0]), Verdict::Deny);
    assert_eq!(sealed.check(nr("execve"), [0, 0]), Verdict::Quiet);
    for n in ["accept4", "clone", "connect", "open", "pwritev2"] {
        assert_eq!(sealed.check(nr(n), [0, 0]), Verdict::Allow, "{n}");
    }
    let m = Manifest::parse(
        "[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"native\"\nport = 3000\nseal = true\n",
    )
    .unwrap();
    assert_eq!(m.programs[0].process.profile.name, "native");
}
