//! Пределы частоты ограниченных ключей (`limits.rs`).

use wsos_manifest::commands::{COMMANDS, Effect, Id};
use wsos_manifest::limits::{Class, Limits, READ_WINDOW_S, WINDOW_S};

#[test]
fn every_command_has_a_class() {
    for c in COMMANDS {
        let class = Class::of(c);
        // Подтверждение пробы ждут повторами: проба засчитана записью.
        let free = matches!(c.id, Id::Approve | Id::ReleaseConfirm);
        let free = free || matches!(c.id, Id::Exit | Id::Quit);
        assert_eq!(class.is_none(), free, "{}", c.words);
        let reads = c.effect == Effect::Read && !free && c.id != Id::PlanPropose;
        assert_eq!(class == Some(Class::Read), reads, "{}", c.words);
    }
}

#[test]
fn window_slides() {
    let (a, b) = ([1; 32], [2; 32]);
    let mut l = Limits::new();
    for i in 0..Class::Reboot.limit() as i64 {
        l.take(&a, Class::Reboot, 100 + i).unwrap();
    }
    assert_eq!(l.take(&a, Class::Reboot, 200), Err(WINDOW_S as u64 - 100));
    // Отказ не засчитан; другой ключ и другой класс — отдельно.
    assert_eq!(l.take(&a, Class::Reboot, 201), Err(WINDOW_S as u64 - 101));
    l.take(&b, Class::Reboot, 201).unwrap();
    l.take(&a, Class::Rollback, 201).unwrap();
    l.take(&a, Class::Reboot, 100 + WINDOW_S).unwrap();
    assert!(l.take(&a, Class::Reboot, 100 + WINDOW_S).is_err());
}

/// Чтения считаются за минуту и отдельно от изменений.
#[test]
fn reads_have_a_short_window() {
    let (a, b) = ([1; 32], [2; 32]);
    let mut l = Limits::new();
    l.take(&a, Class::Change, 0).unwrap();
    for _ in 0..Class::Read.limit() {
        l.take(&a, Class::Read, 10).unwrap();
    }
    assert_eq!(l.take(&a, Class::Read, 15), Err(READ_WINDOW_S as u64 - 5));
    l.take(&b, Class::Read, 15).unwrap();
    l.take(&a, Class::Change, 15).unwrap();
    l.take(&a, Class::Read, 10 + READ_WINDOW_S).unwrap();
    assert_eq!(l.of(Class::Read).count(), 2, "старые чтения забыты");
    assert_eq!(l.of(Class::Change).count(), 2, "изменения помнятся час");
}

#[test]
fn counts_from_before_the_boot() {
    let a = [1; 32];
    let mut l = Limits::new();
    for i in 0..Class::Reboot.limit() as i64 {
        l.add(a, Class::Reboot, -i * 60 - 60);
    }
    let first = -(Class::Reboot.limit() as i64) * 60;
    assert_eq!(
        l.take(&a, Class::Reboot, 10),
        Err((first + WINDOW_S - 10) as u64)
    );
    assert_eq!(l.of(Class::Reboot).count(), Class::Reboot.limit());
}
