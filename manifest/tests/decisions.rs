//! Решения о доступе и выборе выпуска — полным перебором: состояний мало, и
//! проверка всех — доказательство, а не выборка. Срок ключа (любой `u64`) —
//! в `src/proofs.rs` (Kani).

use std::collections::HashSet;
use wsos_manifest::Cidr;
use wsos_manifest::commands::{COMMANDS, Group, Groups, Id, allows, open_to};
use wsos_manifest::keys::{Change, Key, Keys, Rights, Role};
use wsos_manifest::release::{Choice, Header, MAX_TRIAL_BOOTS};

const LIMITED: [Role; 4] = [Role::Deploy, Role::Backup, Role::Agent, Role::Custom];

/// Что готовый набор открывает сам, без `can=`.
fn preset(role: Role) -> &'static [Group] {
    match role {
        Role::Deploy => &[Group::Status, Group::Log, Group::Release, Group::Reboot],
        Role::Backup => &[Group::Backup],
        Role::Agent => &[Group::Status],
        _ => &[],
    }
}

/// Команды агента вне его групп: ни одна не подтверждает выпуск.
const AGENT: [Id; 6] = [
    Id::Release,
    Id::ReleaseCancel,
    Id::ReleaseRollback,
    Id::Propose,
    Id::PlanCheck,
    Id::PlanPropose,
];

/// Все роли, все 2^16 наборов групп, все команды: команда открыта, только
/// если её группа дана, а ключи — только администратору.
#[test]
fn no_right_opens_a_group_that_was_not_given() {
    let all = Group::ALL;
    for mask in 0u32..1 << all.len() {
        let mut can = Groups::NONE;
        for (i, g) in all.into_iter().enumerate() {
            if mask >> i & 1 == 1 {
                can = can.with(g);
            }
        }
        for role in LIMITED {
            for c in COMMANDS {
                let given = c.group == Group::Base
                    || can.contains(c.group)
                    || preset(role).contains(&c.group)
                    || (role == Role::Agent && AGENT.contains(&c.id));
                assert_eq!(
                    open_to(Rights { role, can }, c),
                    given && c.group != Group::Keys,
                    "{role:?} {can}: {}",
                    c.words
                );
            }
        }
    }
}

/// Строка консоли не открывает больше, чем команда: любой набор из нуля или
/// одной группы, каждая команда с каждым ключом из любых справок и с
/// ключами администратора.
#[test]
fn a_line_never_opens_more_than_its_command() {
    let mut flags: Vec<&str> = COMMANDS
        .iter()
        .flat_map(|c| c.args.split(|c: char| c != '-' && !c.is_ascii_alphabetic()))
        .filter(|w| w.starts_with('-'))
        .chain(["", "--system", "--image-kernel", "--json", "x", "1"])
        .collect();
    flags.sort_unstable();
    flags.dedup();
    let sets = [Groups::NONE]
        .into_iter()
        .chain(Group::ALL.into_iter().map(|g| Groups::NONE.with(g)));
    for can in sets {
        for role in LIMITED {
            let rights = Rights { role, can };
            for c in COMMANDS {
                for flag in &flags {
                    let line = format!("{} {flag}", c.words);
                    if !allows(rights, &line) {
                        continue;
                    }
                    // Слово после команды может дать другую, длиннее.
                    let real = COMMANDS
                        .iter()
                        .filter(|d| line.trim() == d.words || line.starts_with(&format!("{} ", d.words)))
                        .max_by_key(|d| d.words.split(' ').count())
                        .unwrap();
                    assert!(open_to(rights, real), "{rights}: {line}");
                    // У этих хвост — свободный текст, ключей в нём нет.
                    let text = matches!(real.id, Id::EnvSet | Id::Ban | Id::Propose);
                    assert!(
                        text || !matches!(*flag, "--system" | "--image-kernel"),
                        "{rights}: {line}"
                    );
                }
            }
        }
    }
}

/// Любые изменения четырёх ключей двух видов: постоянный администратор есть
/// всегда, ошибка ничего не меняет.
#[test]
fn a_permanent_admin_always_stays() {
    let limited = |i: u8, kind: u8| {
        let mut k = Key::admin([i; 32], "(image)");
        match kind {
            0 => {}
            1 => k.expires = Some(1),
            2 => k.rights.role = Role::Agent,
            _ => k.from = vec![Cidr::parse("10.0.0.0/8").unwrap()],
        }
        k
    };
    let start = Keys::from_image(&[[0; 32]]);
    let mut seen = HashSet::from([format!("{start:?}")]);
    let mut queue = vec![start];
    while let Some(keys) = queue.pop() {
        for i in 0..4 {
            for kind in 0..4 {
                for add in [true, false] {
                    let mut next = keys.clone();
                    let done = next.apply(&Change { add, key: limited(i, kind) });
                    assert!(next.keys.iter().any(Key::permanent), "{keys:?}");
                    if done.is_err() {
                        assert_eq!(next, keys);
                    }
                    next.keys.sort_by_key(|k| k.key);
                    if seen.insert(format!("{next:?}")) {
                        queue.push(next);
                    }
                }
            }
        }
    }
    // У ключа четыре вида и «нет» — без состояний, где постоянного нет.
    assert_eq!(seen.len(), 5usize.pow(4) - 4usize.pow(4));
}

fn same(a: &Header, b: &Header) -> bool {
    let mut a = a.clone();
    a.seq = b.seq;
    a == *b
}

/// Все состояния диска выпусков, достижимые любыми командами, сбоями и
/// загрузками в любом порядке.
#[test]
fn every_boot_choice_is_safe() {
    let norm = |h: &Header| {
        let mut h = h.clone();
        h.seq = 0;
        format!("{h:?}")
    };
    let start = Header::default();
    let mut seen = HashSet::from([norm(&start)]);
    let mut queue = vec![start];
    while let Some(h) = queue.pop() {
        // Заголовок на диске говорит то же, что в памяти.
        assert_eq!(Header::decode(&h.encode()), Some(h.clone()));
        // Выпуск в работе новым не затирается.
        assert_ne!(Some(h.target()), h.active);

        let mut boots = h.clone();
        let (first, _) = boots.choose();
        if let Choice::Slot { slot, trial } = first {
            assert!(h.slots[usize::from(slot)].len > 0, "пустой слот: {h:?}");
            assert_eq!(if trial { h.trial } else { h.active }, Some(slot));
        }
        // Без подтверждения проба кончается, и дальше выбор не меняется.
        for _ in 0..MAX_TRIAL_BOOTS {
            boots.choose();
        }
        let settled = boots.choose().0;
        let good = h.active.filter(|&a| h.slots[usize::from(a)].len > 0);
        assert_eq!(
            settled,
            good.map_or(Choice::Image, |slot| Choice::Slot { slot, trial: false })
        );

        let mut next = Vec::new();
        let mut step = |f: &dyn Fn(&mut Header)| {
            let mut n = h.clone();
            f(&mut n);
            // Изменение без нового номера не записалось бы поверх старого.
            assert!(same(&n, &h) || n.seq > h.seq, "{h:?} -> {n:?}");
            next.push(n);
        };
        step(&|n| drop(n.choose()));
        step(&|n| drop(n.rollback()));
        step(&|n| { n.cancel(); });
        step(&|n| {
            let to = n.target();
            n.stored(to, 1, "r", [1; 32]);
        });
        for slot in 0..2 {
            step(&|n| { n.confirm(slot); });
            step(&|n| {
                n.fail(slot);
                // Негодный слот больше не выбирается.
                for _ in 0..=MAX_TRIAL_BOOTS + 1 {
                    let c = n.clone().choose().0;
                    assert!(!matches!(c, Choice::Slot { slot: s, .. } if s == slot));
                }
            });
        }
        for n in next {
            if seen.insert(norm(&n)) {
                queue.push(n);
            }
        }
    }
    assert!(seen.len() > 20, "{}", seen.len());
}
