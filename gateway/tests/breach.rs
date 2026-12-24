//! Привязка запрещённого действия к запросу (`breach.rs`).

use core::net::IpAddr;
use wsos_gateway::breach::{Cases, HABIT, REPEATS, Verdict, WINDOW_US, is_code};

fn ip(n: u8) -> IpAddr {
    IpAddr::from([203, 0, 113, n])
}

#[test]
fn the_only_client_is_accused_at_once() {
    let mut c = Cases::new();
    assert_eq!(
        c.event("app", "x", &[(1, ip(1)), (2, ip(1))], 0),
        Verdict::Client(ip(1))
    );
    // Тот же запрос повторяет действие в цикле: это не новая попытка.
    assert_eq!(
        c.event("app", "x", &[(1, ip(1)), (2, ip(1))], 1),
        Verdict::Unknown
    );
    assert_eq!(
        c.event("app", "x", &[(3, ip(1))], 2),
        Verdict::Client(ip(1))
    );
}

#[test]
fn background_work_accuses_nobody() {
    assert_eq!(Cases::new().event("app", "x", &[], 0), Verdict::Unknown);
}

#[test]
fn of_several_clients_only_the_one_who_repeats_is_accused() {
    let mut c = Cases::new();
    assert_eq!(
        c.event("app", "x", &[(1, ip(1)), (2, ip(2))], 0),
        Verdict::Unknown
    );
    assert_eq!(
        c.event("app", "x", &[(3, ip(1)), (4, ip(3))], 1),
        Verdict::Unknown
    );
    assert_eq!(
        c.event("app", "x", &[(5, ip(4)), (6, ip(1))], 2),
        Verdict::Client(ip(1))
    );
}

#[test]
fn a_long_request_of_a_neighbour_counts_once() {
    let mut c = Cases::new();
    // Запрос соседа (1) один и тот же, у атакующего каждый раз новый.
    for (n, seq) in (2..2 + u64::from(REPEATS)).enumerate() {
        let got = c.event("app", "x", &[(1, ip(9)), (seq, ip(1))], seq);
        assert_eq!(
            got,
            if n as u32 + 1 == REPEATS {
                Verdict::Client(ip(1))
            } else {
                Verdict::Unknown
            }
        );
    }
}

#[test]
fn two_constant_clients_are_not_told_apart() {
    let mut c = Cases::new();
    for n in 0..20 {
        assert_eq!(
            c.event("app", "x", &[(2 * n, ip(1)), (2 * n + 1, ip(2))], n),
            Verdict::Unknown
        );
    }
}

#[test]
fn programs_and_hours_are_separate() {
    let mut c = Cases::new();
    let pair = |n: u64, other| [(2 * n, ip(1)), (2 * n + 1, ip(other))];
    assert_eq!(c.event("a", "x", &pair(1, 2), 0), Verdict::Unknown);
    assert_eq!(c.event("b", "x", &pair(2, 3), 1), Verdict::Unknown);
    assert_eq!(c.event("a", "x", &pair(3, 4), 2), Verdict::Unknown);
    // Через час счёт начинается заново.
    assert_eq!(
        c.event("a", "x", &pair(4, 5), 3 + WINDOW_US),
        Verdict::Unknown
    );
    assert_eq!(
        c.event("a", "x", &pair(5, 6), 4 + WINDOW_US),
        Verdict::Unknown
    );
    assert_eq!(
        c.event("a", "x", &pair(6, 7), 5 + WINDOW_US),
        Verdict::Client(ip(1))
    );
}

#[test]
fn what_everyone_triggers_is_a_habit_of_the_program() {
    let mut c = Cases::new();
    for n in 1..=6u8 {
        let got = c.event("app", "telemetry", &[(n.into(), ip(n))], 0);
        let habit = usize::from(n) >= HABIT;
        assert_eq!(
            got,
            if habit {
                Verdict::Program
            } else {
                Verdict::Client(ip(n))
            }
        );
    }
    // Другое действие той же программы — по-прежнему атака.
    assert_eq!(
        c.event("app", "metadata", &[(9, ip(9))], 1),
        Verdict::Client(ip(9))
    );
}

/// Код — программы, библиотеки и исходники; настройки и кэш — нет.
#[test]
fn code_of_a_release() {
    for code in ["/app/index.php", "/app/a.b/x.JS", "/app/lib/z.so.1.2", "/app/x.node", "/bin/bun", "/lib/x", "/app"] {
        assert!(is_code(code), "{code}");
    }
    for other in ["/app/.htaccess", "/app/client/root.html", "/app/__pycache__/x.cpython-312.pyc", "/app/php", "/app/x.php/y"] {
        assert!(!is_code(other), "{other}");
    }
}

/// Привычка программы — одни и те же места — клиента не трогает, сколько бы
/// раз он её ни вызвал; поиск места, куда можно записать, — улика.
#[test]
fn soft_evidence_needs_new_places() {
    let ip = |n: u8| core::net::IpAddr::from([203, 0, 113, n]);
    let mut c = Cases::new();
    let mut soft = |path: &str, who: &[(u64, u8)], at: u64| {
        let who: Vec<_> = who.iter().map(|&(seq, n)| (seq, ip(n))).collect();
        c.soft("app", "write", path, &who, at)
    };
    // Много мест одним запросом (установка Matomo) — одна улика.
    for n in 0..20 {
        assert_eq!(soft(&format!("/app/{n}/.htaccess"), &[(1, 1)], 0), Some(Verdict::Unknown));
    }
    for seq in 2..50 {
        assert_eq!(soft("/app/3/.htaccess", &[(seq, 1)], seq), None);
    }
    // Новые места новыми запросами: на третьем — виновный.
    assert_eq!(soft("/app/a", &[(60, 2)], 60), Some(Verdict::Unknown));
    assert_eq!(soft("/app/b", &[(61, 2)], 61), Some(Verdict::Unknown));
    assert_eq!(soft("/app/c", &[(62, 2)], 62), Some(Verdict::Client(ip(2))));
    // Без запросов и среди чужих — решения нет.
    assert_eq!(soft("/app/d", &[], 63), Some(Verdict::Unknown));
    for n in 0..9 {
        assert_eq!(soft(&format!("/app/e{n}"), &[(70 + n, 3), (90 + n, 4)], 70 + n), Some(Verdict::Unknown));
    }
}

/// Слабая улика не прячет настоящую в том же запросе.
#[test]
fn soft_evidence_does_not_hide_proof() {
    let ip = core::net::IpAddr::from([203, 0, 113, 1]);
    let mut c = Cases::new();
    c.soft("app", "write", "/app/.x", &[(1, ip)], 0);
    assert_eq!(c.event("app", "secret", &[(1, ip)], 1), Verdict::Client(ip));
}
