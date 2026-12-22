//! Пороги сигналов: порядок `soft_at` и `hard_at` сверяется по итогу, а не по
//! половине изменений.

use wsos_manifest::Manifest;
use wsos_manifest::signals::{Change, Policies, apply, render, replay};

#[test]
fn both_thresholds_may_rise_above_the_defaults() {
    let parse = |keys: &str| Manifest::parse(&format!("[signal.login-failed]\n{keys}"));
    for keys in ["soft_at = 60\nhard_at = 100\n", "hard_at = 100\nsoft_at = 60\n", "soft_at = 60\nhard_at = 0\n"] {
        let m = parse(keys).unwrap_or_else(|e| panic!("{keys}: {}", e.msg));
        assert_eq!(m.signals.get("login-failed").unwrap().soft_at, 60);
    }
    for (keys, line) in [("soft_at = 60\n", 2), ("soft_at = 60\nhard_at = 60\n", 3), ("hard_at = 5\n", 2)] {
        assert_eq!(parse(keys).unwrap_err().line, line, "{keys}");
    }
}

#[test]
fn saved_thresholds_survive_a_restart_in_any_order() {
    let base = Policies::default();
    let (mut p, mut changes) = (base.clone(), Vec::new());
    // Последним меняется `hard_at`: в файле `soft_at = 100` стоит раньше.
    for line in ["hard_at 200", "soft_at 100", "hard_at 150"] {
        let c = Change::parse(&format!("signal login-failed {line}"), &base).unwrap();
        apply(&mut p, &mut changes, c).unwrap();
    }
    let (after, applied, skipped) = replay(&base, &render(None, &changes), None);
    assert_eq!((after, applied.len(), skipped), (p, 2, vec![]));
    // Неисполнимое остаётся отказом и не зацикливает.
    let text = "login-failed soft_at 60 base 10\nlogin-failed window_s 700 base 600\n";
    let (_, applied, skipped) = replay(&base, text, None);
    assert_eq!((applied.len(), skipped.len()), (1, 1));
}
