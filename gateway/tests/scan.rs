//! Пути-ловушки сканеров (`scan.rs`).

use wsos_gateway::scan::{TRAPS, trap};

fn name(path: &str) -> Option<&'static str> {
    trap(path.as_bytes()).map(|i| TRAPS[i])
}

#[test]
fn known_places_of_other_systems_are_traps() {
    assert_eq!(name("/.env"), Some("/.env"));
    assert_eq!(name("/.env.production"), Some("/.env"));
    assert_eq!(name("//WP-Login.php"), Some("/wp-login.php"));
    assert_eq!(name("/.git/config"), Some("/.git/"));
}

#[test]
fn ordinary_paths_are_not() {
    for path in [
        "",
        "/",
        "//",
        "/environment",
        "/blog/.env-explained",
        "/git/",
        "/.well-known/acme-challenge/x",
        "/robots.txt",
        "/favicon.ico",
    ] {
        assert_eq!(name(path), None, "{path}");
    }
}

#[test]
fn traps_are_lowercase_and_fit_the_mask() {
    assert!(TRAPS.len() <= 64);
    for t in TRAPS {
        assert_eq!(t, t.to_ascii_lowercase());
        assert_eq!(name(t), Some(t), "закрыта более ранней");
    }
}
