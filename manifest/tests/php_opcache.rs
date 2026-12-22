//! OPcache, который включён, но не кэширует файлы образа (`php.rs`).

use wsos_manifest::{Manifest, php};

const PHP: &str = include_str!("../../manifests/php.toml");
const FRANKEN: &str = include_str!("../../manifests/frankenphp.toml");
const INI: &str = include_str!("../../userland/php/php.ini");
const CADDY: &str = include_str!("../../userland/frankenphp/Caddyfile");
const EXT: (&str, &str) = (
    "etc/php84/conf.d/00_opcache.ini",
    "zend_extension=opcache\n",
);

fn idle(manifest: &str, files: &[(&str, &str)]) -> Vec<(String, Vec<&'static str>)> {
    let m = Manifest::parse(manifest).unwrap();
    let files: Vec<_> = files
        .iter()
        .map(|(p, t)| (p.to_string(), t.to_string()))
        .collect();
    php::idle_opcache(&m, &files)
        .into_iter()
        .map(|(n, s)| (n.to_string(), s))
        .collect()
}

/// Настройки из репозитория кэшируют, а без любой из двух строк — нет.
#[test]
fn own_settings_cache() {
    let php_ini = ("etc/php84/php.ini", INI);
    let franken = [
        ("etc/frankenphp/php.ini", INI),
        ("etc/frankenphp/Caddyfile", CADDY),
    ];
    assert_eq!(idle(PHP, &[php_ini, EXT]), []);
    assert_eq!(idle(FRANKEN, &franken), []);
    for key in [
        "opcache.validate_timestamps",
        "opcache.file_update_protection",
    ] {
        let line = format!("{key} = 0\n");
        assert_eq!(INI.matches(&line).count(), 1, "{key}");
        let broken = INI.replace(&line, "");
        assert_eq!(
            idle(PHP, &[("etc/php84/php.ini", &broken), EXT]),
            [("web".to_string(), vec![key])]
        );
        let names: Vec<_> = idle(FRANKEN, &[("etc/frankenphp/php.ini", &broken)])
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert_eq!(names, ["web", "pages", "laravel"]);
    }
}

#[test]
fn settings_are_read_as_php_reads_them() {
    let web = |ini: &str| idle(PHP, &[("etc/php84/php.ini", ini), EXT]).len();
    const OFF: &str =
        "opcache.validate_timestamps=Off\nopcache.file_update_protection=\"0\" ; why\n";
    assert_eq!(web(OFF), 0);
    assert_eq!(web(&format!("{OFF}opcache.max_file_size=1000000\n")), 1);
    assert_eq!(web(&format!("{OFF};opcache.validate_timestamps=1\n")), 0);
    assert_eq!(web(&format!("{OFF}opcache.validate_timestamps=1\n")), 1);
    // Выключен — предупреждать не о чем; не загружен — тоже.
    assert_eq!(web("opcache.enable=0\n"), 0);
    assert_eq!(idle(PHP, &[("etc/php84/php.ini", "")]), []);
    assert_eq!(idle(PHP, &[]), []);
    // С PHP 8.5 OPcache встроен.
    assert_eq!(idle(PHP, &[("etc/php85/php.ini", "")]).len(), 1);
    // Каталог настроек читается после php.ini, слой приложения — поверх базы.
    let scan = ("etc/php84/conf.d/99.ini", OFF);
    assert_eq!(
        idle(
            PHP,
            &[
                scan,
                EXT,
                ("etc/php84/php.ini", "opcache.validate_timestamps=1")
            ]
        ),
        []
    );
    let (base, app) = (("etc/php84/php.ini", ""), ("etc/php84/php.ini", OFF));
    assert_eq!(idle(PHP, &[base, EXT, app]), []);
    assert_eq!(idle(PHP, &[app, EXT, base]).len(), 1);
}

#[test]
fn command_and_caddyfile_override_files() {
    let flags = PHP.replace(
        "\"-S\"",
        "\"-dopcache.validate_timestamps=0\", \"-d\", \"opcache.file_update_protection=0\", \"-S\"",
    );
    assert_ne!(flags, PHP);
    assert_eq!(idle(&flags, &[EXT]), []);
    let caddy = "{\n\tfrankenphp {\n\t\tphp_ini opcache.validate_timestamps 0\n\t\tphp_ini {\n\t\t\topcache.file_update_protection 0\n\t\t}\n\t}\n}\n";
    assert_eq!(idle(FRANKEN, &[("etc/frankenphp/Caddyfile", caddy)]), []);
    // Без файлов настроек FrankenPHP берёт умолчания PHP.
    assert_eq!(idle(FRANKEN, &[]).len(), 3);
}

#[test]
fn only_settings_files_are_asked_for() {
    for yes in [
        "etc/php84/php.ini",
        "etc/php84/conf.d/a.ini",
        "etc/frankenphp/php.d/a.ini",
    ] {
        assert!(php::is_config(yes), "{yes}");
    }
    for no in [
        "app/php.ini",
        "etc/php84/conf.d/x/a.ini",
        "etc/ssl/openssl.cnf",
        "etc/php.ini",
    ] {
        assert!(!php::is_config(no), "{no}");
    }
}

#[test]
fn warning_names_the_settings() {
    let w = php::warning(
        "web",
        &[
            "opcache.validate_timestamps",
            "opcache.file_update_protection",
        ],
    );
    assert!(w.starts_with("WARNING: web: OPcache"), "{w}");
    assert!(
        w.ends_with(
            "set opcache.validate_timestamps = 0 and opcache.file_update_protection = 0 in php.ini"
        ),
        "{w}"
    );
}
