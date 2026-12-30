//! Таблица команд консоли (`commands.rs`): разбор строк, права ролей, ответы.

use wsos_manifest::commands::{
    Answer, COMMANDS, Code, Effect, Group, Id, Level, allows, list_json, list_text, parse,
};
use wsos_manifest::keys::Role;

fn id(line: &str) -> Id {
    parse(line).unwrap().command.id
}

#[test]
fn longest_command_wins() {
    assert_eq!(id("release"), Id::Release);
    assert_eq!(id("  release   set --live"), Id::ReleaseSet);
    assert_eq!(id("release rollback"), Id::ReleaseRollback);
    assert_eq!(id("release rollback --data snap"), Id::ReleaseRollbackData);
    assert_eq!(id("release key revoke"), Id::ReleaseKeyRevoke);
    assert_eq!(id("quarantine app"), Id::Quarantine);
    assert_eq!(id("quarantine lift app"), Id::QuarantineLift);
    assert_eq!(id("log 50"), Id::Log);
    assert_eq!(id("log warnings"), Id::LogWarnings);
    assert_eq!(parse("release set --live").unwrap().args(), ["--live"]);
}

#[test]
fn unknown_and_misused() {
    let e = parse("relase").unwrap_err();
    assert_eq!((e.code, e.code.exit()), (Code::UnknownCommand, 2));
    // Первое слово верно: подсказываются варианты.
    let e = parse("volume foo").unwrap_err();
    assert_eq!(e.code, Code::Usage);
    assert!(
        e.text.contains("volume export [SNAPSHOT] [--system]"),
        "{e}"
    );
    // Лишнее у команды без аргументов — ошибка, а не молчание.
    for bad in ["ps x", "uptime --jsn", "release confirm now"] {
        assert_eq!(parse(bad).unwrap_err().code, Code::Usage, "{bad}");
    }
}

#[test]
fn json_word() {
    for line in [
        "status --json",
        "ps  --json",
        "release --json",
        "keys --json ",
    ] {
        let c = parse(line).unwrap();
        assert!(c.json && c.args().is_empty(), "{line}");
        assert!(!c.line.contains("--json"), "{line}");
    }
    let c = parse("release set --live --json").unwrap();
    assert_eq!((c.json, c.line.as_str()), (true, "release set --live"));
    let c = parse("release rollback --data --json snap").unwrap();
    assert_eq!((c.json, c.args()), (true, vec!["snap"]));
    // Свободный текст не режется: `--json` в конце — часть значения.
    // В конце — неотличим от значения: отказ, а не испорченная настройка.
    let e = parse("env set app A=x  y --json").unwrap_err();
    assert_eq!(e.code, Code::Usage);
    assert!(e.text.contains("env set --json"), "{e}");
    let c = parse("env set --json app A=x  y --json").unwrap();
    assert_eq!(
        (c.json, c.line.as_str()),
        (true, "env set app A=x  y --json")
    );
    // У лога `--json` — формат строк, и в искомом тексте он ничего не значит.
    assert_eq!(parse("log --json 5").unwrap().line, "log --json 5");
    assert!(!parse("log --grep a --json").unwrap().json);
    // Свой разбор и у журнала запросов: флаг остаётся в строке.
    assert_eq!(id("log requests -f"), Id::LogRequests);
    assert_eq!(parse("log requests --json 5").unwrap().line, "log requests --json 5");
    let e = parse("version --json").unwrap_err();
    assert_eq!((e.code, e.code.exit()), (Code::NoJson, 2));
}

/// Каждая команда против каждой роли. Списки полные: новая строка таблицы
/// попадёт к ограниченному ключу, только если её вписать сюда.
#[test]
fn roles_over_the_whole_table() {
    let open = |role| -> Vec<&str> {
        COMMANDS
            .iter()
            .filter(|c| allows(role, c.words))
            .map(|c| c.words)
            .collect()
    };
    assert_eq!(open(Role::Admin).len(), COMMANDS.len());
    assert_eq!(
        open(Role::Deploy),
        [
            "help",
            "commands",
            "version",
            "uptime",
            "exit",
            "quit",
            "plan",
            "proposals",
            "approve",
            "reject",
            "status",
            "ps",
            "metrics",
            "watch",
            "boot",
            "time",
            "log",
            "log requests",
            "release",
            "release manifest",
            "release gateway",
            "release components",
            "release set",
            "release live",
            "release confirm",
            "release cancel",
            "release rollback",
            "reboot",
        ]
    );
    assert_eq!(
        open(Role::Backup),
        [
            "help",
            "commands",
            "version",
            "uptime",
            "exit",
            "quit",
            "plan",
            "proposals",
            "approve",
            "reject",
            "volume snapshots",
            "volume export",
            "files list",
            "files export",
            "db export",
        ]
    );
}

#[test]
fn json_gives_no_rights() {
    assert!(allows(Role::Deploy, "status --json"));
    assert!(allows(Role::Deploy, "release set --live --json"));
    for no in [
        "keys --json",
        "rules --json",
        "secrets --json",
        "release set --image-kernel --json",
        "release set --hold",
        "release set --live --hold",
        "release live --hold",
        "release rollback --data --json",
        "volume export --system --json",
        "nonsense",
    ] {
        assert!(!allows(Role::Deploy, no), "{no}");
        assert!(!allows(Role::Backup, no), "{no}");
    }
}

#[test]
fn table_is_consistent() {
    for (i, c) in COMMANDS.iter().enumerate() {
        let twice = COMMANDS[..i].iter().any(|o| o.words == c.words);
        assert!(!twice, "{} twice", c.words);
        // Действие обязано ответить, вышло ли: и кодом, и в JSON.
        if c.effect != Effect::Read {
            assert_eq!(c.answer, Answer::Outcome, "{}", c.words);
        }
        // Что забирает трафик или меняет доступ, агенту не поручается.
        if c.group == Group::Capture || (c.group == Group::Keys && c.effect != Effect::Read) {
            assert_eq!(c.level, Level::Human, "{}", c.words);
        }
    }
    let mut names: Vec<_> = Code::ALL.iter().map(|c| c.name()).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), Code::ALL.len());
    for c in Code::ALL {
        assert!((1..=5).contains(&c.exit()), "{}", c.name());
        if let Some(next) = c.next() {
            assert!(parse(next).is_ok(), "{}: {next}", c.name());
        }
    }
}

/// Справка консоли знает каждую команду, документ — каждый код.
#[test]
fn documented() {
    let source = include_str!("../../kernel/src/console.rs");
    let (from, to) = (source.find("const HELP"), source.find("const MAX_LINE"));
    let help = &source[from.unwrap()..to.unwrap()];
    let doc = include_str!("../../docs/technical/CONSOLE.md");
    for c in COMMANDS.iter().filter(|c| c.id != Id::Quit) {
        let first = c.words.split(' ').next().unwrap();
        let there = help.contains(&format!("\n  {first}"));
        assert!(there, "{} is not in help", c.words);
    }
    for c in Code::ALL {
        let there = doc.contains(&format!("`{}`", c.name()));
        assert!(there, "{} is not in CONSOLE.md", c.name());
    }
    // И схема ответов — каждую группу прав.
    let schema = include_str!("../../docs/technical/console.schema.json");
    for g in Group::ALL {
        assert!(schema.contains(&format!("\"{}\"", g.name())), "{}", g.name());
    }
}

#[test]
fn answers() {
    let e = Code::NeedsReboot.with("other manifest\n");
    assert_eq!(
        e.plain(),
        "other manifest\ncode: needs-reboot, next: reboot\n"
    );
    assert_eq!(
        e.json(),
        "{\"schema\":1,\"ok\":false,\"error\":{\"code\":\"needs-reboot\",\
         \"text\":\"other manifest\",\"retry\":false,\"retry_after_s\":null,\"next\":\"reboot\"}}\n"
    );
    let list = list_json(Role::Backup.into());
    let start = "{\"schema\":1,\"role\":\"backup\",\"commands\":[{\"command\":\"help\"";
    assert!(list.starts_with(start), "{list}");
    assert!(!list.contains("\"release\""), "{list}");
    assert!(list_text(Role::Deploy.into()).contains("release live [--exclusive] [--hold] [--config release | keep]"));
}

/// Команды из документа эксплуатации существуют (docs/technical/OPERATIONS.md).
#[test]
fn operations_document_uses_real_commands() {
    let text = include_str!("../../docs/technical/OPERATIONS.md");
    let mut checked = 0;
    for part in text.split("ssh HOST ").skip(1) {
        let line = part.trim_start_matches('"');
        let end = line.find(['`', '"', '<', '>', '\n']).unwrap_or(line.len());
        let line = line[..end].trim();
        if line == "…" || line == "help" {
            continue;
        }
        let call = parse(line).unwrap_or_else(|e| panic!("{line}: {}", e.text));
        // Лишнее слово без дефиса у команды без аргументов — опечатка.
        assert!(
            !call.command.args.is_empty() || call.args().is_empty(),
            "{line}: {}",
            call.command.usage()
        );
        checked += 1;
    }
    assert!(checked > 30, "{checked}");
}
