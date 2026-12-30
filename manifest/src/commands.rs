//! Команды консоли: одна таблица для разбора, прав ключей и `commands --json`.
//!
//! Консоль ядра выбирает действие по [`Id`], а `Id` порождает сама таблица:
//! команда без строки здесь не соберётся, строка без действия — тоже.
//!
//! Отказ — [`Refusal`]: код ([`Code`]) для программы и текст для человека.
//! По коду известно, поможет ли повтор и какая команда дальше.

use crate::json::Json;
use crate::keys::{Rights, Role};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Группа прав: их получают ключи.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Group {
    /// Справка и версия: любому ключу.
    Base,
    /// Состояние без строк посетителей и программ.
    Status,
    /// Лог: в нём запросы посетителей и вывод программ.
    Log,
    /// Выпуски: записать, пробовать, подтвердить, откатить код.
    Release,
    /// Перезагрузка.
    Reboot,
    /// Программы: перезапуск, задания, карантин, кэш.
    Restart,
    /// Разбор неполадок и настройка ядра.
    Diag,
    /// Кого пускать и куда ходить программам.
    Rules,
    /// Ключи входа, подписи и журнала.
    Keys,
    /// Секреты программ и сертификаты.
    Secrets,
    /// Переменные окружения программ.
    Env,
    /// Кадры сети.
    Capture,
    /// Копии: все данные наружу.
    Backup,
    /// Данные тома: прочесть файл, заменить, вернуть к снимку.
    Data,
    /// Предлагать команды, которые подтвердит другой ключ.
    Propose,
    /// Желаемое состояние файлом: правила, пороги и окружение вместе.
    Config,
    /// Конфиги программ: файлы выпуска, открытые для правки.
    AppConfig,
    /// Запросы к базе заданиями с `sql = "read"`.
    Sql,
}

impl Group {
    pub fn name(self) -> &'static str {
        match self {
            Group::Base => "base",
            Group::Status => "status",
            Group::Log => "log",
            Group::Release => "release",
            Group::Reboot => "reboot",
            Group::Restart => "restart",
            Group::Diag => "diag",
            Group::Rules => "rules",
            Group::Keys => "keys",
            Group::Secrets => "secrets",
            Group::Env => "env",
            Group::Capture => "capture",
            Group::Backup => "backup",
            Group::Data => "data",
            Group::Propose => "propose",
            Group::Config => "config",
            Group::AppConfig => "app-config",
            Group::Sql => "sql",
        }
    }
}

impl Group {
    pub const ALL: [Group; 18] = [
        Group::Base,
        Group::Status,
        Group::Log,
        Group::Release,
        Group::Reboot,
        Group::Restart,
        Group::Diag,
        Group::Rules,
        Group::Keys,
        Group::Secrets,
        Group::Env,
        Group::Capture,
        Group::Backup,
        Group::Data,
        Group::Propose,
        Group::Config,
        Group::AppConfig,
        Group::Sql,
    ];

    /// Группа `can=ИМЯ`. `base` есть у каждого ключа, а `keys` — только у
    /// администратора: иначе ограниченный ключ выписал бы себе другой.
    pub fn grantable(name: &str) -> Option<Group> {
        Group::ALL
            .into_iter()
            .filter(|g| !matches!(g, Group::Base | Group::Keys))
            .find(|g| g.name() == name)
    }

    /// Чем группа опасна в чужих руках.
    pub fn danger(self) -> Option<&'static str> {
        Some(match self {
            Group::Log => "reads requests of visitors and output of programs",
            Group::Capture => "reads network traffic",
            Group::Backup => "reads all data",
            Group::Sql => "reads databases",
            Group::Data => "reads, replaces and deletes all data",
            Group::Secrets => "can take control of programs and certificates",
            Group::Env => "can take control of programs",
            Group::Rules => "opens ports and SSH to other addresses",
            Group::Config => "opens ports to other addresses and can take control of programs",
            Group::AppConfig => "reads program configs and can take control of programs",
            _ => return None,
        })
    }
}

/// Набор групп.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Groups(u32);

impl Groups {
    pub const NONE: Groups = Groups(0);

    #[must_use]
    pub fn with(self, g: Group) -> Groups {
        Groups(self.0 | 1 << g as u8)
    }

    pub fn contains(self, g: Group) -> bool {
        self.0 & 1 << g as u8 != 0
    }

    pub fn iter(self) -> impl Iterator<Item = Group> {
        Group::ALL.into_iter().filter(move |g| self.contains(*g))
    }
}

/// `release,status` — в порядке таблицы.
impl fmt::Display for Groups {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, g) in self.iter().enumerate() {
            write!(f, "{}{}", if i == 0 { "" } else { "," }, g.name())?;
        }
        Ok(())
    }
}

/// Что команда меняет.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// Ничего.
    Read,
    /// Меняет, но прежнее возвращается другой командой.
    Undo,
    /// Сделанного не вернуть: прерванные запросы, потерянные записи.
    Final,
}

impl Effect {
    pub fn name(self) -> &'static str {
        match self {
            Effect::Read => "read",
            Effect::Undo => "undo",
            Effect::Final => "final",
        }
    }
}

/// Что при этом перезапускается.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stops {
    Nothing,
    /// Программа или все программы.
    Programs,
    /// Вся машина.
    Machine,
}

impl Stops {
    pub fn name(self) -> &'static str {
        match self {
            Stops::Nothing => "nothing",
            Stops::Programs => "programs",
            Stops::Machine => "machine",
        }
    }
}

/// Кому поручать команду. Это совет: доступ решают группы.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// ИИ-агент выполняет сам.
    Agent,
    /// Агент готовит, человек решает.
    Approve,
    /// Только человек.
    Human,
}

impl Level {
    pub fn name(self) -> &'static str {
        match self {
            Level::Agent => "agent",
            Level::Approve => "approve",
            Level::Human => "human",
        }
    }
}

/// Чем отвечает `--json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// Только текст или поток: `--json` — ошибка.
    Text,
    /// Свой документ.
    Own,
    /// Итог действия: `ok` и текст либо ошибка с кодом.
    Outcome,
}

/// Строка таблицы.
#[derive(Debug)]
pub struct Command {
    pub id: Id,
    /// Слова команды: `release set`.
    pub words: &'static str,
    /// Аргументы для справки; пусто — их нет.
    pub args: &'static str,
    pub group: Group,
    pub effect: Effect,
    pub stops: Stops,
    pub level: Level,
    pub answer: Answer,
}

macro_rules! commands {
    ($($id:ident $words:literal $args:literal $group:ident $effect:ident $stops:ident $level:ident $answer:ident;)*) => {
        /// Команда консоли.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Id { $($id,)* }

        /// Все команды.
        pub static COMMANDS: &[Command] = &[$(Command {
            id: Id::$id,
            words: $words,
            args: $args,
            group: Group::$group,
            effect: Effect::$effect,
            stops: Stops::$stops,
            level: Level::$level,
            answer: Answer::$answer,
        },)*];
    };
}

// Что, слова, аргументы, группа, что меняет, что перезапускает, кому, `--json`.
commands! {
    Help "help" "" Base Read Nothing Agent Text;
    Commands "commands" "" Base Read Nothing Agent Own;
    Version "version" "" Base Read Nothing Agent Text;
    Uptime "uptime" "" Base Read Nothing Agent Text;
    Exit "exit" "" Base Read Nothing Agent Text;
    Quit "quit" "" Base Read Nothing Agent Text;

    Propose "propose" "COMMAND [--why TEXT] [< FILE]" Propose Undo Nothing Agent Outcome;
    Plan "plan" "[N]" Base Read Nothing Agent Own;
    PlanCheck "plan check" "< FILE" Propose Read Nothing Agent Outcome;
    PlanPropose "plan propose" "< FILE" Propose Undo Nothing Agent Outcome;
    Proposals "proposals" "" Base Read Nothing Agent Own;
    Approve "approve" "N CODE" Base Final Machine Human Outcome;
    Reject "reject" "N" Base Undo Nothing Agent Outcome;

    Status "status" "" Status Read Nothing Agent Own;
    Ps "ps" "" Status Read Nothing Agent Own;
    Metrics "metrics" "" Status Read Nothing Agent Own;
    Watch "watch" "[SECONDS] --json" Status Read Nothing Agent Own;
    Boot "boot" "" Status Read Nothing Agent Text;
    Time "time" "" Status Read Nothing Agent Text;

    Log "log" "[N | -f] [--program P] [--since 10m] [--json | --logfmt] [--grep TEXT]" Log Read Nothing Agent Own;
    LogRequests "log requests" "[N | -f] [--program P] [--since 10m] [--json] [--grep TEXT]" Log Read Nothing Agent Own;

    Release "release" "" Release Read Nothing Agent Own;
    ReleaseManifest "release manifest" "" Release Read Nothing Human Text;
    ReleaseGateway "release gateway" "[PATH]" Release Read Nothing Human Text;
    ReleaseComponents "release components" "" Release Read Nothing Agent Text;
    ReleaseSet "release set" "[--live [--exclusive]] [--hold] [--image-kernel] [--config release | keep] < RELEASE" Release Undo Programs Approve Outcome;
    ReleaseLive "release live" "[--exclusive] [--hold] [--config release | keep]" Release Undo Programs Approve Outcome;
    ReleaseConfirm "release confirm" "" Release Final Nothing Approve Outcome;
    ReleaseCancel "release cancel" "" Release Undo Programs Agent Outcome;
    ReleaseRollback "release rollback" "" Release Undo Programs Agent Outcome;
    Reboot "reboot" "[now]" Reboot Final Machine Approve Outcome;

    Restart "restart" "PROGRAM" Restart Undo Programs Approve Outcome;
    Start "start" "PROGRAM" Restart Undo Programs Approve Outcome;
    Jobs "jobs" "" Restart Read Nothing Agent Text;
    Run "run" "JOB" Restart Final Nothing Approve Outcome;
    Quarantine "quarantine" "[PROGRAM]" Restart Undo Programs Approve Outcome;
    QuarantineLift "quarantine lift" "PROGRAM [--same-release]" Restart Undo Programs Approve Outcome;
    Cache "cache" "" Restart Read Nothing Agent Text;
    Purge "purge" "[soft] /PATH | /PREFIX* | all" Restart Undo Nothing Approve Outcome;
    BootConfirm "boot confirm" "" Restart Final Nothing Approve Outcome;
    BootClear "boot clear" "[--no-volume|--lost]" Restart Final Programs Approve Outcome;

    BootCrash "boot crash" "" Diag Read Nothing Agent Text;
    LogWarnings "log warnings" "" Diag Read Nothing Agent Text;
    Trace "trace" "last | slow | errors [N]" Diag Read Nothing Agent Text;
    TraceWatch "trace watch" "[SECONDS] --json" Diag Read Nothing Agent Own;
    Breaches "breaches" "" Diag Read Nothing Agent Text;
    Scanners "scanners" "" Diag Read Nothing Agent Text;
    Net "net" "" Diag Read Nothing Agent Text;
    Resolve "resolve" "NAME" Diag Read Nothing Agent Text;
    Connect "connect" "PROGRAM HOST:PORT" Diag Read Nothing Approve Text;
    Probe "probe" "PROGRAM http://HOST[:PORT]/PATH" Diag Read Nothing Approve Text;
    Syscalls "syscalls" "" Diag Read Nothing Agent Text;
    Pressure "pressure" "" Diag Read Nothing Agent Text;
    Budgets "budgets" "" Diag Read Nothing Agent Text;
    Params "params" "" Diag Read Nothing Agent Text;
    Journal "journal" "" Diag Read Nothing Agent Text;
    Forecast "forecast" "" Diag Read Nothing Agent Text;
    History "history" "[N]" Diag Read Nothing Agent Text;
    Locks "locks" "" Diag Read Nothing Agent Text;
    LocksOrder "locks order" "" Diag Read Nothing Agent Text;
    LocksReset "locks reset" "" Diag Undo Nothing Agent Outcome;
    Profile "profile" "[SECONDS]" Diag Read Nothing Agent Text;
    VolumeStatus "volume status" "" Diag Read Nothing Agent Text;
    Files "files" "[status]" Diag Read Nothing Agent Text;
    Db "db" "[status]" Diag Read Nothing Agent Text;
    Signals "signals" "" Diag Read Nothing Agent Text;

    Rules "rules" "" Rules Read Nothing Agent Own;
    RulesConfirm "rules confirm" "" Rules Undo Nothing Approve Outcome;
    RulesReset "rules reset" "" Rules Undo Nothing Approve Outcome;
    Allow "allow" "ssh | http | PROGRAM add | del NET" Rules Undo Nothing Approve Outcome;
    Outbound "outbound" "PROGRAM add | del RULE" Rules Undo Nothing Approve Outcome;
    Noexec "noexec" "PROGRAM" Rules Undo Nothing Approve Outcome;
    Seal "seal" "[strict PROGRAM | PROGRAM drop CALL | reset]" Rules Undo Nothing Approve Outcome;
    Bans "bans" "" Rules Read Nothing Agent Text;
    Ban "ban" "ADDRESS SECONDS soft | hard [REASON]" Rules Undo Nothing Approve Outcome;
    Unban "unban" "ADDRESS" Rules Undo Nothing Approve Outcome;
    Out "out" "" Rules Read Nothing Agent Text;
    OutApprove "out approve" "CHANNEL ID | HOST" Rules Undo Nothing Human Outcome;
    OutDeny "out deny" "CHANNEL ID | HOST" Rules Undo Nothing Approve Outcome;
    Signal "signal" "SIGNAL THRESHOLD VALUE" Rules Undo Nothing Approve Outcome;

    Keys "keys" "" Keys Read Nothing Agent Own;
    KeyAdd "key add" "[role=deploy | backup | agent] [can=GROUP,...] [expires=30d | DATE | never] [from=NET,...] ssh-ed25519 KEY [COMMENT]" Keys Undo Nothing Human Outcome;
    KeyDel "key del" "FINGERPRINT | KEY" Keys Undo Nothing Human Outcome;
    AuditRekey "audit rekey" "< KEY" Keys Final Nothing Human Outcome;
    Vault "vault" "" Keys Read Nothing Agent Text;
    VaultSpare "vault spare" "[new]" Keys Final Nothing Human Outcome;
    VaultRecover "vault recover" "< KEY" Keys Final Nothing Human Outcome;
    VaultReset "vault reset" "[confirm]" Keys Final Nothing Human Outcome;
    ReleaseKey "release key" "" Keys Read Nothing Agent Text;
    ReleaseKeyRevoke "release key revoke" "[FINGERPRINT]" Keys Final Nothing Human Outcome;

    Secrets "secrets" "" Secrets Read Nothing Agent Text;
    SecretSet "secret set" "PROGRAM NAME < VALUE" Secrets Final Nothing Human Outcome;
    SecretDel "secret del" "PROGRAM NAME" Secrets Final Nothing Human Outcome;
    Tls "tls" "" Secrets Read Nothing Agent Text;
    TlsSet "tls set" "[SERVER] < CHAIN_AND_KEY" Secrets Final Nothing Human Outcome;
    TlsReset "tls reset" "[SERVER]" Secrets Final Nothing Human Outcome;
    TlsRenew "tls renew" "SERVER" Secrets Undo Nothing Approve Outcome;

    Env "env" "" Env Read Nothing Human Text;
    EnvSet "env set" "PROGRAM NAME=VALUE" Env Undo Nothing Approve Outcome;
    EnvDel "env del" "PROGRAM NAME" Env Undo Nothing Approve Outcome;

    Config "config" "" AppConfig Read Nothing Human Text;
    ConfigGet "config get" "PROGRAM PATH [--release]" AppConfig Read Nothing Human Text;
    ConfigSet "config set" "PROGRAM PATH [--from SHA256] [--no-restart] < FILE" AppConfig Undo Programs Approve Outcome;
    ConfigReset "config reset" "PROGRAM PATH [--no-restart]" AppConfig Undo Programs Approve Outcome;

    StateExport "state export" "" Config Read Nothing Human Text;
    StateDiff "state diff" "< FILE" Config Read Nothing Agent Own;
    StateApply "state apply" "< FILE" Config Undo Nothing Approve Outcome;

    Capture "capture" "[N] [--for 60s] [--snap BYTES] [FILTER]" Capture Read Nothing Human Text;

    VolumeSnapshots "volume snapshots" "" Backup Read Nothing Agent Text;
    VolumeExport "volume export" "[SNAPSHOT] [--system]" Backup Read Nothing Human Text;
    FilesList "files list" "" Backup Read Nothing Human Text;
    FilesExport "files export" "[--since N] [--by-key]" Backup Read Nothing Human Text;
    DbExport "db export" "[AREA]" Backup Read Nothing Human Text;

    VolumeLs "volume ls" "[PATH] [SNAPSHOT]" Data Read Nothing Human Text;
    VolumeGet "volume get" "PATH [SNAPSHOT]" Data Read Nothing Human Text;
    Sql "sql" "JOB < QUERY" Sql Read Nothing Human Text;
    SqlWrite "sql write" "JOB < QUERY" Data Final Nothing Human Outcome;
    VolumeSnapshot "volume snapshot" "[NAME]" Data Undo Nothing Approve Outcome;
    VolumeDrop "volume drop" "SNAPSHOT" Data Final Nothing Approve Outcome;
    VolumeRestore "volume restore" "SNAPSHOT [--area NAME]" Data Final Machine Approve Outcome;
    VolumeImport "volume import" "[--replace] [--system [--keys]] [--area NAME] < TAR" Data Final Machine Approve Outcome;
    ReleaseRollbackData "release rollback --data" "[SNAPSHOT]" Data Final Programs Approve Outcome;
    VolumeScrub "volume scrub" "" Data Undo Nothing Approve Outcome;
    VolumeReplace "volume replace" "" Data Final Nothing Approve Outcome;
    VolumeAccept "volume accept" "" Data Final Nothing Approve Outcome;
    VolumeGrow "volume grow" "" Data Final Nothing Approve Outcome;
    VolumeTrim "volume trim" "" Data Final Nothing Approve Outcome;
    FilesGrow "files grow" "" Data Final Nothing Approve Outcome;
    FilesImport "files import" "< TAR" Data Final Nothing Approve Outcome;
    DbGrow "db grow" "" Data Final Nothing Approve Outcome;
    DbImport "db import" "[--replace] [--area NAME] < TAR" Data Final Machine Approve Outcome;
}

impl Command {
    /// Строка для справки: `release live [--exclusive]`.
    pub fn usage(&self) -> String {
        let gap = if self.args.is_empty() { "" } else { " " };
        alloc::format!("{}{gap}{}", self.words, self.args)
    }

    /// Отказ: команда понята, аргументы — нет.
    pub fn misuse(&self) -> Refusal {
        Code::Usage.with(alloc::format!("usage: {}", self.usage()))
    }

    fn len(&self) -> usize {
        self.words.split(' ').count()
    }
}

/// Строка консоли: команда, её аргументы и нужен ли ответ в JSON.
#[derive(Debug)]
pub struct Call {
    pub command: &'static Command,
    /// Строка без `--json`.
    pub line: String,
    pub json: bool,
}

impl Call {
    /// Слова после слов команды.
    pub fn args(&self) -> Vec<&str> {
        self.line
            .split_whitespace()
            .skip(self.command.len())
            .collect()
    }
}

/// Самая длинная команда, с которой начинается строка.
fn find(line: &str) -> Option<&'static Command> {
    COMMANDS
        .iter()
        .filter(|c| {
            let mut given = line.split_whitespace();
            c.words.split(' ').all(|w| given.next() == Some(w))
        })
        .max_by_key(|c| c.len())
}

/// Спрашивает ли строка ответ в JSON — даже если она не разобрана.
pub fn wants_json(line: &str) -> bool {
    let head = line.split(" --grep ").next().unwrap_or("");
    head.split_whitespace().any(|w| w == "--json")
}

/// Разбирает строку консоли. `--json` — сразу после слов команды или
/// последним словом; у команд со свободным текстом в конце (`env set`,
/// `key add`) — только сразу после слов: в конце он неотличим от значения,
/// и это отказ, а не молча испорченная настройка.
pub fn parse(line: &str) -> Result<Call, Refusal> {
    const FLAG: &str = "--json";
    let line = line.trim();
    let command = find(line).ok_or_else(|| unknown(line))?;
    let mut call = Call {
        command,
        line: String::from(line),
        json: false,
    };
    if matches!(command.id, Id::Log | Id::LogRequests) {
        // Формат строк лога — его собственный аргумент.
        call.json = wants_json(line);
        return Ok(call);
    }
    let words: Vec<&str> = line.split_whitespace().collect();
    let free = matches!(command.id, Id::EnvSet | Id::KeyAdd | Id::Propose);
    let first = words.get(command.len()) == Some(&FLAG);
    let last = words.last() == Some(&FLAG);
    if free && last && !first {
        return Err(Code::Usage.with(alloc::format!(
            "put --json right after {0}: {0} --json ...",
            command.words
        )));
    }
    if first || last {
        // Вырезается одно слово: пробелы в значении `env set` не тронуты.
        let at = if first {
            line.find(FLAG)
        } else {
            line.rfind(FLAG)
        };
        if let Some(at) = at {
            let (head, tail) = (line[..at].trim_end(), &line[at + FLAG.len()..]);
            call.line = alloc::format!("{head}{tail}");
        }
        call.json = true;
        if command.answer == Answer::Text {
            return Err(Code::NoJson.with(alloc::format!(
                "{} has no --json (see commands)",
                command.words
            )));
        }
    }
    if command.args.is_empty() && !call.args().is_empty() {
        return Err(command.misuse());
    }
    Ok(call)
}

fn unknown(line: &str) -> Refusal {
    let first = line.split_whitespace().next().unwrap_or("");
    let near: Vec<String> = COMMANDS
        .iter()
        .filter(|c| c.words.split(' ').next() == Some(first))
        .map(Command::usage)
        .collect();
    if near.is_empty() {
        Code::UnknownCommand.with(alloc::format!("unknown command: {first} (type help)"))
    } else {
        Code::Usage.with(alloc::format!("usage: {}", near.join("\n       ")))
    }
}

/// Открыта ли команда ключу с такими правами (аргументы — отдельно,
/// [`allows`]).
pub fn open_to(rights: impl Into<Rights>, command: &Command) -> bool {
    let Rights { role, can } = rights.into();
    let group = command.group;
    let preset = match role {
        Role::Admin => return true,
        Role::Deploy => matches!(
            group,
            Group::Status | Group::Log | Group::Release | Group::Reboot
        ),
        Role::Backup => group == Group::Backup,
        // Не группа, а действия: подтверждать и пробовать выпуск — решение
        // человека.
        Role::Agent => {
            group == Group::Status
                || matches!(
                    command.id,
                    Id::Release | Id::ReleaseCancel | Id::ReleaseRollback | Id::Propose | Id::PlanCheck | Id::PlanPropose
                )
        }
        Role::Custom => false,
    };
    group != Group::Keys && (group == Group::Base || preset || can.contains(group))
}

/// Можно ли выполнить строку консоли ключом с такими правами. У
/// ограниченного ключа разрешены только известные аргументы ([`plain`]):
/// незнакомый — отказ.
pub fn allows(rights: impl Into<Rights>, line: &str) -> bool {
    let rights = rights.into();
    if rights.role == Role::Admin || line.trim().is_empty() {
        return true;
    }
    match parse(line) {
        Ok(call) => open_to(rights, call.command) && plain(&call),
        // Прав нет и на ошибку разбора: иначе по ней видно, есть ли команда.
        Err(e) if e.code == Code::NoJson => allows(rights, &line.replace("--json", "")),
        Err(_) => false,
    }
}

/// Ключ, который дают только администратору: служебные файлы ядра (в них
/// ключи и секреты), прежнее ядро и проба без автоматического отката.
const ADMIN_FLAGS: [&str; 4] = ["--system", "--keys", "--image-kernel", "--hold"];

fn plain(call: &Call) -> bool {
    let args = call.args();
    match call.command.id {
        // Отбор прав не добавляет: весь лог роли и так открыт.
        Id::Log | Id::LogRequests => {
            let mut args = args.iter();
            while let Some(&arg) = args.next() {
                let ok = match arg {
                    "--grep" => return args.next().is_some(),
                    "-f" | "--json" | "--logfmt" => true,
                    "--program" | "--since" => args.next().is_some(),
                    n => n.parse::<u32>().is_ok(),
                };
                if !ok {
                    return false;
                }
            }
            true
        }
        Id::Reboot => matches!(args[..], [] | ["now"]),
        Id::ReleaseSet => matches!(args[..], [] | ["--live"] | ["--live", "--exclusive"]),
        Id::ReleaseLive => matches!(args[..], [] | ["--exclusive"]),
        // Без `--system`: в служебных файлах ключи и секреты.
        Id::VolumeExport | Id::DbExport => match args[..] {
            [] => true,
            [name] => !name.starts_with('-'),
            _ => false,
        },
        Id::FilesExport => args
            .iter()
            .all(|w| matches!(*w, "--by-key" | "--since") || w.parse::<u64>().is_ok()),
        // Хвост — свободный текст.
        Id::EnvSet | Id::Ban | Id::Propose => true,
        // Остальным — слова как есть (их проверит сама команда), а ключи
        // только из справки и не из списка администратора.
        _ => args.iter().filter(|a| a.starts_with('-')).all(|a| {
            !ADMIN_FLAGS.contains(a)
                && call
                    .command
                    .args
                    .split(|c: char| c != '-' && !c.is_ascii_alphabetic())
                    .any(|known| known == *a)
        }),
    }
}

/// `commands --json`: команды, открытые ключу.
pub fn list_json(rights: Rights) -> String {
    let mut j = Json::answer();
    j.key("role").str(rights.role.name());
    j.key("commands").arr(|j| {
        for c in COMMANDS.iter().filter(|c| open_to(rights, c)) {
            j.obj(|j| {
                j.key("command").str(c.words).key("args").str(c.args);
                j.key("group").str(c.group.name());
                j.key("effect").str(c.effect.name());
                j.key("stops").str(c.stops.name());
                j.key("level").str(c.level.name());
                j.key("json").bool(c.answer != Answer::Text);
            });
        }
    });
    j.end()
}

/// `commands`: то же для человека.
pub fn list_text(rights: Rights) -> String {
    use fmt::Write;
    let mut t = String::new();
    let mut line = |[group, effect, stops, level]: [&str; 4], command: &str| {
        let _ = writeln!(t, "{group:<9}{effect:<7}{stops:<10}{level:<9}{command}");
    };
    line(["group", "effect", "stops", "level"], "command");
    for c in COMMANDS.iter().filter(|c| open_to(rights, c)) {
        let columns = [
            c.group.name(),
            c.effect.name(),
            c.stops.name(),
            c.level.name(),
        ];
        line(columns, &c.usage());
    }
    t
}

macro_rules! codes {
    ($($(#[$doc:meta])* $code:ident $name:literal $exit:literal $next:expr;)*) => {
        /// Причина отказа.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Code { $($(#[$doc])* $code,)* }

        impl Code {
            /// Все коды.
            pub const ALL: &[Code] = &[$(Code::$code,)*];

            pub fn name(self) -> &'static str {
                match self { $(Code::$code => $name,)* }
            }

            /// Код выхода `ssh HOST …`: 1 — не вышло, 2 — команда неверна,
            /// 3 — нет прав, 4 — сначала другое действие, 5 — занято.
            pub fn exit(self) -> u32 {
                match self { $(Code::$code => $exit,)* }
            }

            /// Какая команда дальше.
            pub fn next(self) -> Option<&'static str> {
                match self { $(Code::$code => $next,)* }
            }
        }
    };
}

codes! {
    /// Не вышло; что именно — в тексте.
    Failed "failed" 1 None;
    /// Задание или программа завершились ошибкой.
    ProgramFailed "program-failed" 1 Some("log");
    /// Выпуск негоден: подпись, содержимое, размер.
    BadRelease "bad-release" 1 None;
    /// Данные stdin не пришли или не читаются.
    BadInput "bad-input" 1 None;
    /// Изменение действует, но том его не принял: до перезагрузки.
    NotSaved "not-saved" 1 Some("status");
    Usage "usage" 2 Some("help");
    UnknownCommand "unknown-command" 2 Some("commands");
    /// У команды нет ответа в JSON.
    NoJson "no-json" 2 Some("commands");
    /// Прав этого ключа не хватает.
    Denied "denied" 3 Some("commands");
    /// Ключ отозван или его срок вышел, сеанс закрывается.
    KeyRevoked "key-revoked" 3 None;
    /// На ходу не применить.
    NeedsReboot "needs-reboot" 4 Some("reboot");
    /// Машина нездорова.
    Unhealthy "unhealthy" 4 Some("status");
    /// Программы не запущены: режим восстановления.
    Recovery "recovery" 4 Some("boot");
    /// Идёт проба: сначала решить о ней.
    TrialRunning "trial-running" 4 Some("release");
    /// Пробного выпуска нет.
    NoTrial "no-trial" 4 Some("release");
    /// Нет диска выпусков, ключа подписи или прежнего выпуска.
    NoRelease "no-release" 4 Some("release");
    /// Откат только кода оставил бы данные после миграции.
    NeedsData "needs-data-rollback" 4 Some("release rollback --data");
    /// Выпуск ниже границы `release_epoch` или `data_format`.
    TooOld "release-too-old" 4 Some("release");
    /// Программы, задания, ключа или имени нет.
    NotFound "not-found" 4 None;
    /// Состояние сервера сменилось: предложение больше не годится.
    Stale "stale" 4 Some("proposals");
    /// Уже в этом состоянии.
    Already "already" 4 None;
    /// Занято другой командой.
    Busy "busy" 5 None;
    /// Предел частоты ограниченного ключа.
    RateLimited "rate-limited" 5 None;
}

impl Code {
    /// Поможет ли та же команда чуть позже.
    pub fn retry(self) -> bool {
        self.exit() == 5
    }

    pub fn with(self, text: impl Into<String>) -> Refusal {
        Refusal {
            code: self,
            text: text.into(),
            after_s: None,
        }
    }
}

/// Отказ команды.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: Code,
    pub text: String,
    /// Через сколько секунд повторить, если это известно.
    pub after_s: Option<u64>,
}

impl Refusal {
    /// Текст для человека; у отказа с известной причиной — ещё строка с кодом.
    pub fn plain(&self) -> String {
        let text = self.text.trim_end();
        let code = self.code.name();
        match (self.code, self.code.next()) {
            (Code::Failed | Code::Usage | Code::UnknownCommand, _) => alloc::format!("{text}\n"),
            (_, Some(next)) => alloc::format!("{text}\ncode: {code}, next: {next}\n"),
            (_, None) => alloc::format!("{text}\ncode: {code}\n"),
        }
    }

    /// `{"schema":1,"ok":false,"error":{…}}`.
    pub fn json(&self) -> String {
        let mut j = Json::answer();
        j.key("ok").bool(false);
        j.key("error").obj(|j| {
            j.key("code").str(self.code.name());
            j.key("text").str(self.text.trim_end());
            j.key("retry").bool(self.code.retry());
            j.key("retry_after_s");
            match self.after_s {
                Some(s) => j.num(s),
                None => j.null(),
            };
            j.key("next").opt(self.code.next());
        });
        j.end()
    }
}

/// `{"schema":1,"ok":true,"text":…}` — действие выполнено.
pub fn done_json(text: &str) -> String {
    let mut j = Json::answer();
    j.key("ok").bool(true).key("text").str(text.trim_end());
    j.end()
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl From<String> for Refusal {
    fn from(text: String) -> Refusal {
        Code::Failed.with(text)
    }
}

impl From<&str> for Refusal {
    fn from(text: &str) -> Refusal {
        Code::Failed.with(text)
    }
}
