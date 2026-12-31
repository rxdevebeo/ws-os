//! `wsos` — команда разработчика WS-OS (этап 19, блок Г, шаг 1).
//!
//! Один бинарь под Linux, macOS и Windows вместо переносимого shell:
//! манифест и подпись выпуска разбирают те же крейты, что и ядро
//! (`wsos-manifest`, `wsos-vault`), — проверка у разработчика и на сервере не
//! расходится. Сборка выпуска (`bundle`), выкатка и консоль (`deploy`,
//! `status`, `logs`, `rollback`, `confirm`, `backup`, `restore`) перенесены
//! из `tools/wsos` и `tools/bundle.py`; `tools/wsos` собирает базу скриптами
//! Linux и зовёт эту команду.
// Сокет Unix монитора QEMU (`qmp.rs`); компилятор закреплён в rust-toolchain.toml.
#![cfg_attr(windows, feature(windows_unix_domain_sockets))]

/// Вывод без паники на закрытом приёмнике (`wsos keys | head -1`).
macro_rules! say {
    () => {
        say_raw!("\n")
    };
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stdout().lock(), $($arg)*);
    }};
}

macro_rules! say_raw {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = write!(std::io::stdout().lock(), $($arg)*);
    }};
}

mod audit;
mod backups;
mod bundle;
mod components;
mod configs;
mod console;
mod data;
mod dev;
mod devkeys;
mod devtest;
mod doctor;
mod drill;
mod edit;
mod fleet;
mod init;
mod json;
mod native;
mod openssh;
mod packed;
#[cfg(windows)]
mod parts;
mod prometheus;
mod qmp;
mod report;
mod safefs;
mod requests;
mod schema;
mod screen;
mod sql;
mod sqlite;
mod tested;
mod top;
mod ui;
mod watchdog;
mod update;
#[cfg(windows)]
mod windows;

use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "\
wsos — the WS-OS developer command

  wsos init [DIR] [--scenario static|bun|node|php|python|go|ruby] [--domain NAME,...]
            [--database none|sqlite|mariadb] [--outbound ADDRESS,...]
            [--memory MIB] [--yes]
      write wsos.toml for a new or an existing project in DIR (default .).
      Asks what is not given as an option; --yes, or no terminal: takes the
      defaults instead. Without code in DIR it adds a small app that answers.
      Files that exist are never changed. Outside HTTPS services go through
      the gateway: what may leave is in out.toml
  wsos try [DIR] [--scenario S] [--base DIR] [--once] [--port-offset N]
           [--listen ADDR] [--memory 2G] [--smp 2]
      from nothing to an answer: start an empty WS-OS machine in QEMU, send the
      project in DIR (default wsos-try, created like wsos init --yes) to it as
      a signed release, wait for its answer. The machine stays up until Ctrl+C;
      --once: stop it after the answer. tools/wsos try builds the kernel and
      the base first
  wsos ui [DIR] [--port 7700]
      the same steps in a browser on this computer, for the project in DIR
      (default .): the wizard of wsos init, a form for every key of wsos.toml
      with the file beside it, rights in plain words, wsos dev, dev test and
      deploy. Prints a link that works once, for 10 minutes. Listens
      on 127.0.0.1 only;
      wsos.toml stays the source: comments and manual edits are kept.
      The Servers tab shows health, charts, programs, requests, logs, security,
      releases and /data of your servers over ssh and changes nothing there.
      The list is ~/.config/wsos/servers, one [USER@]HOST[:PORT] a line
  wsos keys [--dir DIR]
      development keys in DIR (default .wsos): release signing, SSH console,
      host key, image secrets. Created on the first run and never changed
      afterwards. A production image does not accept them.
  wsos check MANIFEST
      parse the manifest with the same code as the kernel; errors carry the
      line number
  wsos schema [SECTION] [--json | --json-schema]
      every key of the manifest: type, bounds, default, meaning. SECTION: top,
      program, job, server, location, network, signal. --json: the same as
      data, for tools; --json-schema: for editors that check TOML
  wsos sign FILE [--key KEY] [--namespace NS]
      sign FILE into FILE.sig, like ssh-keygen -Y sign -n wsos-release.
      Key: --key, else WSOS_RELEASE_KEY, else .wsos/keys/release_ed25519,
      else ~/.config/wsos/release/ed25519
  wsos verify FILE --pub KEY.pub [--sig FILE.sig] [--namespace NS]
      check a signature the way the kernel does on release set
  wsos bundle OUT [--site FAT.img] [--rootfs DIR] [--secrets DIR [--sealed]]
                  [--manifest FILE] [--base DIR [--append-base]] [--kernel FILE]
      ramdisk container, byte for byte the same as tools/bundle.py. With
      --base the base archive goes to OUT.base (--append-base: to the end of
      OUT, for a boot image). --sealed leaves the private secrets (vault,
      audit, tls, program, the SSH host key) out: a machine with a TPM keeps
      its own on the volume. Files of the application keep their times:
      SOURCE_DATE_EPOCH caps them for a reproducible build
  wsos version

Development:
  wsos dev --manifest M.toml --base DIR [--app DIR] [--fresh] [--no-watch]
           [--port-offset N] [--listen ADDR] [--memory 2G] [--smp 2] [--dir .wsos]
           [--net user|lab]
      run the app (--app, default .) in real WS-OS under QEMU: an image with
      the development keys (.wsos/keys) and secrets from .wsos/secrets, the
      volume in .wsos/data.img (--fresh: start empty), guest ports on ADDR
      (127.0.0.1) of the host shifted by N (8000: 22 -> 8022, 3000 -> 11000).
      Editing app files or the manifest redeploys live; what the kernel reads
      only at boot (volume, network...) reboots. tools/wsos dev builds the default Bun base when --base is
      missing. --net lab: the tools/netlab.py lab instead of the QEMU user
      network: a /32 address and an off-subnet gateway like Hetzner; each
      host connection reaches the guest from its own address
      198.51.100.10-13 (bans, per-address limits); no outbound traffic.
      HTTPS sites without a certificate in .wsos/secrets/tls get a self-signed
      one (needs openssl); Let's Encrypt is not asked from here
  wsos dev report [--dir .wsos]
      summary of a wsos dev session: syscalls after start, profile and seal
      denials by syscall, outbound denials by address, restarts, budget peaks
      and the volume (if the machine is running). Exit code 1 means profile
      or outbound denials: on a server that is a killed process or a refused
      connection
  wsos dev test --manifest M.toml --base DIR [--app DIR] [--quick]
                [--only WORD,...] [--check URL|/path] [--verify COMMAND] [--list]
                [--port-offset 9000] [--memory 2G] [--smp 2] [--dir .wsos] [--net lab]
      machine faults against the app: reset, kill -9 QEMU, reboot, network
      loss; the full set adds the power button, a VM pause and a crash loop.
      The machine is the one wsos dev runs, with its own empty volume
      (.wsos/test). After every fault: the app answers (--check, default /
      on the first port) without 5xx, the volume is mounted, the cause is in
      the log and metrics, --verify (WSOS_URL, WSOS_RESOLVE for curl --resolve,
      WSOS_SSH_PORT) succeeds; at
      the end, the dev report summary. Exit code 1: a failure or profile/
      outbound denials
  wsos drill [COPY.tar|DIR] [--db COPY.tar|DIR] [--files COPY.tar]
             --manifest M.toml --base DIR [--app DIR]
             [--check URL|/path] [--verify COMMAND] [--online]
             [--port-offset 9500] [--memory 2G] [--smp 2] [--dir .wsos]
      a rehearsal of recovery: a new machine in QEMU gets the application and a
      copy of its data, and the application must answer --check (default / on
      the first port) with 2xx. COPY: /data, made by wsos backup or
      wsos backups (DIR: the newest copy there); --db: /db, made by
      ssh HOST db export; --files: /files, made by ssh HOST files export.
      Use the release that made the copy: the same manifest and code. The
      server is not contacted. Its keys and rules in the copy are left out;
      secrets come from .wsos/secrets. The machine cannot connect anywhere, so
      the application cannot mail your customers; --online: it can.
      --verify gets WSOS_URL, WSOS_RESOLVE (for curl --resolve) and
      WSOS_SSH_PORT. The data is erased from this computer afterwards, the log
      of the machine stays in .wsos/drill. Exit code 1: the copy does not work
  wsos dev test --wsos [--quick] [--only WORD,...] [--list] [--strict]
      WS-OS's own failure scenarios from tools/scenarios.txt (blocks data,
      cause, partial; finding IDs like R4) one by one; logs in
      out/dev-test/TIME-PID/ (run from the repository). --strict fails on skips.

Deployment and operations (HOST: address or user@address of the SSH console):
  wsos deploy HOST --manifest M.toml --app DIR --base DIR [--site FAT.img]
              [--key KEY] [--no-reboot | --live [--exclusive]] [--check URL]
              [--work DIR] [--skip-native-check] [--same-rights] [--hold]
              [--drop-settings] [--dir .wsos | --untested]
              [--kernel FILE | --image-kernel] [--config release|keep]
      build a release (base DIR, the app DIR as /app), sign it, upload it to
      the inactive slot and reboot into it. The base is uploaded only if the
      server has a different one. --check URL: wait 120 s for a 2xx and
      confirm the release, otherwise cancel the trial and return to the old
      one; without it the release confirms itself after 5 minutes without a
      failure. Both waits start when the before jobs (migrations) end. --live: no reboot (release set --live). --exclusive (with
      --live): a migration the old code does not survive: old instances stop
      until the job is done, requests wait in the gateway, on failure the
      volume returns to the snapshot taken before the migration
      (permanently: mode = exclusive on the job).
      --hold: crashes and errors of the programs do not cancel the trial: it
      waits for wsos confirm or wsos rollback; without errors the release
      confirms itself after 5 minutes (docs/technical/OPERATIONS.md: a
      captured program must not be able to stop its own fix; admin key).
      The code must have run in wsos dev or wsos dev test (--dir, the last
      session) without a refused syscall: on the server that is a killed
      process. --untested deploys without it.
      Before signing it shows what the manifest changes in the rights of
      programs (outbound, ports, profile, seal_keep, budgets) and the
      app in the rules of wsos-out (out.toml) against the running release, and in a terminal asks if they grow. --same-rights:
      refuse any such change (for CI and agents).
      The manifest replaces the running one as a whole. If it does not name a
      setting of the machine that the server runs with (ssh_allow, ssh_port, tpm,
      encrypt, ssh_keys, a key of the network, …), the deployment stops and prints the
      lines to copy; --drop-settings: deploy without them.
      Native npm modules (.node) without a build for the libc of the base
      stop the deployment; --skip-native-check: deploy them anyway (unused
      or optional modules).
      --kernel FILE: the release brings its own kernel (the .kernel file of
      tools/build.sh); the image must accept it (secret release/kernel =
      allow). With --live it must be the kernel that runs now: a server
      whose kernel came with a release takes only releases with a kernel.
      --image-kernel: back to the kernel of the image.
      --config: a config file edited from the console (wsos config edit) that
      differs in this release stops the deployment; release takes the file of
      the release, keep keeps the edit (admin key).
      tools/wsos deploy builds the default Bun base when --base is missing.
      --base here and in dev is a directory or a ready archive (OUT.base of wsos bundle): the
      archive is the same on Linux, macOS and Windows.
      Key: --key, else WSOS_RELEASE_KEY, else ~/.config/wsos/release/ed25519
  wsos update HOST --base DIR --check URL [--plan] [--release FILE]
              [--verify COMMAND] [--untested] [--allow-older] [--key KEY]
              [--config release|keep] [--dir .wsos] [--memory 2G] [--smp 2]
      the same release on a new base: the runtimes and libraries change, the
      application, the manifest and the kernel of the release do not. They are
      taken from the release file (.wsos/deploy/release.img, or --release), and
      only if the server runs exactly that file; the project directory is not
      read. Shows which packages change (--plan: only that), runs wsos dev test
      --quick (--untested: does not), deploys through a reboot (a base cannot
      change without it) and waits for a 2xx from --check; without it the
      previous release returns. A base with an older package is
      refused (--allow-older). tools/wsos update builds the base when --base is
      missing. Packages of the application are updated with wsos deploy
  wsos rights HOST|OLD.toml --manifest M.toml [--app DIR]
      only the changes of rights: + wider, - narrower, ~ other. --app DIR (with
      HOST): also the changes of the rules of wsos-out (out.toml) in it
  wsos status HOST [--json]            slots, what runs, programs; --json: summary for
                                       scripts (health, problems with codes)
  wsos top HOST [--interval 2] [--once]  live screen: CPU and memory of each program
      and its closest limit, requests, errors, latency, forbidden actions,
      problems. Only looks; a key with the group status is enough. --once: one
      frame and exit; not into a terminal: frames one after another
  wsos requests HOST [--sort p95|time|errors|rate] [--interval 2] [--once]
      live screen of requests in the last minute: slow paths, errors and the
      phase that takes the time (app: the program works, queue: waits for a
      free place). Only looks; needs the group diag. The server sends sums by
      path, never single requests or addresses; numbers and keys in a path
      are shown as *. --once: all the server remembers, one frame
  wsos prometheus HOST... [--port 9469] [--interval 10]
      counters of the servers for Prometheus at 127.0.0.1: one SSH session per
      server, no open port there; a key with the group status is enough. Runs
      until stopped and prints what to add to prometheus.yml
  wsos doctor HOST [--since 1h] [--save FILE.tar [--programs]]  what happened and why: likely causes with the next
      command, then releases, changes, crashes, limits and restarts in order.
      Only looks; needs the groups status and log (without log: only the
      present state). Words of a program are marked as its own.
      --save FILE.tar: the report, the log and the state in one file to send to
      somebody; without secrets, and without the output of programs unless
      --programs is given
  wsos logs HOST [N] [-f] [--requests] [--program NAME] [--since 10m] [--grep TEXT] [--json]
      kernel and program log. Without N and --since it goes on with new lines
      (-f). --program: one program and what the kernel says about it. --grep:
      messages with TEXT in any case, a stack trace whole; N counts messages.
      --requests: every request to the sites instead, with access_log_mib in
      the manifest
  wsos rollback HOST [--no-reboot]     previous release (or cancel the trial)
  wsos confirm HOST                    confirm a trial release
  wsos audit HOST... [--hosts FILE] [--release FILE] [--accept FILE]
             [--fixable] [--private PREFIX]...
      known vulnerabilities in what the servers run: the packages of the base and
      of the application, as the release lists them, against the OSV database
      (osv.dev). This computer asks (needs curl), the server does not; only
      names and versions of packages are sent, --private: not those that begin
      with PREFIX. --hosts: a server per line, as in wsos fleet. --release:
      a release file (.wsos/deploy/release.img after a deployment). --accept:
      lines \"ID PACKAGE YYYY-MM-DD REASON\", ignored until that day.
      Exit code 0: none, 1: found (--fixable: found and a fix is out), 2: not everything could be checked
  wsos backups pull HOST DIR [--store data|db] [--last N] [--days N] [--weeks N]
                             [--months N] [--max-gib N] [--reserve-gib N] [--moved]
      take a copy of /data (or /db) to this machine, check it and its SQLite
      databases, remove the copies that are past the steps (7 last, 14 days,
      8 weeks, 12 months). For cron, with a key of role=backup; exit code 1 if
      the copy is not good. A directory is for one store of one server; --moved:
      HOST took the place of the server whose copies are there. pull and verify:
      --db-seconds N, the time for the check of a database (600)
  wsos backups check DIR [--max-age-hours N]   exit code 1 without a fresh good copy
  wsos backups verify DIR [COPY]               check again: checksums, databases
  wsos backups list DIR [--area PROGRAM]       copies; files and rows of tables
  wsos backups diff DIR OLD NEW [--area PROGRAM]   what changed between two copies
  wsos watchdog run SERIAL_LOG --vm NAME --health-url URL --state DIR --archive DIR
                               --key-file AUDIT_KEY... [--canary SECRET]
                               [--recipient-cert CERT.pem] [--openssl PROGRAM]
      watch a server from the machine that has its serial port in a file:
      check the signed audit stream, ask URL for ok, write alerts and status
      to --state and the log to --archive in segments with checksums, encrypted
      with --recipient-cert. --canary: a secret nobody should read. Times in
      seconds: --heartbeat-timeout 130, --collector-timeout 40, --restart-delay 5,
      --probe-interval 5, --probe-timeout 2, --segment-seconds 30, --duration;
      --segment-bytes 4194304, --keep-segments 120
  wsos watchdog check STATUS.json [--max-age SECONDS]   exit code 1: it does not
      run, does not read the log, or the server does not answer
  wsos watchdog verify-archive SEGMENT.zip              checksums of a segment
  wsos fleet HOSTS status|diff|apply
  wsos fleet HOSTS run COMMAND
      many servers at once. HOSTS is a file, a line per server:
      ADDRESS[:PORT] [STATE_FILE] (# starts a comment; the path is from the
      directory of HOSTS). status: health, release, differences from the state
      file; diff: what apply would change; apply: only if every server accepts
      its file, then one by one, stops at the first error; run: a console
      command on each. The key needs the groups status and config.
      Exit code 0: all answered and nothing differs, 1: differences, 2: error
  wsos config edit HOST PROGRAM PATH   edit a config file of a program (config = [...]
      in the manifest) without a release: opens it in VISUAL or EDITOR, shows
      the difference, sends it; the server checks it (config_check), restarts
      the program and returns the previous file if it does not come up
  wsos data HOST [PROGRAM [PATH]] [--table NAME [--rows N | --row ROWID]]
            [--snapshot NAME]
      what is in /data of a program: a directory, a file, the tables of an
      SQLite database, their rows (20) or one row whole. Only looks: reads a
      snapshot made for the command, or the one named. Needs the group data;
      every read is in the audit journal
  wsos sql HOST [JOB [QUERY]] [--write]
      one query to a database on the server, through a job of the manifest with
      sql = \"read\" (--write: sql = \"write\"); without QUERY it comes from stdin,
      without JOB: the jobs there are. Rows come tab-separated. The password of the
      database stays on the server, and the database itself refuses to write for
      a user that may only read. Needs the group sql (--write: data); the audit
      journal gets the SHA-256 of the query, not its text
  wsos sql HOST PROGRAM --db PATH [QUERY] [--snapshot NAME]
      the same for an SQLite database in /data of a program: copies it out of a
      snapshot into the memory of this computer and asks the copy (needs Python).
      Only reads, up to 1 GiB. Needs the group data; the reading of the file is in
      the audit journal
  wsos backup HOST FILE.tar [--data-only] [--snapshot NAME]
      volume export; without --data-only it includes the kernel's own files
      (secrets, login keys, certificates: keep it like keys)
  wsos restore HOST FILE.tar [--replace] [--system [--keys]] [--area NAME]
      volume from an export, then a reboot; --system: also secrets, rules and
      revoked login keys; --keys: also the login keys it adds; --area: only
      /data of one program, the others keep theirs (with --replace)

Console environment: WSOS_SSH_KEY (key; for CI a role=deploy key),
WSOS_SSH_PORT, WSOS_KNOWN_HOSTS (default ~/.config/wsos/ssh/known_hosts if
present), WSOS_BOOT_TIMEOUT (wait after a reboot, 300 s).
wsos dev environment (the wsos-dev Docker image sets it): WSOS_BASE (--base),
WSOS_MANIFEST, WSOS_LISTEN, WSOS_PORT_OFFSET, WSOS_MEMORY, WSOS_SMP;
WSOS_KERNEL: a prebuilt kernel instead of building it from the sources,
WSOS_IMAGE_TOOL: its wsos-image; WSOS_REPO: the directory with tools/qemu.sh.
Windows, started with tools\\wsos.cmd: the kernel and the base are built in
%LOCALAPPDATA%\\wsos (WSOS_TARGET_DIR: the builds elsewhere). WSOS_QEMU and
WSOS_CLANG name these programs when wsos does not find them.
WSOS_DEV_CONSOLE_TIMEOUT and WSOS_DEV_APP_TIMEOUT: SSH and HTTP timeouts in seconds.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Usage(msg)) => {
            if !msg.is_empty() {
                eprintln!("wsos: {msg}");
            }
            eprint!("{USAGE}");
            ExitCode::from(2)
        }
        Err(Failure::Error(msg)) => {
            eprintln!("wsos: {msg}");
            ExitCode::FAILURE
        }
        Err(Failure::Unchecked(msg)) => {
            eprintln!("wsos: {msg}");
            ExitCode::from(2)
        }
        Err(Failure::Quiet) => ExitCode::FAILURE,
    }
}

enum Failure {
    Usage(String),
    Error(String),
    /// Проверить не удалось: код 2, чтобы cron отличал его от находок.
    Unchecked(String),
    /// Код 1 без сообщения: всё уже сказано (`dev report` с отказами).
    Quiet,
}

impl From<String> for Failure {
    fn from(s: String) -> Self {
        Failure::Error(s)
    }
}

impl From<&str> for Failure {
    fn from(s: &str) -> Self {
        Failure::Error(s.to_string())
    }
}

fn usage(msg: impl Into<String>) -> Failure {
    Failure::Usage(msg.into())
}

/// Разбор `ПОЗИЦИОННЫЕ… [--флаг ЗНАЧЕНИЕ]… [--переключатель]…`: флаги со
/// значением из `known`, без значения — из `switches`.
struct Args<'a> {
    positional: Vec<&'a str>,
    flags: Vec<(&'a str, &'a str)>,
    switches: Vec<&'a str>,
}

impl<'a> Args<'a> {
    fn parse(args: &'a [String], known: &[&str]) -> Result<Self, Failure> {
        Self::parse_with(args, known, &[])
    }

    fn parse_with(args: &'a [String], known: &[&str], switches: &[&str]) -> Result<Self, Failure> {
        let mut a = Args {
            positional: Vec::new(),
            flags: Vec::new(),
            switches: Vec::new(),
        };
        let mut it = args.iter();
        while let Some(arg) = it.next() {
            if let Some(name) = arg.strip_prefix("--") {
                if switches.contains(&name) {
                    a.switches.push(name);
                    continue;
                }
                if !known.contains(&name) {
                    return Err(usage(format!("unknown option --{name}")));
                }
                let value = it
                    .next()
                    .ok_or_else(|| usage(format!("--{name}: needs a value")))?;
                a.flags.push((name, value));
            } else {
                a.positional.push(arg);
            }
        }
        Ok(a)
    }

    fn flag(&self, name: &str) -> Option<&'a str> {
        self.flags
            .iter()
            .rev()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| *v)
    }

    fn on(&self, name: &str) -> bool {
        self.switches.contains(&name)
    }

    fn one(&self, what: &str) -> Result<&'a str, Failure> {
        match self.positional.as_slice() {
            [x] => Ok(x),
            [] => Err(usage(format!("missing {what}"))),
            _ => Err(usage("unexpected arguments")),
        }
    }
}

fn run(args: &[String]) -> Result<(), Failure> {
    let Some((cmd, rest)) = args.split_first() else {
        return Err(usage(""));
    };
    match cmd.as_str() {
        "keys" => keys(&Args::parse(rest, &["dir"])?),
        "init" => init_cmd(&Args::parse_with(
            rest,
            &["scenario", "domain", "database", "outbound", "memory"],
            &["yes"],
        )?),
        "try" => try_cmd(&Args::parse_with(
            rest,
            &["scenario", "base", "port-offset", "listen", "memory", "smp"],
            &["once"],
        )?),
        "ui" => {
            let a = Args::parse(rest, &["port"])?;
            let dir = match a.positional.as_slice() {
                [] => ".",
                [dir] => dir,
                _ => return Err(usage("ui: one directory")),
            };
            let port = a.flag("port").map(|p| p.parse().map_err(|_| usage(format!("--port: expected a port, got {p}"))));
            Ok(ui::run(Path::new(dir), port.transpose()?)?)
        }
        "check" => check(Args::parse(rest, &[])?.one("manifest file")?),
        "schema" => schema_cmd(&Args::parse_with(rest, &[], &["json", "json-schema"])?),
        "sign" => sign(&Args::parse(rest, &["key", "namespace"])?),
        "verify" => verify(&Args::parse(rest, &["pub", "sig", "namespace"])?),
        "bundle" => bundle_cmd(&Args::parse_with(
            rest,
            &["site", "rootfs", "secrets", "manifest", "base", "kernel"],
            &["append-base", "sealed"],
        )?),
        "deploy" => deploy(&Args::parse_with(
            rest,
            &[
                "manifest", "app", "base", "site", "check", "key", "work", "kernel", "dir",
                "config",
            ],
            &[
                "no-reboot",
                "live",
                "exclusive",
                "hold",
                "skip-native-check",
                "image-kernel",
                "same-rights",
                "drop-settings",
                "untested",
            ],
        )?),
        "rights" => rights(&Args::parse(rest, &["manifest", "app"])?),
        "dev" if rest.first().is_some_and(|r| r == "test") => dev_test(&Args::parse_with(
            &rest[1..],
            &[
                "manifest",
                "app",
                "base",
                "dir",
                "port-offset",
                "listen",
                "memory",
                "smp",
                "only",
                "check",
                "verify",
                "net",
            ],
            &["quick", "wsos", "list", "strict"],
        )?),
        "dev" if rest.first().is_some_and(|r| r == "report") => {
            let a = Args::parse(&rest[1..], &["dir"])?;
            if !a.positional.is_empty() {
                return Err(usage("dev report: unexpected arguments"));
            }
            let dir = PathBuf::from(a.flag("dir").unwrap_or(devkeys::DEFAULT_DIR));
            match dev::report(&dir)? {
                0 => Ok(()),
                _ => Err(Failure::Quiet),
            }
        }
        "dev" => dev_cmd(&Args::parse_with(
            rest,
            &[
                "manifest",
                "app",
                "base",
                "dir",
                "port-offset",
                "listen",
                "memory",
                "smp",
                "net",
            ],
            &["fresh", "no-watch"],
        )?),
        "drill" => drill_cmd(&Args::parse_with(
            rest,
            &[
                "db",
                "files",
                "manifest",
                "app",
                "base",
                "dir",
                "port-offset",
                "listen",
                "memory",
                "smp",
                "check",
                "verify",
            ],
            &["online"],
        )?),
        "status" => {
            let a = Args::parse_with(rest, &[], &["json"])?;
            Ok(console::status(a.one("HOST")?, a.on("json"))?)
        }
        "top" => {
            let a = Args::parse_with(rest, &["interval"], &["once"])?;
            let seconds = match a.flag("interval").map(str::parse) {
                None => 2,
                Some(Ok(n @ 1..=60)) => n,
                Some(_) => return Err(usage("--interval: expected 1 to 60 seconds")),
            };
            let once = a.on("once");
            Ok(top::top(a.one("HOST")?, &top::Options { seconds, once })?)
        }
        "requests" => {
            let a = Args::parse_with(rest, &["interval", "sort"], &["once"])?;
            let seconds = match a.flag("interval").map(str::parse) {
                None => 2,
                Some(Ok(n @ 1..=60)) => n,
                Some(_) => return Err(usage("--interval: expected 1 to 60 seconds")),
            };
            let sort = requests::Sort::parse(a.flag("sort").unwrap_or("p95"))
                .ok_or_else(|| usage(format!("--sort: expected {}", requests::Sort::NAMES)))?;
            let once = a.on("once");
            Ok(requests::requests(a.one("HOST")?, &requests::Options { seconds, once, sort })?)
        }
        "prometheus" => {
            let a = Args::parse(rest, &["port", "interval"])?;
            let seconds = match a.flag("interval").map(str::parse) {
                None => 10,
                Some(Ok(n @ 1..=60)) => n,
                Some(_) => return Err(usage("--interval: expected 1 to 60 seconds")),
            };
            let port = a.flag("port").map(|p| p.parse().map_err(|_| usage(format!("--port: expected a port, got {p}"))));
            if a.positional.is_empty() {
                return Err(usage("missing HOST"));
            }
            Ok(prometheus::run(&a.positional, &prometheus::Options { port: port.transpose()?, seconds })?)
        }
        "doctor" => {
            let a = Args::parse_with(rest, &["since", "save"], &["programs"])?;
            let since = a.flag("since").unwrap_or("1h");
            if wsos_manifest::keys::duration_s(since).is_none_or(|s| s == 0) {
                return Err(usage("--since: expected a time such as 30m, 6h or 2d"));
            }
            let save = a.flag("save").map(|file| doctor::Save { file: Path::new(file), programs: a.on("programs") });
            if save.is_none() && a.on("programs") {
                return Err(usage("--programs goes with --save FILE"));
            }
            Ok(doctor::doctor(a.one("HOST")?, since, save.as_ref())?)
        }
        "logs" => {
            let a = Args::parse_with(rest, &["program", "since", "grep"], &["json", "requests"])?;
            let Some((host, words)) = a.positional.split_first() else {
                return Err(usage("missing HOST"));
            };
            let pick = console::Pick {
                program: a.flag("program"),
                since: a.flag("since"),
                grep: a.flag("grep"),
                json: a.on("json"),
                requests: a.on("requests"),
            };
            let line = console::log_command(words, &pick).map_err(usage)?;
            Ok(console::logs(host, &line)?)
        }
        "rollback" => {
            let a = Args::parse_with(rest, &[], &["no-reboot"])?;
            Ok(console::rollback(a.one("HOST")?, !a.on("no-reboot"))?)
        }
        "data" => {
            let a = Args::parse(rest, &["table", "rows", "row", "snapshot"])?;
            let Some((host, words)) = a.positional.split_first() else {
                return Err(usage("missing HOST"));
            };
            let number = |name| match a.flag(name).map(str::parse::<i64>) {
                None => Ok(None),
                Some(Ok(n)) => Ok(Some(n)),
                Some(Err(_)) => Err(usage(format!("--{name}: expected a number"))),
            };
            let rows = number("rows")?.unwrap_or(20);
            let options = data::Options {
                table: a.flag("table"),
                row: number("row")?,
                rows: usize::try_from(rows).map_err(|_| usage("--rows: expected a number"))?,
                snapshot: a.flag("snapshot"),
            };
            if options.table.is_none() && (a.flag("rows").is_some() || options.row.is_some()) {
                return Err(usage("--rows and --row need --table NAME"));
            }
            Ok(data::data(host, words, &options)?)
        }
        "sql" => {
            let a = Args::parse_with(rest, &["db", "snapshot"], &["write"])?;
            let (host, job, query) = match a.positional.as_slice() {
                [host] => (host, None, None),
                [host, job] => (host, Some(*job), None),
                [host, job, query] => (host, Some(*job), Some(*query)),
                _ => return Err(usage("sql HOST [JOB [QUERY]] [--write]: put the query in quotes")),
            };
            match (a.flag("db"), job) {
                (Some(_), _) if a.on("write") => {
                    Err(usage("--db reads a copy of the database: --write does nothing to the server"))
                }
                (Some(path), Some(program)) => Ok(sql::sqlite(host, program, path, query, a.flag("snapshot"))?),
                (Some(_), None) => Err(usage("sql HOST PROGRAM --db PATH [QUERY]")),
                (None, _) if a.flag("snapshot").is_some() => Err(usage("--snapshot needs --db PATH")),
                (None, _) => Ok(sql::sql(host, job, query, a.on("write"))?),
            }
        }
        "backups" => backups_cmd(rest),
        "watchdog" => watchdog_cmd(rest),
        "fleet" => {
            // Команда консоли — со своими `--ключами`: их разбирает сервер.
            let words: Vec<&str> = rest.iter().map(String::as_str).collect();
            let [hosts, action, command @ ..] = &words[..] else {
                return Err(usage("fleet HOSTS status|diff|apply|run COMMAND"));
            };
            let command = command.strip_prefix(&["--"]).unwrap_or(command);
            match fleet::fleet(hosts, action, command) {
                Ok(fleet::Outcome::Same) => Ok(()),
                Ok(fleet::Outcome::Differs) => Err(Failure::Quiet),
                Ok(fleet::Outcome::Failed) => Err(Failure::Unchecked("not every server did it".into())),
                Err(e) => Err(Failure::Unchecked(e)),
            }
        }
        "config" => match Args::parse(rest, &[])?.positional.as_slice() {
            ["edit", host, program, path] => Ok(configs::edit(host, program, path)?),
            _ => Err(usage("config edit HOST PROGRAM PATH")),
        },
        "update" => update_cmd(&Args::parse_with(
            rest,
            &[
                "base",
                "check",
                "release",
                "verify",
                "key",
                "config",
                "dir",
                "memory",
                "smp",
                "listen",
                "port-offset",
            ],
            &["plan", "untested", "allow-older", "unpack"],
        )?),
        "audit" => audit_cmd(&Args::parse_with(rest, &["release", "hosts", "accept", "private"], &["fixable"])?),
        "confirm" => Ok(console::confirm(Args::parse(rest, &[])?.one("HOST")?)?),
        "backup" => {
            let a = Args::parse_with(rest, &["snapshot"], &["data-only"])?;
            let [host, file] = a.positional.as_slice() else {
                return Err(usage("backup HOST FILE.tar"));
            };
            Ok(console::backup(
                host,
                Path::new(file),
                a.on("data-only"),
                a.flag("snapshot"),
            )?)
        }
        "restore" => {
            let a = Args::parse_with(rest, &["area"], &["replace", "system", "keys"])?;
            let [host, file] = a.positional.as_slice() else {
                return Err(usage("restore HOST FILE.tar"));
            };
            let mut flags: Vec<&str> = ["--replace", "--system", "--keys"]
                .into_iter()
                .filter(|f| a.on(&f[2..]))
                .collect();
            if let Some(area) = a.flag("area") {
                flags.extend(["--area", console::console_word("area", area)?]);
            }
            Ok(console::restore(host, Path::new(file), &flags)?)
        }
        "version" | "--version" => {
            say!("wsos {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "help" | "--help" | "-h" => {
            say_raw!("{USAGE}");
            Ok(())
        }
        other => Err(usage(format!("unknown command {other}"))),
    }
}

fn keys(a: &Args) -> Result<(), Failure> {
    if !a.positional.is_empty() {
        return Err(usage("keys: unexpected arguments"));
    }
    let dir = PathBuf::from(a.flag("dir").unwrap_or(devkeys::DEFAULT_DIR));
    let dk = devkeys::ensure(&dir)?;
    if dk.created.is_empty() {
        say!("development keys in {}: already there", dir.display());
    } else {
        say!(
            "development keys in {}: created {}",
            dir.display(),
            dk.created.join(", ")
        );
    }
    for (name, key) in [
        ("release signing", &dk.release),
        ("SSH console    ", &dk.console),
        ("host key       ", &dk.host),
    ] {
        say!("  {name} {}", openssh::fingerprint(&key.public()));
    }
    say!();
    say!("For tools/build.sh and tools/wsos:");
    say!("  WSOS_SSH_DIR={}", dk.ssh_dir().display());
    say!("  SECRETS={}", dk.image_secrets().display());
    say!("  WSOS_RELEASE_KEY={}", dk.release_key().display());
    say!("  WSOS_SSH_KEY={}", dk.console_key().display());
    say!(
        "Program secrets: {} (program/NAME/SECRET).",
        dir.join("secrets").display()
    );
    Ok(())
}

fn check(path: &str) -> Result<(), Failure> {
    let text = fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let m = wsos_manifest::Manifest::parse(&text)
        .map_err(|e| format!("{path}:{}: {}", e.line, e.msg))?;
    for p in &m.programs {
        let mut line = format!(
            "program {} (profile {}",
            p.process.name, p.process.profile.name
        );
        if let Some(port) = p.port {
            line.push_str(&format!(", port {port}"));
        }
        if p.instances > 1 {
            line.push_str(&format!(", {} instances", p.instances));
        }
        if p.tls {
            line.push_str(&format!(", TLS on {}", m.tls_port));
        }
        say!("{line})");
    }
    for j in &m.jobs {
        say!("job {}", j.process.name);
    }
    let needs = wsos_manifest::needs::of(&text)
        .map_err(|e| format!("{path}:{}: {}", e.line, e.msg))?;
    match &needs.why {
        Some(key) => say!("needs WS-OS {} (key {key})", needs.os),
        None => say!("needs WS-OS {}", needs.os),
    }
    // Без фильтра вызовов, `outbound` и пределов портов (аудит 2026-12-14,
    // п. 3.4): манифест принимается, но выкатывать его на рабочую машину —
    // осознанно.
    let unrestricted = m
        .programs
        .iter()
        .map(|p| &p.process)
        .chain(m.jobs.iter().map(|j| &j.process))
        .filter(|p| p.profile.is_unrestricted());
    for p in unrestricted {
        say!(
            "WARNING: {}: profile = \"unrestricted\" turns off the syscall filter, outbound rules and port limits",
            p.name
        );
    }
    Ok(())
}

fn schema_cmd(a: &Args) -> Result<(), Failure> {
    match (a.positional.as_slice(), a.on("json"), a.on("json-schema")) {
        ([], true, false) => say_raw!("{}", schema::json()),
        ([], false, true) => say_raw!("{}", schema::json_schema()),
        ([], false, false) => say!("{}", schema::text(None)?),
        ([section], false, false) => say!("{}", schema::text(Some(section))?),
        _ => return Err(usage("schema: a section, --json or --json-schema")),
    }
    Ok(())
}

/// Ключ подписи по умолчанию: WSOS_RELEASE_KEY, ключ разработки проекта,
/// ключ владельца в ~/.config/wsos.
fn default_release_key() -> Option<PathBuf> {
    if let Some(k) = std::env::var_os("WSOS_RELEASE_KEY") {
        return Some(PathBuf::from(k));
    }
    let dev = Path::new(devkeys::DEFAULT_DIR).join("keys/release_ed25519");
    if dev.exists() {
        return Some(dev);
    }
    console::config_file("wsos/release/ed25519")
}

fn namespace<'a>(a: &Args<'a>) -> &'a str {
    a.flag("namespace")
        .unwrap_or(wsos_manifest::release::NAMESPACE)
}

fn open(path: &str) -> Result<fs::File, Failure> {
    fs::File::open(path).map_err(|e| Failure::Error(format!("{path}: {e}")))
}

fn sign(a: &Args) -> Result<(), Failure> {
    let file = a.one("file to sign")?;
    let key_path = match a.flag("key") {
        Some(k) => PathBuf::from(k),
        None => {
            default_release_key().ok_or("no signing key: pass --key or set WSOS_RELEASE_KEY")?
        }
    };
    if console::needs_ssh_keygen(&key_path) {
        console::ssh_keygen_sign(&key_path, namespace(a), Path::new(file))?;
        say!("{file}.sig: signed");
        return Ok(());
    }
    let text = fs::read_to_string(&key_path).map_err(|e| {
        format!(
            "signing key {}: {e} (wsos keys creates a development key)",
            key_path.display()
        )
    })?;
    let key = openssh::PrivateKey::from_openssh(&text)
        .map_err(|e| format!("{}: {e}", key_path.display()))?;
    let sig = key.sign(namespace(a), open(file)?)?;
    let out = format!("{file}.sig");
    safefs::place(Path::new(&out), &[sig.as_bytes()], false).map_err(|e| format!("{out}: {e}"))?;
    say!(
        "{out}: signed with key {}",
        openssh::fingerprint(&key.public())
    );
    Ok(())
}

fn verify(a: &Args) -> Result<(), Failure> {
    let file = a.one("file to verify")?;
    let pub_path = a
        .flag("pub")
        .ok_or_else(|| usage("verify: --pub is required"))?;
    let key = openssh::parse_public(
        &fs::read_to_string(pub_path).map_err(|e| format!("{pub_path}: {e}"))?,
    )
    .map_err(|e| format!("{pub_path}: {e}"))?;
    let sig_path = a
        .flag("sig")
        .map_or_else(|| format!("{file}.sig"), String::from);
    let sig = fs::read_to_string(&sig_path).map_err(|e| format!("{sig_path}: {e}"))?;
    openssh::verify(&sig, &key, namespace(a), open(file)?).map_err(|e| format!("{file}: {e}"))?;
    say!(
        "{file}: signature is valid ({})",
        openssh::key_fingerprint(&key)
    );
    Ok(())
}

fn bundle_cmd(a: &Args) -> Result<(), Failure> {
    let out = a.one("container file OUT")?;
    let mut spec = bundle::Spec::default();
    // Разделы — в порядке ключей командной строки, как у bundle.py.
    for (name, value) in &a.flags {
        match *name {
            "site" | "manifest" => {
                let data = fs::read(value).map_err(|e| format!("{value}: {e}"))?;
                spec.add(if *name == "site" { "site" } else { "manifest" }, data);
            }
            "rootfs" => spec.add("rootfs", bundle::cpio_dated(Path::new(value))?),
            "secrets" => spec.add(
                "secrets",
                bundle::cpio_secrets(Path::new(value), a.on("sealed"))?,
            ),
            "base" => spec.set_base(bundle::base_archive(Path::new(value))?),
            "kernel" => spec.set_kernel(Path::new(value))?,
            _ => unreachable!("options are listed in run"),
        }
    }
    // Эпоха ядра — только для выпуска с ядром: без него контейнер побайтно
    // тот же, что у bundle.py.
    if spec.epoch.is_some() {
        let manifest = spec.sections.iter().find(|(name, _)| *name == "manifest");
        let text = manifest
            .map(|(_, data)| String::from_utf8_lossy(data).into_owned())
            .ok_or_else(|| usage("--kernel needs --manifest"))?;
        spec.add_needs(&text)?;
    }
    spec.append_base = a.on("append-base");
    if spec.append_base && spec.base.is_none() {
        return Err(usage("--append-base needs --base"));
    }
    let w = bundle::write(Path::new(out), spec)?;
    say!("{}", w.summary);
    Ok(())
}

fn backups_cmd(rest: &[String]) -> Result<(), Failure> {
    const STEPS: [&str; 4] = ["last", "days", "weeks", "months"];
    let Some((action, rest)) = rest.split_first() else {
        return Err(usage("backups pull|check|verify|list|diff"));
    };
    let known: &[&str] = match action.as_str() {
        "pull" => &["store", STEPS[0], STEPS[1], STEPS[2], STEPS[3], "max-gib", "reserve-gib", "db-seconds"],
        "check" => &["max-age-hours"],
        "verify" => &["db-seconds"],
        "list" | "diff" => &["area"],
        _ => return Err(usage("backups pull|check|verify|list|diff")),
    };
    let switches: &[&str] = if action == "pull" { &["moved"] } else { &[] };
    let a = Args::parse_with(rest, known, switches)?;
    let number = |name: &str, default: f64| match a.flag(name).map(str::parse::<f64>) {
        None => Ok(default),
        Some(Ok(n)) if n.is_finite() && n >= 0.0 => Ok(n),
        Some(_) => Err(usage(format!("--{name}: expected a number"))),
    };
    let seconds = number("db-seconds", 600.0)? as u64;
    let good = |ok| if ok { Ok(()) } else { Err(Failure::Quiet) };
    match (action.as_str(), &a.positional[..]) {
        ("pull", [host, dir]) => {
            let step = |name: &str, default| match a.flag(name).map(str::parse::<usize>) {
                None => Ok(default),
                Some(Ok(n)) if n > 0 => Ok(n),
                Some(_) => Err(usage(format!("--{name}: expected a number from 1"))),
            };
            let o = backups::Pull {
                host,
                db: match a.flag("store") {
                    None | Some("data") => false,
                    Some("db") => true,
                    Some(_) => return Err(usage("--store: data or db")),
                },
                steps: backups::Steps {
                    last: step(STEPS[0], 7)?,
                    days: step(STEPS[1], 14)?,
                    weeks: step(STEPS[2], 8)?,
                    months: step(STEPS[3], 12)?,
                },
                max_gib: number("max-gib", 64.0)?,
                reserve_gib: number("reserve-gib", 1.0)?,
                moved: a.on("moved"),
            };
            good(backups::pull(&o, Path::new(dir), seconds)?)
        }
        ("check", [dir]) => Ok(backups::check(Path::new(dir), number("max-age-hours", 26.0)?)?),
        ("verify", [dir]) => good(backups::verify(Path::new(dir), None, seconds)?),
        ("verify", [dir, copy]) => good(backups::verify(Path::new(dir), Some(copy), seconds)?),
        ("list", [dir]) => Ok(backups::list(Path::new(dir), a.flag("area"))?),
        ("diff", [dir, old, new]) => good(backups::diff(Path::new(dir), old, new, a.flag("area"))?),
        _ => Err(usage("backups pull HOST DIR | check DIR | verify DIR [COPY] | list DIR | diff DIR OLD NEW")),
    }
}

fn watchdog_cmd(rest: &[String]) -> Result<(), Failure> {
    let Some((action, rest)) = rest.split_first() else {
        return Err(usage("watchdog run|check|verify-archive"));
    };
    let known: &[&str] = match action.as_str() {
        "run" => &[
            "vm", "health-url", "state", "archive", "key-file", "recipient-cert", "openssl", "canary",
            "heartbeat-timeout", "collector-timeout", "restart-delay", "probe-interval", "probe-timeout",
            "segment-seconds", "segment-bytes", "keep-segments", "duration",
        ],
        "check" => &["max-age"],
        "verify-archive" => &[],
        _ => return Err(usage("watchdog run|check|verify-archive")),
    };
    let a = Args::parse(rest, known)?;
    let number = |name: &str, default: f64| match a.flag(name).map(str::parse::<f64>) {
        None => Ok(default),
        Some(Ok(n)) if n > 0.0 && n < 1e12 => Ok(n),
        Some(_) => Err(usage(format!("--{name}: expected a positive number"))),
    };
    let time = |name: &str, default: f64| number(name, default).map(std::time::Duration::from_secs_f64);
    let need = |name: &str| a.flag(name).ok_or_else(|| usage(format!("watchdog run: --{name} is required")));
    if action == "check" {
        return Ok(watchdog::check(Path::new(a.one("STATUS.json")?), number("max-age", 15.0)?)?);
    }
    if action == "verify-archive" {
        return watchdog::verify(Path::new(a.one("SEGMENT.zip")?)).map_err(Failure::Unchecked);
    }
    need("key-file")?;
    let o = watchdog::Options {
        log: Path::new(a.one("SERIAL_LOG")?),
        vm: need("vm")?,
        health: need("health-url")?,
        state: Path::new(need("state")?),
        archive: Path::new(need("archive")?),
        keys: a.flags.iter().filter(|(n, _)| *n == "key-file").map(|(_, v)| Path::new(*v)).collect(),
        recipient: a.flag("recipient-cert").map(Path::new),
        openssl: a.flag("openssl").unwrap_or("openssl"),
        canary: a.flag("canary"),
        heartbeat: time("heartbeat-timeout", 130.0)?,
        collector: time("collector-timeout", 40.0)?,
        restart: time("restart-delay", 5.0)?,
        probe_every: time("probe-interval", 5.0)?,
        probe_limit: time("probe-timeout", 2.0)?,
        segment_time: time("segment-seconds", 30.0)?,
        segment_bytes: number("segment-bytes", 4_194_304.0)? as u64,
        keep: number("keep-segments", 120.0)?.max(1.0) as usize,
        duration: a.flag("duration").map(|_| time("duration", 1.0)).transpose()?,
    };
    match watchdog::run(&o) {
        Ok(true) => Ok(()),
        Ok(false) => Err(Failure::Quiet),
        Err(e) => Err(Failure::Unchecked(e)),
    }
}

fn audit_cmd(a: &Args) -> Result<(), Failure> {
    let listed = match a.flag("hosts") {
        Some(path) => fs::read_to_string(path).map_err(|e| Failure::Unchecked(format!("{path}: {e}")))?,
        None => String::new(),
    };
    let mut hosts = a.positional.clone();
    // Тот же файл, что у wsos fleet: адрес — первое слово строки.
    hosts.extend(
        listed
            .lines()
            .filter_map(|l| l.split('#').next().unwrap_or_default().split_whitespace().next()),
    );
    let release = a.flag("release").map(Path::new);
    if hosts.is_empty() && release.is_none() {
        return Err(usage("audit: HOST, --hosts FILE or --release FILE"));
    }
    let o = audit::Options {
        hosts,
        release,
        accept: a.flag("accept").map(Path::new),
        private: a.flags.iter().filter(|(n, _)| *n == "private").map(|(_, v)| *v).collect(),
        fixable: a.on("fixable"),
    };
    match audit::audit(&o) {
        Ok(true) => Ok(()),
        Ok(false) => Err(Failure::Quiet),
        Err(e) => Err(Failure::Unchecked(e)),
    }
}

fn deploy(a: &Args) -> Result<(), Failure> {
    let host = a.one("HOST")?;
    let need = |name: &str| {
        a.flag(name)
            .map(Path::new)
            .ok_or_else(|| usage(format!("deploy: --{name} is required")))
    };
    let manifest = need("manifest")?;
    if !manifest.is_file() {
        return Err(format!("--manifest: no file {}", manifest.display()).into());
    }
    if a.on("image-kernel") && (a.flag("kernel").is_some() || a.on("live")) {
        return Err(usage(
            "deploy: --image-kernel needs a reboot and excludes --live and --kernel",
        ));
    }
    if a.on("live") && a.on("no-reboot") {
        return Err(usage("--live and --no-reboot cannot be combined"));
    }
    if a.on("exclusive") && !a.on("live") {
        return Err(usage("--exclusive needs --live"));
    }
    let app = need("app")?;
    let base = match a.flag("base") {
        Some(base) => PathBuf::from(base),
        None => own_base("deploy", manifest)?,
    };
    let d = console::Deploy {
        manifest,
        app,
        base: &base,
        site: a.flag("site").map(Path::new),
        kernel: a.flag("kernel").map(Path::new),
        image_kernel: a.on("image-kernel"),
        check: a.flag("check"),
        key: console::deploy_key(a.flag("key"))?,
        reboot: !a.on("no-reboot"),
        live: a.on("live"),
        exclusive: a.on("exclusive"),
        hold: a.on("hold"),
        config: match a.flag("config") {
            Some(c) if !matches!(c, "release" | "keep") => {
                return Err(usage("deploy: --config release or --config keep"));
            }
            c => c,
        },
        same_rights: a.on("same-rights"),
        drop_settings: a.on("drop-settings"),
        tested: (!a.on("untested"))
            .then(|| PathBuf::from(a.flag("dir").unwrap_or(devkeys::DEFAULT_DIR))),
        // В каталоге сеанса: он в выпуск не идёт, даже когда приложение — `.`.
        work: match a.flag("work") {
            Some(dir) => PathBuf::from(dir),
            None => {
                let dir = Path::new(a.flag("dir").unwrap_or(devkeys::DEFAULT_DIR));
                let work = dir.join("deploy");
                devkeys::private_dir(dir)?;
                devkeys::private_dir(&work)?;
                work
            }
        },
    };
    bundle::outside(&d.work, d.app)?;
    if !a.on("skip-native-check") {
        native::check(d.app, d.base)
            .map_err(|e| format!("{e}\nor deploy as is with --skip-native-check"))?;
    }
    Ok(console::deploy(host, &d)?)
}

fn update_cmd(a: &Args) -> Result<(), Failure> {
    let dir = PathBuf::from(a.flag("dir").unwrap_or(devkeys::DEFAULT_DIR));
    let release = a.flag("release").map_or_else(|| update::last_release(&dir), PathBuf::from);
    if a.on("unpack") {
        // Для tools/wsos: база собирается по манифесту выпуска.
        let parts = update::unpack(&release, &update::work_dir(&dir)?)?;
        println!("{}", parts.manifest.display());
        return Ok(());
    }
    let host = a.one("HOST")?;
    if a.flag("base").is_none() && !cfg!(windows) {
        return Err(usage("update: --base is required"));
    }
    let check = a.flag("check").filter(|c| c.starts_with("http://") || c.starts_with("https://"));
    if check.is_none() && !a.on("plan") {
        return Err(usage("update: --check URL is required: without an answer the old release returns"));
    }
    if !matches!(a.flag("config"), None | Some("release" | "keep")) {
        return Err(usage("update: --config release or --config keep"));
    }
    let work = update::work_dir(&dir)?;
    let result = update_on(a, host, &dir, &release, &work, check);
    update::clear(&work);
    result
}

fn update_on(
    a: &Args,
    host: &str,
    dir: &Path,
    release: &Path,
    work: &Path,
    check: Option<&str>,
) -> Result<(), Failure> {
    let parts = update::unpack(release, work)?;
    let base = match a.flag("base") {
        Some(base) => PathBuf::from(base),
        None => own_base("update", &parts.manifest)?,
    };
    let base = base.as_path();
    let Some(plan) = update::plan(host, &parts, release, base, a.on("allow-older"))? else {
        return Ok(());
    };
    if a.on("plan") {
        return Ok(());
    }
    let key = console::deploy_key(a.flag("key"))?;
    if !a.on("untested") {
        // Те же ключи командной строки, а приложение и манифест — из выпуска.
        let (manifest, app) = (parts.manifest.to_string_lossy(), parts.app.to_string_lossy());
        let new_base = base.to_string_lossy();
        let mut flags = a.flags.clone();
        flags.extend([("manifest", &*manifest), ("app", &*app), ("base", &*new_base)]);
        let page = check.and_then(update::page);
        let a = Args { positional: Vec::new(), flags, switches: Vec::new() };
        if test_machine(&a, true, Vec::new(), page.map(String::from))? != 0 {
            return Err(format!("the release does not work on the new base; {host} is not touched").into());
        }
    }
    console::deploy(
        host,
        &console::Deploy {
            manifest: &parts.manifest,
            app: &parts.app,
            base,
            site: parts.site.as_deref(),
            kernel: parts.kernel.as_deref(),
            image_kernel: false,
            check,
            key,
            reboot: true,
            // Базу на ходу сервер не меняет.
            live: false,
            exclusive: false,
            hold: false,
            config: a.flag("config"),
            same_rights: true,
            drop_settings: false,
            tested: (!a.on("untested")).then(|| dir.to_path_buf()),
            work: work.to_path_buf(),
        },
    )?;
    Ok(update::finish(host, &plan, work, dir)?)
}

/// `rights`: что новый манифест меняет в правах программ.
fn rights(a: &Args) -> Result<(), Failure> {
    let path = a
        .flag("manifest")
        .ok_or_else(|| usage("rights: --manifest is required"))?;
    let read = |path: &str| -> Result<wsos_manifest::Manifest, Failure> {
        let text = fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        Ok(wsos_manifest::Manifest::parse(&text)
            .map_err(|e| format!("{path}: line {}: {}", e.line, e.msg))?)
    };
    let new = read(path)?;
    let old = a.one("HOST or the old manifest")?;
    let diff = if Path::new(old).is_file() {
        if a.flag("app").is_some() {
            return Err(usage("rights: --app needs HOST, not a file: the rules are compared with the running ones"));
        }
        read(old)?.rights_diff(&new)
    } else {
        let console = console::Console::new(old);
        let mut diff = console::rights(&console, &new)
            .ok_or_else(|| format!("{old} does not show its manifest"))?;
        if let Some(app) = a.flag("app") {
            let layer = bundle::app_layer(Path::new(app), &new)?;
            diff.extend(console::gateway_diff(&console, &new, &[&layer], false));
        }
        diff
    };
    if diff.is_empty() {
        println!("rights: the same");
    }
    for line in diff {
        println!("{line}");
    }
    Ok(())
}

fn init_cmd(a: &Args) -> Result<(), Failure> {
    let dir = match a.positional.as_slice() {
        [] => ".",
        [dir] => dir,
        _ => return Err(usage("init: one directory")),
    };
    let options = init::Options {
        dir: PathBuf::from(dir),
        scenario: a.flag("scenario"),
        domain: a.flag("domain"),
        database: a.flag("database"),
        outbound: a.flag("outbound"),
        memory: a.flag("memory"),
    };
    let stdin = std::io::stdin();
    let said = if !a.on("yes") && stdin.is_terminal() {
        init::run(&options, Some((&mut stdin.lock(), &mut std::io::stdout())))
    } else {
        init::run(&options, None)
    }?;
    say_raw!("{said}");
    Ok(())
}

fn try_cmd(a: &Args) -> Result<(), Failure> {
    let started = std::time::Instant::now();
    let dir = PathBuf::from(match a.positional.as_slice() {
        [] => "wsos-try",
        [dir] => dir,
        _ => return Err(usage("try: one directory")),
    });
    if !dir.join("wsos.toml").exists() {
        let scenario = Some(a.flag("scenario").unwrap_or("bun"));
        init::run(&init::Options { dir: dir.clone(), scenario, ..Default::default() }, None)?;
        eprintln!("wsos: example project in {}", dir.display());
    } else if a.flag("scenario").is_some() {
        return Err(usage(format!("--scenario: {} has a wsos.toml already", dir.display())));
    }
    let run = dir.join(devkeys::DEFAULT_DIR).join("try");
    let mut opts = dev_options(a, Some(&dir), run.clone(), run.join("data.img"), 8000)?;
    // Каждый раз — новая машина.
    opts.fresh = true;
    opts.watch = false;
    opts.echo = false;
    opts.platform = Some(dev::Platform { once: a.on("once") });
    dev::prepare(opts)?.serve(|url| {
        let (command, dir) = (init::command(), dir.display());
        eprintln!(
            "\n{url} answered {} s after the start.\n\
             \nNext:\n  \
             cd {dir}\n  \
             {command} dev --manifest wsos.toml         edit files, see the change in seconds\n  \
             {command} dev test --manifest wsos.toml --quick   resets, power loss, no network\n  \
             {command} deploy HOST --manifest wsos.toml --app . --check URL   to a server with WS-OS\n",
            started.elapsed().as_secs(),
        );
    })?;
    Ok(())
}

fn dev_cmd(a: &Args) -> Result<(), Failure> {
    if !a.positional.is_empty() {
        return Err(usage("dev: unexpected arguments"));
    }
    let dir = PathBuf::from(a.flag("dir").unwrap_or(devkeys::DEFAULT_DIR));
    let opts = dev_options(a, None, dir.join("run"), dir.join("data.img"), 8000)?;
    if let Err(e) = native::check(&opts.app, &opts.base) {
        eprintln!("wsos: warning: {e}");
    }
    Ok(dev::run(opts)?)
}

fn dev_test(a: &Args) -> Result<(), Failure> {
    if !a.positional.is_empty() {
        return Err(usage("dev test: unexpected arguments"));
    }
    if a.on("strict") && !a.on("wsos") {
        return Err(usage("dev test: --strict requires --wsos"));
    }
    let only: Vec<String> = a
        .flag("only")
        .map(|o| {
            o.split(',')
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let code = if a.on("wsos") {
        devtest::run_wsos(devtest::WsosOptions {
            quick: a.on("quick"),
            only,
            list: a.on("list"),
            strict: a.on("strict"),
        })?
    } else if a.on("list") {
        // Список не требует манифеста.
        devtest::list(a.on("quick"), &only)?
    } else {
        test_machine(a, a.on("quick"), only, a.flag("check").map(String::from))?
    };
    match code {
        0 => Ok(()),
        _ => Err(Failure::Quiet),
    }
}

fn drill_cmd(a: &Args) -> Result<(), Failure> {
    let data = match a.positional.as_slice() {
        [] => None,
        [one] => Some(PathBuf::from(one)),
        _ => return Err(usage("drill: one copy of /data")),
    };
    let db = a.flag("db").map(PathBuf::from);
    let files = a.flag("files").map(PathBuf::from);
    if data.is_none() && db.is_none() && files.is_none() {
        return Err(usage("drill: COPY.tar, a directory of copies, --db or --files"));
    }
    let run = PathBuf::from(a.flag("dir").unwrap_or(devkeys::DEFAULT_DIR)).join("drill");
    let mut dev = dev_options(a, None, run.clone(), run.join("data.img"), 9500)?;
    dev.fresh = true;
    dev.watch = false;
    dev.echo = false;
    dev.isolated = !a.on("online");
    dev.qmp = Some(std::sync::Arc::new(qmp::Monitor::new()?));
    Ok(drill::run(drill::Options {
        dev,
        data,
        db,
        files,
        check: a.flag("check").map(String::from),
        verify: a.flag("verify").map(String::from),
    })?)
}

/// Сценарии машины с приложением; код возврата `dev test`.
fn test_machine(a: &Args, quick: bool, only: Vec<String>, check: Option<String>) -> Result<u8, Failure> {
    let dir = PathBuf::from(a.flag("dir").unwrap_or(devkeys::DEFAULT_DIR));
    let run = devtest::test_dir(&dir);
    let mut dev = dev_options(a, None, run.clone(), run.join("data.img"), 9000)?;
    // Сценарии — с чистого тома и без слежки за файлами.
    dev.fresh = true;
    dev.watch = false;
    dev.echo = false;
    dev.qmp = Some(std::sync::Arc::new(qmp::Monitor::new()?));
    Ok(devtest::run(devtest::Options {
        dev,
        quick,
        only,
        check,
        verify: a.flag("verify").map(String::from),
    })?)
}

/// База без `--base`: в Windows её собирает сам `wsos`, в Linux — `tools/wsos`.
fn own_base(command: &str, manifest: &Path) -> Result<PathBuf, Failure> {
    #[cfg(windows)]
    if std::env::var_os("WSOS_REPO").is_some() {
        let text = fs::read_to_string(manifest).map_err(|e| format!("{}: {e}", manifest.display()))?;
        wsos_manifest::Manifest::parse(&text)
            .map_err(|e| format!("{}: line {}: {}", manifest.display(), e.line, e.msg))?;
        return Ok(parts::base(&dev::repo()?, &text)?);
    }
    let _ = manifest;
    let or = if command == "dev" { " (or WSOS_BASE)" } else { "" };
    Err(usage(format!("{command}: --base is required{or}")))
}

/// `project` — каталог приложения `wsos try`: манифест, код и ключи в нём.
fn dev_options(
    a: &Args,
    project: Option<&Path>,
    run: PathBuf,
    data: PathBuf,
    offset: u32,
) -> Result<dev::Options, Failure> {
    // Флаг, иначе переменная окружения (образ wsos-dev задаёт WSOS_BASE,
    // WSOS_LISTEN, WSOS_PORT_OFFSET).
    let flag = |name: &str, var: &str| {
        a.flag(name)
            .map(String::from)
            .or_else(|| std::env::var(var).ok().filter(|v| !v.is_empty()))
    };
    let need = |name: &str, var: &str| {
        flag(name, var)
            .map(PathBuf::from)
            .ok_or_else(|| usage(format!("dev: --{name} is required (or {var})")))
    };
    let number = |name: &str, var: &str, default: u32| -> Result<u32, Failure> {
        flag(name, var).map_or(Ok(default), |v| {
            v.parse()
                .map_err(|_| usage(format!("--{name}: expected a number, got {v}")))
        })
    };
    let manifest = match project {
        Some(dir) => dir.join("wsos.toml"),
        None => need("manifest", "WSOS_MANIFEST")?,
    };
    Ok(dev::Options {
        app: match project {
            Some(dir) => dir.to_path_buf(),
            None => PathBuf::from(a.flag("app").unwrap_or(".")),
        },
        base: match flag("base", "WSOS_BASE") {
            Some(base) => PathBuf::from(base),
            None => own_base("dev", &manifest)?,
        },
        manifest,
        dir: match project {
            Some(dir) => dir.join(devkeys::DEFAULT_DIR),
            None => PathBuf::from(a.flag("dir").unwrap_or(devkeys::DEFAULT_DIR)),
        },
        fresh: a.on("fresh"),
        port_offset: number("port-offset", "WSOS_PORT_OFFSET", offset)?,
        // Адрес уходит в `-netdev user,...,hostfwd=tcp:{listen}:...`: строка с
        // запятой добавила бы свои параметры netdev (smb=, guestfwd=). Только
        // адрес IPv4, как его принимает hostfwd (аудит 2026-12-17, проход 3, M5).
        listen: match flag("listen", "WSOS_LISTEN") {
            None => "127.0.0.1".into(),
            Some(v) => v
                .parse::<std::net::Ipv4Addr>()
                .map_err(|_| usage(format!("--listen: expected an IPv4 address, got {v}")))?
                .to_string(),
        },
        memory: flag("memory", "WSOS_MEMORY").unwrap_or_else(|| "2G".into()),
        smp: number("smp", "WSOS_SMP", 2)?,
        watch: !a.on("no-watch"),
        run,
        data,
        disk: dev::DISK,
        isolated: false,
        echo: true,
        qmp: None,
        platform: None,
        net_lab: match a.flag("net").unwrap_or("user") {
            "user" => false,
            "lab" => true,
            other => return Err(usage(format!("--net: expected user or lab, got {other}"))),
        },
    })
}
