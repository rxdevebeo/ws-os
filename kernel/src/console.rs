//! Консоль ядра в канале SSH: команды только для чтения и разовые задания
//! манифеста (`run`).
//!
//! Интерактивно (`ssh host`) — строка с эхом, Backspace, Ctrl-C, Ctrl-D;
//! одной командой — `ssh host metrics`. При запросе PTY перевод строки
//! отправляется как `\r\n` и ввод отображается эхом; без PTY (`ssh -T`)
//! строки редактирует сам клиент.

// Операция из нескольких шагов — своей задачей: сеанс оборвётся (сеть,
// Ctrl-C) — ждать результата перестают, а она дойдёт до конца.
use crate::executor::detached as to_end;
use crate::net::{self, tcp};
use crate::timer::sleep_ms;
use crate::{config, metrics, serial, time};
use alloc::string::String;
use alloc::sync::Arc;
use core::fmt::Write as _;
use core::net::IpAddr;
use embassy_futures::select::{Either, select};
use wsos_logrec::{Format, Record, Utc};
use wsos_manifest::commands::{self, Call, Code, Id, Refusal};
use wsos_manifest::keys::{Rights, Role};

const HELP: &str = "\
commands:
  help         this list
  commands     what this key may run: rights group, effect, what restarts, whom to entrust
  propose COMMAND [--why TEXT]  do not run it: keep for 30 min until a person approves it
               with another key; one command, without stdin, keys and secrets
  plan check < FILE    is the plan valid, what will its steps do; nothing is stored
  plan propose < FILE  several commands and checks of the outcome, approved as a whole
  plan [N]     report of the last plan (or of plan N): steps, checks, where it stopped
  proposals    what waits: command, consequences, code; and what became of the last ones
  approve N CODE  run proposal N with the rights of this key; not if the server changed since
  reject N     drop a proposal
  status       summary: health, release, programs, problems with codes; its revision number
               grows with every change that matters (not with counters or time)
               --json after any command that has it (see commands --json): the answer for
               a program; exit codes: 1 failed, 2 bad command, 3 no rights, 4 something
               else comes first, 5 busy, try again
  metrics      counters, the same as GET /metrics
  watch [SECONDS] --json  status, ps and metrics together, a line every 1 to 60 s (2),
               until Ctrl-C or the end of input (< /dev/null: one line); for a person: wsos top HOST on your computer
  volume status|scrub|replace  NVMe mirror status, verify and repair, or rebuild the configured peer
  volume accept  go on with the only mirror member present; commits only the missing one has are lost
  volume grow    take the new space after the disk was enlarged at the provider (a reboot does it too)
  volume trim    tell the disk which blocks of /data are free (thin cloud disks and their snapshots stop growing)
  volume snapshot [NAME]  keep the current state of /data under a name
  volume snapshots        snapshots, the space they hold; volume drop NAME
  volume restore NAME     files of /data as in the snapshot (restarts the machine;
               the files of now stay in a snapshot before-...)
  volume export [NAME] [--system]  tar of a snapshot or of the current state:
               ssh HOST volume export > data.tar (--system: also secrets, keys and
               certificates set from the console)
  volume import [--replace] [--system [--keys]]  files of /data from a tar: ssh HOST
               volume import < data.tar (restarts the machine; --replace: /data is not
               empty; --system: also secrets, rules and certificates of the archive, and
               the login keys it revokes; --keys: also the login keys it adds)
  volume import --replace --area NAME, volume restore SNAPSHOT --area NAME
               only /data of one program (data = NAME), the others keep theirs
  volume ls [PATH] [NAME]  files in /data or in the snapshot
  volume get PATH [NAME]   one file: ssh HOST volume get db/app.sqlite > f
  files [status]  the file store /files: space, areas of the programs, cache
  files grow   take the new space after its disk was enlarged (a reboot does it too)
  files list   every name: ID-SUM-SIZE, bytes, time, path (for copies, tools/files-backup.py)
  files export [--since N] [--by-key]  tar of the files: ssh HOST files export > files.tar;
               --since: only with an ID above N (a file gets its ID when its writing begins:
               compare files list, not the largest ID); --by-key: names are ID-SUM-SIZE
  files import tar from files export, over the present files: ssh HOST files import < files.tar
  db [status]  the database store /db: space, areas of the programs, cache
  db grow      take the new space after its disk was enlarged (a reboot does it too)
  db export [AREA]  tar of /db at one moment, while the programs go on writing:
               ssh HOST db export > db.tar (as after a power cut: the database recovers it)
  db import [--replace] [--area NAME]  files of the areas from a tar: ssh HOST db import
               < db.tar (restarts the machine; --replace: the areas are not empty)
  log [N]      last N lines of the log (40 by default), earlier boots included
               if there is a data volume; --json or --logfmt: one record a line
               --program P, --since 10m (s, m, h, d), --grep TEXT (last): only
               matching messages (a stack trace whole); N counts them,
               --since alone shows all
  log warnings the last 32 WARNING lines, kept apart from the log
  log requests [N | -f] every request, with access_log_mib in the manifest: time, status,
               duration, address, path without parameters; the same selection as log, --json
  log -f       follow the log (--json, --logfmt); Ctrl-C stops
  trace last [N]  last N requests (20) of the gateway: time, status, duration, client, path
               without parameters, then ms per phase: route, cache, queue, connect, send
               (the request), app (until the answer starts), reply
  trace slow [N], trace errors [N]  the same: 250 ms and longer; 5xx and cut off requests
  breaches     forbidden actions of programs (system call, connection, secret, write) with
               the requests they were serving; each may be a successful attack
  scanners     addresses that knock on closed ports, ask for well-known paths of other
               systems or use a wrong host name: counted per day, nobody is banned;
               with a data volume the counts outlive a reboot
  net          address, gateway, TCP pools
  resolve NAME ask every DNS server of the machine for A and AAAA
  connect P HOST:PORT  open a TCP connection as program P would: its outbound
               rules, DNS, time to connect; a denied one is not opened
  probe P URL  the same, then GET http://... : status, headers, time
  capture [N] [--for 60s] [--snap BYTES] [FILTER]  N frames (1000) of the network card as
               pcap: ssh HOST capture tcp port 443 > f.pcap; FILTER as in tcpdump: not,
               tcp, udp, icmp, icmp6, arp, ip, ip6, [src|dst] host A, net A/N, port P;
               frames dropped by the allow lists are there, your own SSH is not
  ps           running programs: pid, threads, kernel heap; last crashes: cause, stack
  profile [SECONDS [all]]  where CPU 0 (or every CPU) spends its time: samples
               at 1 kHz, up to 16 s
               (names: tools/profile.py)
  syscalls     system calls each running program has made (for its profile), after start;
               the call every thread is in now and for how long (running:
               its own code or a wait for a futex)
  pressure     why programs waited: for a CPU, for their CPU quota, for the disk, for
               the hypervisor (share of the last 10 s and 60 s, total)
  budgets      peak use of each budget per program since boot: PROGRAM BUDGET PEAK LIMIT
  jobs         jobs that the console may run, then scheduled jobs: next and last run
  params       tunable parameters (value, static, min, max, step, cooldown)
  journal      decisions on parameter proposals
  forecast     forecast of the control process against the baseline
  history [N]  last N gateway windows, CSV (all by default)
  cache        gateway response cache: entries, hit ratio, counters
  purge ARG    invalidate cached responses: /path, /prefix*, or all;
               purge soft ARG keeps serving the old ones until they are refreshed,
               for 30 s at most, also while the program fails
  run JOB      run a job, wait for it; its output goes to the log
  sql JOB      a query from stdin to the database, by the job with sql = \"read\":
               ssh HOST sql db-read < q.sql ; the answer comes here, not to the log
  sql write JOB  the same by a job with sql = \"write\"
  bans         address decisions (TTL) and port allow lists
  rules        allow lists and outbound rules in effect, changes over the manifest
  allow T add|del NET   allow list of T (ssh, http or a program): a.b.c.d[/n]
  outbound P add|del R  outbound rule of program or job P (as in the manifest)
  out          the outgoing HTTP gateway: channels, queues, addresses the app has added
  out approve C ID|HOST  channel C may send to address ID now; a denied HOST may be added again
  out deny C ID|HOST  drop the address, its messages and other addresses of its host for good
  noexec P     program P no longer starts files it has written (until rules reset
               or a release)
  rules reset  drop the changes: lists of the manifest again
  seal         sealed programs: what a call the seal removes gets, seal_keep
  seal strict P  such a call ends P instead of ENOSYS (until reboot)
  seal P drop C  drop exception C of seal_keep (until reboot); seal reset: as in the manifest
  rules confirm  keep a change of SSH access (otherwise it reverts in 10 min)
  tls          TLS certificates: image, volume, which is in effect, until when
  tls set [S]  new certificate chain and key from stdin for server S or the common one
               (ssh HOST tls set shop < f.pem); tls reset [S]: back to the image one;
               tls renew S: a new ACME certificate for server S
  keys         SSH login keys in effect (fingerprints), changes over the image
  key add K    allow login with key K: [LIMITS] ssh-ed25519 AAAA... [comment], LIMITS are
               role=deploy  release, reboot into another release, log and state: for CI
               role=backup  volume and db export, files list and export: for the keeper of copies
               role=agent   state, release cancel and rollback without data: for an AI agent, for a day
               can=G,G      groups of commands (see commands): status, log!, release, reboot, restart,
                            diag, rules!, secrets!, env!, app-config!, capture!, backup!, data!, sql!
                            (! opens data or lets its owner take control of programs)
               expires=30d  or a date or never; a restricted key needs one
               from=NET,NET login only from these networks (within the allow list of ssh)
  key del F    revoke key F (SHA256:... or the key): its sessions are closed
  state export > F  all changes over the manifest as one file: rules, thresholds, environment;
               names of keys, secrets and TLS servers for comparison
  state diff < F    what state apply would change, and which keys and secrets differ
  state apply < F   make it so: the whole file or nothing; what is not in the file goes away
  signals      thresholds of address decisions (bad-request, login-failed, breach)
  signal S K V set threshold K of signal S to V: window_s, soft_at, hard_at, ...
  secrets      secrets of programs: name, source, length (never values)
  secret set P N  value of secret N of program P from stdin (ssh HOST secret set P N < f)
  secret del P N  drop the console value: the image one again
  env          environment of programs: variable, source (manifest, console, secret), value
  env set P N=V  variable N of program P over the manifest (after restart P); env del P N: back to it
  config       config files of programs that may change without a release (config = [...] in the
               manifest): in effect from the release or the console
  config get P F  file F of program P as is (--release: the one of the release)
  config set P F  new text of it from stdin: config_check of the manifest, then a restart one
               instance at a time; refused or not up: the previous file stays
               (--from SHA256: only if the file is still that one; --no-restart)
  config reset P F  the file of the release again
  restart P    restart program P one instance at a time, gracefully (new secrets in its environment);
               an instance not ready in 60 s stops it: console secrets, env and configs of P go back
  start P      start program P stopped by its restart policy
  quarantine P kill program (or job) P at once and keep it down: maintenance page, no restarts,
               no jobs on its /data; survives reboots and releases (without P: the list);
               quarantine lift P: run it again (--same-release: on the release it was caught in)
  vault        the vault key: sealed in the TPM or not, its copies, the spare key
  vault spare  the spare key, shown once: it opens the secrets after a new image or without
               this TPM (keep it off this machine; vault spare new: another one instead)
  vault recover  open a locked vault key with the spare one from stdin (ssh HOST vault recover < k)
  vault reset  no spare key either: start with a new vault key, the old secrets are gone
  audit rekey  new initial key of the journal from stdin (ssh HOST audit rekey < k.hex)
  ban A S K [R]  decision on address A for S seconds, K soft or hard
  unban A      lift the decision on address A
  boot         unconfirmed boots of this image, recovery mode
  locks        kernel locks: taken, contended, hold time (avg, max)
  locks order  observed lock order (A -> B: B taken under A), inversions
  locks reset  measure from now: zero the counters and times
  boot crash   the whole kernel failure report of the previous boot
  boot clear   reset the counters, hide the failure report; in recovery mode start the programs
               (--no-volume: start without the data volume)
               (--lost: start although system files of the volume are lost)
  boot confirm this boot is good now (otherwise when healthy after 5 min)
  release      signed releases: slots, which is running, trial boots
  release manifest  the manifest in effect, as is
  release gateway [PATH]  files of wsos-out, wsos-tls and wsos-acme with their SHA-256, or the rules of wsos-out
  release components  packages and versions in the release in effect (for wsos audit)
  release set  new release from stdin: cat r.img.sig r.img [r.base] | ssh HOST release set
               (the base layer may be left out when the running one has the same;
               --live: then apply it without a reboot, as release live;
               --config release|keep: which text wins where a config file edited from the
               console differs in the new release; also of release live)
  release live [--exclusive] [--hold]  apply the stored release without a reboot: new
               instances start beside the running ones, requests move over, the
               old ones finish (same site and base, and a manifest that
               changes nothing read only at boot; otherwise reboot);
               --exclusive: a migration the old code breaks on — the old ones
               stop first, requests wait, a failure returns /data to the snapshot
               --hold (also of release set): crashes and errors of the programs do
               not cancel the trial: a release with faults waits for release confirm
               or release cancel, one without them is confirmed after 5 min
  release cancel   do not try the stored release
  release confirm  the trial release is good: keep it (otherwise 5 min without a fault)
  release rollback drop the trial release, or try the previous one from the other slot
  release rollback --data [SNAPSHOT]  and /data back to the snapshot before the
               trial release's migration (without SNAPSHOT: what is lost, how to confirm)
  release key  the release keys of the image: working, spare, code only; revoked ones
  release key revoke [FINGERPRINT]  revoke the working key: releases only from
               the spare one (without FINGERPRINT: what changes, how to confirm);
               with the fingerprint of the code-only key: revoke that one
  reboot now   commit the volume and restart the machine
               (ssh HOST reboot: without now)
  time         UTC time, time servers, how far the clock was off
  uptime       time since boot
  version      kernel version and built-in drivers
  exit         close the session (also Ctrl-D)
";

const MAX_LINE: usize = 400;

/// Ввод и вывод консоли: канал к процессу SSH, который ведёт протокол с
/// клиентом (`ssh.rs`).
pub struct Chan<'g>(pub &'g crate::net::pipe::End);

impl Chan<'_> {
    /// Ввод клиента; `Ok(0)` — он закончил ввод.
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, ()> {
        self.0.read_async(buf).await.map_err(|_| ())
    }

    async fn write_all(&mut self, mut data: &[u8]) -> Result<(), ()> {
        while !data.is_empty() {
            let n = self.0.write_async(data).await.map_err(|_| ())?;
            data = &data[n..];
        }
        Ok(())
    }
}

/// Вывод в канал: при PTY `\n` превращается в `\r\n`.
struct Out<'a, 'g> {
    /// Нет — шаг плана: читать нечего, писать некому.
    chan: Option<&'a mut Chan<'g>>,
    pty: bool,
    /// Адрес клиента сеанса.
    peer: Option<IpAddr>,
    /// Ключ входа сеанса.
    key: Option<[u8; 32]>,
    /// Номер сеанса (`ssh.rs`): по нему записи журнала одного входа.
    session: u64,
    /// Одна команда (`ssh host команда`): stdin канала — её данные.
    exec: bool,
    /// Данные подтверждённого предложения: команда берёт их вместо stdin.
    given: Option<Arc<str>>,
}

impl Out<'_, '_> {
    async fn text(&mut self, s: &str) -> Result<(), ()> {
        if !self.pty {
            return self.bytes(s.as_bytes()).await;
        }
        for (i, part) in s.split('\n').enumerate() {
            if i > 0 {
                self.bytes(b"\r\n").await?;
            }
            self.bytes(part.as_bytes()).await?;
        }
        Ok(())
    }

    async fn bytes(&mut self, data: &[u8]) -> Result<(), ()> {
        match &mut self.chan {
            Some(chan) => chan.write_all(data).await,
            None => Ok(()),
        }
    }

    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, ()> {
        match &mut self.chan {
            Some(chan) => chan.read(buf).await,
            None => Ok(0),
        }
    }
}

impl crate::volume::archive::Sink for Out<'_, '_> {
    async fn send(&mut self, data: &[u8]) -> Result<(), ()> {
        self.bytes(data).await
    }
}

/// Одна команда (`ssh host команда`). Возвращает код выхода: 0 или код
/// отказа ([`Code::exit`]).
pub async fn exec(
    chan: &mut Chan<'_>,
    command: &str,
    peer: Option<IpAddr>,
    key: Option<[u8; 32]>,
    session: u64,
) -> u32 {
    let mut out = Out {
        chan: Some(chan),
        pty: false,
        peer,
        key,
        session,
        exec: true,
        given: None,
    };
    run(&mut out, command.trim()).await.unwrap_or(1)
}

/// Интерактивная консоль. Код выхода 0.
pub async fn shell(
    chan: &mut Chan<'_>,
    pty: bool,
    peer: Option<IpAddr>,
    key: Option<[u8; 32]>,
    session: u64,
) -> u32 {
    let mut out = Out {
        chan: Some(chan),
        pty,
        peer,
        key,
        session,
        exec: false,
        given: None,
    };
    let _ = shell_loop(&mut out).await;
    0
}

async fn shell_loop(out: &mut Out<'_, '_>) -> Result<(), ()> {
    out.text(&alloc::format!(
        "WS-OS {} kernel console. Type help for commands.\n",
        crate::about::VERSION
    ))
    .await?;
    let mut line = String::new();
    let mut escape = 0u8;
    out.text("wsos> ").await?;
    loop {
        let mut buf = [0u8; 64];
        let n = match select(
            out.read(&mut buf),
            sleep_ms(config::SSH_IDLE_TIMEOUT_MS),
        )
        .await
        {
            Either::First(Ok(0) | Err(_)) => return Ok(()),
            Either::First(Ok(n)) => n,
            Either::Second(()) => {
                out.text("\nidle timeout\n").await?;
                return Ok(());
            }
        };
        // Ввод, который уже пришёл, читается без ожидания.
        crate::user::yield_now().await;
        for &b in &buf[..n] {
            // Стрелки и прочие ESC-последовательности (ESC [ X) пропускаются.
            if escape > 0 {
                escape -= 1;
                continue;
            }
            match b {
                0x1b => escape = 2,
                b'\r' | b'\n' => {
                    if out.pty {
                        out.text("\n").await?;
                    }
                    let command = core::mem::take(&mut line);
                    if matches!(command.trim(), "exit" | "quit") {
                        return Ok(());
                    }
                    run(out, command.trim()).await?;
                    out.text("wsos> ").await?;
                }
                0x7f | 0x08 => {
                    if line.pop().is_some() && out.pty {
                        out.text("\x08 \x08").await?;
                    }
                }
                0x03 => {
                    line.clear();
                    out.text("^C\nwsos> ").await?;
                }
                0x04 if line.is_empty() => return Ok(()),
                0x20..=0x7e if line.len() < MAX_LINE => {
                    line.push(b as char);
                    if out.pty {
                        out.bytes(&[b]).await?;
                    }
                }
                _ => {}
            }
        }
    }
}

/// Поток stdin команды по частям (`release set`): конец — EOF; простой
/// дольше `idle_ms` — ошибка.
struct Stdin<'o, 'a, 'g> {
    out: &'o mut Out<'a, 'g>,
    idle_ms: u64,
}

impl crate::release::Source for Stdin<'_, '_, '_> {
    async fn chunk(&mut self, buf: &mut [u8]) -> Result<usize, &'static str> {
        match select(self.out.read(buf), sleep_ms(self.idle_ms)).await {
            Either::First(Ok(n)) => Ok(n),
            Either::First(Err(_)) => Err("stdin: read error"),
            Either::Second(()) => Err("stdin: no data for 30 s"),
        }
    }
}

/// Данные stdin команды до EOF (не больше `max` байт, не дольше 30 с).
async fn read_stdin(out: &mut Out<'_, '_>, max: usize) -> Result<String, &'static str> {
    let mut data = alloc::vec::Vec::new();
    read_into(out, max, &mut data).await?;
    String::from_utf8(data).map_err(|_| "stdin: not UTF-8")
}

/// Секрет из stdin: место — сразу на весь предел (рост вектора оставлял бы
/// копии в освобождённой куче), после команды стирается, и при отказе тоже
/// (аудит 21 декабря 2026, У-9).
async fn secret(
    out: &mut Out<'_, '_>,
    command: &str,
    max: usize,
) -> Result<wsos_vault::Zeroizing<String>, Refusal> {
    exec_only(out, command)?;
    let data = crate::memory::try_with_capacity(max).ok_or("no memory for the value")?;
    let mut data = wsos_vault::Zeroizing::new(data);
    read_into(out, max, &mut data)
        .await
        .map_err(|e| Code::BadInput.with(e))?;
    match String::from_utf8(core::mem::take(&mut *data)) {
        Ok(text) => Ok(wsos_vault::Zeroizing::new(text)),
        Err(e) => {
            wsos_vault::Zeroize::zeroize(&mut e.into_bytes());
            Err(Code::BadInput.with("stdin: not UTF-8"))
        }
    }
}

async fn read_into(
    out: &mut Out<'_, '_>,
    max: usize,
    data: &mut alloc::vec::Vec<u8>,
) -> Result<(), &'static str> {
    let mut buf = wsos_vault::Zeroizing::new([0u8; 1024]);
    let deadline = time::uptime_us() + 30_000_000;
    loop {
        let left = deadline.saturating_sub(time::uptime_us()) / 1000;
        match select(out.read(&mut *buf), sleep_ms(left)).await {
            Either::First(Ok(0)) => break,
            Either::First(Ok(n)) => {
                if data.len() + n > max {
                    return Err("stdin: too long");
                }
                data.extend_from_slice(&buf[..n]);
            }
            Either::First(Err(_)) => return Err("stdin: read error"),
            Either::Second(()) => return Err("stdin: no EOF in 30 s"),
        }
    }
    Ok(())
}

/// Почему команда не дошла до ответа.
enum Stop {
    Refused(Refusal),
    /// Канал закрыт: отвечать некому.
    Gone,
}

impl From<Refusal> for Stop {
    fn from(why: Refusal) -> Stop {
        Stop::Refused(why)
    }
}

impl From<String> for Stop {
    fn from(why: String) -> Stop {
        Stop::Refused(why.into())
    }
}

impl From<&str> for Stop {
    fn from(why: &str) -> Stop {
        Stop::Refused(why.into())
    }
}

/// Запись журнала о команде: кто (отпечаток и сеанс) и что.
fn record(out: &Out<'_, '_>, kind: &str, command: &str) {
    let key = out
        .key
        .map_or_else(|| String::from("-"), |k| crate::keys::fingerprint(&k));
    let text = alloc::format!("session={} {key} {}", out.session, command.trim());
    crate::audit::record(kind, &text);
}

/// Записи, которых один ключ даёт журналу сколько угодно, ничего не меняя.
/// Сверх предела за минуту — только число: ключ с узкими правами не вытесняет
/// чужие записи (аудит 21 декабря 2026, У-6).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Often {
    /// Отказ в правах.
    Denied,
    /// Команда, которая только читает, или не команда вовсе.
    Read,
}

impl Often {
    fn per_minute(self) -> u32 {
        match self {
            Self::Denied => 20,
            Self::Read => 60,
        }
    }
}

struct Seen {
    key: [u8; 32],
    what: Often,
    minute: u64,
    count: u32,
}

static SEEN: crate::sync::IrqMutex<alloc::vec::Vec<Seen>> =
    crate::sync::IrqMutex::new("console records", alloc::vec::Vec::new());

fn record_often(out: &Out<'_, '_>, what: Often, command: &str) {
    let (kind, more, name) = match what {
        Often::Denied => ("ssh-denied", "ssh-denied-more", "refused"),
        Often::Read => ("ssh-command", "ssh-command-more", "reading"),
    };
    let Some(key) = out.key else {
        return record(out, kind, command);
    };
    let most = what.per_minute();
    let minute = time::uptime_us() / 60_000_000;
    let (count, skipped) = {
        let mut all = SEEN.lock();
        let mut skipped = 0;
        // Прошлые минуты забываются: ключей в списке — не больше, чем
        // дало записи за последнюю.
        all.retain(|d| {
            if d.key == key && d.what == what && d.minute != minute {
                skipped = d.count.saturating_sub(most);
            }
            d.minute == minute
        });
        match all.iter_mut().find(|d| d.key == key && d.what == what) {
            Some(d) => {
                d.count += 1;
                (d.count, skipped)
            }
            None => {
                all.push(Seen {
                    key,
                    what,
                    minute,
                    count: 1,
                });
                (1, skipped)
            }
        }
    };
    if skipped > 0 {
        record(
            out,
            more,
            &alloc::format!("{skipped} {name} commands of this key were not recorded"),
        );
    }
    if count <= most {
        record(out, kind, command);
    }
}

/// Выполняет команду и отвечает на неё. Код выхода; `Err` — сеанс закончен.
async fn run(out: &mut Out<'_, '_>, command: &str) -> Result<u32, ()> {
    if command.trim().is_empty() {
        return Ok(0);
    }
    let json = commands::wants_json(command);
    // Знаки управления терминалом в причине бана или имени снимка увидел бы
    // потом другой оператор (аудит 21 декабря 2026, У-4).
    let clean = !command.contains(['\n', '\r']) && wsos_logrec::is_clean(command);
    // Запись о команде — после проверки прав: отказ пишется своей записью.
    let admitted = match permit(out, command) {
        Ok(()) => {
            let parsed = commands::parse(command);
            match &parsed {
                Ok(call) if call.command.effect != commands::Effect::Read => {
                    record(out, "ssh-command", command);
                }
                _ => record_often(out, Often::Read, command),
            }
            match parsed {
                Ok(_) if !clean => Err("control or invisible characters in the command".into()),
                // Смотреть, чего ждёт остановка, можно.
                Ok(call)
                    if crate::boot::leaving()
                        && !matches!(call.command.id, Id::Log | Id::LogRequests | Id::Watch | Id::TraceWatch | Id::Ps | Id::Metrics) =>
                {
                    Err(Code::Busy.with("the machine is restarting or shutting down: wait until it is back"))
                }
                Ok(call) => spend(out, &call).await.map(|()| call),
                Err(e) => Err(e),
            }
        }
        Err(e) => Err(e),
    };
    // Данные как есть: их читает не терминал.
    let mut exact = json;
    let done = match admitted {
        Ok(call) => {
            exact |= matches!(call.command.id, Id::StateExport | Id::ReleaseManifest | Id::ReleaseGateway | Id::ReleaseComponents | Id::ConfigGet);
            // Предложение ничего не меняет, остальное — чужой шаг для плана.
            if call.command.effect != commands::Effect::Read
                && !matches!(call.command.id, Id::Propose | Id::PlanPropose | Id::Reject)
            {
                crate::status::acted();
            }
            let stream = matches!(call.command.id, Id::Log | Id::LogRequests | Id::Watch | Id::TraceWatch);
            let outcome = call.json && call.command.answer == commands::Answer::Outcome;
            match execute(out, &call).await {
                Ok(text) if outcome => Ok(commands::done_json(&text)),
                // Отказ посреди строк лога: текстом, JSON там — построчный.
                Err(Stop::Refused(e)) if stream => Err((e, json)),
                Ok(text) => Ok(text),
                Err(Stop::Refused(e)) => Err((e, json)),
                Err(Stop::Gone) => return Err(()),
            }
        }
        Err(e) => Err((e, json)),
    };
    let (text, code) = match done {
        Ok(text) => (text, 0),
        // Оборванный вывод: к данным файла ничего не дописывается.
        Err((e, _)) if e.text.is_empty() => return Ok(e.code.exit()),
        Err((e, json)) => {
            let text = if json { e.json() } else { e.plain() };
            (text, e.code.exit())
        }
    };
    if exact || wsos_logrec::is_clean(&text) {
        out.text(&text).await?;
    } else {
        let mut shown = String::new();
        let _ = wsos_logrec::control_free(&text, &mut shown);
        out.text(&shown).await?;
    }
    // Отозванный ключ не даёт ничего: сеанс, открытый до отзыва, закрывается.
    if out
        .key
        .is_some_and(|k| crate::keys::admit(&k, out.peer).is_err())
    {
        return Err(());
    }
    Ok(code)
}

/// Права ключа и разбор.
fn admit(out: &Out<'_, '_>, command: &str) -> Result<Call, Refusal> {
    permit(out, command)?;
    commands::parse(command)
}

/// Права ключа. Ключ сверяется при каждой команде: отзыв, срок и смена прав
/// действуют сразу.
fn permit(out: &Out<'_, '_>, command: &str) -> Result<(), Refusal> {
    let refuse = |code: Code, why: String| {
        record_often(out, Often::Denied, command);
        Err(code.with(why))
    };
    if let Some(k) = out.key {
        let rights = match crate::keys::decide(&k, out.peer, command) {
            Ok(rights) => rights,
            Err(why) => return refuse(why.code(), alloc::format!("{why}")),
        };
        // Перезагрузка ключом выкатки — только в другой выпуск (FAILURES
        // В8): записанный пробный, отменённая проба, откат.
        if rights.role == Role::Deploy
            && !rights.can.contains(commands::Group::Reboot)
            && command.split_whitespace().next() == Some("reboot")
            && !crate::release::next_boot_differs()
        {
            return refuse(
                Code::Denied,
                String::from(
                    "this key has role=deploy: reboot only into another release (release set, cancel or rollback first)",
                ),
            );
        }
    }
    Ok(())
}

/// Запускает подтверждённый план и ждёт итога. Выполняет его своя задача:
/// закрытый сеанс плана не прерывает.
async fn approve_plan(
    out: &Out<'_, '_>,
    p: wsos_approval::proposals::Proposal,
    key: [u8; 32],
) -> Result<String, Refusal> {
    let n = p.n;
    let mut own = Out {
        chan: None,
        pty: false,
        peer: out.peer,
        key: out.key,
        session: out.session,
        exec: true,
        given: None,
    };
    crate::executor::spawn(crate::proposals::run_plan(p, key, async move |line: &str| {
        // Права — при каждом шаге: ключ могли отозвать посреди плана.
        let call = admit(&own, line)?;
        spend(&own, &call).await?;
        record(&own, "ssh-command", line);
        match alloc::boxed::Box::pin(execute(&mut own, &call)).await {
            Ok(text) => Ok(text),
            Err(Stop::Refused(e)) => Err(e),
            Err(Stop::Gone) => Err("the output is cut".into()),
        }
    }));
    match crate::proposals::plan_end(n).await {
        None => Ok(alloc::format!(
            "the machine reboots; after that: ssh HOST plan {n}\n"
        )),
        Some(end) => {
            let text = crate::proposals::plan_text(out.key, Some(n), false, |_| true)?;
            end.map(|()| text.clone())
                .map_err(|e| e.code.with(text))
        }
    }
}

/// Ключ сеанса: предложения и решения — всегда чьи-то.
fn session_key(out: &Out<'_, '_>) -> Result<[u8; 32], Refusal> {
    out.key
        .ok_or_else(|| Code::Denied.with("this session has no key"))
}

/// Мог бы ключ сеанса выполнить такую строку.
fn may_run(out: &Out<'_, '_>, line: &str) -> bool {
    out.key
        .is_none_or(|k| crate::keys::decide(&k, out.peer, line).is_ok())
}

/// Номер предложения — первым словом.
fn number(args: &[&str]) -> Option<u32> {
    args.first()?.parse().ok()
}

/// Предел частоты: администратора не касается.
async fn spend(out: &Out<'_, '_>, call: &Call) -> Result<(), Refusal> {
    let Some(key) = out.key else { return Ok(()) };
    let limited = crate::keys::admit(&key, out.peer).is_ok_and(|r| r.role != Role::Admin);
    if !limited {
        return Ok(());
    }
    let done = crate::keylimits::spend(&key, call.command).await;
    if done.is_err() {
        record_often(out, Often::Denied, &call.line);
    }
    done
}

/// Меняет ли команда настройки, которые ядро хранит на томе.
fn changes_settings(call: &Call) -> bool {
    match call.command.id {
        Id::Quarantine => !call.args().is_empty(),
        Id::QuarantineLift
        | Id::RulesConfirm
        | Id::RulesReset
        | Id::Allow
        | Id::Outbound
        | Id::Noexec
        | Id::Signal
        | Id::EnvSet
        | Id::EnvDel
        | Id::ConfigSet
        | Id::ConfigReset
        | Id::SecretSet
        | Id::SecretDel
        | Id::KeyAdd
        | Id::KeyDel
        | Id::StateApply => true,
        _ => false,
    }
}

/// Обещает ли успех команды, что изменение переживёт перезагрузку.
fn keeps(call: &Call) -> bool {
    changes_settings(call)
        || matches!(
            call.command.id,
            Id::TlsSet | Id::TlsReset | Id::AuditRekey | Id::ReleaseKeyRevoke
        )
}

/// [`perform`]; прежние изменения настроек, не попавшие на том, дописывает,
/// даже если самой команде менять нечего. Диск, который отказал и ей, второй
/// раз не ждёт.
///
/// Изменение, которое том не принял, — отказ [`Code::NotSaved`]: оно
/// действует, но скрипт, который смотрит только на код выхода, считал бы
/// карантин или отзыв ключа вечным. Без тома отказа нет: сохранить негде, и
/// ответ говорит об этом.
async fn execute(out: &mut Out<'_, '_>, call: &Call) -> Result<String, Stop> {
    let retry = changes_settings(call) && !crate::state::unsaved().is_empty();
    let failed = crate::volume::failed_writes();
    let mut done = perform(out, call).await;
    if retry
        && crate::volume::failed_writes() == failed
        && let Some(note) = crate::state::save_unsaved().await
    {
        match &mut done {
            Ok(text) => {
                let _ = writeln!(text, "{note}");
            }
            Err(Stop::Refused(e)) => {
                let _ = write!(e.text, "\n{note}");
            }
            Err(Stop::Gone) => {}
        }
    }
    match done {
        Ok(text) if keeps(call) && crate::volume::failed_writes() != failed => {
            Err(Code::NotSaved.with(text.trim_end()).into())
        }
        done => done,
    }
}

/// Выполняет разобранную команду; ответ — текст или документ JSON. Ветки
/// `match` сверяет компилятор: команда есть в таблице — есть и здесь.
async fn perform(out: &mut Out<'_, '_>, call: &Call) -> Result<String, Stop> {
    let command = call.line.as_str();
    let args = call.args();
    let first = args.first().copied();
    let misuse = || Stop::Refused(call.command.misuse());
    let mut text = String::new();
    match call.command.id {
        Id::Help => text.push_str(HELP),
        Id::Commands => {
            let rights = rights(out, command);
            text = if call.json {
                commands::list_json(rights)
            } else {
                commands::list_text(rights)
            };
        }
        Id::Propose => {
            let (_, what) = command.split_once(char::is_whitespace).ok_or_else(misuse)?;
            let key = session_key(out)?;
            let data = if crate::proposals::wants_text(what) {
                Some(stdin(out, command, wsos_manifest::configs::MAX_FILE).await?)
            } else {
                None
            };
            text = crate::proposals::propose(key, what, data)?;
        }
        Id::Proposals => {
            let may = |line: &str| may_run(out, line);
            text = if call.json {
                crate::proposals::json(out.key, may)
            } else {
                crate::proposals::text(out.key, may)
            };
        }
        Id::Reject => {
            let n = number(&args).ok_or_else(misuse)?;
            text = crate::proposals::reject(session_key(out)?, n, |line| may_run(out, line))?;
        }
        Id::Approve => {
            let [_, code] = args[..] else {
                return Err(misuse());
            };
            let n = number(&args).ok_or_else(misuse)?;
            let key = session_key(out)?;
            // Права подтверждающего на сами команды — до решения: отказ
            // предложения не тратит.
            for line in crate::proposals::lines(n)? {
                admit(out, &line)?;
            }
            let p = crate::proposals::approve(key, n, code)?;
            if p.plan.is_some() {
                text = approve_plan(out, p, key).await?;
            } else {
                let inner = admit(out, &p.line)?;
                if let Err(e) = spend(out, &inner).await {
                    crate::proposals::finish(n, Err(&e));
                    return Err(e.into());
                }
                record(out, "ssh-command", &p.line);
                out.given = p.text;
                let done = alloc::boxed::Box::pin(execute(out, &inner)).await;
                out.given = None;
                match &done {
                    Ok(text) => crate::proposals::finish(n, Ok(text)),
                    Err(Stop::Refused(e)) => crate::proposals::finish(n, Err(e)),
                    Err(Stop::Gone) => {}
                }
                return done;
            }
        }
        Id::Plan => {
            let n = match args[..] {
                [] => None,
                [_] => Some(number(&args).ok_or_else(misuse)?),
                _ => return Err(misuse()),
            };
            text = crate::proposals::plan_text(out.key, n, call.json, |line| may_run(out, line))?;
        }
        Id::PlanCheck => {
            let plan = stdin(out, command, wsos_approval::plan::MAX_BYTES).await?;
            text = crate::proposals::check_plan(&plan)?;
        }
        Id::PlanPropose => {
            let key = session_key(out)?;
            let plan = stdin(out, command, wsos_approval::plan::MAX_BYTES).await?;
            text = crate::proposals::propose_plan(key, &plan)?;
        }
        // В оболочке их разбирает `shell_loop`.
        Id::Exit | Id::Quit => {}
        Id::Status if call.json => text = crate::status::json(),
        Id::Status => text = crate::status::text(),
        Id::Metrics => {
            use wsos_web::Metrics;
            metrics::KernelMetrics.render(&mut text);
            if call.json {
                text = metrics_json(&text);
            }
        }
        Id::VolumeStatus
        | Id::VolumeScrub
        | Id::VolumeReplace
        | Id::VolumeAccept
        | Id::VolumeGrow
        | Id::VolumeTrim
        | Id::VolumeSnapshots
        | Id::VolumeSnapshot
        | Id::VolumeDrop
        | Id::VolumeRestore
        | Id::VolumeLs
        | Id::VolumeGet
        | Id::VolumeExport
        | Id::VolumeImport => text = volume(out, call).await?,
        Id::Db | Id::Files if !matches!(args[..], [] | ["status"]) => return Err(misuse()),
        Id::Db => text = crate::dbstore::status(),
        Id::Files => text = crate::filestore::status(),
        Id::DbGrow | Id::DbExport | Id::DbImport => text = db(out, call).await?,
        Id::Sql | Id::SqlWrite => text = sql(out, call).await?,
        Id::FilesGrow | Id::FilesList | Id::FilesExport | Id::FilesImport => {
            text = files(out, call).await?;
        }
        Id::LogWarnings => text = serial::warnings(),
        Id::Watch | Id::TraceWatch => {
            let seconds = match args[..] {
                [] => WATCH_S,
                [n] => n.parse().map_err(|_| misuse())?,
                _ => return Err(misuse()),
            };
            if !call.json || !(1..=WATCH_MAX_S).contains(&seconds) {
                return Err(misuse());
            }
            let period_ms = seconds * 1000;
            match call.command.id {
                Id::Watch => watch(out, period_ms).await,
                _ => trace_watch(out, period_ms).await,
            }
            .map_err(|()| Stop::Gone)?;
        }
        Id::Log => {
            let log_args = LogArgs::parse(command, 1).ok_or_else(misuse)?;
            let end = serial::end();
            // Сколько подходящих пропустить: `-f` показывает только кольцо.
            let mut shown = Messages::default();
            if log_args.selects() {
                let mut all = Messages::default();
                if !log_args.follow {
                    count_volume(&log_args, &mut all).await;
                }
                count_ring(&log_args, end, &mut all).await;
                shown.skip = all.found.saturating_sub(log_args.lines);
            }
            let gone = |()| Stop::Gone;
            if !log_args.follow {
                older(out, &log_args, &mut shown).await.map_err(gone)?;
            }
            show_log(out, &log_args, end, &mut shown).await.map_err(gone)?;
        }
        Id::LogRequests => {
            let args = LogArgs::parse(command, 2).filter(|a| a.format != Format::Logfmt).ok_or_else(misuse)?;
            let Some(all) = crate::accesslog::Reader::open().await else {
                return Err(Code::Failed.with("the request log is off: set access_log_mib in the manifest").into());
            };
            show_requests(out, &args, all).await.map_err(|()| Stop::Gone)?;
        }
        Id::Net => net_text(&mut text),
        Id::Resolve | Id::Connect | Id::Probe => {
            text = crate::netdiag::command(command).await?;
        }
        Id::Capture => capture(out, command).await.map_err(|()| Stop::Gone)??,
        Id::Ps if call.json => text = ps_json(),
        Id::Ps => ps_text(&mut text),
        Id::Pressure => crate::user::cpu::pressure_report(&mut text),
        Id::Budgets => text = crate::user::usage::peaks_text(),
        Id::Syscalls => syscalls_text(&mut text),
        Id::Params => text = crate::tuning::params_text(),
        Id::Journal => text = crate::tuning::journal_text(),
        Id::Forecast => text = crate::tuning::forecast_text(),
        Id::History => {
            let n = match first {
                Some(n) => n.parse().map_err(|_| misuse())?,
                None => usize::MAX,
            };
            text = crate::tuning::history_csv(n);
        }
        Id::Cache => text = crate::respcache::text(),
        Id::Bans => text = crate::net::filter::text(),
        Id::Seal => {
            use crate::user::sealing;
            text = match args[..] {
                [] => sealing::text(),
                ["strict", p] => sealing::strict(p)?,
                [p, "drop", c] => sealing::drop_call(p, c)?,
                ["reset"] => sealing::reset(),
                _ => return Err(misuse()),
            };
        }
        Id::Rules if call.json => text = crate::rules::json(),
        Id::Rules => text = crate::rules::text(),
        Id::RulesConfirm | Id::RulesReset | Id::Allow | Id::Outbound | Id::Noexec => {
            text = crate::rules::command(command, out.peer, out.session).await?;
        }
        Id::Profile => {
            let n = match first {
                Some(n) => n.parse().map_err(|_| misuse())?,
                None => 10,
            };
            let all = match args.get(1) {
                None => false,
                Some(&"all") => true,
                Some(_) => return Err(misuse()),
            };
            text = crate::profile::run(n, all).await?;
        }
        Id::Trace => {
            text = crate::request_trace::text(first.unwrap_or("last"), args.get(1).copied())
                .ok_or_else(misuse)?;
        }
        Id::Breaches => text = crate::breach::text(),
        Id::Scanners => text = crate::scans::text(),
        Id::Locks => text = crate::sync::report(),
        Id::LocksOrder => text = crate::sync::order_report(),
        Id::LocksReset => {
            crate::sync::reset();
            text.push_str("lock counters reset\n");
        }
        Id::Boot => text = crate::boot::text(),
        Id::BootCrash => text = crate::crash::text(0),
        Id::BootConfirm => {
            // Подтвердить загрузку пробного выпуска — подтвердить и его: у
            // ключа с узкими правами это делает `release confirm`, который
            // смотрит на здоровье.
            if crate::release::trial_running() && rights(out, "boot confirm").role != Role::Admin {
                return Err(Code::Denied
                    .with("a trial release is running: a restricted key confirms it with release confirm")
                    .into());
            }
            text = to_end(crate::boot::confirm_console()).await?;
        }
        Id::BootClear => {
            let (no_volume, lost) = match args[..] {
                [] => (false, false),
                ["--no-volume"] => (true, false),
                ["--lost"] => (false, true),
                _ => return Err(misuse()),
            };
            // Вместе с файлом пропали отзывы и карантин: это не решение ключа
            // с узкими правами.
            let admin = rights(out, command).role == Role::Admin;
            if lost && !admin {
                return Err(Code::Denied.with("boot clear --lost is for a key with role=admin").into());
            }
            text = to_end(crate::boot::clear(no_volume, lost, admin)).await?;
        }
        // Заданное сейчас сменилось бы прежним, когда введут запасной ключ.
        Id::AuditRekey
        | Id::SecretSet
        | Id::SecretDel
        | Id::TlsSet
        | Id::TlsReset
        | Id::TlsRenew
            if crate::vaultkey::locked() =>
        {
            crate::vaultkey::ready()?;
        }
        Id::Tls => text = crate::tls::text(),
        Id::TlsRenew => text = crate::acme::renew(first.ok_or_else(misuse)?)?,
        // Аргумент — сервер манифеста (этап 14); без него — общий сертификат.
        Id::TlsReset => text = crate::tls::reset(first).await?,
        Id::TlsSet => {
            let data = secret(out, command, wsos_manifest::tls::MAX_BUNDLE).await?;
            text = crate::tls::set(first, &data).await?;
        }
        Id::Release if call.json => {
            let mut j = wsos_manifest::json::Json::answer();
            crate::release::json(&mut j);
            // Не в `status`: по его полям считается `revision`.
            j.key("before_jobs").strs(crate::apps::running_jobs());
            text = j.end();
        }
        Id::Release => {
            text = crate::release::text();
            if let Some(t) = crate::migrate::text() {
                text.push_str(&t);
            }
        }
        Id::ReleaseKey => text = crate::release::keys_text(),
        Id::ReleaseKeyRevoke => {
            let first = first.map(String::from);
            text = to_end(async move { crate::release::revoke(first.as_deref()).await }).await?;
        }
        Id::ReleaseSet
        | Id::ReleaseLive
        | Id::ReleaseConfirm
        | Id::ReleaseCancel
        | Id::ReleaseRollback
        | Id::ReleaseRollbackData => text = release(out, call).await?,
        // В интерактивной оболочке — только `reboot now` (FAILURES В8):
        // случайно набранное слово не роняет машину. `ssh HOST reboot`
        // (скрипты, CI) — как раньше.
        Id::Reboot if !matches!(args[..], [] | ["now"]) => return Err(misuse()),
        Id::Reboot if args.is_empty() && !out.exec => text.push_str(
            "this restarts the machine (requests fail until it is back): type reboot now\n",
        ),
        Id::Reboot => {
            crate::audit::record("boot", "reboot from the console");
            log!("boot", "reboot from the console");
            // Перезагрузка бывает и лечением диска: не отказ, а предупреждение.
            let mut lost = crate::boot::unsaved().await;
            lost.extend(crate::boot::doubtful());
            if !lost.is_empty() {
                let _ = writeln!(
                    text,
                    "WARNING: not saved: {}: these writes are lost unless the disk recovers before the programs stop",
                    lost.join(", ")
                );
            }
            crate::boot::leave();
            crate::executor::spawn(async {
                // Ответ успевает уйти; том — зафиксировать с отметкой
                // штатной перезагрузки (не считается сбоем, `boot.rs`).
                crate::timer::sleep_ms(300).await;
                crate::boot::reboot_clean().await
            });
            text.push_str("rebooting\n");
        }
        Id::Vault => text = crate::vaultkey::text(),
        Id::VaultSpare => {
            let again = match args[..] {
                [] => false,
                ["new"] => true,
                _ => return Err(misuse()),
            };
            text = crate::vaultkey::spare(again).await?;
        }
        Id::VaultRecover => {
            let key = secret(out, command, 256).await?;
            text = crate::vaultkey::recover(&key, out.key).await?;
        }
        Id::VaultReset => {
            let confirmed = match args[..] {
                [] => false,
                ["confirm"] => true,
                _ => return Err(misuse()),
            };
            text = crate::vaultkey::reset(confirmed).await?;
        }
        Id::AuditRekey => {
            let data = secret(out, command, 1024).await?;
            text = crate::audit::rekey(&data).await?;
        }
        Id::Secrets => text = crate::vault::text(),
        Id::SecretSet => {
            let [prog, name] = args[..] else {
                return Err(misuse());
            };
            let mut value = secret(out, command, wsos_vault::MAX_VALUE + 2).await?;
            let value = core::mem::take(&mut *value).into_bytes();
            text = crate::vault::set(prog, name, value).await?;
        }
        Id::SecretDel => {
            let [prog, name] = args[..] else {
                return Err(misuse());
            };
            text = crate::vault::del(prog, name).await?;
        }
        Id::Env => text = crate::envset::text(),
        Id::EnvSet | Id::EnvDel => {
            let rest = command.strip_prefix("env").unwrap_or("");
            text = crate::envset::command(rest).await?;
        }
        Id::Config => text = crate::configs::text()?,
        Id::ConfigGet => {
            text = match args[..] {
                [prog, path] => crate::configs::get(prog, path, false)?,
                [prog, path, "--release"] => crate::configs::get(prog, path, true)?,
                _ => return Err(misuse()),
            };
        }
        Id::ConfigSet => {
            let [prog, path, ref options @ ..] = args[..] else {
                return Err(misuse());
            };
            let (mut from, mut restart) = (None, true);
            let mut options = options.iter();
            while let Some(o) = options.next() {
                match *o {
                    "--no-restart" => restart = false,
                    "--from" => {
                        let sha = options.next().and_then(|s| wsos_manifest::configs::parse_hex(s));
                        from = Some(sha.ok_or_else(misuse)?);
                    }
                    _ => return Err(misuse()),
                }
            }
            let file = stdin(out, command, wsos_manifest::configs::MAX_FILE).await?;
            let (prog, path) = (String::from(prog), String::from(path));
            text = to_end(async move {
                crate::configs::set(&prog, &path, file, from, restart).await
            })
            .await?;
        }
        Id::ConfigReset => {
            let (prog, path, restart) = match args[..] {
                [prog, path] => (String::from(prog), String::from(path), true),
                [prog, path, "--no-restart"] => (String::from(prog), String::from(path), false),
                _ => return Err(misuse()),
            };
            text = to_end(async move { crate::configs::reset(&prog, &path, restart).await }).await?;
        }
        Id::StateExport => text = crate::state::export()?,
        Id::StateDiff => {
            let file = stdin(out, command, wsos_manifest::state::MAX_BYTES).await?;
            text = crate::state::diff(&file, call.json)?;
        }
        Id::StateApply => {
            let file = stdin(out, command, wsos_manifest::state::MAX_BYTES).await?;
            let peer = out.peer;
            text = to_end(async move { crate::state::apply(&file, peer).await }).await?;
        }
        Id::Quarantine => {
            text = match args[..] {
                [] => crate::quarantine::text(),
                [name] => {
                    let name = String::from(name);
                    to_end(async move { crate::quarantine::enter(&name).await }).await?
                }
                _ => return Err(misuse()),
            };
        }
        Id::QuarantineLift => {
            let (name, same) = match args[..] {
                [name] => (String::from(name), false),
                [name, "--same-release"] => (String::from(name), true),
                _ => return Err(misuse()),
            };
            text = to_end(async move { crate::quarantine::lift(&name, same).await }).await?;
        }
        Id::Start => {
            let name = first.ok_or_else(misuse)?;
            crate::user::request_start(name)
                .map_err(|e| e.code.with(alloc::format!("{name}: {e}")))?;
            let _ = writeln!(text, "{name}: starting");
        }
        Id::Restart => {
            let name = first.ok_or_else(misuse)?;
            let n = crate::apps::restart(name)?;
            let _ = writeln!(
                text,
                "{name}: restarting {n} processes one at a time: requests in progress finish, then SIGTERM (stop_timeout_s); see log"
            );
        }
        Id::ReleaseManifest => text = crate::release::manifest_text()?,
        Id::ReleaseGateway => {
            text = match args[..] {
                [] => crate::release::policy::gateway_text(None).await?,
                [path] => crate::release::policy::gateway_text(Some(path)).await?,
                _ => return Err(misuse()),
            };
        }
        Id::ReleaseComponents => text = crate::release::components_text()?,
        Id::Signals => text = crate::signals::text(),
        Id::Signal => text = crate::signals::command(command).await?,
        Id::Out => {
            text = crate::out::status().ok_or_else(|| {
                Code::NotFound.with("no program with notify = true runs /bin/wsos-out")
            })?;
            text.push('\n');
        }
        Id::OutApprove | Id::OutDeny => {
            let [channel, what] = args[..] else {
                return Err(misuse());
            };
            text = decide_out(call.command.id == Id::OutApprove, channel, what).await?;
        }
        Id::Keys if call.json => text = crate::keys::json(out.key),
        Id::Keys => text = crate::keys::text(out.key),
        Id::KeyAdd | Id::KeyDel => text = crate::keys::command(command, out.key).await?,
        Id::Ban | Id::Unban => crate::net::filter::command(command, true, None)?,
        Id::Purge => {
            let (soft, what) = match (first.ok_or_else(misuse)?, args.get(1)) {
                ("soft", Some(what)) => ("soft ", *what),
                (what, None) => ("", what),
                _ => return Err(misuse()),
            };
            let cmd = match what {
                "all" => String::from("all"),
                p if p.ends_with('*') => alloc::format!("prefix {}", &p[..p.len() - 1]),
                p => alloc::format!("purge {p}"),
            };
            let n = crate::respcache::purge(&alloc::format!("{soft}{cmd}")).await?;
            let _ = writeln!(text, "purged {n}");
        }
        Id::Jobs => {
            for job in crate::apps::console_jobs() {
                let _ = writeln!(
                    text,
                    "{:<16} {}{}",
                    job.process.name,
                    job.process.command.join(" "),
                    match job.sql {
                        Some(wsos_manifest::Sql::Read) => " (sql)",
                        Some(wsos_manifest::Sql::Write) => " (sql write)",
                        None => "",
                    }
                );
            }
            for job in crate::apps::get().iter().flat_map(|m| &m.jobs) {
                if let Some(s) = crate::schedule::text(job) {
                    let _ = writeln!(text, "{:<16} {s}", job.process.name);
                }
            }
        }
        Id::Run => {
            let name = first.ok_or_else(misuse)?;
            let job = crate::apps::console_job(name).ok_or_else(|| {
                Code::NotFound.with(alloc::format!("no console job {name} (see jobs)"))
            })?;
            // Иначе права `restart` хватило бы на задание с паролем базы.
            if job.sql.is_some() {
                return Err(Code::Usage
                    .with(alloc::format!("{name} takes a query: ssh HOST sql {name} < QUERY"))
                    .into());
            }
            if !call.json {
                out.text(&alloc::format!(
                    "running {name}; output in the log (log -f)\n"
                ))
                .await
                .map_err(|()| Stop::Gone)?;
            }
            let (code, why) = match crate::apps::run_job(job, crate::apps::live()).await {
                0 => {
                    let _ = writeln!(text, "{name}: exit code 0");
                    return Ok(text);
                }
                crate::apps::JOB_BUSY => (Code::Busy, String::from("already running, not started")),
                crate::apps::JOB_QUARANTINED => {
                    (Code::Already, String::from("in quarantine, not started"))
                }
                n => (Code::ProgramFailed, alloc::format!("exit code {n}")),
            };
            return Err(code.with(alloc::format!("{name}: {why}")).into());
        }
        Id::Time => text = crate::clock::text(),
        Id::Uptime => {
            let s = time::uptime_us() / 1_000_000;
            let _ = writeln!(
                text,
                "{}d {:02}:{:02}:{:02}",
                s / 86400,
                s / 3600 % 24,
                s / 60 % 60,
                s % 60
            );
        }
        Id::Version => {
            text.push_str(&crate::about::text());
        }
    }
    Ok(text)
}

/// Решение об адресе — шлюзу `wsos-out`: ждёт его ответа до 10 с.
async fn decide_out(approve: bool, channel: &str, what: &str) -> Result<String, Refusal> {
    let word = if approve { "approve" } else { "deny" };
    let n = crate::out::ask(&alloc::format!("{word} {channel} {what}"))
        .ok_or_else(|| Code::Busy.with("the gateway has not answered earlier decisions"))?;
    for _ in 0..100 {
        sleep_ms(100).await;
        if let Some(answer) = crate::out::answer(n) {
            return match answer {
                Ok(text) => Ok(text + "\n"),
                Err(text) => Err(Code::NotFound.with(text)),
            };
        }
    }
    crate::out::forget(n);
    Err(Code::Busy.with("the gateway does not answer: see out and ps"))
}

/// Вывод, который войдёт в документ JSON.
struct Kept(alloc::vec::Vec<u8>);

impl crate::volume::archive::Sink for Kept {
    async fn send(&mut self, data: &[u8]) -> Result<(), ()> {
        self.0.extend_from_slice(data);
        Ok(())
    }
}

/// Запрос к базе заданием манифеста (`sql`, `sql write`). Ответ идёт в сеанс,
/// минуя лог: в нём данные, а лог читает другая группа. В журнале — сумма
/// запроса, а не текст: в тексте бывают пароли.
async fn sql(out: &mut Out<'_, '_>, call: &Call) -> Result<String, Stop> {
    use crate::apps::{SQL_MAX_ANSWER, SQL_MAX_JSON, SqlEnd};
    use sha2::{Digest, Sha256};
    use wsos_manifest::Sql;
    let args = call.args();
    let [name] = args[..] else {
        return Err(call.command.misuse().into());
    };
    let mode = if call.command.id == Id::SqlWrite { Sql::Write } else { Sql::Read };
    let job = crate::apps::console_job(name)
        .filter(|j| j.sql == Some(mode))
        .ok_or_else(|| {
            Code::NotFound.with(alloc::format!(
                "no job {name} with sql = \"{}\" in the manifest (see jobs)",
                mode.name()
            ))
        })?;
    let query = stdin(out, &call.line, crate::apps::SQL_MAX_QUERY).await?;
    if query.trim().is_empty() {
        return Err(Code::BadInput.with("the query on stdin is empty").into());
    }
    let sum = Sha256::digest(query.as_bytes());
    let mut hex = String::new();
    for b in sum {
        let _ = write!(hex, "{b:02x}");
    }
    record(out, "ssh-sql", &alloc::format!("{name} sha256={hex} bytes={}", query.len()));
    let mut kept = Kept(alloc::vec::Vec::new());
    let most = if call.json { SQL_MAX_JSON } else { SQL_MAX_ANSWER };
    let (end, sent) = if call.json {
        crate::apps::run_sql(job, &query, most, &mut kept).await
    } else {
        crate::apps::run_sql(job, &query, most, out).await
    };
    record(out, "ssh-sql-end", &alloc::format!("{name} {} answer_bytes={sent}", end.word()));
    Err(match end {
        SqlEnd::Done(0, _) => return Ok(String::from_utf8_lossy(&kept.0).into_owned()),
        SqlEnd::Gone => return Err(Stop::Gone),
        SqlEnd::Busy => Code::Busy.with(alloc::format!("{name}: another query is running")),
        SqlEnd::Quarantined => Code::Already.with(alloc::format!("{name}: in quarantine, not started")),
        SqlEnd::NotStarted(why) => Code::Failed.with(alloc::format!("{name}: not started: {why}")),
        SqlEnd::Done(code, said) if said.trim().is_empty() => {
            Code::Failed.with(alloc::format!("{name}: exit code {code}"))
        }
        SqlEnd::Done(_, said) => Code::Failed.with(said),
        SqlEnd::TooLong => Code::Failed.with(alloc::format!(
            "the answer is cut: more than {} KiB (add LIMIT)",
            most >> 10
        )),
        SqlEnd::TimedOut => Code::Failed.with(alloc::format!(
            "stopped after {} s (timeout_s); the database may still be busy with the query",
            job.timeout_s
        )),
    }
    .into())
}

/// Данные команды из stdin; в оболочке их взять неоткуда.
async fn stdin(out: &mut Out<'_, '_>, command: &str, max: usize) -> Result<String, Refusal> {
    if let Some(text) = out.given.take() {
        return Ok(String::from(&*text));
    }
    exec_only(out, command)?;
    read_stdin(out, max)
        .await
        .map_err(|e| Code::BadInput.with(e))
}

fn exec_only(out: &Out<'_, '_>, command: &str) -> Result<(), Refusal> {
    if !out.exec {
        return Err(Code::Usage.with(alloc::format!(
            "it reads its data from stdin: ssh HOST {command} < FILE"
        )));
    }
    Ok(())
}

/// Команды, которые меняют выпуск.
async fn release(out: &mut Out<'_, '_>, call: &Call) -> Result<String, Refusal> {
    let args = call.args();
    let live = call.command.id == Id::ReleaseLive || args.contains(&"--live");
    let exclusive = args.contains(&"--exclusive");
    let hold = args.contains(&"--hold");
    if args.iter().any(|a| {
        a.starts_with("--")
            && !matches!(*a, "--live" | "--exclusive" | "--hold" | "--image-kernel" | "--config")
    }) {
        return Err(call.command.misuse());
    }
    let config = match args.iter().position(|a| *a == "--config") {
        None => None,
        Some(i) => {
            let word = args.get(i + 1).and_then(|w| wsos_manifest::configs::Choice::parse(w));
            let choice = word.ok_or_else(|| call.command.misuse())?;
            // Ключ выкатки чужих правок не отменяет и не закрепляет.
            if !may_run(out, "config reset") {
                return Err(Code::Denied.with(
                    "--config needs an admin key: it decides what becomes of the config edits from the console",
                ));
            }
            Some(choice)
        }
    };
    if exclusive && !live {
        return Err(Code::Usage.with(
            "--exclusive is for release live and release set --live (a reboot stops all programs anyway; mode = \"exclusive\" in the manifest for a rollback with data)",
        ));
    }
    if call.command.id == Id::ReleaseCancel
        && let Some(key) = out.key
        && let Ok(rights) = crate::keys::admit(&key, out.peer)
        && let Some(why) = crate::migrate::refuse_cancel(rights)
    {
        return Err(Code::NeedsData.with(why));
    }
    // Проба выпуска, подменённого на ходу: назад к прежнему поколению без
    // перезагрузки (оно ещё в памяти).
    let revert = || crate::release::trial_running() && crate::swap::can_revert();
    match call.command.id {
        Id::ReleaseLive => {
            let quiet = call.json;
            let turn = crate::release::begin()?;
            if hold {
                to_end(crate::release::hold()).await?;
            }
            with_job_output(out, quiet, go_live(turn, exclusive, config)).await
        }
        Id::ReleaseRollbackData => {
            let confirm = args.first().map(|s| String::from(*s));
            to_end(async move { crate::migrate::rollback_data(confirm.as_deref()).await }).await
        }
        Id::ReleaseRollback => {
            if let Some(why) = crate::migrate::refuse_code_only() {
                return Err(Code::NeedsData.with(why));
            }
            if revert() {
                return to_end(crate::swap::revert("release rollback from the console")).await;
            }
            to_end(crate::release::rollback()).await
        }
        Id::ReleaseCancel if revert() => {
            to_end(crate::swap::revert("release cancel from the console")).await
        }
        Id::ReleaseCancel if crate::migrate::for_trial().is_some_and(|r| r.exclusive) => {
            to_end(crate::migrate::cancel_exclusive()).await
        }
        Id::ReleaseCancel => to_end(crate::release::cancel()).await,
        Id::ReleaseConfirm => confirm(out).await,
        _ => {
            if !out.exec {
                return Err(Code::Usage.with(
                    "release set reads stdin: cat release.img.sig release.img | ssh HOST release set",
                ));
            }
            let image_kernel = args.contains(&"--image-kernel");
            let full = out.key.is_none_or(|k| {
                crate::keys::admit(&k, out.peer).is_ok_and(|r| r.role == Role::Admin)
            });
            let mut input = Stdin {
                out,
                idle_ms: 30_000,
            };
            // Запись, `--hold` и подмена под одной блокировкой: другой сеанс
            // не подменит выпуск между ними.
            let turn = crate::release::begin()?;
            let mut stored = crate::release::set_held(&mut input, image_kernel, config, full, hold).await?;
            if hold {
                crate::audit::record("release", crate::release::HELD);
                stored.push_str(crate::release::HOLD_NOTE);
            }
            if !live {
                return Ok(stored);
            }
            match with_job_output(out, call.json, go_live(turn, exclusive, config)).await {
                Ok(live) => Ok(alloc::format!("{stored}{live}")),
                Err(e) => Err(e.code.with(alloc::format!("{stored}{e}"))),
            }
        }
    }
}

/// `release live` под блокировкой `turn` ([`crate::release::begin`]); занята
/// она до конца подмены, даже если сеанса уже нет.
async fn go_live(
    turn: crate::sync::AsyncGuard<'static>,
    exclusive: bool,
    config: Option<wsos_manifest::configs::Choice>,
) -> Result<String, Refusal> {
    to_end(async move {
        let _turn = turn;
        crate::swap::apply_held(exclusive, config).await
    })
    .await
}

/// Пока идёт подмена `work`, показывает строки заданий `before`, как они
/// появляются: вывод миграции — в выводе выкатки. `quiet` — ответ в JSON:
/// один документ, без строк до него.
async fn with_job_output<R>(
    out: &mut Out<'_, '_>,
    quiet: bool,
    work: impl Future<Output = R>,
) -> R {
    let mut pos = serial::end();
    let mut work = core::pin::pin!(work);
    let mut buf = alloc::vec![0u8; wsos_logrec::MAX_RECORD];
    // Вывод задания — лог программы: ключу без `log` он не положен.
    let mut gone = quiet || !may_run(out, "log");
    loop {
        let done = match select(work.as_mut(), sleep_ms(200)).await {
            Either::First(r) => Some(r),
            Either::Second(()) => None,
        };
        let jobs = crate::apps::starting_jobs();
        let mut text = String::new();
        while let Some((n, next)) = serial::read(pos, &mut buf) {
            pos = next;
            let Some((record, _)) = Record::parse(&buf[..n]) else {
                continue;
            };
            if jobs.iter().any(|j| record.about(j)) {
                let _ = match record.output_of() {
                    Some((job, _)) => write!(text, "job {job}| "),
                    None if record.message.starts_with("job ") => Ok(()),
                    None => continue,
                };
                let _ = record.write_message(&mut text);
                text.push('\n');
            }
        }
        // Клиент ушёл — подмена всё равно доводится до конца.
        gone = gone || (!text.is_empty() && out.text(&text).await.is_err());
        if let Some(r) = done {
            return r;
        }
    }
}

/// Права сеанса; без ключа входа (его нет только в тестах) — все. Ключ,
/// отозванный, пока команда шла, прав уже не даёт.
fn rights(out: &Out<'_, '_>, command: &str) -> Rights {
    let Some(k) = out.key else { return Rights::default() };
    crate::keys::decide(&k, out.peer, command).unwrap_or(Role::Custom.into())
}

/// `release confirm`.
async fn confirm(out: &Out<'_, '_>) -> Result<String, Refusal> {
    // Без пробного выпуска подтверждать нечего: иначе команда роли deploy
    // сбрасывала бы счётчик загрузок и писала границы отката мимо проверки
    // здоровья (аудит 2026-12-14, п. 3.4).
    let no_trial = || Code::NoTrial.with("no trial release is running");
    if !crate::release::trial_running() {
        return Err(no_trial());
    }
    if crate::boot::recovery() {
        return Err(Code::Recovery.with(
            "recovery mode: the trial release is not confirmed (boot clear starts the programs)",
        ));
    }
    // Нездоровую пробу ограниченный ключ не подтверждает: подтверждение стирает
    // снимок отката и поднимает границы (аудит 2026-12-16, L1).
    // Администратор подтверждает и вопреки проверке.
    let limited = rights(out, "release confirm").role != Role::Admin;
    let bad = if limited {
        crate::boot::health()
    } else {
        alloc::vec::Vec::new()
    };
    if !bad.is_empty() {
        return Err(Code::Unhealthy.with(alloc::format!(
            "the trial release is unhealthy: {}; a restricted key does not confirm it (an admin key does)",
            crate::status::join(&bad)
        )));
    }
    if limited {
        let lost = crate::boot::unsaved().await;
        if !lost.is_empty() {
            return Err(Code::Unhealthy.with(alloc::format!(
                "not saved: {}; a restricted key does not confirm the trial release now (an admin key does)",
                lost.join(", ")
            )));
        }
    }
    let done = to_end(crate::boot::confirm_now()).await;
    let mut text = done.release.map_err(|e| Code::Failed.with(e))?.ok_or_else(no_trial)?;
    text.push('\n');
    text.push_str(crate::release::lone_note());
    if let Err(e) = done.saved {
        let _ = writeln!(
            text,
            "WARNING: the volume did not save the confirmed boot (error {e}): versions of the release may be not recorded"
        );
    }
    Ok(text)
}

/// Счётчики `ИМЯ ЧИСЛО` построчно — в один объект.
fn metrics_json(text: &str) -> String {
    let mut j = wsos_manifest::json::Json::answer();
    j.key("metrics").obj(|j| {
        for (name, value) in text.lines().filter_map(|l| l.rsplit_once(' ')) {
            // Число JSON; иное (его сейчас нет) — строкой.
            if value.parse::<u64>().is_ok() || value.parse::<f64>().is_ok_and(f64::is_finite) {
                j.key(name).num(value);
            } else {
                j.key(name).str(value);
            }
        }
    });
    j.end()
}

/// Период `watch` и `trace watch`, с: по умолчанию и наибольший.
const WATCH_S: u64 = 2;
const WATCH_MAX_S: u64 = 60;

/// `watch`: ответы `status`, `ps` и `metrics` одной строкой раз в `period_ms`.
/// Один вход и одна запись журнала на всё наблюдение: опрос отдельными
/// командами вытеснял бы из журнала чужие записи. Конец ввода — конец потока:
/// `ssh`, чей хозяин умер, иначе держал бы сеанс сутки.
async fn watch(out: &mut Out<'_, '_>, period_ms: u64) -> Result<(), ()> {
    loop {
        let status = crate::status::json();
        crate::user::yield_now().await;
        let ps = ps_json();
        crate::user::yield_now().await;
        let mut metrics = String::new();
        wsos_web::Metrics::render(&crate::metrics::KernelMetrics, &mut metrics);
        let metrics = metrics_json(&metrics);
        let line = alloc::format!(
            "{{\"schema\":{},\"status\":{},\"ps\":{},\"metrics\":{}}}\n",
            wsos_manifest::json::SCHEMA,
            status.trim_end(),
            ps.trim_end(),
            metrics.trim_end()
        );
        out.text(&line).await?;
        if !pause(out, period_ms).await? {
            return Ok(());
        }
    }
}

/// `trace watch`: свод запросов по путям раз в `period_ms`; конец — как у
/// [`watch`].
async fn trace_watch(out: &mut Out<'_, '_>, period_ms: u64) -> Result<(), ()> {
    let mut follow = crate::request_trace::Follow::new();
    loop {
        let line = follow.line().await;
        out.text(&line).await?;
        if !pause(out, period_ms).await? {
            return Ok(());
        }
    }
}

/// Пауза потока; `false` — ввод кончился или нажали Ctrl-C.
async fn pause(out: &mut Out<'_, '_>, period_ms: u64) -> Result<bool, ()> {
    let next = time::uptime_us() + period_ms * 1000;
    loop {
        let left = next.saturating_sub(time::uptime_us()) / 1000;
        if left == 0 {
            return Ok(true);
        }
        let mut input = [0u8; 16];
        match select(out.read(&mut input), sleep_ms(left)).await {
            Either::First(Ok(0)) => return Ok(false),
            Either::First(Err(())) => return Err(()),
            Either::First(Ok(n)) if input[..n].contains(&0x03) => {
                out.text("^C\n").await?;
                return Ok(false);
            }
            Either::First(Ok(_)) | Either::Second(()) => {}
        }
    }
}

fn ps_json() -> String {
    let mut j = wsos_manifest::json::Json::answer();
    // Время — для долей: `used_us` и `throttled_us` растут с загрузки.
    j.key("uptime_us").num(time::uptime_us());
    j.key("cpus").num(crate::smp::count());
    let (total, free) = crate::memory::usage();
    j.key("memory").obj(|j| {
        j.key("total_kib").num(total / 1024);
        j.key("free_kib").num(free / 1024);
    });
    crate::user::cpu::json(&mut j);
    crate::status::programs_json(&mut j);
    j.key("processes").arr(|j| {
        crate::user::each_process(|p| {
            j.obj(|j| {
                j.key("pid").num(p.pid).key("name").str(&p.name);
                j.key("threads").num(p.threads());
                j.key("heap_kib").num(p.heap.usage().0 / 1024);
                j.key("budgets").arr(|j| {
                    // У процессов ядра (SSH, HTTP) пределы впритык нарочно.
                    for u in p.usage().iter().filter(|_| p.policy.data.is_some()) {
                        j.obj(|j| {
                            j.key("budget").str(u.budget).key("used").num(u.used);
                            // 0 — предела нет.
                            j.key("limit").num(u.limit);
                        });
                    }
                });
            });
        });
    });
    j.end()
}

fn net_text(text: &mut String) {
    let _ = writeln!(text, "address  {}", opt(net::address()));
    let _ = writeln!(text, "gateway  {}", opt(net::gateway()));
    // Остальные адреса: дополнительные IPv4, IPv6.
    for a in net::own::all()
        .iter()
        .filter(|a| net::address().map(IpAddr::V4) != Some(**a))
        .filter(|a| net::links::of(**a).is_none())
    {
        let _ = writeln!(text, "also     {a}");
    }
    for a in net::gateways6() {
        let _ = writeln!(text, "gateway  {a}");
    }
    net::links::report(text);
    for pool in tcp::pools_summary() {
        let _ = writeln!(
            text,
            "port {:<5} sockets {:>2}, busy {:>2}, queued {:>2}",
            pool.port, pool.sockets, pool.claimed, pool.queued
        );
    }
}

fn ps_text(text: &mut String) {
    let _ = writeln!(
        text,
        "{:>5} {:<16} {:>7} {:>10}  used of budget",
        "pid", "name", "threads", "heap KiB"
    );
    crate::user::each_process(|p| {
        let (heap, _) = p.heap.usage();
        let _ = write!(
            text,
            "{:>5} {:<16} {:>7} {:>10} ",
            p.pid,
            p.name,
            p.threads(),
            heap / 1024
        );
        // У процессов ядра (SSH, HTTP) пределы впритык нарочно.
        for u in p.usage().iter().filter(|_| p.policy.data.is_some()) {
            if let Some(pct) = u.percent() {
                let _ = write!(text, " {} {pct}%", u.budget);
            }
        }
        text.push('\n');
    });
    for name in crate::user::stopped() {
        let _ = writeln!(text, "{:>5} {:<16} stopped: start {name}", "-", name);
    }
    for name in crate::quarantine::names() {
        let _ = writeln!(
            text,
            "{:>5} {:<16} quarantine: quarantine lift {name}",
            "-", name
        );
    }
    for (name, on) in crate::apps::waiting() {
        let _ = writeln!(text, "{:>5} {:<16} waiting for {on}", "-", name);
    }
    for (name, why) in crate::readiness::list(crate::apps::live()) {
        let _ = writeln!(text, "{:>5} {:<16} not ready: {why}", "-", name);
    }
    for name in crate::apps::blocked() {
        let _ = writeln!(
            text,
            "{:>5} {:<16} waiting for its before job (retrying)",
            "-", name
        );
    }
    crate::user::cpu::report(text);
    crate::user::netbudget::report(text);
    crate::user::neighbours::report(text);
    crate::user::denials::report(text);
    crate::user::crash_report(text);
}

fn syscalls_text(text: &mut String) {
    crate::user::each_process(|p| {
        let _ = writeln!(text, "{}[{}]: {}", p.name, p.pid, p.syscalls_used());
        let _ = writeln!(text, "  most frequent: {}", p.syscalls_top(16));
        let _ = writeln!(text, "  main thread ms: {}", p.main_time_text());
        // Где стоят потоки: программа не отвечает, а процессор не занят.
        let _ = writeln!(text, "  threads now: {}", p.describe_calls(time::uptime_us()));
        let after = p.calls_after_ready();
        if !after.is_empty() {
            let names: alloc::vec::Vec<&str> = after
                .iter()
                .map(|&nr| wsos_manifest::profile::name(nr).unwrap_or("?"))
                .collect();
            let _ = writeln!(
                text,
                "  after start{}: {}",
                if p.is_sealed() { " (sealed)" } else { "" },
                names.join(" ")
            );
        }
    });
}

/// Команды `volume …`. Пустая ошибка — вывод уже начался, причина в логе.
async fn volume(out: &mut Out<'_, '_>, call: &Call) -> Result<String, Refusal> {
    use crate::volume::{self, Request, archive};
    let args = words(call);
    if matches!(args.first(), Some(&("get" | "export" | "import"))) {
        whole(out, call)?;
    }
    match args[..] {
        ["status"] => Ok(volume::mirror_status()),
        ["scrub"] => Ok(volume::mirror_maintenance(Request::Scrub).await?),
        ["replace"] => Ok(volume::mirror_maintenance(Request::Replace).await?),
        ["accept"] => Ok(volume::mirror_maintenance(Request::Accept).await?),
        ["grow"] => Ok(volume::grow_command().await?),
        ["trim"] => Ok(volume::trim_command().await?),
        ["snapshots"] => Ok(archive::snapshots().await?),
        ["snapshot"] => Ok(archive::snapshot(None).await?),
        ["snapshot", name] => Ok(archive::snapshot(Some(name)).await?),
        ["drop", name] => Ok(archive::drop_snapshot(name).await?),
        ["restore", name] => Ok(archive::restore(name, None).await?),
        ["restore", name, "--area", area] => Ok(archive::restore(name, Some(area)).await?),
        ["ls"] => Ok(archive::list("", None).await?),
        ["ls", path] => Ok(archive::list(path, None).await?),
        ["ls", path, name] => Ok(archive::list(path, Some(name)).await?),
        ["get", path] => streamed(archive::get(path, None, out).await),
        ["get", path, name] => streamed(archive::get(path, Some(name), out).await),
        ["export"] => streamed(archive::export(None, false, out).await),
        ["export", "--system"] => streamed(archive::export(None, true, out).await),
        ["export", name] => streamed(archive::export(Some(name), false, out).await),
        ["export", name, "--system"] | ["export", "--system", name] => {
            streamed(archive::export(Some(name), true, out).await)
        }
        ["import", "--replace", "--area", area] | ["import", "--area", area, "--replace"] => {
            let mut input = Stdin {
                out,
                idle_ms: 30_000,
            };
            Ok(archive::import_area(&mut input, area).await?)
        }
        ["import", ref flags @ ..]
            if flags.iter().all(|f| matches!(*f, "--replace" | "--system" | "--keys"))
                && (1..flags.len()).all(|i| !flags[..i].contains(&flags[i]))
                && (flags.contains(&"--system") || !flags.contains(&"--keys")) =>
        {
            let mut input = Stdin {
                out,
                idle_ms: 30_000,
            };
            let on = |f| flags.contains(&f);
            let system = archive::System { files: on("--system"), keys: on("--keys") };
            Ok(archive::import(&mut input, on("--replace"), system).await?)
        }
        _ => Err(call.command.misuse()),
    }
}

/// `files …`: хранилище `/files`.
async fn files(out: &mut Out<'_, '_>, call: &Call) -> Result<String, Refusal> {
    use crate::filestore::{self, archive};
    let args = words(call);
    if args.first() != Some(&"grow") {
        whole(out, call)?;
    }
    match args[..] {
        ["grow"] => Ok(to_end(filestore::grow()).await?),
        ["list"] => streamed(archive::list(out).await),
        ["import"] => {
            let mut input = Stdin {
                out,
                idle_ms: 30_000,
            };
            Ok(archive::import(&mut input).await?)
        }
        ["export", ref rest @ ..] => {
            let (mut since, mut by_key) = (0, false);
            let mut rest = rest.iter();
            while let Some(&arg) = rest.next() {
                match arg {
                    "--by-key" => by_key = true,
                    "--since" => {
                        since = rest
                            .next()
                            .and_then(|n| n.parse().ok())
                            .ok_or_else(|| call.command.misuse())?;
                    }
                    _ => return Err(call.command.misuse()),
                }
            }
            streamed(archive::export(since, by_key, out).await)
        }
        _ => Err(call.command.misuse()),
    }
}

async fn db(out: &mut Out<'_, '_>, call: &Call) -> Result<String, Refusal> {
    use crate::dbstore::{self, archive};
    let args = words(call);
    if args.first() != Some(&"grow") {
        whole(out, call)?;
    }
    match args[..] {
        ["grow"] => Ok(to_end(dbstore::grow()).await?),
        ["export"] => streamed(archive::export(None, out).await),
        ["export", area] => streamed(archive::export(Some(area), out).await),
        ["import", ref rest @ ..] => {
            let (mut replace, mut only) = (false, None);
            let mut rest = rest.iter();
            while let Some(&arg) = rest.next() {
                match arg {
                    "--replace" => replace = true,
                    "--area" => only = Some(*rest.next().ok_or_else(|| call.command.misuse())?),
                    _ => return Err(call.command.misuse()),
                }
            }
            let mut input = Stdin {
                out,
                idle_ms: 30_000,
            };
            Ok(archive::import(&mut input, replace, only).await?)
        }
        _ => Err(call.command.misuse()),
    }
}

/// Слова команды после первого.
fn words(call: &Call) -> alloc::vec::Vec<&str> {
    call.line.split_whitespace().skip(1).collect()
}

/// Поток байтов — только одной командой: терминал он испортил бы.
fn whole(out: &Out<'_, '_>, call: &Call) -> Result<(), Refusal> {
    if out.exec {
        return Ok(());
    }
    Err(Code::Usage.with(alloc::format!("run it as ssh HOST {}", call.line)))
}

fn streamed(result: Result<(), (bool, String)>) -> Result<String, Refusal> {
    match result {
        Ok(()) => Ok(String::new()),
        Err((false, why)) => Err(why.into()),
        Err((true, why)) => {
            log!("volume", "WARNING: output cut short: {why}");
            Err(String::new().into())
        }
    }
}

fn opt(addr: Option<smoltcp::wire::Ipv4Address>) -> String {
    addr.map_or_else(|| String::from("none"), |a| alloc::format!("{a}"))
}

/// Клиент не забирает захваченное — захват останавливается.
const CAPTURE_STALL_MS: u64 = 30_000;

/// `capture`: pcap в stdout. Внутренняя ошибка — до первого байта файла,
/// текстом; внешняя — вывод оборвался.
async fn capture(out: &mut Out<'_, '_>, command: &str) -> Result<Result<(), String>, ()> {
    use wsos_manifest::capture::{Args, USAGE, file_header};
    // В оболочке двоичный вывод испортил бы терминал.
    if !out.exec {
        return Ok(Err(USAGE.into()));
    }
    let words: alloc::vec::Vec<&str> = command.split_whitespace().skip(1).collect();
    let text = words.join(" ");
    let args = match Args::parse(&text) {
        Ok(args) => args,
        Err(e) => return Ok(Err(e)),
    };
    let header = file_header(args.snap);
    let limits = alloc::format!("{} frames, {} s", args.frames, args.seconds);
    let (capture, mut data) = match net::capture::Capture::start(args, out.peer) {
        Ok(started) => started,
        Err(e) => return Ok(Err(e.into())),
    };
    log!("net", "capture: started, at most {limits}: {text}");
    out.bytes(&header).await?;
    loop {
        let last = capture.take(&mut data);
        for part in data.chunks(LOG_CHUNK) {
            match select(out.bytes(part), sleep_ms(CAPTURE_STALL_MS)).await {
                Either::First(sent) => sent?,
                Either::Second(()) => return Err(()),
            }
        }
        if !data.is_empty() {
            continue;
        }
        if last {
            return Ok(Ok(()));
        } else if out.chan.as_ref().is_none_or(|c| c.0.state().hangup) {
            return Err(());
        } else {
            sleep_ms(50).await;
        }
    }
}

/// Аргументы `log`.
struct LogArgs<'a> {
    lines: usize,
    follow: bool,
    format: Format,
    /// Отбор: программа, время не раньше (мкс Unix), подстрока.
    program: Option<&'a str>,
    since_us: u64,
    grep: Option<&'a str>,
}

impl<'a> LogArgs<'a> {
    /// `skip` — слов в самой команде.
    fn parse(command: &'a str, skip: usize) -> Option<Self> {
        // `--grep` — последний: всё после него, с пробелами.
        let (head, grep) = match command.split_once(" --grep ") {
            Some((h, g)) => (h, Some(g.trim()).filter(|g| !g.is_empty())?),
            None => (command, ""),
        };
        let mut args = Self {
            lines: 0,
            follow: false,
            format: Format::Utc,
            program: None,
            since_us: 0,
            grep: Some(grep).filter(|g| !g.is_empty()),
        };
        let mut words = head.split_whitespace().skip(skip);
        while let Some(word) = words.next() {
            match word {
                "-f" => args.follow = true,
                "--json" => args.format = Format::Json,
                "--logfmt" => args.format = Format::Logfmt,
                "--program" => args.program = Some(words.next()?),
                "--since" => {
                    let ago = wsos_manifest::keys::duration_s(words.next()?)?;
                    args.since_us = crate::clock::now_unix_us().saturating_sub(ago * 1_000_000);
                }
                n => args.lines = n.parse().ok().filter(|&n| n > 0)?,
            }
        }
        if args.lines == 0 {
            args.lines = match (args.follow, args.since_us) {
                (true, _) => 20,
                // Срок уже ограничивает вывод.
                (_, 1..) => usize::MAX,
                _ => 40,
            };
        }
        Some(args)
    }

    /// Задан ли отбор: тогда число строк — из подходящих.
    fn selects(&self) -> bool {
        self.program.is_some() || self.grep.is_some() || self.since_us > 0
    }

    /// Подходит ли запись; текст ищется отдельно, в сообщении целиком.
    fn wants(&self, r: &Record) -> bool {
        r.unix_us >= self.since_us && self.program.is_none_or(|p| r.about(p))
    }
}

/// Программ, чьи начатые сообщения помнит поиск.
const OPEN_MAX: usize = 64;
/// Начало сообщения, где текст ещё не найден: длиннее не копится.
const HELD_MAX: usize = 64 * 1024;

/// Начатое сообщение программы: стек ошибки — несколько записей лога.
struct Open {
    program: String,
    pid: u64,
    stderr: bool,
    boot: u64,
    block: wsos_logrec::block::Block,
    /// Искомый текст найден: номер сообщения среди найденных.
    found: Option<usize>,
    /// Строки до найденного текста.
    held: String,
}

/// Отобранные сообщения по порядку.
#[derive(Default)]
struct Messages {
    found: usize,
    /// Столько первых не показывать.
    skip: usize,
    open: alloc::vec::Vec<Open>,
}

impl Messages {
    /// Следующая запись, подходящая под отбор без текста. Что показать,
    /// дописывается в `out`; `None` — только счёт.
    fn next(&mut self, args: &LogArgs<'_>, boot: u64, r: &Record, mut out: Option<&mut String>) {
        let write = |out: &mut String| {
            let _ = r.write(args.format, out);
        };
        let hit = args.grep.is_none_or(|g| r.contains(g));
        // Строки ядра — по одной; без поиска вместе держать нечего.
        let Some((program, pid)) = r.output_of().filter(|_| args.grep.is_some()) else {
            self.found += usize::from(hit);
            if let Some(out) = out.filter(|_| hit && self.found > self.skip) {
                write(out);
            }
            return;
        };
        let stderr = r.stream() == Some("stderr");
        let same = |o: &Open| o.boot == boot && o.pid == pid && o.stderr == stderr && o.program == program;
        let i = match self.open.iter().position(same) {
            Some(i) => i,
            None => {
                if self.open.len() == OPEN_MAX {
                    self.open.remove(0);
                }
                self.open.push(Open {
                    program: String::from(program),
                    pid,
                    stderr,
                    boot,
                    // Прежнего сообщения нет: первая же строка начнёт своё.
                    block: wsos_logrec::block::Block::start(u64::MAX, ""),
                    found: None,
                    held: String::new(),
                });
                self.open.len() - 1
            }
        };
        let o = &mut self.open[i];
        if o.held.len() > HELD_MAX || !o.block.goes_on(r.uptime_us, r.message) {
            o.block = wsos_logrec::block::Block::start(r.uptime_us, r.message);
            o.found = None;
            o.held.clear();
        }
        if hit && o.found.is_none() {
            self.found += 1;
            o.found = Some(self.found);
            if let Some(out) = out.as_deref_mut().filter(|_| self.found > self.skip) {
                out.push_str(&o.held);
            }
            o.held.clear();
        }
        match (o.found, out) {
            (Some(n), Some(out)) if n > self.skip => write(out),
            (None, Some(_)) => write(&mut o.held),
            _ => {}
        }
    }
}

/// Записей лога, просмотренных подряд без уступки процессора.
const SCAN_BATCH: usize = 256;

/// Считает подходящие сообщения на томе (старше кольца).
async fn count_volume(args: &LogArgs<'_>, all: &mut Messages) {
    let Some(mut older) = crate::logfile::Older::open() else {
        return;
    };
    let mut seen = 0usize;
    while let Some((boot, record)) = older.next() {
        if args.wants(&record) {
            all.next(args, boot, &record, None);
        }
        seen += 1;
        if seen.is_multiple_of(SCAN_BATCH) {
            crate::user::yield_now().await;
        }
    }
}

/// То же в кольце до `end`.
async fn count_ring(args: &LogArgs<'_>, end: u64, all: &mut Messages) {
    let boot = crate::logfile::boot();
    let mut buf = alloc::vec![0u8; wsos_logrec::MAX_RECORD];
    let (mut pos, mut seen) = (serial::start(), 0usize);
    while pos < end
        && let Some((n, next)) = serial::read(pos, &mut buf)
    {
        if let Some((record, _)) = Record::parse(&buf[..n])
            && args.wants(&record)
        {
            all.next(args, boot, &record, None);
        }
        pos = next;
        seen += 1;
        if seen.is_multiple_of(SCAN_BATCH) {
            crate::user::yield_now().await;
        }
    }
}

/// Столько текста лога копится до отправки.
const LOG_CHUNK: usize = 8 * 1024;

/// Записи с тома, которых уже нет в кольце: их не хватило до `args.lines`.
/// При отборе — все подходящие, кроме первых `shown.skip`.
async fn older(
    out: &mut Out<'_, '_>,
    args: &LogArgs<'_>,
    shown: &mut Messages,
) -> Result<(), ()> {
    if !args.selects() {
        let want = args.lines - serial::tail(args.lines).1;
        if want == 0 {
            return Ok(());
        }
        let mut all = Messages::default();
        count_volume(args, &mut all).await;
        shown.skip = all.found.saturating_sub(want);
    }
    let Some(mut older) = crate::logfile::Older::open() else {
        return Ok(());
    };
    let (mut text, mut part) = (String::new(), String::new());
    let mut last = None;
    let mut seen = 0usize;
    loop {
        seen += 1;
        if seen.is_multiple_of(SCAN_BATCH) {
            crate::user::yield_now().await;
        }
        let Some((boot, record)) = older.next() else {
            // Отправка ждёт клиента, поэтому сначала она, потом вопрос, не ушло
            // ли кольцо вперёд.
            out.text(&text).await?;
            text.clear();
            let Some(rest) = older.rest() else { break };
            older = rest;
            continue;
        };
        if !args.wants(&record) {
            continue;
        }
        part.clear();
        shown.next(args, boot, &record, Some(&mut part));
        if part.is_empty() {
            continue;
        }
        if last != Some(boot) && args.format == Format::Utc {
            let _ = writeln!(text, "--- boot {} UTC ---", Utc(boot, 1, ' '));
        }
        last = Some(boot);
        text.push_str(&part);
        if text.len() >= LOG_CHUNK {
            out.text(&text).await?;
            text.clear();
        }
    }
    let now = crate::logfile::boot();
    if last.is_some_and(|b| b != now) && args.format == Format::Utc {
        let _ = writeln!(text, "--- boot {} UTC ---", Utc(now, 1, ' '));
    }
    out.text(&text).await
}

/// Как часто `log requests -f` смотрит, есть ли новое, мс.
const FOLLOW_MS: u64 = 500;

/// `log requests`: записи журнала запросов, как [`show_log`].
async fn show_requests(
    out: &mut Out<'_, '_>,
    args: &LogArgs<'_>,
    mut all: crate::accesslog::Reader,
) -> Result<(), ()> {
    let mut known = crate::request_trace::Known::now();
    let mut line = String::new();
    let mut wants = |known: &crate::request_trace::Known, e: &wsos_logrec::access::Entry, text: Option<&mut String>| {
        let program = known.program(e.target);
        if e.unix_us < args.since_us || args.program.is_some_and(|p| p != program) {
            return false;
        }
        let domain = known.domain(e.server);
        if let Some(needle) = args.grep {
            line.clear();
            let _ = e.text(domain, program, &mut line);
            if !wsos_logrec::contains(&line, needle) {
                return false;
            }
        }
        if let Some(text) = text {
            let _ = match args.format {
                Format::Json => e.json(domain, program, text),
                _ => e.text(domain, program, text),
            };
        }
        true
    };
    let mut skip = 0usize;
    if args.lines != usize::MAX
        && let Some(mut count) = crate::accesslog::Reader::open().await
    {
        let mut found = 0usize;
        while count.batch(|e| found += usize::from(wants(&known, e, None))) {
            crate::user::yield_now().await;
        }
        skip = found.saturating_sub(args.lines);
    }
    let mut text = String::new();
    let mut input_open = true;
    loop {
        let more = all.batch(|e| {
            if skip == 0 {
                wants(&known, e, Some(&mut text));
            } else if wants(&known, e, None) {
                skip -= 1;
            }
        });
        out.text(&text).await?;
        text.clear();
        if more {
            crate::user::yield_now().await;
            continue;
        }
        if !args.follow {
            return Ok(());
        }
        if !input_open {
            sleep_ms(FOLLOW_MS).await;
        } else {
            let mut input = [0u8; 16];
            match select(out.read(&mut input), sleep_ms(FOLLOW_MS)).await {
                Either::First(Ok(0)) => input_open = false,
                Either::First(Err(())) => return Err(()),
                Either::First(Ok(n)) if input[..n].contains(&0x03) => return out.text("^C\n").await,
                _ => {}
            }
        }
        known = crate::request_trace::Known::now();
        crate::accesslog::flush().await;
    }
}

/// Последние записи кольца; `-f` — и новые по мере появления, Ctrl-C — выход.
/// При отборе первые `shown.skip` подходящих пропускаются.
async fn show_log(
    out: &mut Out<'_, '_>,
    args: &LogArgs<'_>,
    end: u64,
    shown: &mut Messages,
) -> Result<(), ()> {
    let boot = crate::logfile::boot();
    let mut pos = if args.selects() {
        serial::start()
    } else {
        serial::tail(args.lines).0
    };
    let mut seen = 0usize;
    let mut buf = alloc::vec![0u8; wsos_logrec::MAX_RECORD];
    let mut text = String::new();
    let mut input_open = true;
    loop {
        while args.follow || pos < end {
            let Some((n, next)) = serial::read(pos, &mut buf) else {
                break;
            };
            if let Some((record, _)) = Record::parse(&buf[..n])
                && args.wants(&record)
            {
                if args.selects() {
                    shown.next(args, boot, &record, Some(&mut text));
                } else {
                    let _ = record.write(args.format, &mut text);
                }
            }
            pos = next;
            seen += 1;
            if seen.is_multiple_of(SCAN_BATCH) {
                crate::user::yield_now().await;
            }
            if text.len() >= LOG_CHUNK {
                out.text(&text).await?;
                text.clear();
            }
        }
        out.text(&text).await?;
        text.clear();
        if !args.follow {
            return Ok(());
        }
        if !input_open {
            sleep_ms(200).await;
            continue;
        }
        let mut input = [0u8; 16];
        match select(out.read(&mut input), sleep_ms(200)).await {
            // Конец ввода (ssh host 'log -f' без терминала закрывает ввод сразу):
            // дальше только вывод, сеанс закроет клиент.
            Either::First(Ok(0)) => input_open = false,
            Either::First(Err(_)) => return Err(()),
            Either::First(Ok(n)) if input[..n].contains(&0x03) => {
                return out.text("^C\n").await;
            }
            _ => {}
        }
    }
}
