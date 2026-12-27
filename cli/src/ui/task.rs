//! Команды, которые запускает страница: та же `wsos` отдельным процессом, как
//! из терминала. Вывод копится здесь, страница забирает новое.
//!
//! Терминала у команды нет: спросить ей некого, а Ctrl+C в `wsos ui`
//! останавливает её вместе с QEMU ([`stop_with_me`]).

use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::time::{Duration, Instant};

/// Сколько вывода помнить.
const MAX_LOG: usize = 1024 * 1024;
/// Сколько ждать после просьбы остановиться.
#[cfg(unix)]
const GRACE: Duration = Duration::from_secs(5);

/// Переменные с путями: команда работает в каталоге проекта, а не там, где
/// запущен `wsos ui`.
const PATHS: &[&str] = &[
    "WSOS_BASE",
    "WSOS_KERNEL",
    "WSOS_IMAGE_TOOL",
    "WSOS_REPO",
    "WSOS_QEMU",
    "WSOS_CLANG",
    "WSOS_TARGET_DIR",
    "WSOS_RELEASE_KEY",
    "WSOS_SSH_KEY",
    "WSOS_KNOWN_HOSTS",
    "APP_DIR",
    "BASE_DIR",
];

struct State {
    log: String,
    /// Сколько байт вывода уже забыто.
    dropped: u64,
    /// Код завершения; -1 — остановлена.
    code: Option<i32>,
    child: Option<Child>,
    stopping: Option<Instant>,
}

pub struct Task {
    pub what: String,
    /// Равнозначная команда терминала.
    pub command: String,
    state: Arc<Mutex<State>>,
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn collect(from: impl Read + Send + 'static, state: Arc<Mutex<State>>) {
    std::thread::spawn(move || {
        let mut from = BufReader::new(from);
        let mut line = Vec::new();
        // Строка без конца не копится целиком.
        while matches!(from.by_ref().take(64 * 1024).read_until(b'\n', &mut line), Ok(1..)) {
            let mut s = lock(&state);
            s.log.push_str(&String::from_utf8_lossy(&line));
            line.clear();
            if s.log.len() > MAX_LOG {
                let mut cut = s.log.len() - MAX_LOG * 3 / 4;
                while !s.log.is_char_boundary(cut) {
                    cut += 1;
                }
                s.log.drain(..cut);
                s.dropped += cut as u64;
            }
        }
    });
}

impl Task {
    /// `slot` — место в [`stop_with_me`].
    #[cfg_attr(windows, allow(unused_variables))]
    pub fn start(slot: usize, what: &str, program: &Path, args: &[String], dir: &Path) -> Result<Task, String> {
        let mut c = Command::new(program);
        c.args(args).current_dir(dir).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        for name in PATHS {
            if let Some(v) = std::env::var_os(name).filter(|v| !v.is_empty())
                && let Ok(full) = std::path::absolute(PathBuf::from(v))
            {
                c.env(name, full);
            }
        }
        let state = Arc::new(Mutex::new(State {
            log: String::new(),
            dropped: 0,
            code: None,
            child: None,
            stopping: None,
        }));
        let (say, hear) = mpsc::channel();
        let own = state.clone();
        // Поток живёт до конца команды: PR_SET_PDEATHSIG считает смертью
        // родителя конец потока, который её запустил.
        std::thread::spawn(move || {
            #[cfg(windows)]
            let job = crate::windows::Job::new();
            #[cfg(windows)]
            let spawned = job.as_ref().map_err(|e| std::io::Error::other(e.to_string())).and_then(|j| j.spawn(&mut c));
            #[cfg(not(windows))]
            let spawned = spawn(slot, &mut c);
            let mut child = match spawned {
                Ok(child) => child,
                Err(e) => return drop(say.send(Err(format!("{}: {e}", c.get_program().display())))),
            };
            let (out, err) = (child.stdout.take(), child.stderr.take());
            lock(&own).child = Some(child);
            let _ = say.send(Ok(()));
            if let Some(out) = out {
                collect(out, own.clone());
            }
            if let Some(err) = err {
                collect(err, own.clone());
            }
            #[cfg(windows)]
            let mut job = Some(job);
            loop {
                {
                    let mut s = lock(&own);
                    #[cfg(unix)]
                    if let (Some(at), Some(child)) = (s.stopping, &s.child)
                        && at.elapsed() > GRACE
                    {
                        group(child.id(), libc::SIGKILL);
                    }
                    #[cfg(windows)]
                    if s.stopping.is_some() {
                        // Закрытое задание завершает и команду, и QEMU.
                        drop(job.take());
                    }
                    if let Some(Ok(Some(status))) = s.child.as_mut().map(Child::try_wait) {
                        // Закрытое задание Windows ставит код 0.
                        s.code = Some(if s.stopping.is_some() { -1 } else { status.code().unwrap_or(-1) });
                        s.child = None;
                        #[cfg(unix)]
                        GROUPS[slot].store(0, std::sync::atomic::Ordering::SeqCst);
                        return;
                    }
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        hear.recv().map_err(|_| "the command did not start".to_string())??;
        Ok(Task { what: what.into(), command: String::new(), state })
    }

    pub fn running(&self) -> bool {
        lock(&self.state).code.is_none()
    }

    /// Просит остановиться; код появится, когда команда завершится.
    pub fn stop(&self) {
        let mut s = lock(&self.state);
        if s.child.is_some() && s.stopping.is_none() {
            s.stopping = Some(Instant::now());
            #[cfg(unix)]
            if let Some(child) = &s.child {
                group(child.id(), libc::SIGTERM);
            }
        }
    }

    /// Код завершения, начало куска и вывод от байта `from`.
    pub fn since(&self, from: u64) -> (Option<i32>, u64, String) {
        let s = lock(&self.state);
        let from = from.clamp(s.dropped, s.dropped + s.log.len() as u64);
        let mut cut = (from - s.dropped) as usize;
        while !s.log.is_char_boundary(cut) {
            cut += 1;
        }
        (s.code, s.dropped + cut as u64, s.log[cut..].to_string())
    }
}

#[cfg(unix)]
static GROUPS: [std::sync::atomic::AtomicI32; super::SLOTS] =
    [const { std::sync::atomic::AtomicI32::new(0) }; super::SLOTS];

/// Команда — в своей сессии: сигнал доходит до сборки и QEMU, а терминала,
/// чтобы спросить пароль ключа, у неё нет (отказ сразу, а не вечное ожидание).
#[cfg(unix)]
fn spawn(slot: usize, c: &mut Command) -> std::io::Result<Child> {
    use std::os::unix::process::CommandExt;
    // SAFETY: между fork и exec — только setsid и prctl: async-signal-safe,
    // память родителя не трогают.
    unsafe {
        c.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            #[cfg(target_os = "linux")]
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = c.spawn()?;
    GROUPS[slot].store(child.id() as i32, std::sync::atomic::Ordering::SeqCst);
    Ok(child)
}

/// Сигнал группе ещё не собранного процесса `id`.
#[cfg(unix)]
fn group(id: u32, signal: i32) {
    // SAFETY: kill не трогает память; id — свой ребёнок, лидер группы.
    unsafe { libc::kill(-(id as i32), signal) };
}

/// Ctrl+C, закрытый терминал и `kill` останавливают и запущенные команды: они в
/// своих сессиях и сигнала терминала не получают. В Windows то же делает
/// задание ([`crate::windows::Job`]).
pub fn stop_with_me() {
    #[cfg(unix)]
    {
        extern "C" fn end(signal: i32) {
            for g in &GROUPS {
                let id = g.load(std::sync::atomic::Ordering::SeqCst);
                if id > 0 {
                    // SAFETY: kill — async-signal-safe.
                    unsafe { libc::kill(-id, libc::SIGTERM) };
                }
            }
            // SAFETY: _exit — async-signal-safe.
            unsafe { libc::_exit(128 + signal) };
        }
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            // SAFETY: обработчик зовёт только async-signal-safe функции.
            unsafe { libc::signal(signal, end as extern "C" fn(i32) as libc::sighandler_t) };
        }
    }
}
