// Tables of cases are written in place.
#![allow(clippy::type_complexity)]

use std::fs;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Stdio;
use std::process::{Command, Output};
#[cfg(unix)]
use std::time::{Duration, Instant};

fn wsos_command(dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_wsos"));
    command
        .current_dir(dir)
        .env_remove("WSOS_REPO")
        .env_remove("WSOS_MANIFEST")
        .env_remove("WSOS_BASE")
        .env_remove("WSOS_RELEASE_KEY")
        .env_remove("WSOS_KNOWN_HOSTS")
        .env_remove("WSOS_SSH_KEY")
        .env_remove("WSOS_SSH_PORT")
        .env_remove("WSOS_SSH_PORT_NEW")
        .env_remove("VISUAL")
        .env_remove("EDITOR")
        .env_remove("WSOS_SSH_INSECURE")
        .env_remove("WSOS_LISTEN")
        .env_remove("WSOS_PORT_OFFSET")
        .env_remove("WSOS_MEMORY")
        .env_remove("WSOS_SMP")
        .env_remove("WSOS_KERNEL")
        .env_remove("WSOS_IMAGE_TOOL")
        .env_remove("WSOS_QEMU")
        .env_remove("WSOS_DEV_CONSOLE_TIMEOUT")
        .env_remove("WSOS_DEV_APP_TIMEOUT")
        .env_remove("WSOS_BOOT_TIMEOUT");
    // Программу, снятую сигналом, замер покрытия видит, если счётчики на диске.
    if std::env::var_os("WSOS_CONTINUOUS_COVERAGE").is_some()
        && let Some(mut file) = std::env::var_os("LLVM_PROFILE_FILE")
    {
        file.push("%c");
        command.env("LLVM_PROFILE_FILE", file);
    }
    command
}

fn wsos(dir: &Path, args: &[&str]) -> Output {
    wsos_env(dir, args, &[])
}

fn wsos_env(dir: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut command = wsos_command(dir);
    for (name, value) in envs {
        command.env(name, value);
    }
    command.args(args).output().unwrap()
}

#[cfg(unix)]
fn wsos_env_owned(dir: &Path, args: &[&str], envs: &[(String, String)]) -> Output {
    let refs: Vec<(&str, &str)> = envs
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    wsos_env(dir, args, &refs)
}

/// The file is written by another process: a test that forks at that moment
/// would inherit a descriptor open for writing, and starting the file would
/// fail with "Text file busy".
#[cfg(unix)]
fn write_exec(path: &Path, body: &str) {
    use std::io::Write;
    let mut shell = Command::new("/bin/sh")
        .args(["-c", "cat > \"$0\" && chmod 700 \"$0\""])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    shell.stdin.take().unwrap().write_all(body.as_bytes()).unwrap();
    assert!(shell.wait().unwrap().success());
}

#[cfg(unix)]
fn fake_image_tool(dir: &Path, body: &str) {
    write_exec(&dir.join("image-tool"), body);
}

#[cfg(unix)]
const FAKE_IMAGE_TOOL: &str = "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$WSOS_TEST_DIR/image-calls\"\nprintf 'image\\n' > \"$3\"\n";

#[cfg(unix)]
fn dev_scratch(dir: &Path, manifest: &str) {
    fs::create_dir_all(dir.join("repo/tools")).unwrap();
    fs::create_dir_all(dir.join("bin")).unwrap();
    fs::create_dir_all(dir.join("app")).unwrap();
    fs::create_dir_all(dir.join("base")).unwrap();
    fs::write(dir.join("app/app.js"), "console.log('app')").unwrap();
    fs::write(dir.join("base/base.txt"), "base").unwrap();
    fs::write(dir.join("kernel"), "kernel").unwrap();
    fs::write(dir.join("wsos.toml"), manifest).unwrap();
    write_exec(&dir.join("repo/tools/qemu.sh"), "#!/bin/sh\nexit 0\n");
    fake_image_tool(dir, FAKE_IMAGE_TOOL);
}

/// Фиктивный QEMU с монитором QMP: остаётся жив, пока снаружи его не
/// остановят (`set_link`, `stop`/`cont`), и выходит по сбросу, кнопке питания,
/// `quit` или файлу-триггеру `reboot` от фиктивного ssh.
#[cfg(unix)]
const FAKE_QEMU_PY: &str = r##"
import json, os, socket, sys, time

state = os.environ["WSOS_TEST_DIR"]

def path(name):
    return os.path.join(state, name)

def read_int(name, default=0):
    try:
        with open(path(name)) as f:
            return int(f.read().strip())
    except Exception:
        return default

def touch(name):
    with open(path(name), "w") as f:
        f.write("1")

def finish():
    try:
        os.unlink(path("ready"))
    except OSError:
        pass
    sys.stdout.flush()
    time.sleep(0.12)
    sys.exit(0)

boot = read_int("boots") + 1
with open(path("boots"), "w") as f:
    f.write(str(boot))
try:
    os.unlink(path("ready"))
except OSError:
    pass

no_crash = bool(os.environ.get("WSOS_FAKE_NO_CRASH_COUNT"))
rec_at = int(os.environ.get("WSOS_FAKE_RECOVERY_AT") or "0")
metric_only = bool(os.environ.get("WSOS_FAKE_RECOVERY_METRIC_ONLY"))
if no_crash and boot >= 2:
    print("boot: quiet", flush=True)
else:
    print("boot: attempt %d starting" % boot, flush=True)
if not os.environ.get("WSOS_FAKE_NO_MOUNT"):
    print("volume: mounted on /data", flush=True)
if rec_at and boot >= rec_at and not metric_only:
    print("boot: recovery mode: 3 crashed boots in the last hour", flush=True)
    if not os.environ.get("WSOS_FAKE_NO_PAUSE_OVER"):
        print("boot: recovery pause over: starting programs", flush=True)

qmp = os.environ.get("QMP_ADDRESS", "").strip()
server = None
if qmp:
    # Как QEMU: сокет прежнего запуска заменяется.
    place = qmp.removeprefix("unix:")
    if os.path.exists(place):
        os.unlink(place)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(place)
    server.listen(8)
    server.setblocking(False)

if boot == 1:
    with open(path("boot-started"), "a") as f:
        f.write("1\n")
delay = float(
    os.environ.get(
        "WSOS_FAKE_BOOT%d_DELAY" % boot,
        os.environ.get("WSOS_FAKE_BOOT1_DELAY", "0") if boot == 1 else "0",
    )
    or "0"
)
if delay:
    time.sleep(delay)
# Дать wsos переписать строки загрузки в console.log до ответа консоли.
time.sleep(0.05)
with open(path("ready"), "w") as f:
    f.write(str(os.getpid()))
if os.environ.get("WSOS_FAKE_EXIT_AFTER_READY"):
    time.sleep(0.2)
    finish()
hold = float(os.environ.get("WSOS_FAKE_EXIT_AFTER_SECS", "0") or "0")
if hold:
    time.sleep(hold)
    finish()

action = None
while action is None:
    if os.path.exists(path("reboot")):
        try:
            os.unlink(path("reboot"))
        except OSError:
            pass
        if not os.environ.get("WSOS_FAKE_NO_STOP_LINE"):
            print("boot: reboot from the console", flush=True)
        action = "reboot"
        break
    if server is None:
        time.sleep(0.02)
        continue
    try:
        conn, _ = server.accept()
    except BlockingIOError:
        time.sleep(0.02)
        continue
    conn.settimeout(5.0)
    try:
        f = conn.makefile("rwb")
        f.write(b'{"QMP":{}}\n')
        f.flush()
        for raw in f:
            try:
                req = json.loads(raw.decode("utf-8", "replace"))
            except Exception:
                continue
            cmd = req.get("execute")
            reply = {"return": {}}
            if cmd == "system_reset":
                action = "reset"
            elif cmd == "quit":
                action = "quit"
            elif cmd == "system_powerdown":
                action = "powerdown"
            elif cmd == "set_link" and os.environ.get("WSOS_FAKE_REBOOT_ON_LINK"):
                arguments = req.get("arguments") or {}
                if arguments.get("up") is False:
                    print("boot: kernel_main: rebooted after link loss", flush=True)
            f.write((json.dumps(reply) + "\n").encode())
            f.flush()
            if action:
                break
        try:
            f.close()
        except Exception:
            pass
    except OSError:
        pass
    try:
        conn.close()
    except Exception:
        pass

with open(path("actions"), "a") as f:
    f.write(action + "\n")
if action == "reset" and os.environ.get("WSOS_FAKE_FAIL_AFTER_RESET"):
    touch("failboots")
if action == "powerdown" and not os.environ.get("WSOS_FAKE_NO_STOP_LINE"):
    print("boot: clean stop done: powering off", flush=True)
finish()
"##;

#[cfg(unix)]
const FAKE_SSH: &str = r#"#!/bin/sh
printf '%s\n' "$*" >> "$WSOS_TEST_DIR/ssh-calls"
# Вычитать stdin, иначе console.feed получит оборванную заливку.
cat > "$WSOS_TEST_DIR/ssh-stdin"
seen=0; host_seen=0; cmd=""
for a in "$@"; do
  if [ "$seen" = 0 ]; then
    [ "$a" = "--" ] && seen=1
    continue
  fi
  if [ "$host_seen" = 0 ]; then host_seen=1; continue; fi
  if [ -z "$cmd" ]; then cmd="$a"; else cmd="$cmd $a"; fi
done
mode=${WSOS_FAKE_MODE:-scenarios}
state="$WSOS_TEST_DIR"
probe() {
  [ -n "${WSOS_FAKE_PROBE_FAIL:-}" ] && exit 1
  i=0
  while [ "$i" -lt 100 ]; do
    if [ -f "$state/failboots" ] && [ ! -f "$state/ready" ]; then exit 1; fi
    pid=$(cat "$state/ready" 2>/dev/null)
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      sleep 0.05
      exit 0
    fi
    i=$((i + 1))
    sleep 0.02
  done
  exit 1
}
case "$mode:$cmd" in
  scenarios:uptime|watch:uptime)
    probe ;;
  scenarios:db)
    printf '/db: 4096 MiB\n  app: 1 names, 0 of 4096 MiB\n'
    exit 0 ;;
  scenarios:files)
    printf '/files: 4096 MiB, 4096 MiB free, generation 2\n  app: 0 names, 0 MiB, 0 being written (limits: 9 names, 9 MiB)\n'
    exit 0 ;;
  scenarios:"files import")
    cp "$state/ssh-stdin" "$state/imported-files"
    echo "import: 1 files, 1 KiB, 0 were in place"
    exit 0 ;;
  scenarios:"volume import --replace"|scenarios:"db import --replace")
    cp "$state/ssh-stdin" "$state/imported-${cmd%% *}"
    if [ -n "${WSOS_FAKE_IMPORT_FAIL:-}" ]; then echo "$WSOS_FAKE_IMPORT_FAIL"; exit 1; fi
    : > "$state/reboot"
    exit 0 ;;
  scenarios:reboot)
    : > "$state/reboot"
    if [ -n "${WSOS_FAKE_FAIL_AFTER_REBOOT:-}" ]; then : > "$state/failboots"; fi
    echo rebooting
    exit 0 ;;
  scenarios:"metrics --json")
    boots=$(cat "$state/boots" 2>/dev/null || echo 1)
    attempts=$boots
    [ -n "${WSOS_FAKE_NO_CRASH_COUNT:-}" ] && attempts=1
    crashes=0
    if [ -n "${WSOS_FAKE_CRASHES_AFTER_REBOOT:-}" ] && [ "$boots" -ge 2 ]; then crashes=1; fi
    recovery=0
    if [ -n "${WSOS_FAKE_RECOVERY_AT:-}" ] && [ "$boots" -ge "${WSOS_FAKE_RECOVERY_AT}" ]; then recovery=1; fi
    if [ -n "${WSOS_FAKE_RECOVERY_METRIC_ONLY:-}" ] && [ "$boots" -ge 2 ]; then recovery=1; fi
    vol=${WSOS_FAKE_VOL_ERRORS:-0}
    printf '{"schema":1,"metrics":{"boot_attempts":%s,"boot_crashes_hour":%s,"boot_recovery":%s,"vol_errors":%s}}\n' \
      "$attempts" "$crashes" "$recovery" "$vol"
    exit 0 ;;
  scenarios:budgets|watch:budgets)
    exit 0 ;;
  watch:"release confirm")
    if [ -f "$state/confirm-fail" ]; then echo "confirm failed"; exit 1; fi
    echo confirmed
    exit 0 ;;
  watch:"release set --live --json")
    if [ -f "$state/live-reboot" ]; then echo '{"schema":1,"ok":false,"error":{"code":"needs-reboot","text":"ports changed"}}'; exit 4; fi
    if [ -f "$state/live-reject" ]; then echo '{"schema":1,"ok":false,"error":{"code":"bad-release","text":"profile denied"}}'; exit 1; fi
    echo '{"schema":1,"ok":true,"text":"release live applied"}'
    exit 0 ;;
  watch:"release set --json")
    echo '{"schema":1,"ok":true,"text":"release stored"}'
    exit 0 ;;
  watch:reboot)
    if [ -f "$state/reboot-fail" ]; then echo "connection lost"; exit 255; fi
    : > "$state/reboot"
    if [ -n "${WSOS_FAKE_FAIL_AFTER_REBOOT:-}" ]; then : > "$state/failboots"; fi
    echo rebooting
    exit 0 ;;
  *)
    exit 0 ;;
esac
"#;

#[cfg(unix)]
const FAKE_CURL: &str = r#"#!/bin/sh
printf '%s\n' "$*" >> "$WSOS_TEST_DIR/curl-calls"
state="$WSOS_TEST_DIR"
if [ -n "${WSOS_FAKE_HTTP_FAIL:-}" ]; then exit 7; fi
if [ -n "${WSOS_FAKE_HTTP_BAD_AFTER_FIRST:-}" ]; then
  n=0
  [ -f "$state/curl-count" ] && n=$(cat "$state/curl-count")
  n=$((n + 1))
  printf '%s\n' "$n" > "$state/curl-count"
  if [ "$n" -eq 1 ]; then printf '200'; else printf '503'; fi
  exit 0
fi
printf '%s' "${WSOS_FAKE_HTTP_STATUS:-200}"
"#;

#[cfg(unix)]
const FAKE_VERIFY: &str = r#"#!/bin/sh
printf '%s %s\n' "$WSOS_URL" "$WSOS_SSH_PORT" >> "$WSOS_TEST_DIR/verify-calls"
if [ -n "${WSOS_FAKE_VERIFY_FAIL:-}" ]; then echo "verify failed" >&2; exit 1; fi
exit 0
"#;

const TEST_MANIFEST: &str = "\
volume = true

[program.app]
command = [\"/bin/app\"]
profile = \"bun\"
port = 3000
";

#[cfg(unix)]
fn setup_fake_machine(dir: &Path, manifest: &str) {
    dev_scratch(dir, manifest);
    fs::write(dir.join("fake_qemu.py"), FAKE_QEMU_PY).unwrap();
    write_exec(
        &dir.join("repo/tools/qemu.sh"),
        "#!/bin/sh\nif [ -f \"$WSOS_TEST_DIR/failboots\" ]; then exit 1; fi\nexec python3 \"$WSOS_TEST_DIR/fake_qemu.py\"\n",
    );
    write_exec(&dir.join("bin/ssh"), FAKE_SSH);
    write_exec(&dir.join("bin/curl"), FAKE_CURL);
    write_exec(&dir.join("verify.sh"), FAKE_VERIFY);
}

#[cfg(unix)]
fn fake_machine_envs(dir: &Path, extra: &[(&str, &str)]) -> Vec<(String, String)> {
    let path = format!("{}:/usr/bin:/bin", dir.join("bin").display());
    let mut envs: Vec<(String, String)> = vec![
        (
            "WSOS_REPO".into(),
            dir.join("repo").to_string_lossy().into_owned(),
        ),
        (
            "WSOS_KERNEL".into(),
            dir.join("kernel").to_string_lossy().into_owned(),
        ),
        (
            "WSOS_IMAGE_TOOL".into(),
            dir.join("image-tool").to_string_lossy().into_owned(),
        ),
        ("WSOS_TEST_DIR".into(), dir.to_string_lossy().into_owned()),
        ("PATH".into(), path),
        ("WSOS_DEV_CONSOLE_TIMEOUT".into(), "5".into()),
        ("WSOS_DEV_APP_TIMEOUT".into(), "5".into()),
    ];
    for (k, v) in extra {
        envs.push(((*k).into(), (*v).into()));
    }
    envs
}

#[cfg(unix)]
fn dev_test_run(dir: &Path, extra_args: &[&str], extra_envs: &[(&str, &str)]) -> Output {
    let mut args = vec![
        "dev",
        "test",
        "--manifest",
        "wsos.toml",
        "--base",
        "base",
        "--app",
        "app",
        "--dir",
        "state",
    ];
    args.extend_from_slice(extra_args);
    wsos_env_owned(dir, &args, &fake_machine_envs(dir, extra_envs))
}

#[cfg(unix)]
fn wait_until(mut cond: impl FnMut() -> bool, secs: u64) -> bool {
    // Срок — для зависшей программы, а не для занятого компьютера.
    let deadline = Instant::now() + Duration::from_secs(secs * 6);
    loop {
        if cond() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(unix)]
struct Bg {
    child: std::process::Child,
}

#[cfg(unix)]
impl Bg {
    fn spawn(dir: &Path, args: &[&str], envs: &[(String, String)], name: &str) -> Self {
        let out = dir.join(format!("{name}.out"));
        let err = dir.join(format!("{name}.err"));
        let stdout = fs::File::create(&out).unwrap();
        let stderr = fs::File::create(&err).unwrap();
        let mut command = wsos_command(dir);
        for (k, v) in envs {
            command.env(k, v);
        }
        let child = command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .spawn()
            .unwrap();
        Self { child }
    }
}

#[cfg(unix)]
impl Drop for Bg {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Команда, которой репозиторий WS-OS назван: `dir`.
fn in_repo(dir: &Path, args: &[&str]) -> Output {
    wsos_command(dir).env("WSOS_REPO", dir).args(args).output().unwrap()
}

fn success(dir: &Path, args: &[&str]) -> String {
    let out = wsos(dir, args);
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// Незаконченные выгрузки в каталоге.
fn unfinished(dir: &Path) -> usize {
    let names = fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name());
    names.filter(|n| n.to_string_lossy().ends_with(".part")).count()
}

#[test]
fn help_version_and_invalid_command_lines() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    assert!(success(root, &["--help"]).contains("wsos dev test"));
    assert!(success(root, &["--version"]).contains(env!("CARGO_PKG_VERSION")));
    for (args, expected) in [
        (&["missing-command"][..], "unknown command missing-command"),
        (&["keys", "extra"][..], "keys: unexpected arguments"),
        (&["check", "--unknown"][..], "unknown option --unknown"),
        (&["sign", "x", "--key"][..], "--key: needs a value"),
        (&["verify", "x"][..], "verify: --pub is required"),
        (
            &["bundle", "x", "--append-base"][..],
            "--append-base needs --base",
        ),
        (&["deploy", "--live", "--no-reboot"][..], "missing HOST"),
        (
            &["dev", "report", "extra"][..],
            "dev report: unexpected arguments",
        ),
        (&["status"][..], "missing HOST"),
        (&["top"][..], "missing HOST"),
        (&["requests"][..], "missing HOST"),
        (&["requests", "HOST", "--sort", "path"][..], "--sort: expected p95"),
        (&["doctor", "HOST", "--since", "soon"][..], "--since: expected"),
        (
            &["top", "HOST", "--interval", "0"][..],
            "--interval: expected 1 to 60 seconds",
        ),
        (&["logs"][..], "missing HOST"),
        (&["logs", "HOST", "--grep", " "][..], "--grep: 1 to 256"),
        (&["logs", "HOST", "--since", "soon"][..], "--since: expected"),
        (&["logs", "HOST", "--program", "a b"][..], "--program: one word"),
        (&["logs", "HOST", "0"][..], "neither a number"),
        (&["rollback", "--no-reboot"][..], "missing HOST"),
        (&["confirm", "first", "second"][..], "unexpected arguments"),
        (&["backup", "--data-only"][..], "backup HOST FILE.tar"),
        (&["drill"][..], "drill: COPY.tar, a directory of copies, --db or --files"),
        (&["drill", "a.tar", "b.tar"][..], "drill: one copy of /data"),
        (&["restore", "--system"][..], "restore HOST FILE.tar"),
        (&[][..], "wsos — the WS-OS developer command"),
        (
            &["dev"][..],
            "dev: --manifest is required (or WSOS_MANIFEST)",
        ),
        (
            &["dev", "--manifest", "m.toml"][..],
            "dev: --base is required (or WSOS_BASE)",
        ),
        (
            &[
                "dev",
                "--manifest",
                "m.toml",
                "--base",
                "b",
                "--port-offset",
                "x",
            ][..],
            "--port-offset: expected a number, got x",
        ),
        (
            &["dev", "--manifest", "m.toml", "--base", "b", "--smp", "x"][..],
            "--smp: expected a number, got x",
        ),
        (
            &[
                "dev",
                "--manifest",
                "m.toml",
                "--base",
                "b",
                "--net",
                "other",
            ][..],
            "--net: expected user or lab, got other",
        ),
        (
            &[
                "dev",
                "--manifest",
                "m.toml",
                "--base",
                "b",
                "--listen",
                "127.0.0.1,smb=/",
            ][..],
            "--listen: expected an IPv4 address, got 127.0.0.1,smb=/",
        ),
        (&["dev", "extra"][..], "dev: unexpected arguments"),
        (
            &["dev", "test", "extra"][..],
            "dev test: unexpected arguments",
        ),
        (
            &["dev", "test", "--manifest", "m", "--base", "b", "--strict"][..],
            "dev test: --strict requires --wsos",
        ),
        (&["logs", "a", "b", "c"][..], "neither a number"),
        (
            &["rollback", "HOST", "--unknown"][..],
            "unknown option --unknown",
        ),
    ] {
        let out = wsos(root, args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(error.contains(expected), "{args:?}: {error}");
    }
    let missing = wsos(root, &["deploy", "HOST", "--manifest", "missing.toml"]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("--manifest: no file missing.toml"));
}

#[test]
fn rights_compares_manifest_files() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    fs::write(dir.join("old.toml"), TEST_MANIFEST).unwrap();
    fs::write(
        dir.join("new.toml"),
        format!(
            "{TEST_MANIFEST}\n[program.extra]\ncommand = [\"/bin/extra\"]\nprofile = \"bun\"\nport = 3001\n"
        ),
    )
    .unwrap();
    let diff = success(dir, &["rights", "old.toml", "--manifest", "new.toml"]);
    assert!(diff.contains("+ program extra"), "{diff}");
    let same = success(dir, &["rights", "old.toml", "--manifest", "old.toml"]);
    assert_eq!(same, "rights: the same\n");
    let missing = wsos(dir, &["rights", "old.toml"]);
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("rights: --manifest is required"));
}

#[test]
fn check_reports_instances_tls_jobs_and_unrestricted() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    fs::write(
        dir.join("wsos.toml"),
        "tls_port = 8443\n\n\
         [program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\nport = 3000\ninstances = 3\n\n\
         [program.tls]\ncommand = [\"/bin/tls\"]\nprofile = \"bun\"\ntls = true\n\n\
         [job.migrate]\ncommand = [\"/bin/migrate\"]\nprofile = \"unrestricted\"\nbefore = \"app\"\n",
    )
    .unwrap();
    let out = success(dir, &["check", "wsos.toml"]);
    assert!(
        out.contains("program app (profile bun, port 3000, 3 instances)"),
        "{out}"
    );
    assert!(
        out.contains("program tls (profile bun, TLS on 8443)"),
        "{out}"
    );
    assert!(out.contains("job migrate"), "{out}");
    assert!(
        out.contains(
            "WARNING: migrate: profile = \"unrestricted\" turns off the syscall filter, outbound rules and port limits"
        ),
        "{out}"
    );
    fs::write(
        dir.join("bad.toml"),
        "[program.app]\ncommand = [\"/bin/app\"]\nport = \"x\"\n",
    )
    .unwrap();
    let bad = wsos(dir, &["check", "bad.toml"]);
    assert_eq!(bad.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("bad.toml:"));
}

#[test]
fn bundle_sections_and_base_file_or_append() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    fs::write(dir.join("site.img"), "site").unwrap();
    fs::create_dir(dir.join("rootfs")).unwrap();
    fs::write(dir.join("rootfs/a"), "a").unwrap();
    fs::create_dir(dir.join("secrets")).unwrap();
    fs::write(dir.join("secrets/s"), "s").unwrap();
    fs::write(dir.join("manifest.toml"), "").unwrap();
    fs::create_dir(dir.join("base")).unwrap();
    fs::write(dir.join("base/b"), "b").unwrap();
    let out = success(
        dir,
        &[
            "bundle",
            "appended.img",
            "--site",
            "site.img",
            "--rootfs",
            "rootfs",
            "--secrets",
            "secrets",
            "--manifest",
            "manifest.toml",
            "--base",
            "base",
            "--append-base",
        ],
    );
    assert!(out.contains("bundle appended.img"), "{out}");
    assert!(fs::metadata(dir.join("appended.img")).unwrap().len() > 0);
    assert!(!dir.join("appended.img.base").exists());
    success(
        dir,
        &[
            "bundle",
            "separate.img",
            "--rootfs",
            "rootfs",
            "--base",
            "base",
        ],
    );
    assert!(dir.join("separate.img.base").is_file());
}

#[test]
fn dev_list_filters_catalog_without_starting_qemu() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let out = in_repo(
        root,
        &[
            "dev",
            "test",
            "--wsos",
            "--quick",
            "--list",
            "--only",
            "EARLY-CRASH,seal",
        ],
    );
    let out = String::from_utf8(out.stdout).unwrap();
    let names: Vec<_> = out
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert_eq!(names, ["early-crash", "seal"]);
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).unwrap();
        let path =
            std::env::temp_dir().join(format!("wsos-commands-{:016x}", u64::from_ne_bytes(random)));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
#[test]
fn scenario_skip_is_reported_and_strict_mode_is_failing() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    let tools = dir.join("tools");
    fs::create_dir(&tools).unwrap();
    fs::write(tools.join("qemu.sh"), "").unwrap();
    fs::write(tools.join("build.sh"), "").unwrap();
    fs::write(
        tools.join("scenarios.txt"),
        "sample quick - - tools/sample.sh\n",
    )
    .unwrap();
    fs::write(
        tools.join("sample.sh"),
        "echo 'skip: fixture dependency missing'\n",
    )
    .unwrap();
    let args = ["dev", "test", "--wsos", "--quick"];
    let loose = in_repo(dir, &args);
    assert!(loose.status.success());
    let loose = String::from_utf8(loose.stdout).unwrap();
    assert!(loose.contains("0 passed, 0 failed, 0 expected red, 1 skipped"));
    let strict = in_repo(dir, &[args.as_slice(), &["--strict"]].concat());
    assert_eq!(strict.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&strict.stdout).contains("skip: fixture dependency missing"));
}

#[cfg(target_os = "linux")]
#[test]
fn python_manifest_and_rust_parser_agree() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let output = Command::new("python3")
        .arg(root.join("tools/manifest.py"))
        .args([
            "--init",
            "/bin/Demo_App.v1 --hello",
            "--tls-init",
            "/bin/tls",
            "--profile",
            "bun",
            "--port",
            "3101",
            "--tls-port",
            "4443",
            "--restart",
            "0",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    let manifest = wsos_manifest::Manifest::parse(&text).unwrap();
    let [app, tls] = manifest.programs.as_slice() else {
        panic!("{text}")
    };
    assert_eq!(app.process.name, "demo-app-v1");
    assert_eq!(app.process.command, ["/bin/Demo_App.v1", "--hello"]);
    assert_eq!(app.port, Some(3101));
    assert!(app.restart && tls.restart && tls.tls);
    assert_eq!(manifest.tls_port, 4443);
}

#[test]
fn dev_report_reads_saved_session() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    fs::create_dir_all(dir.join("dev/run")).unwrap();
    let log = dir.join("dev/run/console.log");
    fs::write(&log, "[1] user: app[1]: after start: 202 (futex)\n").unwrap();
    let args = ["dev", "report", "--dir", "dev"];
    assert!(success(dir, &args).contains("total: profile denials 0, outbound 0"));
    fs::write(log, "[2] user: app[1]: syscall 41 (socket) is outside profile bun: ENOSYS (trial release: logged only; add it to the profile)\n").unwrap();
    let report = wsos(dir, &args);
    assert_eq!(report.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&report.stdout).contains("PROFILE DENIAL: socket"));
}

#[test]
fn check_bundle_sign_and_verify_release_files() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    fs::write(
        dir.join("wsos.toml"),
        "[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\nport = 3000\n",
    )
    .unwrap();
    let manifest = success(dir, &["check", "wsos.toml"]);
    assert!(
        manifest.contains("program app (profile bun, port 3000)"),
        "{manifest}"
    );
    success(dir, &["bundle", "release.bin", "--manifest", "wsos.toml"]);
    assert!(fs::metadata(dir.join("release.bin")).unwrap().len() > 0);
    success(dir, &["keys", "--dir", "dev"]);
    success(
        dir,
        &["sign", "release.bin", "--key", "dev/keys/release_ed25519"],
    );
    let args = [
        "verify",
        "release.bin",
        "--pub",
        "dev/keys/release_ed25519.pub",
    ];
    assert!(success(dir, &args).contains("signature is valid"));
    fs::write(dir.join("release.bin"), b"different contents").unwrap();
    assert_eq!(wsos(dir, &args).status.code(), Some(1));
}

#[cfg(unix)]
#[test]
fn console_operations_with_local_ssh_fixture() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    let ssh = dir.join("ssh");
    write_exec(
        &ssh,
        r#"#!/bin/sh
while [ "$#" -gt 0 ]; do
  case "$1" in fixture|wsos@127.0.0.1) break ;; esac
  shift
done
[ "$#" -gt 0 ] || exit 2
shift
printf '%s\n' "$*" >> "$WSOS_TEST_DIR/ssh-calls"
case "$*" in
  'release set' | 'release set --live --exclusive') /bin/cat > upload; echo staged ;;
  'volume export daily --system') /bin/cat source.tar ;;
  'volume export missing') echo 'snapshot missing'; exit 1 ;;
  'volume import --replace --system') /bin/cat > imported.tar; echo restored ;;
  budgets) printf 'app memory_mib 120 512\n' ;;
  'metrics --json') echo '{"schema":1,"metrics":{"vol_used_blocks":50,"vol_blocks":1000}}' ;;
  uptime) ;;
  'watch 1 --json') for t in 1 2; do printf '{"schema":1,"status":{"boot_id":"b","health":"ok"},"ps":{"uptime_us":%s000000,"cpus":2,"cpu":[{"name":"app","used_us":%s000000,"throttled_us":0,"limit_percent":0}]},"metrics":{"metrics":{}}}\n' $t $t; done ;;
  'ps --json') echo '{"schema":1,"uptime_us":60000000}' ;;
  'boot') echo 'health: ok' ;;
  'log --since 1h --json') echo '{"time":"2026-12-24T10:00:00.000000Z","level":"warning","subsystem":"user","msg":"app: exited with code 3, restarting in 1000 ms","source":"kernel","uptime_ms":5}' ;;
  'log --since 2h --json') echo '{"schema":1,"ok":false,"error":{"code":"denied","text":"not for this key"}}'; exit 3 ;;
  'trace watch 1 --json') echo '{"schema":1,"uptime_us":9000000,"span_us":2000000,"requests":4,"counted":4,"paths":[{"method":"GET","port":80,"path":"/report/*","requests":4,"errors":1,"refused":0,"hits":0,"total_us":3200000,"max_us":800000,"phases_us":{"queue":2400000,"app":800000},"latency_us":[[800500,4]]}]}' ;;
  'trace watch 2 --json') echo '{"schema":1,"ok":false,"error":{"code":"no-json","text":"trace: text only"}}'; exit 2 ;;
  'watch 7 --json') echo '{"schema":1,"ok":false,"error":{"code":"denied","text":"not for this key"}}'; exit 3 ;;
  'watch 8 --json') echo 'Permission denied (publickey).' >&2; exit 255 ;;
  'status --json') echo '{"schema":1}' ;;
  'release --json') /bin/cat release.json ;;
  release | ps | 'log 20' | 'release rollback' | 'release confirm') echo "$*" ;;
  *) exit 2 ;;
esac
"#,
    );
    let curl = dir.join("curl");
    write_exec(
        &curl,
        "#!/bin/sh\n[ \"$*\" = '-sfL --max-redirs 5 --max-time 5 -o /dev/null -- http://fixture.invalid/ready' ]\n",
    );
    let invoke = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_wsos"))
            .current_dir(dir)
            .env("PATH", dir)
            .env("WSOS_TEST_DIR", dir)
            .env("WSOS_SSH_KEY", "local test key")
            .env("WSOS_SSH_PORT", "2233")
            .args(args)
            .output()
            .unwrap()
    };
    let ok = |args: &[&str]| {
        let out = invoke(args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    assert_eq!(ok(&["status", "fixture"]), "release\nps\n");
    // Ключ без значения: ни перед адресом, ни после он ничего не съедает.
    assert_eq!(ok(&["status", "fixture", "--json"]), "{\"schema\":1}\n");
    assert_eq!(ok(&["status", "--json", "fixture"]), "{\"schema\":1}\n");
    // Один кадр — по двум строкам потока: 1,0 с работы за секунду.
    let frame = ok(&["top", "fixture", "--once", "--interval", "1"]);
    assert!(frame.contains("100.0%/200%]"), "{frame}");
    assert!(!frame.contains('\u{1b}'), "{frame:?}");
    let frame = ok(&["requests", "fixture", "--once", "--interval", "1"]);
    assert!(frame.contains("queue 75%, app 25%") && frame.contains("GET /report/*"), "{frame}");
    let old = invoke(&["requests", "fixture", "--once"]);
    assert_eq!(old.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&old.stderr).contains("no `trace watch` command yet"));
    for (interval, why) in [("7", "not for this key"), ("8", "Permission denied")] {
        let out = invoke(&["top", "fixture", "--interval", interval]);
        assert_eq!(out.status.code(), Some(1));
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(error.contains(why), "{error}");
    }
    let told = ok(&["doctor", "fixture"]);
    assert!(told.contains("app exited by itself with code 3"), "{told}");
    // Нет права на лог — отчёт неполный, но он есть.
    let told = ok(&["doctor", "fixture", "--since", "2h"]);
    assert!(told.contains("Not checked: log (causes and history): not for this key"), "{told}");
    assert_eq!(ok(&["logs", "fixture", "20"]), "log 20\n");
    assert_eq!(
        ok(&["rollback", "fixture", "--no-reboot"]),
        "release rollback\n"
    );
    ok(&["confirm", "fixture"]);

    let mut archive = Vec::new();
    wsos_tar::header(
        &mut archive,
        &wsos_tar::Entry {
            path: "state".into(),
            kind: wsos_tar::Kind::File(0),
            mode: 0o600,
            mtime: 0,
        },
    );
    archive.extend_from_slice(&wsos_tar::END);
    fs::write(dir.join("source.tar"), &archive).unwrap();
    ok(&["backup", "fixture", "backup.tar", "--snapshot", "daily"]);
    assert_eq!(fs::read(dir.join("backup.tar")).unwrap(), archive);
    let denied = invoke(&[
        "backup",
        "fixture",
        "backup.tar",
        "--snapshot",
        "missing",
        "--data-only",
    ]);
    assert_eq!(denied.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&denied.stderr).contains("snapshot missing"));
    assert_eq!(fs::read(dir.join("backup.tar")).unwrap(), archive);
    assert_eq!(unfinished(dir), 0);
    let bad = invoke(&["restore", "fixture", "missing.tar"]);
    assert_eq!(bad.status.code(), Some(1));
    assert_eq!(
        ok(&["restore", "fixture", "backup.tar", "--replace", "--system"]),
        "restored\n"
    );
    assert_eq!(fs::read(dir.join("imported.tar")).unwrap(), archive);

    fs::create_dir_all(dir.join("dev/run")).unwrap();
    fs::write(
        dir.join("dev/run/console.log"),
        "[1] user: app[1]: after start: 202 (futex)\n",
    )
    .unwrap();
    fs::write(dir.join("dev/run/ssh_port"), "2233\n").unwrap();
    let live = ok(&["dev", "report", "--dir", "dev"]);
    assert!(live.contains("peaks: memory_mib 120 of 512"), "{live}");
    assert!(live.contains("volume: 50 of 1000 blocks used"), "{live}");

    fs::create_dir(dir.join("app")).unwrap();
    fs::create_dir(dir.join("base")).unwrap();
    fs::write(dir.join("app/config"), "app").unwrap();
    fs::write(dir.join("base/config"), "base").unwrap();
    fs::write(dir.join("site.img"), "site").unwrap();
    fs::write(dir.join("wsos.toml"), "").unwrap();
    ok(&["keys", "--dir", "dev"]);
    let deploy = [
        "deploy",
        "--untested",
        "fixture",
        "--manifest",
        "wsos.toml",
        "--app",
        "app",
        "--base",
        "base",
        "--site",
        "site.img",
        "--key",
        "dev/keys/release_ed25519",
        "--work",
        "release",
    ];
    let try_deploy = [deploy.as_slice(), &["--no-reboot"]].concat();
    assert_eq!(ok(&try_deploy), "staged\n");
    // Без прогона в wsos dev — отказ до подписи и заливки.
    let _ = fs::remove_file(dir.join("upload"));
    let untested: Vec<_> = try_deploy
        .iter()
        .copied()
        .filter(|a| *a != "--untested")
        .chain(["--dir", "dev"])
        .collect();
    let out = wsos(dir, &untested);
    let text = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains("has run this code") && text.contains("--untested"), "{text}");
    assert!(!dir.join("upload").exists());
    assert_eq!(ok(&try_deploy), "staged\n");
    let upload: Vec<_> = ["release.img.sig", "release.img", "release.img.base"]
        .into_iter()
        .flat_map(|path| fs::read(dir.join("release").join(path)).unwrap())
        .collect();
    assert_eq!(fs::read(dir.join("upload")).unwrap(), upload);
    let live_deploy = [
        deploy.as_slice(),
        &[
            "--live",
            "--exclusive",
            "--check",
            "http://fixture.invalid/ready",
        ],
    ]
    .concat();
    assert_eq!(ok(&live_deploy), "staged\nrelease confirm\n");
    let calls = fs::read_to_string(dir.join("ssh-calls")).unwrap();
    assert!(
        calls
            .lines()
            .any(|line| line == "release set --live --exclusive")
    );
    assert!(!calls.lines().any(|line| line == "reboot"));

    // `--live` берёт ядро выпуска, только если оно и работает: другое — отказ
    // до заливки, такое же проходит дальше (здесь — до разбора самого файла).
    fs::write(dir.join("k.kernel"), "kernel").unwrap();
    let with_kernel = [deploy.as_slice(), &["--live", "--kernel", "k.kernel"]].concat();
    let _ = fs::remove_file(dir.join("upload"));
    for (running, expected) in [
        ("0011223344556677", "runs the kernel 0011223344556677"),
        ("6923dd1bc0460082", "is not a WS-OS kernel"),
    ] {
        let state = format!(r#"{{"schema":1,"kernel":"{running}"}}"#);
        fs::write(dir.join("release.json"), state).unwrap();
        let out = invoke(&with_kernel);
        let text = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(1), "{text}");
        assert!(text.contains(expected), "{text}");
        assert!(!dir.join("upload").exists());
    }
}

/// With `UserKnownHostsFile=none` OpenSSH 9.6 fails with "Host key
/// verification failed" even under StrictHostKeyChecking=no.
#[cfg(unix)]
#[test]
fn insecure_console_uses_a_null_known_hosts_file() {
    let dir = std::env::temp_dir().join(format!("wsos-insecure-ssh-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let ssh = dir.join("ssh");
    write_exec(&ssh, "#!/bin/sh\nprintf '%s\\n' \"$@\" >\"$0.args\"\n");
    let out = Command::new(env!("CARGO_BIN_EXE_wsos"))
        .current_dir(&dir)
        .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
        .env("WSOS_SSH_INSECURE", "1")
        .args(["status", "wsos@127.0.0.1"])
        .output()
        .unwrap();
    let args = fs::read_to_string(dir.join("ssh.args"))
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)));
    fs::remove_dir_all(&dir).unwrap();
    let args: Vec<&str> = args.lines().collect();
    assert!(args.contains(&"StrictHostKeyChecking=no"), "{args:?}");
    assert!(args.contains(&"UserKnownHostsFile=/dev/null"), "{args:?}");
}

#[cfg(unix)]
#[test]
fn dev_with_fake_qemu_prepares_state_and_supervises() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    let manifest = "volume = true\nssh_allow = [\"10.0.2.0/24\"]\n\n\
                    [program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\nport = 3000\n";
    dev_scratch(dir, manifest);
    fs::create_dir_all(dir.join("state/secrets/program/app")).unwrap();
    fs::write(dir.join("state/secrets/program/app/TOKEN"), "secret").unwrap();
    write_exec(
        &dir.join("repo/tools/qemu.sh"),
        r#"#!/bin/sh
{
  printf 'IMG=%s\n' "$IMG"
  printf 'FIRMWARE=%s\n' "$FIRMWARE"
  printf 'MACHINE=%s\n' "$MACHINE"
  printf 'DISK=%s\n' "$DISK"
  printf 'DATA_DISK=%s\n' "$DATA_DISK"
  printf 'DATA_BUS=%s\n' "$DATA_BUS"
  printf 'RELEASE_DISK=%s\n' "$RELEASE_DISK"
  printf 'MEMORY=%s\n' "$MEMORY"
  printf 'SMP=%s\n' "$SMP"
  printf 'CPU=%s\n' "$CPU"
  printf 'NETDEV=%s\n' "$NETDEV"
  printf 'QMP=%s\n' "${QMP_ADDRESS-unset}"
  printf 'NIC_SET=%s\n' "${NIC+yes}"
  printf 'PWD=%s\n' "$PWD"
} >> "$WSOS_TEST_DIR/qemu-calls"
echo "fake kernel log"
sleep 0.05
exit 0
"#,
    );
    // Модель процессора зависит от версии QEMU, а она у каждого компьютера своя.
    write_exec(&dir.join("bin/qemu-system-x86_64"), "#!/bin/sh\necho 'QEMU emulator version 11.0.0'\n");
    write_exec(
        &dir.join("bin/ssh"),
        r#"#!/bin/sh
printf '%s\n' "$*" >> "$WSOS_TEST_DIR/ssh-calls"
sleep 0.1
case "$*" in
  *" release confirm") echo confirmed ;;
  *) echo release ;;
esac
"#,
    );

    let repo = dir.join("repo");
    let kernel = dir.join("kernel");
    let image = dir.join("image-tool");
    let path = format!("{}:/usr/bin:/bin", dir.join("bin").display());
    let envs = vec![
        ("WSOS_REPO", repo.to_str().unwrap()),
        ("WSOS_KERNEL", kernel.to_str().unwrap()),
        ("WSOS_IMAGE_TOOL", image.to_str().unwrap()),
        ("WSOS_TEST_DIR", dir.to_str().unwrap()),
        ("PATH", path.as_str()),
    ];
    let args = [
        "dev",
        "--manifest",
        "wsos.toml",
        "--base",
        "base",
        "--app",
        "app",
        "--dir",
        "state",
        "--no-watch",
    ];
    let out = wsos_env(dir, &args, &envs);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stdout.contains("fake kernel log"), "{stdout}");
    assert!(
        stderr.contains("ssh_allow in the manifest: in QEMU the console is reached from 10.0.2.2"),
        "{stderr}"
    );
    assert!(stderr.contains("machine is up. Ports:"), "{stderr}");
    assert!(
        stderr.contains("127.0.0.1:8022 → 22 (SSH console)"),
        "{stderr}"
    );
    assert!(stderr.contains("127.0.0.1:11000 → 3000 (app)"), "{stderr}");
    assert!(stderr.contains("console: ssh -p 8022 -i "), "{stderr}");
    assert!(
        stderr.contains("QEMU exits at once (exit status: 0) three times in a row: log "),
        "{stderr}"
    );
    assert!(!stderr.contains("watching "), "{stderr}");

    let image_calls = fs::read_to_string(dir.join("image-calls")).unwrap();
    let image_calls: Vec<_> = image_calls.lines().collect();
    assert_eq!(image_calls.len(), 4, "{image_calls:?}");
    assert_eq!(image_calls[0], "--bios");
    assert_eq!(Path::new(image_calls[1]), kernel);
    let img = dir.join("state/run/wsos.img");
    let ramdisk = dir.join("state/run/ramdisk");
    assert_eq!(
        fs::canonicalize(image_calls[2]).unwrap(),
        fs::canonicalize(&img).unwrap()
    );
    assert_eq!(
        fs::canonicalize(image_calls[3]).unwrap(),
        fs::canonicalize(&ramdisk).unwrap()
    );
    assert_eq!(fs::read(&img).unwrap(), b"image\n");
    assert!(fs::metadata(&ramdisk).unwrap().len() > 0);
    assert_eq!(
        fs::metadata(dir.join("state/data.img")).unwrap().len(),
        4 * 1024 * 1024 * 1024
    );
    assert_eq!(
        fs::metadata(dir.join("state/run/releases.img"))
            .unwrap()
            .len(),
        2 * 1024 * 1024 * 1024
    );
    assert_eq!(
        fs::read_to_string(dir.join("state/run/ssh_port")).unwrap(),
        "8022\n"
    );
    let known = fs::read_to_string(dir.join("state/run/known_hosts")).unwrap();
    assert!(
        known.starts_with("[127.0.0.1]:8022 ssh-ed25519 "),
        "{known}"
    );
    assert!(dir.join("state/run/console.log").is_file());
    assert!(!dir.join("state/run/secrets").exists());
    assert!(dir.join("state/keys/release_ed25519").is_file());

    let qemu = fs::read_to_string(dir.join("qemu-calls")).unwrap();
    let qemu_lines: Vec<_> = qemu.lines().collect();
    for expected in [
        "FIRMWARE=bios",
        "MACHINE=hetzner",
        "DISK=",
        "DATA_BUS=scsi",
        "MEMORY=2G",
        "SMP=2",
        "CPU=max",
        "QMP=unset",
        "NIC_SET=",
        "NETDEV=user,id=n0,hostfwd=tcp:127.0.0.1:8022-10.0.2.15:22,hostfwd=tcp:127.0.0.1:11000-10.0.2.15:3000",
    ] {
        assert!(qemu_lines.contains(&expected), "{expected}: {qemu}");
    }
    for prefix in ["IMG=", "DATA_DISK=", "RELEASE_DISK=", "PWD="] {
        assert!(
            qemu_lines.iter().filter(|l| l.starts_with(prefix)).count() == 3,
            "{prefix}: {qemu}"
        );
    }
    assert!(
        qemu_lines
            .iter()
            .any(|l| l.starts_with("IMG=") && l.ends_with("/state/run/wsos.img")),
        "{qemu}"
    );
    assert!(
        qemu_lines
            .iter()
            .any(|l| l.starts_with("DATA_DISK=") && l.ends_with("/state/data.img")),
        "{qemu}"
    );
    assert!(
        qemu_lines
            .iter()
            .any(|l| l.starts_with("RELEASE_DISK=") && l.ends_with("/state/run/releases.img")),
        "{qemu}"
    );
    assert!(
        qemu_lines
            .iter()
            .any(|l| l.starts_with("PWD=") && l.ends_with("/repo")),
        "{qemu}"
    );
    let ssh_calls = fs::read_to_string(dir.join("ssh-calls")).unwrap();
    assert!(
        ssh_calls.lines().any(|l| l.ends_with(" release confirm")),
        "{ssh_calls}"
    );
}

#[cfg(unix)]
#[test]
fn dev_validation_errors_happen_before_qemu() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    let manifest = "[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\nport = 3000\n";
    dev_scratch(dir, manifest);
    fs::write(
        dir.join("bad.toml"),
        "[program.app]\ncommand = [\"/bin/app\"]\nport = \"x\"\n",
    )
    .unwrap();
    fs::write(
        dir.join("overflow.toml"),
        "[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\nport = 65000\n",
    )
    .unwrap();
    fs::create_dir_all(dir.join("empty-repo")).unwrap();
    fs::create_dir_all(dir.join("repo2/tools")).unwrap();
    write_exec(&dir.join("repo2/tools/qemu.sh"), "#!/bin/sh\nexit 0\n");
    fs::create_dir_all(dir.join("emptybin")).unwrap();
    write_exec(
        &dir.join("fail-tool"),
        "#!/bin/sh\necho 'image tool failed' >&2\nexit 3\n",
    );

    let base_args = [
        "dev",
        "--manifest",
        "wsos.toml",
        "--base",
        "base",
        "--app",
        "app",
        "--dir",
        "state",
    ];

    let out = wsos(
        dir,
        &[
            "dev",
            "--manifest",
            "bad.toml",
            "--base",
            "base",
            "--app",
            "app",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("bad.toml:"), "{err}");

    let out = wsos(
        dir,
        &[
            "dev",
            "--manifest",
            "wsos.toml",
            "--base",
            "base",
            "--app",
            "missing",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--app: no directory missing"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = wsos(
        dir,
        &[
            "dev",
            "--manifest",
            "wsos.toml",
            "--base",
            "missing",
            "--app",
            "app",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--base: no directory or archive missing"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = wsos_env(dir, &base_args, &[("WSOS_DEV_CONSOLE_TIMEOUT", "x")]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("WSOS_DEV_CONSOLE_TIMEOUT: expected a positive number of seconds"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = wsos_env(
        dir,
        &["dev", "--app", "app", "--dir", "state"],
        &[
            ("WSOS_MANIFEST", "env-missing.toml"),
            ("WSOS_BASE", "base"),
            ("WSOS_LISTEN", "0.0.0.0"),
            ("WSOS_MEMORY", "1G"),
            ("WSOS_SMP", "4"),
            ("WSOS_PORT_OFFSET", "7000"),
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("env-missing.toml"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = wsos_env(
        dir,
        &[
            "dev",
            "--manifest",
            "wsos.toml",
            "--base",
            "base",
            "--app",
            "app",
        ],
        &[("WSOS_SMP", "x")],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--smp: expected a number, got x"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = wsos_env(
        dir,
        &[
            "dev",
            "--manifest",
            "wsos.toml",
            "--base",
            "base",
            "--app",
            "app",
        ],
        &[("WSOS_PORT_OFFSET", "y")],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--port-offset: expected a number, got y"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let path = dir.join("emptybin");
    let out = wsos_env(
        dir,
        &[
            "dev",
            "--manifest",
            "wsos.toml",
            "--base",
            "base",
            "--app",
            "app",
            "--dir",
            "state",
            "--net",
            "lab",
        ],
        &[("PATH", path.to_str().unwrap())],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--net lab: Python 3 is required on PATH"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let empty_repo = dir.join("empty-repo");
    let out = wsos_env(
        dir,
        &base_args,
        &[("WSOS_REPO", empty_repo.to_str().unwrap())],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("no tools/qemu.sh"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = wsos(
        dir,
        &[
            "dev",
            "--manifest",
            "overflow.toml",
            "--base",
            "base",
            "--app",
            "app",
            "--port-offset",
            "1000",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("port 65000 + --port-offset 1000 is above 65535"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let repo2 = dir.join("repo2");
    let out = wsos_env(dir, &base_args, &[("WSOS_REPO", repo2.to_str().unwrap())]);
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("no tools/build.sh"), "{err}");
    assert!(err.contains("WSOS_KERNEL"), "{err}");

    let kernel = dir.join("kernel");
    let fail_tool = dir.join("fail-tool");
    let path = format!("{}:/usr/bin:/bin", dir.join("bin").display());
    let out = wsos_env(
        dir,
        &base_args,
        &[
            ("WSOS_REPO", repo2.to_str().unwrap()),
            ("WSOS_KERNEL", kernel.to_str().unwrap()),
            ("WSOS_IMAGE_TOOL", fail_tool.to_str().unwrap()),
            ("PATH", path.as_str()),
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("image build failed"), "{err}");
}

#[cfg(unix)]
#[test]
fn dev_test_machine_reports_boot_restarts_with_fake_qemu() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    let manifest = "[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"bun\"\nport = 3000\n";
    dev_scratch(dir, manifest);
    write_exec(
        &dir.join("repo/tools/qemu.sh"),
        "#!/bin/sh\nprintf '%s\\n' \"$QMP_ADDRESS\" >> \"$WSOS_TEST_DIR/qemu-qmp\"\nexit 0\n",
    );
    write_exec(
        &dir.join("bin/ssh"),
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$WSOS_TEST_DIR/ssh-calls\"\nexit 1\n",
    );
    let repo = dir.join("repo");
    let kernel = dir.join("kernel");
    let image = dir.join("image-tool");
    let path = format!("{}:/usr/bin:/bin", dir.join("bin").display());
    let envs = vec![
        ("WSOS_REPO", repo.to_str().unwrap()),
        ("WSOS_KERNEL", kernel.to_str().unwrap()),
        ("WSOS_IMAGE_TOOL", image.to_str().unwrap()),
        ("WSOS_TEST_DIR", dir.to_str().unwrap()),
        ("PATH", path.as_str()),
    ];
    let args = [
        "dev",
        "test",
        "--manifest",
        "wsos.toml",
        "--base",
        "base",
        "--app",
        "app",
        "--dir",
        "state",
        "--quick",
    ];
    let out = wsos_env(dir, &args, &envs);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("FAIL  start"), "{stdout}");
    assert!(
        stdout.contains("QEMU exited before the console three times"),
        "{stdout}"
    );
    assert!(
        stdout.contains("machine scenarios: 0 passed, 1 failed"),
        "{stdout}"
    );
    assert!(
        stdout.contains("session summary (wsos dev report):"),
        "{stdout}"
    );
    let qmp = fs::read_to_string(dir.join("qemu-qmp")).unwrap();
    let qmp: Vec<&str> = qmp.lines().collect();
    let place = qmp[0].strip_prefix("unix:").expect("a socket, not a port");
    assert_eq!(qmp, [qmp[0]; 3]);
    assert!(!Path::new(place).parent().unwrap().exists(), "{place} is left");
    assert_eq!(
        fs::metadata(dir.join("state/test/data.img")).unwrap().len(),
        4 * 1024 * 1024 * 1024
    );
    assert!(dir.join("state/test/console.log").is_file());
}

#[cfg(unix)]
#[test]
fn dev_test_machine_quick_scenarios_pass_with_fake_qmp() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    setup_fake_machine(dir, TEST_MANIFEST);
    let verify = dir.join("verify.sh");
    let verify = verify.to_str().unwrap();
    let out = dev_test_run(
        dir,
        &["--quick", "--check", "/healthz", "--verify", verify],
        &[],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    for name in ["start", "reset", "kill", "reboot", "link"] {
        assert!(stdout.contains(&format!("ok    {name}")), "{stdout}");
    }
    assert!(
        stdout.contains("machine scenarios: 5 passed, 0 failed"),
        "{stdout}"
    );
    assert!(stdout.contains("--verify ok"), "{stdout}");
    let verify_calls = fs::read_to_string(dir.join("verify-calls")).unwrap();
    assert_eq!(verify_calls.lines().count(), 5, "{verify_calls}");
    assert!(
        verify_calls
            .lines()
            .all(|line| line == "http://127.0.0.1:12000/healthz 9022"),
        "{verify_calls}"
    );
    let curl_calls = fs::read_to_string(dir.join("curl-calls")).unwrap();
    assert!(
        curl_calls.contains("http://127.0.0.1:12000/healthz"),
        "{curl_calls}"
    );
    let actions = fs::read_to_string(dir.join("actions")).unwrap();
    for action in ["reset", "reboot", "quit"] {
        assert!(
            actions.lines().any(|line| line == action),
            "{actions}"
        );
    }
}

/// Архив с файлами `имя → содержимое` без записей каталогов.
#[cfg(unix)]
fn tar_of(dir: &Path, name: &str, files: &[(&str, &str)]) {
    let root = dir.join(format!("{name}.d"));
    let mut tar = Command::new("tar");
    tar.current_dir(dir).arg("-cf").arg(format!("{name}.tar")).arg("-C").arg(&root);
    for (path, text) in files {
        let at = root.join(path);
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        fs::write(at, text).unwrap();
        tar.arg(path);
    }
    assert!(tar.status().unwrap().success());
}

#[cfg(unix)]
fn drill_run(dir: &Path, extra_args: &[&str], extra_envs: &[(&str, &str)]) -> Output {
    let mut args = vec!["drill"];
    args.extend_from_slice(extra_args);
    args.extend(["--manifest", "wsos.toml", "--base", "base", "--app", "app", "--dir", "state"]);
    wsos_env_owned(dir, &args, &fake_machine_envs(dir, extra_envs))
}

#[cfg(unix)]
#[test]
fn drill_restores_a_copy_and_leaves_no_data() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    setup_fake_machine(dir, TEST_MANIFEST);
    tar_of(dir, "copy", &[(".wsos/ssh_keys", "server key"), (".apps/app/a.db", "rows")]);
    let verify = dir.join("verify.sh");
    let out = drill_run(dir, &["copy.tar", "--check", "/orders", "--verify", verify.to_str().unwrap()], &[]);
    let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0), "stdout: {stdout}\nstderr: {stderr}");
    assert!(stdout.contains("the copy works: http://127.0.0.1:12500/orders"), "{stdout}");
    assert!(stdout.contains("--verify ok"), "{stdout}");
    assert!(stderr.contains("app 1 files, 1 KiB; 1 system files"), "{stderr}");
    let sent = Command::new("tar").arg("-tf").arg(dir.join("imported-volume")).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&sent.stdout), ".apps/app/a.db\n");
    // Ни данных, ни секретов на этом компьютере не осталось, лог — остался.
    for name in ["data.img", "releases.img", "wsos.img", "ramdisk"] {
        assert!(!dir.join("state/drill").join(name).exists(), "{name}");
    }
    assert!(dir.join("state/drill/console.log").is_file());
}

/// Две копии: программы стоят, пока на месте не обе, потом чистая загрузка.
#[cfg(unix)]
#[test]
fn drill_holds_programs_between_two_copies() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    setup_fake_machine(dir, &format!("{TEST_MANIFEST}db = true\n"));
    tar_of(dir, "data", &[(".apps/app/a", "x")]);
    tar_of(dir, "db", &[("app/a.db", "rows")]);
    tar_of(dir, "other", &[("side/a.db", "rows")]);
    let out = drill_run(dir, &["data.tar"], &[]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr.contains("app keeps files in /db: name its copy with --db"), "{stderr}");
    let out = drill_run(dir, &["data.tar", "--db", "other.tar"], &[]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr.contains("other.tar: no files of app"), "{stderr}");
    assert!(!dir.join("ssh-calls").exists(), "refused before the machine starts");

    let out = drill_run(dir, &["data.tar", "--db", "db.tar"], &[]);
    let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0), "stdout: {stdout}\nstderr: {stderr}");
    assert!(stdout.contains("only this page was asked"), "{stdout}");
    let calls = fs::read_to_string(dir.join("ssh-calls")).unwrap();
    let steps: Vec<&str> = calls
        .lines()
        .filter_map(|l| l.split_once("wsos@127.0.0.1 "))
        .map(|(_, c)| c)
        .filter(|c| !["uptime", "db", "metrics --json"].contains(c))
        .collect();
    assert_eq!(
        steps,
        [
            "quarantine app",
            "db import --replace",
            "volume import --replace",
            "quarantine lift app --same-release",
            "reboot",
        ]
    );
    assert!(!dir.join("state/drill/db.img").exists());
}

/// `/files` загружается без перезагрузки: программы стоят и ради неё одной.
#[cfg(unix)]
#[test]
fn drill_holds_programs_while_files_load() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    setup_fake_machine(dir, &format!("{TEST_MANIFEST}files = true\n"));
    tar_of(dir, "data", &[(".apps/app/a", "x")]);
    tar_of(dir, "files", &[("app/logo", "logo")]);
    let out = drill_run(dir, &["data.tar", "--files", "files.tar"], &[]);
    let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0), "stdout: {stdout}\nstderr: {stderr}");
    assert_eq!(fs::read(dir.join("imported-files")).unwrap(), fs::read(dir.join("files.tar")).unwrap());
    let calls = fs::read_to_string(dir.join("ssh-calls")).unwrap();
    let steps: Vec<&str> = calls
        .lines()
        .filter_map(|l| l.split_once("wsos@127.0.0.1 "))
        .map(|(_, c)| c)
        .filter(|c| !["uptime", "files", "metrics --json"].contains(c))
        .collect();
    assert_eq!(
        steps,
        [
            "quarantine app",
            "files import",
            "volume import --replace",
            "quarantine lift app --same-release",
            "reboot",
        ]
    );
    assert!(!dir.join("state/drill/files.img").exists());
}

#[cfg(unix)]
#[test]
fn drill_fails_when_the_application_does_not_work() {
    for (envs, expected) in [
        (&[("WSOS_FAKE_HTTP_STATUS", "502"), ("WSOS_DEV_APP_TIMEOUT", "1")][..], "last status 502"),
        (&[("WSOS_FAKE_IMPORT_FAIL", "out of memory for files")][..], "--memory gives the machine more"),
        (&[("WSOS_FAKE_VERIFY_FAIL", "1")][..], "--verify: exit status: 1"),
    ] {
        let scratch = Scratch::new();
        let dir = &scratch.0;
        setup_fake_machine(dir, TEST_MANIFEST);
        tar_of(dir, "copy", &[(".apps/app/a.db", "rows")]);
        let verify = dir.join("verify.sh");
        let out = drill_run(dir, &["copy.tar", "--verify", verify.to_str().unwrap()], envs);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains("the copy does NOT work: "), "{stderr}");
        assert!(stderr.contains(expected), "{expected}: {stderr}");
        assert!(!dir.join("state/drill/data.img").exists());
    }
}

#[cfg(unix)]
#[test]
fn dev_test_machine_full_powerdown_and_crash_loop() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    setup_fake_machine(dir, TEST_MANIFEST);
    let out = dev_test_run(
        dir,
        &["--only", "powerdown,crash-loop"],
        &[("WSOS_FAKE_RECOVERY_AT", "3")],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(stdout.contains("ok    powerdown"), "{stdout}");
    assert!(stdout.contains("ok    crash-loop"), "{stdout}");
    assert!(
        stdout.contains("1 reset(s), log: recovery mode: 3 crashed boots in the last hour"),
        "{stdout}"
    );
    assert!(
        stdout.contains("machine scenarios: 3 passed, 0 failed"),
        "{stdout}"
    );
    let actions = fs::read_to_string(dir.join("actions")).unwrap();
    for action in ["powerdown", "reset", "quit"] {
        assert!(
            actions.lines().any(|line| line == action),
            "{actions}"
        );
    }
}

#[cfg(unix)]
#[test]
fn dev_test_machine_pause_scenario() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    setup_fake_machine(dir, TEST_MANIFEST);
    let out = dev_test_run(dir, &["--only", "pause"], &[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(stdout.contains("ok    pause"), "{stdout}");
    assert!(
        stdout.contains("machine scenarios: 2 passed, 0 failed"),
        "{stdout}"
    );
}

#[cfg(unix)]
#[test]
fn dev_test_machine_start_timeouts_and_console_errors() {
    let cases: &[(&str, &[(&str, &str)], &str)] = &[
        (
            "no-answer",
            &[("WSOS_FAKE_HTTP_FAIL", "1"), ("WSOS_DEV_APP_TIMEOUT", "1")],
            "the app did not answer within 1 s (no answer)",
        ),
        (
            "last-status",
            &[
                ("WSOS_FAKE_HTTP_STATUS", "503"),
                ("WSOS_DEV_APP_TIMEOUT", "1"),
            ],
            "the app did not answer within 1 s (last status 503)",
        ),
        (
            "qemu-exits",
            &[
                ("WSOS_FAKE_HTTP_FAIL", "1"),
                ("WSOS_FAKE_EXIT_AFTER_READY", "1"),
            ],
            "QEMU exited while waiting for the app",
        ),
        (
            "console-timeout",
            &[
                ("WSOS_FAKE_PROBE_FAIL", "1"),
                ("WSOS_DEV_CONSOLE_TIMEOUT", "1"),
            ],
            "the console did not answer within 1 s",
        ),
    ];
    for (label, envs, expected) in cases {
        let scratch = Scratch::new();
        let dir = &scratch.0;
        setup_fake_machine(dir, TEST_MANIFEST);
        let out = dev_test_run(dir, &["--quick"], envs);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{label}: stdout: {stdout}\nstderr: {stderr}"
        );
        assert!(stdout.contains("FAIL  start"), "{label}: {stdout}");
        assert!(
            stdout.contains(expected) || stderr.contains(expected),
            "{label}: expected {expected:?}\nstdout: {stdout}\nstderr: {stderr}"
        );
    }
}

#[cfg(unix)]
#[test]
fn dev_test_machine_settled_errors_and_verify_failure() {
    let cases: &[(&str, &[(&str, &str)], &str)] = &[
        (
            "bad-after-first",
            &[("WSOS_FAKE_HTTP_BAD_AFTER_FIRST", "1")],
            "after recovery: responses [503, 503, 503, 503, 503, 503, 503, 503, 503, 503] out of 10",
        ),
        (
            "no-mount",
            &[("WSOS_FAKE_NO_MOUNT", "1")],
            "volume not mounted after boot (no \"mounted on /data\" in the log)",
        ),
        (
            "vol-errors",
            &[("WSOS_FAKE_VOL_ERRORS", "1")],
            "volume errors: vol_errors=1",
        ),
    ];
    for (label, envs, expected) in cases {
        let scratch = Scratch::new();
        let dir = &scratch.0;
        setup_fake_machine(dir, TEST_MANIFEST);
        let out = dev_test_run(dir, &["--quick"], envs);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{label}: stdout: {stdout}\nstderr: {stderr}"
        );
        assert!(stdout.contains("FAIL  start"), "{label}: {stdout}");
        assert!(
            stdout.contains(expected),
            "{label}: expected {expected:?}: {stdout}\n{stderr}"
        );
    }

    let scratch = Scratch::new();
    let dir = &scratch.0;
    setup_fake_machine(dir, TEST_MANIFEST);
    let verify = dir.join("verify.sh");
    let verify = verify.to_str().unwrap();
    let out = dev_test_run(
        dir,
        &["--quick", "--verify", verify],
        &[("WSOS_FAKE_VERIFY_FAIL", "1")],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(stdout.contains("FAIL  start"), "{stdout}");
    assert!(stdout.contains("--verify: exit status: 1"), "{stdout}");

    let missing = dir.join("no-such-verify");
    let out = dev_test_run(
        dir,
        &["--quick", "--verify", missing.to_str().unwrap()],
        &[],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(stdout.contains("FAIL  start"), "{stdout}");
    assert!(stdout.contains("--verify:"), "{stdout}");
}

#[cfg(unix)]
#[test]
fn dev_test_machine_scenario_error_paths() {
    let cases: &[(&str, &[&str], &[(&str, &str)], &str)] = &[
        (
            "no-crash-count",
            &["--only", "reset"],
            &[("WSOS_FAKE_NO_CRASH_COUNT", "1")],
            "cause not visible: the boot was not counted as a crash",
        ),
        (
            "powerdown-counted",
            &["--only", "powerdown"],
            &[("WSOS_FAKE_CRASHES_AFTER_REBOOT", "1")],
            "a clean stop was counted as a crash: boot_crashes_hour 0 -> 1",
        ),
        (
            "powerdown-no-line",
            &["--only", "powerdown"],
            &[("WSOS_FAKE_NO_STOP_LINE", "1")],
            "no \"clean stop done\" in the log",
        ),
        (
            "crash-loop-no-recovery",
            &["--only", "crash-loop"],
            &[],
            "6 resets in a row and no recovery mode",
        ),
        (
            "crash-loop-metric-only",
            &["--only", "crash-loop"],
            &[("WSOS_FAKE_RECOVERY_METRIC_ONLY", "1")],
            "recovery mode without a log line",
        ),
        (
            "crash-loop-no-pause-over",
            &["--only", "crash-loop"],
            &[
                ("WSOS_FAKE_RECOVERY_AT", "2"),
                ("WSOS_FAKE_NO_PAUSE_OVER", "1"),
            ],
            "programs started without \"recovery pause over\"",
        ),
        (
            "fail-after-reset-skips",
            &["--only", "reset,kill"],
            &[("WSOS_FAKE_FAIL_AFTER_RESET", "1")],
            "the machine did not come up: remaining scenarios skipped",
        ),
    ];
    for (label, args, envs, expected) in cases {
        let scratch = Scratch::new();
        let dir = &scratch.0;
        setup_fake_machine(dir, TEST_MANIFEST);
        let out = dev_test_run(dir, args, envs);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{label}: stdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            stdout.contains(expected) || stderr.contains(expected),
            "{label}: expected {expected:?}\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            stdout.contains("FAIL  start") || stdout.contains("ok    start"),
            "{label}: {stdout}"
        );
        if *label == "fail-after-reset-skips" {
            assert!(stdout.contains("FAIL  reset"), "{label}: {stdout}");
            assert!(!stdout.contains("kill"), "{label}: {stdout}");
            assert!(
                stdout.contains("machine scenarios: 1 passed, 1 failed"),
                "{label}: {stdout}"
            );
        }
    }

    let scratch = Scratch::new();
    let dir = &scratch.0;
    setup_fake_machine(dir, TEST_MANIFEST);
    let out = dev_test_run(dir, &["--only", "no-such"], &[]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr.contains("--only: no scenario matched (see --list)"),
        "{stderr}"
    );
}

#[cfg(unix)]
#[test]
fn wsos_scenarios_run_pass_fail_red_skip_and_direct() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    fs::create_dir_all(dir.join("tools")).unwrap();
    fs::write(dir.join("tools/qemu.sh"), "").unwrap();
    fs::write(
        dir.join("tools/scenarios.txt"),
        "# comment\n\
         ok-scn quick data - tools/ok.sh\n\
         fail-scn quick data P1 tools/fail.sh\n\
         red-scn quick,red data R4 tools/red.sh\n\
         skip-scn quick data - tools/skip.sh\n\
         direct-scn full cause N10 tools/direct\n",
    )
    .unwrap();
    fs::write(dir.join("tools/ok.sh"), "#!/bin/sh\necho ok\n").unwrap();
    fs::write(
        dir.join("tools/fail.sh"),
        "#!/bin/sh\necho 'failure output'\nexit 3\n",
    )
    .unwrap();
    fs::write(
        dir.join("tools/red.sh"),
        "#!/bin/sh\necho 'expected failure'\nexit 1\n",
    )
    .unwrap();
    fs::write(
        dir.join("tools/skip.sh"),
        "#!/bin/sh\necho 'SKIP: missing dependency'\n",
    )
    .unwrap();
    write_exec(&dir.join("tools/direct"), "#!/bin/sh\necho direct\n");
    let repo = dir.to_str().unwrap();
    let envs = [("WSOS_REPO", repo)];

    let out = wsos_env(dir, &["dev", "test", "--wsos", "--quick"], &envs);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("ok    ok-scn"), "{text}");
    assert!(text.contains("FAIL  fail-scn"), "{text}");
    assert!(text.contains("failure output"), "{text}");
    assert!(text.contains("red   red-scn"), "{text}");
    assert!(text.contains("expected to fail"), "{text}");
    assert!(text.contains("SKIP  skip-scn"), "{text}");
    assert!(text.contains("SKIP: missing dependency"), "{text}");
    assert!(
        text.contains("WS-OS scenarios: 1 passed, 1 failed, 1 expected red, 1 skipped;"),
        "{text}"
    );
    assert!(text.contains("logs in "), "{text}");

    let out = wsos_env(
        dir,
        &["dev", "test", "--wsos", "--only", "direct-scn"],
        &envs,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("ok    direct-scn"), "{text}");
    assert!(
        text.contains("WS-OS scenarios: 1 passed, 0 failed, 0 expected red, 0 skipped;"),
        "{text}"
    );

    let out = wsos_env(
        dir,
        &["dev", "test", "--wsos", "--list", "--only", "P1"],
        &envs,
    );
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("fail-scn"), "{text}");
    assert!(!text.contains("ok-scn"), "{text}");

    let out = wsos_env(dir, &["dev", "test", "--wsos", "--only", "no-such"], &envs);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--only: no scenario matched (see --list)"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = wsos_env(dir, &["dev", "test", "--wsos", "--only", "имя"], &envs);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("names are Latin"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let catalog = fs::read_to_string(dir.join("tools/scenarios.txt")).unwrap();
    fs::write(dir.join("tools/scenarios.txt"), "only-two-fields quick\n").unwrap();
    let out = wsos_env(dir, &["dev", "test", "--wsos", "--list"], &envs);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("scenarios.txt"), "{stderr}");
    assert!(
        stderr.contains("expected NAME SETS BLOCK FINDINGS COMMAND"),
        "{stderr}"
    );
    fs::write(
        dir.join("tools/scenarios.txt"),
        format!("{catalog}missing-cmd full data - tools/no-such-script\n"),
    )
    .unwrap();
    let out = wsos_env(dir, &["dev", "test", "--wsos", "--only", "missing-cmd"], &envs);
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("FAIL  missing-cmd"), "{text}");
    assert!(text.contains("no-such-script"), "{text}");

    fs::write(
        dir.join("tools/badlog.sh"),
        "#!/bin/sh\nfor f in out/dev-test/*/bad-log.log; do rm -f \"$f\"; mkdir \"$f\"; done\n",
    )
    .unwrap();
    fs::write(
        dir.join("tools/scenarios.txt"),
        format!("{catalog}bad-log quick data - tools/badlog.sh\n"),
    )
    .unwrap();
    let out = wsos_env(dir, &["dev", "test", "--wsos", "--only", "bad-log"], &envs);
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("FAIL  bad-log"), "{text}");
    assert!(text.contains("bad-log.log"), "{text}");
}

#[cfg(unix)]
#[test]
fn console_env_options_and_logs_fixture() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    fs::create_dir_all(dir.join("bin")).unwrap();
    write_exec(
        &dir.join("bin/ssh"),
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$WSOS_CALLS\"\nexit 0\n",
    );
    fs::write(dir.join("key"), "key").unwrap();
    let known = dir.join("known_hosts");
    fs::write(&known, "kh").unwrap();
    let cfg = dir.join("cfg");
    fs::create_dir_all(cfg.join("wsos/ssh")).unwrap();
    let cfg_known = cfg.join("wsos/ssh/known_hosts");
    fs::write(&cfg_known, "kh").unwrap();
    let calls = dir.join("calls");
    let path = format!("{}:/usr/bin:/bin", dir.join("bin").display());
    let key = dir.join("key");
    let envs = vec![
        ("PATH", path.as_str()),
        ("WSOS_CALLS", calls.to_str().unwrap()),
        ("WSOS_SSH_KEY", key.to_str().unwrap()),
        ("WSOS_SSH_PORT", "2233"),
        ("WSOS_KNOWN_HOSTS", known.to_str().unwrap()),
    ];
    let out = wsos_env(dir, &["status", "host"], &envs);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let logged = fs::read_to_string(&calls).unwrap();
    let lines: Vec<_> = logged.lines().collect();
    assert_eq!(lines.len(), 2, "{logged}");
    assert!(lines[0].ends_with("host release"), "{logged}");
    assert!(lines[1].ends_with("host ps"), "{logged}");
    assert!(lines[0].contains("-p 2233"), "{logged}");
    assert!(lines[0].contains("-i "), "{logged}");
    assert!(lines[0].contains(&key.display().to_string()), "{logged}");
    assert!(lines[0].contains("IdentitiesOnly=yes"), "{logged}");
    assert!(
        lines[0].contains(&format!("UserKnownHostsFile={}", known.display())),
        "{logged}"
    );

    fs::write(&calls, "").unwrap();
    let envs = vec![
        ("PATH", path.as_str()),
        ("WSOS_CALLS", calls.to_str().unwrap()),
        ("XDG_CONFIG_HOME", cfg.to_str().unwrap()),
        ("HOME", ""),
        ("APPDATA", ""),
    ];
    let out = wsos_env(dir, &["logs", "host"], &envs);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let logged = fs::read_to_string(&calls).unwrap();
    assert!(logged.trim_end().ends_with("host log -f"), "{logged}");
    assert!(
        logged.contains(&format!("UserKnownHostsFile={}", cfg_known.display())),
        "{logged}"
    );

    fs::write(&calls, "").unwrap();
    let out = wsos_env(dir, &["logs", "host", "20"], &envs);
    assert!(out.status.success());
    let logged = fs::read_to_string(&calls).unwrap();
    assert!(logged.trim_end().ends_with("host log 20"), "{logged}");
}

#[cfg(unix)]
#[test]
fn deploy_uses_config_key_and_reports_errors() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    fs::create_dir_all(dir.join("bin")).unwrap();
    fs::create_dir_all(dir.join("app")).unwrap();
    fs::create_dir_all(dir.join("base")).unwrap();
    fs::write(dir.join("app/a"), "a").unwrap();
    fs::write(dir.join("base/b"), "b").unwrap();
    fs::write(dir.join("site.img"), "site").unwrap();
    fs::write(dir.join("wsos.toml"), "").unwrap();
    write_exec(
        &dir.join("bin/ssh"),
        r#"#!/bin/sh
printf '%s\n' "$*" >> "$WSOS_CALLS"
case "$*" in
  *" release set --live") /bin/cat > "$WSOS_UPLOAD"; echo staged ;;
  *" release confirm") echo confirmed ;;
  *" fixture release --json") cat "$WSOS_STATE" 2>/dev/null || true ;;
  *" fixture release manifest") cat "$WSOS_RUNNING" 2>/dev/null || echo ok ;;
  *) echo ok ;;
esac
"#,
    );
    success(dir, &["keys", "--dir", "dev"]);
    let cfg = dir.join("cfg");
    fs::create_dir_all(cfg.join("wsos/release")).unwrap();
    fs::copy(
        dir.join("dev/keys/release_ed25519"),
        cfg.join("wsos/release/ed25519"),
    )
    .unwrap();
    let calls = dir.join("calls");
    let upload = dir.join("upload");
    let state = dir.join("state.txt");
    let running = dir.join("running.toml");
    let path = format!("{}:/usr/bin:/bin", dir.join("bin").display());
    let envs = vec![
        ("PATH", path.as_str()),
        ("WSOS_CALLS", calls.to_str().unwrap()),
        ("WSOS_UPLOAD", upload.to_str().unwrap()),
        ("WSOS_STATE", state.to_str().unwrap()),
        ("WSOS_RUNNING", running.to_str().unwrap()),
        ("XDG_CONFIG_HOME", cfg.to_str().unwrap()),
    ];
    let deploy_args = [
        "deploy",
        "--untested",
        "fixture",
        "--manifest",
        "wsos.toml",
        "--app",
        "app",
        "--base",
        "base",
        "--site",
        "site.img",
        "--live",
        "--work",
        "work",
    ];
    let out = wsos_env(dir, &deploy_args, &envs);
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "staged\n");
    let work = dir.join("work");
    for name in ["release.img", "release.img.sig", "release.img.base"] {
        assert!(work.join(name).is_file(), "{name}");
    }
    let uploaded: Vec<_> = ["release.img.sig", "release.img", "release.img.base"]
        .into_iter()
        .flat_map(|name| fs::read(work.join(name)).unwrap())
        .collect();
    assert_eq!(fs::read(&upload).unwrap(), uploaded);
    let logged = fs::read_to_string(&calls).unwrap();
    assert!(
        logged.lines().any(|l| l.ends_with("release set --live")),
        "{logged}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("base ") && stderr.contains(" is new:"),
        "{stderr}"
    );
    let short = stderr
        .lines()
        .find_map(|l| l.split("; base ").nth(1))
        .and_then(|r| r.split_whitespace().next())
        .expect("base short hash")
        .to_string();

    fs::write(&state, format!("{{\"schema\":1,\"base\":\"{short}\"}}\n")).unwrap();
    fs::write(&upload, "").unwrap();
    let out = wsos_env(dir, &deploy_args, &envs);
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&format!("base {short} is already on the server")),
        "{stderr}"
    );
    let uploaded: Vec<_> = ["release.img.sig", "release.img"]
        .into_iter()
        .flat_map(|name| fs::read(work.join(name)).unwrap())
        .collect();
    assert_eq!(fs::read(&upload).unwrap(), uploaded);

    // Настройка машины, о которой новый манифест молчит: отказ до подписи.
    fs::write(&running, "audit = true\nssh_allow = [\"203.0.113.0/24\"]\n").unwrap();
    fs::remove_file(&upload).unwrap();
    let out = wsos_env(dir, &deploy_args, &envs);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("\naudit = true\nssh_allow = [\"203.0.113.0/24\"]\n") && stderr.contains("--drop-settings"),
        "{stderr}"
    );
    assert!(!upload.exists());
    // И с ключом, которого этот wsos не знает: права не сравнить, настройки — да.
    fs::write(&running, "future_key = 1\nssh_port = 2222\n").unwrap();
    let out = wsos_env(dir, &deploy_args, &envs);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.code() == Some(1) && stderr.contains("\nssh_port = 2222\n"), "{stderr}");
    assert!(!upload.exists());
    let agreed = [deploy_args.as_slice(), &["--drop-settings"]].concat();
    let out = wsos_env(dir, &agreed, &envs);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    fs::remove_file(&running).unwrap();
    // Сервер манифеста не показал: сравнить не с чем, и об этом сказано.
    let out = wsos_env(dir, &deploy_args, &envs);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && stderr.contains("loses settings of the machine"), "{stderr}");

    fs::write(
        dir.join("bad.toml"),
        "[program.app]\ncommand = [\"/bin/app\"]\nport = \"x\"\n",
    )
    .unwrap();
    let key = dir.join("dev/keys/release_ed25519");
    let out = wsos_env(
        dir,
        &[
            "deploy",
            "--untested",
            "fixture",
            "--manifest",
            "bad.toml",
            "--app",
            "app",
            "--base",
            "base",
            "--key",
            key.to_str().unwrap(),
            "--live",
            "--work",
            "work-bad",
        ],
        &[("PATH", path.as_str())],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("manifest bad.toml has an error: line "),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = wsos_env(
        dir,
        &[
            "deploy",
            "--untested",
            "fixture",
            "--manifest",
            "wsos.toml",
            "--app",
            "app",
            "--base",
            "missing",
            "--key",
            key.to_str().unwrap(),
            "--live",
            "--work",
            "work",
        ],
        &[("PATH", path.as_str())],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--base: no directory or archive missing"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = wsos_env(
        dir,
        &[
            "deploy",
            "--untested",
            "fixture",
            "--manifest",
            "wsos.toml",
            "--app",
            "app",
            "--base",
            "base",
            "--site",
            "missing.img",
            "--key",
            key.to_str().unwrap(),
            "--live",
            "--work",
            "work",
        ],
        &[("PATH", path.as_str())],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("missing.img"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let no_key = [
        "deploy",
        "--untested",
        "fixture",
        "--manifest",
        "wsos.toml",
        "--app",
        "app",
        "--base",
        "base",
        "--live",
        "--work",
        "work",
    ];
    let out = wsos_env(
        dir,
        &no_key,
        &[("HOME", ""), ("XDG_CONFIG_HOME", ""), ("APPDATA", "")],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("no signing key: pass --key or set WSOS_RELEASE_KEY"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let empty_cfg = dir.join("empty-cfg");
    fs::create_dir(&empty_cfg).unwrap();
    let out = wsos_env(
        dir,
        &no_key,
        &[("XDG_CONFIG_HOME", empty_cfg.to_str().unwrap())],
    );
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("no signing key "), "{err}");
    assert!(err.contains("wsos/release/ed25519"), "{err}");

    let out = wsos(
        dir,
        &[
            "deploy",
            "--untested",
            "fixture",
            "--manifest",
            "wsos.toml",
            "--app",
            "app",
            "--base",
            "base",
            "--live",
            "--no-reboot",
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--live and --no-reboot cannot be combined"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = wsos(
        dir,
        &[
            "deploy",
            "--untested",
            "fixture",
            "--manifest",
            "wsos.toml",
            "--app",
            "app",
            "--base",
            "base",
            "--exclusive",
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--exclusive needs --live"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(unix)]
#[test]
fn console_failures_and_report_probe_errors() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    fs::create_dir_all(dir.join("bin")).unwrap();
    fs::create_dir_all(dir.join("app")).unwrap();
    fs::create_dir_all(dir.join("base")).unwrap();
    fs::write(dir.join("app/a"), "a").unwrap();
    fs::write(dir.join("base/b"), "b").unwrap();
    fs::write(dir.join("wsos.toml"), "").unwrap();
    write_exec(
        &dir.join("bin/ssh"),
        r#"#!/bin/sh
printf '%s\n' "$*" >> "$WSOS_CALLS"
case "$WSOS_FAKE_MODE" in
  silent-fail) exit 3 ;;
  text-fail) echo "release: denied"; exit 1 ;;
  probe-stderr) echo "connection refused" >&2; exit 1 ;;
  *) exit 0 ;;
esac
"#,
    );
    success(dir, &["keys", "--dir", "dev"]);
    let calls = dir.join("calls");
    let path = format!("{}:/usr/bin:/bin", dir.join("bin").display());
    let envs = |mode: &'static str| {
        vec![
            ("PATH", path.as_str()),
            ("WSOS_CALLS", calls.to_str().unwrap()),
            ("WSOS_FAKE_MODE", mode),
        ]
    };

    let out = wsos_env(dir, &["status", "fixture"], &envs("silent-fail"));
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("release: exit status: 3"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = wsos_env(dir, &["logs", "fixture"], &envs("silent-fail"));
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("log -f: exit status: 3"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let deploy_args = [
        "deploy",
        "--untested",
        "fixture",
        "--manifest",
        "wsos.toml",
        "--app",
        "app",
        "--base",
        "base",
        "--key",
        "dev/keys/release_ed25519",
        "--live",
        "--work",
        "work",
    ];
    let out = wsos_env(dir, &deploy_args, &envs("silent-fail"));
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("console fixture does not answer: uptime: exit status: 3"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = wsos_env(dir, &deploy_args, &envs("text-fail"));
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("console fixture does not answer: release: denied"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    fs::create_dir_all(dir.join("dev/run")).unwrap();
    fs::write(
        dir.join("dev/run/console.log"),
        "[1] user: app[1]: after start: 202 (futex)\n",
    )
    .unwrap();
    fs::write(dir.join("dev/run/ssh_port"), "2233\n").unwrap();
    let out = wsos_env(
        dir,
        &["dev", "report", "--dir", "dev"],
        &envs("silent-fail"),
    );
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("total:"));
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("live metrics unavailable: ssh: exit status: 3"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = wsos_env(
        dir,
        &["dev", "report", "--dir", "dev"],
        &envs("probe-stderr"),
    );
    assert_eq!(out.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("live metrics unavailable: connection refused"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = wsos_env(dir, &["backup", "fixture", "out.tar"], &envs("silent-fail"));
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("export failed: connection dropped"), "{err}");
    assert!(!dir.join("out.tar").exists());
    assert_eq!(unfinished(dir), 0);

    let out = wsos_env(dir, &["backup", "fixture", "missing/out.tar"], &envs(""));
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("out.tar."),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    fs::write(dir.join("bad.tar"), "not a tar archive").unwrap();
    let out = wsos_env(dir, &["restore", "fixture", "bad.tar"], &envs(""));
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("bad.tar"), "{err}");
}

#[test]
fn sign_verify_key_resolution_and_errors() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    fs::write(dir.join("release.bin"), b"payload").unwrap();
    success(dir, &["keys"]);
    let out = success(dir, &["sign", "release.bin"]);
    assert!(out.contains("release.bin.sig: signed with key "), "{out}");
    let out = success(
        dir,
        &[
            "verify",
            "release.bin",
            "--pub",
            ".wsos/keys/release_ed25519.pub",
        ],
    );
    assert!(out.contains("release.bin: signature is valid"), "{out}");

    fs::write(dir.join("custom.bin"), b"custom").unwrap();
    success(dir, &["sign", "custom.bin", "--namespace", "other-ns"]);
    let bad = wsos(
        dir,
        &[
            "verify",
            "custom.bin",
            "--pub",
            ".wsos/keys/release_ed25519.pub",
        ],
    );
    assert_eq!(bad.status.code(), Some(1));
    let out = success(
        dir,
        &[
            "verify",
            "custom.bin",
            "--pub",
            ".wsos/keys/release_ed25519.pub",
            "--namespace",
            "other-ns",
        ],
    );
    assert!(out.contains("signature is valid"), "{out}");
    fs::rename(dir.join("custom.bin.sig"), dir.join("alternate.sig")).unwrap();
    let missing_sig = wsos(
        dir,
        &[
            "verify",
            "custom.bin",
            "--pub",
            ".wsos/keys/release_ed25519.pub",
            "--namespace",
            "other-ns",
        ],
    );
    assert_eq!(missing_sig.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&missing_sig.stderr).contains("custom.bin.sig"),
        "{}",
        String::from_utf8_lossy(&missing_sig.stderr)
    );
    let out = success(
        dir,
        &[
            "verify",
            "custom.bin",
            "--pub",
            ".wsos/keys/release_ed25519.pub",
            "--namespace",
            "other-ns",
            "--sig",
            "alternate.sig",
        ],
    );
    assert!(out.contains("signature is valid"), "{out}");

    success(dir, &["keys", "--dir", "dev2"]);
    fs::write(dir.join("env.bin"), b"env").unwrap();
    let env_key = dir.join("dev2/keys/release_ed25519");
    let out = wsos_env(
        dir,
        &["sign", "env.bin"],
        &[("WSOS_RELEASE_KEY", env_key.to_str().unwrap())],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = success(
        dir,
        &[
            "verify",
            "env.bin",
            "--pub",
            "dev2/keys/release_ed25519.pub",
        ],
    );
    assert!(out.contains("signature is valid"), "{out}");

    let cfg = dir.join("cfg");
    fs::create_dir_all(cfg.join("wsos/release")).unwrap();
    fs::copy(&env_key, cfg.join("wsos/release/ed25519")).unwrap();
    let cfgwork = dir.join("cfgwork");
    fs::create_dir(&cfgwork).unwrap();
    fs::write(cfgwork.join("cfg.bin"), b"cfg").unwrap();
    let out = wsos_env(
        &cfgwork,
        &["sign", "cfg.bin"],
        &[
            ("XDG_CONFIG_HOME", cfg.to_str().unwrap()),
            ("HOME", ""),
            ("APPDATA", ""),
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pubkey = dir.join("dev2/keys/release_ed25519.pub");
    let verify = wsos(
        &cfgwork,
        &["verify", "cfg.bin", "--pub", pubkey.to_str().unwrap()],
    );
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );

    let empty = dir.join("empty");
    fs::create_dir(&empty).unwrap();
    fs::write(empty.join("f.bin"), b"f").unwrap();
    let none = wsos_env(
        &empty,
        &["sign", "f.bin"],
        &[("HOME", ""), ("XDG_CONFIG_HOME", ""), ("APPDATA", "")],
    );
    assert_eq!(none.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&none.stderr)
            .contains("no signing key: pass --key or set WSOS_RELEASE_KEY"),
        "{}",
        String::from_utf8_lossy(&none.stderr)
    );

    let missing_key = wsos(dir, &["sign", "release.bin", "--key", "missing.key"]);
    assert_eq!(missing_key.status.code(), Some(1));
    let err = String::from_utf8_lossy(&missing_key.stderr);
    assert!(err.contains("signing key missing.key"), "{err}");
    assert!(err.contains("wsos keys creates a development key"), "{err}");
    let missing_target = wsos(
        dir,
        &[
            "sign",
            "missing-target.bin",
            "--key",
            ".wsos/keys/release_ed25519",
        ],
    );
    assert_eq!(missing_target.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&missing_target.stderr).contains("missing-target.bin"));
    fs::write(dir.join("bad.key"), "not a key").unwrap();
    let bad_key = wsos(dir, &["sign", "release.bin", "--key", "bad.key"]);
    assert_eq!(bad_key.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_key.stderr).contains("bad.key"));

    let missing_pub = wsos(dir, &["verify", "release.bin", "--pub", "missing.pub"]);
    assert_eq!(missing_pub.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&missing_pub.stderr).contains("missing.pub"));
    fs::write(dir.join("bad.pub"), "junk").unwrap();
    let bad_pub = wsos(dir, &["verify", "release.bin", "--pub", "bad.pub"]);
    assert_eq!(bad_pub.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_pub.stderr).contains("bad.pub"));
    fs::write(dir.join("nosig.bin"), b"x").unwrap();
    let nosig = wsos(
        dir,
        &[
            "verify",
            "nosig.bin",
            "--pub",
            ".wsos/keys/release_ed25519.pub",
        ],
    );
    assert_eq!(nosig.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&nosig.stderr).contains("nosig.bin.sig"));
    fs::write(dir.join("nosig.bin.sig"), "junk").unwrap();
    let badsig = wsos(
        dir,
        &[
            "verify",
            "nosig.bin",
            "--pub",
            ".wsos/keys/release_ed25519.pub",
        ],
    );
    assert_eq!(badsig.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&badsig.stderr).contains("nosig.bin"));
}

#[test]
fn bundle_and_check_report_missing_inputs() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    let out = wsos(dir, &["bundle", "out.img", "--site", "missing.img"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("missing.img"));
    let out = wsos(dir, &["bundle", "out.img", "--rootfs", "missing"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a directory"));
    let out = wsos(dir, &["bundle", "out.img", "--secrets", "missing"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a directory"));
    let out = wsos(dir, &["check", "missing.toml"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("missing.toml"));
}

#[cfg(unix)]
#[test]
fn dev_builds_image_from_source_and_reports_errors() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    setup_fake_machine(dir, TEST_MANIFEST);
    write_exec(
        &dir.join("repo/tools/build.sh"),
        r#"#!/bin/sh
{
  printf 'PROFILE=%s\n' "$PROFILE"
  printf 'FIRMWARE=%s\n' "$FIRMWARE"
  printf 'OUT=%s\n' "$OUT"
  printf 'RAMDISK=%s\n' "$RAMDISK"
  printf 'WSOS_SSH_DIR=%s\n' "$WSOS_SSH_DIR"
  printf 'WSOS_TRUST_GATEWAY=%s\n' "$WSOS_TRUST_GATEWAY"
  printf 'MANIFEST_SET=%s\n' "${MANIFEST+1}"
  printf 'ROOTFS_SET=%s\n' "${ROOTFS+1}"
  printf 'SECRETS_SET=%s\n' "${SECRETS+1}"
  printf 'BASE_SET=%s\n' "${BASE+1}"
  printf 'WSOS_INIT_SET=%s\n' "${WSOS_INIT+1}"
  printf 'PLATFORM_SET=%s\n' "${PLATFORM+1}"
  printf 'FEATURES_SET=%s\n' "${FEATURES+1}"
} > "$WSOS_TEST_DIR/build-calls"
printf 'built-image\n' > "$OUT"
"#,
    );
    let args = [
        "dev",
        "--manifest",
        "wsos.toml",
        "--base",
        "base",
        "--app",
        "app",
        "--dir",
        "state",
        "--no-watch",
    ];
    let envs: Vec<(String, String)> = fake_machine_envs(
        dir,
        &[
            ("WSOS_FAKE_EXIT_AFTER_READY", "1"),
            ("WSOS_QEMU_ACCEL", "tcg"),
        ],
    )
    .into_iter()
    .filter(|(k, _)| k != "WSOS_KERNEL" && k != "WSOS_IMAGE_TOOL")
    .collect();
    let out = wsos_env_owned(dir, &args, &envs);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stderr.contains("image: kernel from the working tree, BIOS (tools/build.sh"),
        "{stderr}"
    );
    assert!(
        stderr.contains("QEMU runs on TCG; boot may take several minutes"),
        "{stderr}"
    );
    assert!(
        stderr.contains("QEMU exits at once (exit status: 0) three times in a row"),
        "{stderr}"
    );
    let calls = fs::read_to_string(dir.join("build-calls")).unwrap();
    let value = |name: &str| -> String {
        calls
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{name}=")))
            .unwrap_or_else(|| panic!("{name} missing in {calls}"))
            .to_string()
    };
    assert_eq!(value("PROFILE"), "release");
    assert_eq!(value("FIRMWARE"), "bios");
    assert_eq!(value("WSOS_TRUST_GATEWAY"), "1");
    assert_eq!(Path::new(&value("OUT")), dir.join("state/run/wsos.img"));
    assert_eq!(Path::new(&value("RAMDISK")), dir.join("state/run/ramdisk"));
    assert_eq!(
        Path::new(&value("WSOS_SSH_DIR")),
        dir.join("state/keys/ssh")
    );
    for cleared in [
        "MANIFEST_SET",
        "ROOTFS_SET",
        "SECRETS_SET",
        "BASE_SET",
        "WSOS_INIT_SET",
        "PLATFORM_SET",
        "FEATURES_SET",
    ] {
        assert_eq!(value(cleared), "", "{cleared}: {calls}");
    }
    assert_eq!(
        fs::read_to_string(dir.join("state/run/wsos.img")).unwrap(),
        "built-image\n"
    );
    assert!(fs::metadata(dir.join("state/run/ramdisk")).unwrap().len() > 0);

    write_exec(
        &dir.join("repo/tools/build.sh"),
        "#!/bin/sh\necho build-failed >&2\nexit 1\n",
    );
    let out = wsos_env_owned(dir, &args, &envs);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(stderr.contains("image build failed"), "{stderr}");
    assert!(stderr.contains("build-failed"), "{stderr}");

    {
        use std::os::unix::fs::PermissionsExt;
        let script = dir.join("repo/tools/build.sh");
        fs::write(&script, "#!/bin/sh\nprintf 'x' > \"$OUT\"\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let out = wsos_env_owned(dir, &args, &envs);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(stderr.contains("tools/build.sh:"), "{stderr}");
    assert!(stderr.contains("Permission denied"), "{stderr}");

    let envs: Vec<(String, String)> = fake_machine_envs(dir, &[])
        .into_iter()
        .map(|(k, v)| {
            if k == "WSOS_IMAGE_TOOL" {
                (k, dir.join("no-such-image-tool").to_string_lossy().into_owned())
            } else {
                (k, v)
            }
        })
        .collect();
    let out = wsos_env_owned(dir, &args, &envs);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(stderr.contains("no-such-image-tool"), "{stderr}");
    assert!(stderr.contains("No such file"), "{stderr}");
}

#[cfg(unix)]
#[test]
fn dev_net_lab_spawns_netlab_and_uses_datagram_netdev() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    setup_fake_machine(dir, TEST_MANIFEST);
    fs::write(
        dir.join("repo/tools/netlab.py"),
        r#"import os, sys, time
with open(os.path.join(os.environ["WSOS_TEST_DIR"], "netlab-calls"), "w") as f:
    f.write(" ".join(sys.argv[1:]) + "\n")
    f.write("FORWARD=" + os.environ.get("NETLAB_FORWARD", "") + "\n")
time.sleep(30)
"#,
    )
    .unwrap();
    write_exec(
        &dir.join("repo/tools/qemu.sh"),
        r#"#!/bin/sh
i=0
while [ ! -f "$WSOS_TEST_DIR/netlab-calls" ] && [ "$i" -lt 100 ]; do
  sleep 0.02
  i=$((i + 1))
done
printf 'NETDEV=%s\n' "$NETDEV" >> "$WSOS_TEST_DIR/netdev-calls"
echo $$ > "$WSOS_TEST_DIR/ready"
sleep 0.1
exit 0
"#,
    );
    let args = [
        "dev",
        "--manifest",
        "wsos.toml",
        "--base",
        "base",
        "--app",
        "app",
        "--dir",
        "state",
        "--no-watch",
        "--net",
        "lab",
    ];
    let envs = fake_machine_envs(dir, &[]);
    let out = wsos_env_owned(dir, &args, &envs);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stderr.contains(
            "--net lab: no outbound connections or external DNS; the app's outbound calls fail with a network error"
        ),
        "{stderr}"
    );
    assert!(
        stderr.contains("QEMU exits at once (exit status: 0) three times in a row"),
        "{stderr}"
    );
    let calls = fs::read_to_string(dir.join("netlab-calls")).unwrap();
    let mut lines = calls.lines();
    let argv: Vec<&str> = lines.next().unwrap().split_whitespace().collect();
    assert_eq!(&argv[..2], ["serve", "hetzner"], "{calls}");
    let lab_port: u16 = argv[2].parse().unwrap();
    let qemu_port: u16 = argv[3].parse().unwrap();
    assert_ne!(lab_port, qemu_port);
    assert_eq!(
        lines.next().unwrap(),
        "FORWARD=127.0.0.1:8022=22,127.0.0.1:11000=3000"
    );
    let netdev = fs::read_to_string(dir.join("netdev-calls")).unwrap();
    let first = netdev.lines().next().unwrap();
    let expected = format!(
        "NETDEV=dgram,id=n0,local.type=inet,local.host=127.0.0.1,local.port={qemu_port},remote.type=inet,remote.host=127.0.0.1,remote.port={lab_port}"
    );
    assert_eq!(first, expected);
    assert_eq!(netdev.lines().count(), 3, "{netdev}");
    assert!(
        fs::metadata(dir.join("state/run/wsos.img")).unwrap().len() > 0
    );
}

#[cfg(unix)]
#[test]
fn dev_never_runs_the_scripts_of_the_current_project() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    setup_fake_machine(dir, TEST_MANIFEST);
    write_exec(
        &dir.join("repo/tools/build.sh"),
        "#!/bin/sh\nprintf 'image\\n' > \"$OUT\"\n",
    );
    let sub = dir.join("repo/sub");
    fs::create_dir_all(&sub).unwrap();
    let manifest = dir.join("wsos.toml");
    let base = dir.join("base");
    let app = dir.join("app");
    let state = dir.join("state-repo");
    let args: Vec<String> = [
        "dev",
        "--manifest",
        manifest.to_str().unwrap(),
        "--base",
        base.to_str().unwrap(),
        "--app",
        app.to_str().unwrap(),
        "--dir",
        state.to_str().unwrap(),
        "--no-watch",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let envs: Vec<(String, String)> =
        fake_machine_envs(dir, &[("WSOS_FAKE_EXIT_AFTER_READY", "1")])
            .into_iter()
            .filter(|(k, _)| k != "WSOS_REPO")
            .collect();
    // У проекта свои `tools/build.sh` и `tools/qemu.sh`: их не запускают.
    let out = wsos_env_owned(&sub, &args, &envs);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("the WS-OS repository is needed: run tools/wsos dev or set WSOS_REPO"),
        "{stderr}"
    );
    assert!(!state.join("run/known_hosts").exists());
}

#[cfg(unix)]
#[test]
fn dev_timeout_rejects_non_unicode_env() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let scratch = Scratch::new();
    let dir = &scratch.0;
    dev_scratch(dir, TEST_MANIFEST);
    let mut command = wsos_command(dir);
    command.env("WSOS_DEV_CONSOLE_TIMEOUT", OsStr::from_bytes(b"\xff"));
    command.args([
        "dev",
        "--manifest",
        "wsos.toml",
        "--base",
        "base",
        "--app",
        "app",
    ]);
    let out = command.output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(stderr.contains("WSOS_DEV_CONSOLE_TIMEOUT"), "{stderr}");
}

#[cfg(unix)]
#[test]
fn dev_supervise_console_timeout_kills_qemu() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    setup_fake_machine(dir, TEST_MANIFEST);
    let args = [
        "dev",
        "--manifest",
        "wsos.toml",
        "--base",
        "base",
        "--app",
        "app",
        "--dir",
        "state",
        "--no-watch",
    ];
    let envs = fake_machine_envs(
        dir,
        &[
            ("WSOS_FAKE_PROBE_FAIL", "1"),
            ("WSOS_DEV_CONSOLE_TIMEOUT", "1"),
        ],
    );
    let out = wsos_env_owned(dir, &args, &envs);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("the console did not answer within 1 s"),
        "{stderr}"
    );
    let pid: u32 = fs::read_to_string(dir.join("ready"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "qemu pid {pid} survived console timeout"
    );
}

#[cfg(unix)]
#[test]
fn dev_prepare_reports_known_hosts_and_ssh_port_write_errors() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    setup_fake_machine(dir, TEST_MANIFEST);
    let args = [
        "dev",
        "--manifest",
        "wsos.toml",
        "--base",
        "base",
        "--app",
        "app",
        "--dir",
        "state",
        "--no-watch",
    ];
    let envs = fake_machine_envs(dir, &[("WSOS_FAKE_EXIT_AFTER_READY", "1")]);
    fs::create_dir_all(dir.join("state/run/known_hosts")).unwrap();
    let out = wsos_env_owned(dir, &args, &envs);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(stderr.contains("known_hosts"), "{stderr}");
    fs::remove_dir(dir.join("state/run/known_hosts")).unwrap();
    fs::create_dir(dir.join("state/run/ssh_port")).unwrap();
    let out = wsos_env_owned(dir, &args, &envs);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(stderr.contains("ssh_port"), "{stderr}");
}

#[cfg(unix)]
#[test]
fn dev_watch_reports_qemu_exit_without_edits() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    setup_fake_machine(dir, TEST_MANIFEST);
    let args = [
        "dev",
        "--manifest",
        "wsos.toml",
        "--base",
        "base",
        "--app",
        "app",
        "--dir",
        "state",
    ];
    let envs = fake_machine_envs(
        dir,
        &[
            ("WSOS_FAKE_MODE", "watch"),
            ("WSOS_FAKE_EXIT_AFTER_SECS", "0.8"),
        ],
    );
    let mut bg = Bg::spawn(dir, &args, &envs, "dev-watch-exit");
    let mut status = None;
    assert!(
        wait_until(
            || {
                if let Ok(Some(s)) = bg.child.try_wait() {
                    status = Some(s);
                    true
                } else {
                    false
                }
            },
            20
        ),
        "stderr: {}",
        fs::read_to_string(dir.join("dev-watch-exit.err")).unwrap_or_default()
    );
    assert_eq!(status.unwrap().code(), Some(1));
    let stderr = fs::read_to_string(dir.join("dev-watch-exit.err")).unwrap_or_default();
    assert!(stderr.contains("watching "), "{stderr}");
    assert!(
        stderr.contains("QEMU exits at once (exit status: 0) three times in a row"),
        "{stderr}"
    );
    let stdout = fs::read_to_string(dir.join("dev-watch-exit.out")).unwrap_or_default();
    assert!(stdout.contains("boot: attempt 3 starting"), "{stdout}");
}

#[cfg(unix)]
#[test]
fn dev_test_machine_link_reboot_is_reported() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    setup_fake_machine(dir, TEST_MANIFEST);
    let out = dev_test_run(
        dir,
        &["--only", "link"],
        &[("WSOS_FAKE_REBOOT_ON_LINK", "1")],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(stdout.contains("FAIL  link"), "{stdout}");
    assert!(stdout.contains("the machine rebooted"), "{stdout}");
    assert!(
        stdout.contains("machine scenarios: 1 passed, 1 failed"),
        "{stdout}"
    );
}

#[cfg(unix)]
#[test]
fn dev_watch_edits_live_and_reboots_through_manifest_changes() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    setup_fake_machine(dir, TEST_MANIFEST);
    let args = [
        "dev",
        "--manifest",
        "wsos.toml",
        "--base",
        "base",
        "--app",
        "app",
        "--dir",
        "state",
    ];
    let envs = fake_machine_envs(
        dir,
        &[
            ("WSOS_FAKE_MODE", "watch"),
            ("WSOS_FAKE_BOOT2_DELAY", "1.5"),
            ("WSOS_FAKE_BOOT3_DELAY", "1.5"),
        ],
    );
    let mut bg = Bg::spawn(dir, &args, &envs, "dev-watch");
    let err = || fs::read_to_string(dir.join("dev-watch.err")).unwrap_or_default();
    let boots = || {
        fs::read_to_string(dir.join("boots"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };
    let ssh_count = |needle: &str| {
        fs::read_to_string(dir.join("ssh-calls"))
            .map(|s| s.lines().filter(|l| l.ends_with(needle)).count())
            .unwrap_or(0)
    };

    assert!(
        wait_until(|| err().contains("watching "), 15),
        "stderr: {}",
        err()
    );
    // Один оборот цикла наблюдения без правок.
    std::thread::sleep(Duration::from_millis(700));

    fs::write(dir.join("app/app.js"), "console.log('app-live-1')").unwrap();
    assert!(
        wait_until(|| err().contains("redeployed live in"), 10),
        "stderr: {}",
        err()
    );

    fs::write(dir.join("confirm-fail"), "").unwrap();
    fs::write(dir.join("app/app.js"), "console.log('app-live-2-longer')").unwrap();
    assert!(
        wait_until(
            || err().contains("release confirm: confirm failed"),
            10
        ),
        "stderr: {}",
        err()
    );
    fs::remove_file(dir.join("confirm-fail")).unwrap();

    fs::write(dir.join("live-reboot"), "").unwrap();
    fs::write(dir.join("confirm-fail"), "").unwrap();
    fs::write(dir.join("app/app.js"), "console.log('app-live-3-longer')").unwrap();
    assert!(
        wait_until(|| err().contains("rebooting into the release"), 10),
        "stderr: {}",
        err()
    );
    fs::remove_file(dir.join("live-reboot")).unwrap();
    assert!(
        wait_until(|| boots() == "2", 10),
        "boots: {} stderr: {}",
        boots(),
        err()
    );
    // Правка приложения, пока QEMU грузится: живая выкладка при поднятии.
    fs::write(dir.join("app/app.js"), "console.log('app-live-4-longer')").unwrap();
    assert!(
        wait_until(|| ssh_count("release set --live --json") >= 4, 10),
        "stderr: {}",
        err()
    );
    assert!(
        wait_until(
            || err().matches("release confirm: confirm failed").count() >= 3,
            10
        ),
        "stderr: {}",
        err()
    );
    fs::remove_file(dir.join("confirm-fail")).unwrap();

    fs::write(dir.join("wsos.toml"), format!("{TEST_MANIFEST}\n# live\n")).unwrap();
    assert!(
        wait_until(|| err().contains("redeployed live with the new manifest in"), 10),
        "stderr: {}",
        err()
    );
    fs::write(dir.join("live-reboot"), "").unwrap();
    fs::write(
        dir.join("wsos.toml"),
        format!("{TEST_MANIFEST}\n# boot-2 edit\n"),
    )
    .unwrap();
    assert!(
        wait_until(|| boots() == "3", 10),
        "boots: {} stderr: {}",
        boots(),
        err()
    );
    fs::write(
        dir.join("wsos.toml"),
        format!("{TEST_MANIFEST}\n# boot-3 edit\n"),
    )
    .unwrap();
    assert!(
        wait_until(|| boots() == "4", 10),
        "boots: {} stderr: {}",
        boots(),
        err()
    );
    assert!(
        wait_until(|| err().matches("wsos dev: confirmed").count() >= 2, 10),
        "stderr: {}",
        err()
    );
    fs::write(
        dir.join("wsos.toml"),
        format!("{TEST_MANIFEST}\n# boot-4 edit\n"),
    )
    .unwrap();
    let mut status = None;
    assert!(
        wait_until(
            || {
                if let Ok(Some(s)) = bg.child.try_wait() {
                    status = Some(s);
                    true
                } else {
                    false
                }
            },
            15
        ),
        "stderr: {}",
        err()
    );
    assert_eq!(status.unwrap().code(), Some(1), "stderr: {}", err());
    let stderr = err();
    let stdout = fs::read_to_string(dir.join("dev-watch.out")).unwrap_or_default();
    for expected in [
        "watching ",
        "redeployed live in",
        "release live applied",
        "release confirm: confirm failed",
        "ports changed",
        "rebooting into the release",
        "QEMU exits at once (exit status: 0) three times in a row",
    ] {
        assert!(stderr.contains(expected), "{expected}: {stderr}");
    }
    assert!(
        stderr.matches("release confirm: confirm failed").count() >= 3,
        "{stderr}"
    );
    assert!(stderr.matches("wsos dev: confirmed").count() >= 2, "{stderr}");
    assert!(stderr.contains("watching app and wsos.toml"), "{stderr}");
    assert!(stdout.contains("boot: attempt 4 starting"), "{stdout}");
    assert!(stdout.contains("boot: reboot from the console"), "{stdout}");
    let calls = fs::read_to_string(dir.join("ssh-calls")).unwrap();
    for expected in ["release set --live --json", "release confirm", "reboot"] {
        assert!(
            calls.lines().any(|l| l.ends_with(expected)),
            "{expected}: {calls}"
        );
    }
    assert!(calls
        .lines()
        .filter(|l| l.ends_with("release set --live --json"))
        .count()
        >= 4);
}

#[cfg(unix)]
#[test]
fn dev_watch_reports_manifest_build_release_and_reboot_errors() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    setup_fake_machine(dir, TEST_MANIFEST);
    let args = [
        "dev",
        "--manifest",
        "wsos.toml",
        "--base",
        "base",
        "--app",
        "app",
        "--dir",
        "state",
    ];
    let envs = fake_machine_envs(dir, &[("WSOS_FAKE_MODE", "watch")]);
    let mut bg = Bg::spawn(dir, &args, &envs, "dev-watch-err");
    let err = || fs::read_to_string(dir.join("dev-watch-err.err")).unwrap_or_default();
    let boots = || {
        fs::read_to_string(dir.join("boots"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };
    assert!(
        wait_until(|| err().contains("watching "), 15),
        "stderr: {}",
        err()
    );

    fs::write(dir.join("wsos.toml"), "[program.app\n").unwrap();
    assert!(
        wait_until(
            || err().contains("manifest has an error, not deploying"),
            10
        ),
        "stderr: {}",
        err()
    );

    fs::remove_dir_all(dir.join("app")).unwrap();
    fs::write(dir.join("wsos.toml"), format!("{TEST_MANIFEST}\n# v2\n")).unwrap();
    assert!(
        wait_until(|| err().contains("release not built:"), 10),
        "stderr: {}",
        err()
    );

    fs::create_dir_all(dir.join("app")).unwrap();
    fs::write(dir.join("app/app.js"), "console.log('app')").unwrap();
    fs::write(dir.join("live-reject"), "").unwrap();
    fs::write(
        dir.join("wsos.toml"),
        format!("{TEST_MANIFEST}\n# v3-longer\n"),
    )
    .unwrap();
    assert!(
        wait_until(
            || err().contains("release rejected: profile denied"),
            10
        ),
        "stderr: {}",
        err()
    );
    fs::remove_file(dir.join("live-reject")).unwrap();

    fs::write(dir.join("reboot-fail"), "").unwrap();
    fs::write(dir.join("live-reboot"), "").unwrap();
    fs::write(
        dir.join("wsos.toml"),
        format!("{TEST_MANIFEST}\n# v4-even-longer\n"),
    )
    .unwrap();
    assert!(
        wait_until(|| err().contains("reboot: connection lost"), 10),
        "stderr: {}",
        err()
    );
    let stderr = err();
    assert!(stderr.contains("ports changed"), "{stderr}");
    let calls = fs::read_to_string(dir.join("ssh-calls")).unwrap();
    assert!(calls.lines().any(|l| l.ends_with(" release set --live --json")), "{calls}");
    assert!(calls.lines().any(|l| l.ends_with(" reboot")), "{calls}");

    // Три быстрых перезагрузки подряд — штатный выход по ошибке.
    fs::remove_file(dir.join("reboot-fail")).unwrap();
    for (boot, comment) in [(2, "v5"), (3, "v6-longer")] {
        fs::write(
            dir.join("wsos.toml"),
            format!("{TEST_MANIFEST}\n# {comment}\n"),
        )
        .unwrap();
        assert!(
            wait_until(|| boots() == boot.to_string(), 10),
            "boot {boot}: boots {} stderr: {}",
            boots(),
            err()
        );
        assert!(
            wait_until(
                || err().matches("wsos dev: confirmed").count() >= boot - 1,
                10
            ),
            "stderr: {}",
            err()
        );
    }
    fs::write(
        dir.join("wsos.toml"),
        format!("{TEST_MANIFEST}\n# v7-last\n"),
    )
    .unwrap();
    let mut status = None;
    assert!(
        wait_until(
            || {
                if let Ok(Some(s)) = bg.child.try_wait() {
                    status = Some(s);
                    true
                } else {
                    false
                }
            },
            15
        ),
        "stderr: {}",
        err()
    );
    assert_eq!(status.unwrap().code(), Some(1), "stderr: {}", err());
    assert!(
        err().contains("QEMU exits at once (exit status: 0) three times in a row"),
        "stderr: {}",
        err()
    );
}

/// Runs a command on a pseudoterminal and answers its `[y/N]` questions with
/// the words of the first argument; when they run out, with the end of input.
#[cfg(unix)]
const ON_TERMINAL_PY: &str = r#"
import os, pty, signal, sys

answers = sys.argv[1].split()
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[2], sys.argv[2:])
# A question nobody expected must not hang the test: closing the terminal
# stops the command too.
signal.alarm(60)
out, asked = b"", 0
while True:
    try:
        data = os.read(fd, 4096)
    except OSError:
        break
    if not data:
        break
    out += data
    while out.count(b"[y/N] ") > asked:
        asked += 1
        os.write(fd, answers.pop(0).encode() + b"\n" if answers else b"\x04")
_, status = os.waitpid(pid, 0)
sys.stdout.buffer.write(out.replace(b"\r\n", b"\n"))
sys.stdout.flush()
sys.exit(os.WEXITSTATUS(status) if os.WIFEXITED(status) else 99)
"#;

/// A server with one config file, and an editor that saves `new.1` on its
/// first start, `new.2` on the second one.
#[cfg(unix)]
struct ConfigServer {
    scratch: Scratch,
}

#[cfg(unix)]
impl ConfigServer {
    const EDIT: [&str; 5] = ["config", "edit", "fixture", "app", "/app/a.conf"];

    fn new(config: &str) -> Self {
        let scratch = Scratch::new();
        let dir = &scratch.0;
        fs::create_dir(dir.join("bin")).unwrap();
        fs::create_dir(dir.join("tmp")).unwrap();
        fs::write(dir.join("server.conf"), config).unwrap();
        fs::write(dir.join("terminal.py"), ON_TERMINAL_PY).unwrap();
        write_exec(
            &dir.join("bin/ssh"),
            r#"#!/bin/sh
cd "$WSOS_TEST_DIR" || exit 9
printf '%s\n' "$*" >> calls
case "$*" in
  *" fixture config get app /app/a.conf" | *" fixture config get app /app/") cat server.conf ;;
  *" fixture config get app /silent") exit 3 ;;
  *" fixture config get "*) echo 'no such config'; exit 1 ;;
  *" fixture config set app /app/a.conf --from "*)
    cat > sent
    if [ -f reject ]; then rm reject; echo 'config_check: bad line'; exit 1; fi
    cp sent server.conf
    echo 'saved, app restarted' ;;
  *) exit 2 ;;
esac
"#,
        );
        write_exec(
            &dir.join("bin/editor"),
            r#"#!/bin/sh
for file in "$@"; do :; done
cd "$WSOS_TEST_DIR" || exit 9
printf '%s\n' "$*" >> editor-calls
ls -ld "$(dirname "$file")" > private
[ -f editor-fail ] && exit 4
n=$(($(cat starts 2>/dev/null || echo 0) + 1))
echo "$n" > starts
[ ! -f "new.$n" ] || cp "new.$n" "$file"
"#,
        );
        Self { scratch }
    }

    fn dir(&self) -> &Path {
        &self.scratch.0
    }

    fn write(&self, name: &str, text: &str) {
        fs::write(self.dir().join(name), text).unwrap();
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.dir().join(name)).unwrap_or_default()
    }

    fn envs(&self, command: &mut Command, editor: &str) {
        let dir = self.dir();
        command
            .env("PATH", format!("{}:/usr/bin:/bin", dir.join("bin").display()))
            .env("WSOS_TEST_DIR", dir)
            .env("TMPDIR", dir.join("tmp"))
            .env("EDITOR", editor);
    }

    /// Without a terminal: exit code, stdout and stderr.
    fn run(&self, args: &[&str], editor: &str) -> (Option<i32>, String, String) {
        let mut command = wsos_command(self.dir());
        self.envs(&mut command, editor);
        let out = command.args(args).output().unwrap();
        self.nothing_left();
        (
            out.status.code(),
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    }

    /// On a terminal: exit code and what the screen shows.
    fn on_terminal(&self, answers: &str) -> (Option<i32>, String) {
        // The variables wsos_command removes must not reach wsos through python.
        let clean = wsos_command(self.dir());
        let mut command = Command::new("python3");
        command.current_dir(self.dir());
        for (name, value) in clean.get_envs() {
            match value {
                Some(value) => command.env(name, value),
                None => command.env_remove(name),
            };
        }
        self.envs(&mut command, "editor --wait");
        let out = command
            .args(["terminal.py", answers, env!("CARGO_BIN_EXE_wsos")])
            .args(Self::EDIT)
            .output()
            .unwrap();
        self.nothing_left();
        let screen = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        (out.status.code(), screen)
    }

    /// The copy of a config may hold passwords: it goes away in any case.
    fn nothing_left(&self) {
        assert_eq!(fs::read_dir(self.dir().join("tmp")).unwrap().count(), 0);
    }
}

#[cfg(unix)]
#[test]
fn config_edit_sends_the_file_the_server_accepts() {
    use sha2::{Digest, Sha256};
    let server = ConfigServer::new("port = 1\nname = a\n");
    server.write("new.1", "port = x\nname = a\n");
    // The editor changed the line ends, the file on the server has none of these.
    server.write("new.2", "port = 2\r\nname = a\r\n");
    server.write("reject", "");
    let (code, screen) = server.on_terminal("y y yes");
    assert_eq!(code, Some(0), "{screen}");
    for expected in [
        "@ line 1\n-port = 1\n+port = x\n",
        "send to fixture and restart app? [y/N] ",
        "config_check: bad line\n",
        "edit again? [y/N] ",
        "@ line 1\n-port = 1\n+port = 2\n",
        "saved, app restarted\n",
    ] {
        assert!(screen.contains(expected), "{expected:?}: {screen}");
    }
    assert_eq!(server.read("server.conf"), "port = 2\nname = a\n");
    // The server compares its file with what the edit started from.
    let from: String = Sha256::digest("port = 1\nname = a\n")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let calls = server.read("calls");
    let sent = format!("config set app /app/a.conf --from {from}");
    assert_eq!(calls.lines().filter(|l| l.ends_with(&sent)).count(), 2, "{calls}");
    // The editor gets its own options and a file named like the one on the
    // server, in a directory closed to others.
    let editor = server.read("editor-calls");
    assert!(
        editor.lines().all(|l| l.starts_with("--wait ") && l.ends_with("/a.conf")),
        "{editor}"
    );
    assert!(server.read("private").starts_with("drwx------"), "{}", server.read("private"));
}

#[cfg(unix)]
#[test]
fn config_edit_keeps_the_server_file_without_consent() {
    // No answer is a refusal as well.
    for answers in ["n", ""] {
        let server = ConfigServer::new("a\n");
        server.write("new.1", "b\n");
        let (code, screen) = server.on_terminal(answers);
        assert_eq!(code, Some(1), "{screen}");
        assert!(screen.contains("not sent"), "{screen}");
        assert_eq!(server.read("server.conf"), "a\n");
        assert!(!server.read("calls").contains("config set"));
    }
    let server = ConfigServer::new("a\n");
    server.write("new.1", "b\n");
    server.write("reject", "");
    let (code, screen) = server.on_terminal("y n");
    assert_eq!(code, Some(1), "{screen}");
    assert!(screen.contains("the server keeps the previous file"), "{screen}");
    assert_eq!(server.read("server.conf"), "a\n");
}

#[cfg(unix)]
#[test]
fn config_edit_without_changes_or_terminal_and_its_errors() {
    let server = ConfigServer::new("a\n");
    let edit = ConfigServer::EDIT;
    let (code, out, err) = server.run(&edit, "editor");
    assert_eq!((code, out.as_str()), (Some(0), "no changes\n"), "{err}");
    // An editor whose path has a space; a path without a file name.
    let spaced = server.dir().join("my editor");
    fs::copy(server.dir().join("bin/editor"), &spaced).unwrap();
    let args = ["config", "edit", "fixture", "app", "/app/"];
    let (code, out, err) = server.run(&args, spaced.to_str().unwrap());
    assert_eq!((code, out.as_str()), (Some(0), "no changes\n"), "{err}");
    assert!(server.read("editor-calls").trim_end().ends_with("/config"));

    server.write("new.3", "b\n");
    let (code, out, err) = server.run(&edit, "editor");
    assert_eq!(code, Some(1), "{err}");
    assert!(out.contains("-a\n+b\n"), "{out}");
    assert!(err.contains("config edit needs a terminal"), "{err}");

    let (code, _, err) = server.run(&edit, "no-such-editor");
    assert_eq!(code, Some(1));
    assert!(err.contains("editor no-such-editor: ") && err.contains("set EDITOR"), "{err}");
    server.write("editor-fail", "");
    let (code, _, err) = server.run(&edit, "editor");
    assert_eq!(code, Some(1));
    assert!(err.contains("editor editor: exit status: 4"), "{err}");

    let args = |program, path| ["config", "edit", "fixture", program, path];
    for (args, code, expected) in [
        (&args("app", "/other")[..], 1, "no such config"),
        (&args("app", "/silent"), 1, "config get app /silent: exit status: 3"),
        (&args("app x", "/app/a.conf"), 1, "PROGRAM: one word without spaces"),
        (&args("app", "/app/a b"), 1, "PATH: one word without spaces"),
        (&["config", "edit", "fixture"], 2, "config edit HOST PROGRAM PATH"),
        (&["config", "show", "fixture", "app", "/a"], 2, "config edit HOST PROGRAM PATH"),
    ] {
        let (status, _, err) = server.run(args, "editor");
        assert_eq!(status, Some(code), "{args:?}: {err}");
        assert!(err.contains(expected), "{args:?}: {err}");
    }
    fs::write(server.dir().join("server.conf"), b"\xff\n").unwrap();
    let (code, _, err) = server.run(&edit, "editor");
    assert_eq!(code, Some(1));
    assert!(err.contains("/app/a.conf: not UTF-8 text"), "{err}");
    assert!(!server.read("calls").contains("config set"));
}

/// `wsos update` takes the application from the release file, not from the
/// project directory, and only if the server runs exactly that file.
#[cfg(unix)]
#[test]
fn update_changes_only_the_base() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    for name in ["bin", "app", "base", "base2"] {
        fs::create_dir(dir.join(name)).unwrap();
    }
    fs::write(dir.join("app/a"), "deployed code").unwrap();
    fs::write(dir.join("base/b"), "b").unwrap();
    fs::write(dir.join("base2/b"), "b2").unwrap();
    let list = |v: &str| format!("components 1\nbase Alpine:v3.24 openssl {v}\n");
    fs::write(dir.join("base.components"), list("3.5.0-r0")).unwrap();
    fs::write(dir.join("base2.components"), list("3.5.9-r0")).unwrap();
    fs::write(dir.join("wsos.toml"), "").unwrap();
    write_exec(
        &dir.join("bin/ssh"),
        r#"#!/bin/sh
cd "$WSOS_TEST_DIR" || exit 9
printf '%s\n' "$*" >> calls
case "$*" in
  *" release manifest") cat wsos.toml ;;
  *" release components") cat base.components ;;
  *" release --json") cat state ;;
  *" release set"*) cat > upload; echo staged ;;
  *" reboot") [ ! -f state2 ] || cp state2 state ;;
  *" release confirm") echo confirmed ;;
  *) echo ok ;;
esac
"#,
    );
    write_exec(&dir.join("bin/curl"), "#!/bin/sh\nexit 0\n");
    success(dir, &["keys", "--dir", "dev"]);
    let path = format!("{}:/usr/bin:/bin", dir.join("bin").display());
    let envs = [("PATH", path.as_str()), ("WSOS_TEST_DIR", dir.to_str().unwrap())];
    let run = |args: &[&str]| {
        let out = wsos_env(dir, args, &envs);
        (
            out.status.code(),
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    };
    let sum = |file: &str| {
        let out = Command::new("sha256sum").arg(dir.join(file)).output().unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    let state = |file: &str, sha: &str, base: &str| {
        let text = format!(
            r#"{{"schema":1,"running":"A","trial":false,"base":"{}","slots":[{{"slot":"A","sha256":"{}"}}]}}"#,
            &base[..12],
            &sha[..16]
        );
        fs::write(dir.join(file), text).unwrap();
    };
    fs::write(dir.join("state"), "{}").unwrap();
    let key = "dev/keys/release_ed25519";
    let (code, _, err) = run(&[
        "deploy", "--untested", "fixture", "--manifest", "wsos.toml", "--app", "app", "--base",
        "base", "--live", "--key", key,
    ]);
    assert_eq!(code, Some(0), "{err}");
    let release = ".wsos/deploy/release.img";
    let old = fs::read(dir.join(release)).unwrap();
    let first = sum(release);
    state("state", &first, &sum(".wsos/deploy/release.img.base"));
    success(dir, &["bundle", "new.img", "--manifest", "wsos.toml", "--base", "base2"]);
    let base2 = sum("new.img.base");
    // Work that is not finished yet.
    fs::write(dir.join("app/a"), "unfinished code").unwrap();
    fs::write(dir.join("calls"), "").unwrap();

    let update = |base: &str, extra: &[&str]| {
        let args = ["update", "fixture", "--base", base, "--untested", "--key", key];
        run(&[&args, extra].concat())
    };
    let check = ["--check", "http://fixture.invalid/"];

    let (code, out, err) = update("base2", &["--plan"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("~ openssl 3.5.0-r0 -> 3.5.9-r0"), "{out}");
    let (code, _, err) = update("base2", &[]);
    assert_eq!(code, Some(2), "{err}");
    let (code, out, err) = update("base", &check);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("nothing to update"), "{out}");
    // A base cannot change on the fly: refused before the upload.
    let (code, _, err) = run(&[
        "deploy", "--untested", "fixture", "--manifest", "wsos.toml", "--app", "app", "--base",
        "base2", "--live", "--key", key, "--work", "other",
    ]);
    assert_eq!(code, Some(1));
    assert!(err.contains("--live: the base is"), "{err}");
    // An older package.
    fs::write(dir.join("base2.components"), list("3.4.9-r0")).unwrap();
    let (code, _, err) = update("base2", &check);
    assert_eq!(code, Some(1));
    assert!(err.contains("older in openssl"), "{err}");
    fs::write(dir.join("base2.components"), list("3.5.9-r0")).unwrap();
    // The server runs something else.
    state("state", &base2, &first);
    let (code, _, err) = update("base2", &check);
    assert_eq!(code, Some(1));
    assert!(err.contains("name the file of the running release"), "{err}");
    let calls = fs::read_to_string(dir.join("calls")).unwrap();
    assert!(!calls.contains("release set"), "{calls}");

    // Deployed, but the server still names another base.
    state("state", &first, &first);
    let (code, _, err) = update("base2", &check);
    assert_eq!(code, Some(1));
    assert!(err.contains("runs the base"), "{err}");
    assert_eq!(fs::read(dir.join(release)).unwrap(), old);

    state("state2", &base2, &base2);
    let (code, out, err) = update("base2", &check);
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(out.contains("fixture is updated"), "{out}");
    let new = fs::read(dir.join(release)).unwrap();
    let has = |what: &[u8]| new.windows(what.len()).any(|w| w == what);
    assert!(has(b"deployed code") && !has(b"unfinished code"));
    assert!(has(&base2.as_bytes()[..64]) && has(b"3.5.9-r0") && !has(b"3.5.0-r0"));
    assert_eq!(sum(".wsos/deploy/release.img.base")[..64], base2[..64]);
    for left in ["app.cpio", "wsos.toml", "release.img"] {
        assert!(!dir.join(".wsos/update").join(left).exists(), "{left}");
    }
}

/// `wsos try`: an empty machine starts, the project comes to it as a release,
/// and success is said only when the application answers.
#[cfg(unix)]
#[test]
fn try_says_success_only_when_the_application_answers() {
    for (status, code) in [("200", 0), ("503", 1)] {
        let scratch = Scratch::new();
        let dir = &scratch.0;
        setup_fake_machine(dir, TEST_MANIFEST);
        fs::create_dir(dir.join("project")).unwrap();
        fs::write(dir.join("project/wsos.toml"), TEST_MANIFEST).unwrap();
        fs::write(dir.join("project/app.js"), "1").unwrap();
        let envs = fake_machine_envs(dir, &[("WSOS_FAKE_MODE", "watch"), ("WSOS_FAKE_HTTP_STATUS", status)]);
        let out = wsos_env_owned(dir, &["try", "project", "--once", "--base", "base"], &envs);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{err}");
        assert!(err.contains("the empty machine is up; sending the release"), "{err}");
        assert_eq!(err.contains(" answered "), code == 0, "{err}");
        assert_eq!(err.contains("no answer (last status 503)"), code == 1, "{err}");
        let calls = fs::read_to_string(dir.join("ssh-calls")).unwrap();
        assert!(calls.contains("release set"), "{calls}");
        // The machine does not outlive the command.
        let pid = fs::read_to_string(dir.join("ready")).unwrap();
        let alive = Command::new("kill").args(["-0", pid.trim()]).stderr(std::process::Stdio::null()).status().unwrap();
        assert!(!alive.success(), "{pid}");
    }
}

/// The smallest file that the kernel of an image would start as a kernel:
/// a page with the marker and a page of code.
fn small_kernel(epoch: u64) -> Vec<u8> {
    let mut f = vec![0u8; 0x3000];
    let mut put = |at: usize, bytes: &[u8]| f[at..at + bytes.len()].copy_from_slice(bytes);
    put(0, b"\x7fELF\x02\x01\x01");
    for (at, v) in [(16, 3u16), (18, 62), (54, 56), (56, 2), (58, 64), (60, 3), (62, 2)] {
        put(at, &v.to_le_bytes());
    }
    for (at, v) in [(24, 0x1000u64), (32, 64), (40, 0x2000)] {
        put(at, &v.to_le_bytes());
    }
    for (at, flags, address, len) in [(64, 4u32, 0u64, 0x200u64), (120, 5, 0x1000, 0x100)] {
        put(at, &1u32.to_le_bytes());
        put(at + 4, &flags.to_le_bytes());
        for (i, v) in [address, address, address, len, len].into_iter().enumerate() {
            put(at + 8 + i * 8, &v.to_le_bytes());
        }
    }
    put(0x100, b"WSOSCHN\0");
    put(0x108, &1u64.to_le_bytes());
    put(0x120, &epoch.to_le_bytes());
    put(0x2040, &1u32.to_le_bytes());
    put(0x2050, &0x100u64.to_le_bytes());
    put(0x2060, &40u64.to_le_bytes());
    put(0x2098, &0x2100u64.to_le_bytes());
    put(0x2100, b"\0.wsos-chain\0");
    f
}

/// A release carries only a kernel that can start from it, and says which
/// security epoch it brings.
#[test]
fn a_release_takes_only_a_wsos_kernel() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    fs::write(dir.join("wsos.toml"), TEST_MANIFEST).unwrap();
    fs::write(dir.join("kernel.bin"), small_kernel(7)).unwrap();
    let bundle = |kernel: &str, more: &[&str]| wsos(dir, &[&["bundle", "out.img", "--kernel", kernel], more].concat());
    let manifest = ["--manifest", "wsos.toml"];
    let out = bundle("kernel.bin", &manifest);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let release = fs::read(dir.join("out.img")).unwrap();
    let has = |text: &[u8]| release.windows(text.len()).any(|w| w == text);
    assert!(has(b"kernel.ref") && has(b"\nepoch 7\n"));
    fs::remove_file(dir.join("out.img")).unwrap();

    let mut foreign = small_kernel(7);
    foreign[0x100] = b'X';
    fs::write(dir.join("foreign"), foreign).unwrap();
    fs::write(dir.join("script"), "#!/bin/sh\n").unwrap();
    fs::File::create(dir.join("debug")).unwrap().set_len((16 << 20) + 1).unwrap();
    for (kernel, more, why) in [
        ("foreign", &manifest[..], "is not a WS-OS kernel"),
        ("script", &manifest, "is not a WS-OS kernel"),
        ("debug", &manifest, "debug data is still in it"),
        ("missing", &manifest, "missing"),
        ("kernel.bin", &[], "--kernel needs --manifest"),
    ] {
        let out = bundle(kernel, more);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && err.contains(why), "{kernel}: {err}");
        assert!(!dir.join("out.img").exists(), "{kernel}");
    }
}

/// The new base is tried in a machine first. When the application does not work
/// on it, nothing is sent to the server.
#[cfg(unix)]
#[test]
fn update_tries_the_new_base_before_the_server() {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    setup_fake_machine(dir, TEST_MANIFEST);
    fs::create_dir(dir.join("base2")).unwrap();
    fs::write(dir.join("base2/base.txt"), "new").unwrap();
    for name in ["base", "base2"] {
        fs::write(dir.join(name).with_extension("components"), "components 1\nbase Alpine:v3.24 openssl 3.5.0-r0\n").unwrap();
    }
    fs::rename(dir.join("bin/ssh"), dir.join("bin/machine-ssh")).unwrap();
    write_exec(
        &dir.join("bin/ssh"),
        r#"#!/bin/sh
case "$*" in
  *" fixture "*) ;;
  *) exec "$WSOS_TEST_DIR/bin/machine-ssh" "$@" ;;
esac
cd "$WSOS_TEST_DIR" || exit 9
printf '%s\n' "$*" >> server-calls
case "$*" in
  *" release manifest") cat wsos.toml ;;
  *" release components") cat base.components ;;
  *" release --json") cat server-state ;;
  *) cat > /dev/null; echo ok ;;
esac
"#,
    );
    success(dir, &["keys", "--dir", "dev"]);
    fs::write(dir.join("server-state"), "{}").unwrap();
    let envs = fake_machine_envs(dir, &[]);
    let key = "dev/keys/release_ed25519";
    let deploy = [
        "deploy", "--untested", "fixture", "--manifest", "wsos.toml", "--app", "app", "--base", "base", "--live",
        "--key", key,
    ];
    let out = wsos_env_owned(dir, &deploy, &envs);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let sum = |file: &str| {
        let out = Command::new("sha256sum").arg(dir.join(file)).output().unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    let (release, base) = (sum(".wsos/deploy/release.img"), sum(".wsos/deploy/release.img.base"));
    fs::write(
        dir.join("server-state"),
        format!(
            r#"{{"schema":1,"running":"A","trial":false,"base":"{}","slots":[{{"slot":"A","sha256":"{}"}}]}}"#,
            &base[..12],
            &release[..16]
        ),
    )
    .unwrap();
    fs::write(dir.join("server-calls"), "").unwrap();
    let update = |envs: &[(String, String)]| {
        let args = ["update", "fixture", "--base", "base2", "--key", key, "--check", "http://fixture.invalid/"];
        let out = wsos_env_owned(dir, &args, envs);
        let calls = fs::read_to_string(dir.join("server-calls")).unwrap();
        (out.status.code(), String::from_utf8(out.stderr).unwrap(), calls.contains("release set"))
    };
    fs::write(dir.join("failboots"), "").unwrap();
    let (code, err, sent) = update(&envs);
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("does not work on the new base; fixture is not touched"), "{err}");
    assert!(!sent);
}

/// A server whose running release has SSH on port 22, and a release that moves
/// it to 2200. `target` is the answer of `ssh -G`; after a reboot the server
/// answers only on the port `after` (`old`: without a port of its own in the
/// command).
#[cfg(unix)]
fn moving_server(target: &str, after: &str) -> Scratch {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    for name in ["bin", "app", "base"] {
        fs::create_dir(dir.join(name)).unwrap();
    }
    fs::write(dir.join("app/a"), "a").unwrap();
    fs::write(dir.join("base/b"), "b").unwrap();
    fs::write(dir.join("running.toml"), "").unwrap();
    fs::write(dir.join("wsos.toml"), "ssh_port = 2200\n").unwrap();
    fs::write(dir.join("target"), target).unwrap();
    fs::write(dir.join("after"), after).unwrap();
    fs::write(dir.join("up"), "old").unwrap();
    write_exec(
        &dir.join("bin/ssh"),
        r#"#!/bin/sh
cd "$WSOS_TEST_DIR" || exit 9
printf '%s\n' "$*" >> calls
if [ "$1" = -G ]; then cat target; exit 0; fi
port=old
[ "$1" != -p ] || port=$2
if [ "$port" != "$(cat up)" ]; then echo "port $port: refused" >&2; exit 255; fi
case "$*" in
  *" fixture release manifest") cat running.toml ;;
  *" fixture release --json") echo '{"schema":1,"running":"b","trial":true}' ;;
  *" fixture release set"*) cat > upload; echo staged ;;
  *" fixture reboot") cp after up ;;
  *" fixture uptime") ;;
  *" fixture release confirm") echo confirmed ;;
  *) exit 2 ;;
esac
"#,
    );
    write_exec(&dir.join("bin/curl"), "#!/bin/sh\nexit 0\n");
    success(dir, &["keys", "--dir", "dev"]);
    scratch
}

#[cfg(unix)]
fn deploy_moving(dir: &Path, extra: &[&str], envs: &[(&str, &str)]) -> (Option<i32>, String, String) {
    let path = format!("{}:/usr/bin:/bin", dir.join("bin").display());
    let envs = [&[("PATH", path.as_str()), ("WSOS_TEST_DIR", dir.to_str().unwrap())], envs].concat();
    let args = [
        &[
            "deploy", "--untested", "fixture", "--manifest", "wsos.toml", "--app", "app",
            "--base", "base", "--key", "dev/keys/release_ed25519", "--work", "work",
        ],
        extra,
    ]
    .concat();
    let out = wsos_env(dir, &args, &envs);
    (
        out.status.code(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

#[cfg(unix)]
#[test]
fn deploy_follows_ssh_to_its_new_port() {
    let scratch = moving_server("hostname 192.0.2.1\nport 22\n", "2200");
    let dir = &scratch.0;
    // Without a reboot the move is only announced.
    let (code, out, err) = deploy_moving(dir, &["--no-reboot", "--config", "keep"], &[]);
    assert_eq!((code, out.as_str()), (Some(0), "staged\n"), "{err}");
    assert!(err.contains("~ ssh_port: 22 -> 2200"), "{err}");
    assert!(err.contains("SSH moves to port 2200 then: log in there within 5 minutes"), "{err}");
    let calls = fs::read_to_string(dir.join("calls")).unwrap();
    assert!(calls.lines().any(|l| l.ends_with(" release set --config keep")), "{calls}");
    assert!(!calls.lines().any(|l| l.starts_with("-p ") || l.ends_with(" reboot")), "{calls}");

    let (code, out, err) = deploy_moving(dir, &["--check", "http://fixture.invalid/"], &[]);
    assert_eq!((code, out.as_str()), (Some(0), "staged\nconfirmed\n"), "{err}");
    assert!(err.contains("running: slot b (trial"), "{err}");
    assert!(err.contains("SSH is on port 2200 now"), "{err}");
    // The key of the machine is the one known under the old port.
    let calls = fs::read_to_string(dir.join("calls")).unwrap();
    let last = calls.lines().last().unwrap();
    assert!(last.starts_with("-p 2200 -o HostKeyAlias=192.0.2.1 "), "{last}");
    assert!(last.ends_with(" -- fixture release confirm"), "{last}");
}

/// The clock of --check starts when the migration ends: the application may
/// stay silent longer than 120 s before that.
#[cfg(unix)]
#[test]
#[ignore = "takes more than two minutes"]
fn deploy_check_waits_for_the_before_jobs() {
    let scratch = moving_server("hostname 192.0.2.1\nport 22\n", "2200");
    let dir = &scratch.0;
    fs::write(
        dir.join("wsos.toml"),
        "ssh_port = 2200\n[program.app]\ncommand = [\"/app/a\"]\nprofile = \"bun\"\n\n[job.migrate]\ncommand = [\"/app/a\"]\nprofile = \"bun\"\nbefore = \"app\"\n",
    )
    .unwrap();
    let ssh = fs::read_to_string(dir.join("bin/ssh")).unwrap();
    let state = r#"echo '{"schema":1,"running":"b","trial":true}'"#;
    assert!(ssh.contains(state));
    write_exec(
        &dir.join("bin/ssh"),
        &ssh.replace(state, r#"echo '{"schema":1,"running":"b","trial":true,"before_jobs":["migrate"]}'"#),
    );
    write_exec(
        &dir.join("bin/curl"),
        "#!/bin/sh\ncd \"$WSOS_TEST_DIR\"; [ -e begun ] || date +%s > begun\n[ $(($(date +%s) - $(cat begun))) -ge 130 ]\n",
    );
    let (code, out, err) = deploy_moving(dir, &["--check", "http://fixture.invalid/"], &[]);
    assert_eq!((code, out.as_str()), (Some(0), "staged\nconfirmed\n"), "{err}");
}

#[cfg(unix)]
#[test]
fn deploy_tells_when_the_new_ssh_port_is_closed() {
    // The previous release is back, or a firewall lets only the old port in.
    let scratch = moving_server("hostname 192.0.2.1\nport 22\nhostkeyalias shop\n", "old");
    let dir = &scratch.0;
    let (code, out, err) = deploy_moving(dir, &["--check", "http://fixture.invalid/"], &[]);
    assert_eq!((code, out.as_str()), (Some(1), "staged\n"), "{err}");
    assert!(err.contains("SSH does not answer on the new port 2200"), "{err}");
    let calls = fs::read_to_string(dir.join("calls")).unwrap();
    let last = calls.lines().last().unwrap();
    // The alias from the settings of the user stays.
    assert!(last.starts_with("-p 2200 ") && !last.contains("HostKeyAlias"), "{last}");
    assert!(!calls.contains("release confirm"), "{calls}");
}

#[cfg(unix)]
#[test]
fn deploy_through_a_forwarded_ssh_port_asks_for_the_new_one() {
    let scratch = moving_server("hostname 192.0.2.1\nport 2233\n", "2244");
    let dir = &scratch.0;
    for (envs, expected) in [
        (&[][..], "you connect through port 2233: say in WSOS_SSH_PORT_NEW which port leads to 2200"),
        (&[("WSOS_SSH_PORT_NEW", "ssh")], "WSOS_SSH_PORT_NEW is not a port"),
    ] {
        let (code, _, err) = deploy_moving(dir, &[], envs);
        assert_eq!(code, Some(1), "{err}");
        assert!(err.contains(expected), "{err}");
    }
    let (code, _, err) = deploy_moving(dir, &["--config", "both"], &[]);
    assert_eq!(code, Some(2), "{err}");
    fs::write(dir.join("target"), "hostname 192.0.2.1\n").unwrap();
    let (code, _, err) = deploy_moving(dir, &[], &[]);
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("ssh -G does not name the port"), "{err}");
    // All of that is known before anything is signed or sent.
    assert!(!dir.join("work").exists() && !dir.join("upload").exists());

    fs::write(dir.join("target"), "hostname 192.0.2.1\nport 2233\n").unwrap();
    let (code, out, err) = deploy_moving(dir, &[], &[("WSOS_SSH_PORT_NEW", "2244")]);
    assert_eq!((code, out.as_str()), (Some(0), "staged\n"), "{err}");
    let calls = fs::read_to_string(dir.join("calls")).unwrap();
    let last = calls.lines().last().unwrap();
    assert!(last.starts_with("-p 2244 -o HostKeyAlias=[192.0.2.1]:2233 "), "{last}");
}

/// Мастер без терминала: проект, который принимает `wsos check`; второй запуск
/// ничего не меняет.
#[test]
fn init_writes_a_project_once() {
    let dir = Scratch::new();
    let out = wsos(&dir.0, &["init", "shop", "--scenario", "node", "--database", "sqlite", "--domain", "example.com"]);
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(said.contains("created wsos.toml") && said.contains("cd shop"), "{said}");
    assert!(said.contains("open https://127.0.0.1:8443/"), "{said}");
    assert!(wsos(&dir.0, &["check", "shop/wsos.toml"]).status.success());
    let before = fs::read(dir.0.join("shop/wsos.toml")).unwrap();
    let again = wsos(&dir.0, &["init", "shop", "--yes"]);
    assert_eq!(again.status.code(), Some(1));
    assert_eq!(fs::read(dir.0.join("shop/wsos.toml")).unwrap(), before);

    let bad = wsos(&dir.0, &["init", "other", "--memory", "1"]);
    assert_eq!(bad.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("--memory: memory_mib: 16.."));
    assert!(!dir.0.join("other").exists());
}

/// `try` готовит пример до запуска машины и не принимает сценарий для чужого
/// проекта.
#[test]
fn try_makes_the_example_first() {
    let dir = Scratch::new();
    let out = wsos(&dir.0, &["try", "--base", "missing"]);
    assert!(!out.status.success());
    assert!(dir.0.join("wsos-try/server.js").exists());
    let out = wsos(&dir.0, &["try", "--base", "missing", "--scenario", "go"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("has a wsos.toml already"));
}
