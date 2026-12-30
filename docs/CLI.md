# The wsos command

`wsos help` prints every option. This page is an overview: what each command is for,
what it reads, what it returns. From a checkout run it as `tools/wsos`: on Linux and
WSL2 this script also builds the kernel and the base when a command needs them. On
Windows without WSL2 it is [`tools\wsos.cmd`](GETTING-STARTED.md#windows).

## Commands

### On your computer

| Command | What it does | More |
| --- | --- | --- |
| `wsos init` | Writes `wsos.toml` for a new or existing project | [Getting started](GETTING-STARTED.md#your-own-application) |
| `wsos try` | An example in a virtual machine, from nothing | [Getting started](GETTING-STARTED.md#run-the-example) |
| `wsos ui` | The same steps in a browser, and a view of your servers | [Getting started](GETTING-STARTED.md#in-the-browser), [Monitoring](MONITORING.md#in-a-browser) |
| `wsos dev` | Runs the project in WS-OS, deploys every change | [Getting started](GETTING-STARTED.md#develop) |
| `wsos dev report` | What was refused, peaks of budgets | [Getting started](GETTING-STARTED.md#see-what-the-application-was-refused) |
| `wsos dev test` | Resets, power loss, broken network | [Getting started](GETTING-STARTED.md#test-failures) |
| `wsos check` | Checks a manifest as the kernel does | [Manifest](MANIFEST.md) |
| `wsos schema` | Every key of the manifest | [Reference](MANIFEST-REFERENCE.md) |
| `wsos drill` | Rehearses recovery from a copy | [Data](DATA.md#rehearse) |
| `wsos keys` | Development keys in `.wsos/keys` | below |
| `wsos bundle`, `wsos sign`, `wsos verify` | Build, sign and check a release file by hand | [Deploying](DEPLOY.md#keys-of-releases) |
| `wsos version` | Version of the command | |

### Releases

| Command | What it does | More |
| --- | --- | --- |
| `wsos deploy` | Builds, signs, uploads and starts a release | [Deploying](DEPLOY.md) |
| `wsos rights` | How a manifest and the rules of `wsos-out` change the rights | [Manifest](MANIFEST.md#rights-in-a-review) |
| `wsos confirm`, `wsos rollback` | Keep a release, or return to the previous one | [Deploying](DEPLOY.md#trial-confirmation-rollback) |
| `wsos update` | The same release on a new base | [Deploying](DEPLOY.md#updating-the-system) |
| `wsos audit` | Known vulnerabilities in what runs | [Monitoring](MONITORING.md#known-vulnerabilities) |

### Watching

| Command | What it does | More |
| --- | --- | --- |
| `wsos status` | Health, release, programs, problems | [Monitoring](MONITORING.md) |
| `wsos doctor` | Likely causes and the next command | [Monitoring](MONITORING.md) |
| `wsos top` | Live screen of load and limits | [Monitoring](MONITORING.md) |
| `wsos requests` | Slow and failing paths | [Monitoring](MONITORING.md#requests) |
| `wsos logs` | The log | [Monitoring](MONITORING.md#logs) |
| `wsos prometheus` | A bridge for Prometheus | [Monitoring](MONITORING.md#metrics-and-prometheus) |
| `wsos watchdog` | Watches a virtual machine from its host | [Operations](technical/OPERATIONS.md#look) |

### Data and settings

| Command | What it does | More |
| --- | --- | --- |
| `wsos backup`, `wsos restore` | One copy of the volume, and back | [Data](DATA.md#backups) |
| `wsos backups` | Copies with history on another machine | [Data](DATA.md#copies-with-history) |
| `wsos data` | Files and SQLite tables of a program | [Data](DATA.md#sqlite) |
| `wsos sql` | One query to a database | [Operations](technical/OPERATIONS.md#query-the-database) |
| `wsos config edit` | Edits a config file on the server | [Settings](SECRETS.md#config-files) |
| `wsos fleet` | Settings of many servers | [Deploying](DEPLOY.md#many-servers) |

Everything else is a command of the console: `ssh HOST help`, described in
[SSH console](technical/CONSOLE.md).

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Done |
| 1 | It failed; for `dev report`, `dev test`, `audit`, `backups check` and `fleet` also: something was found |
| 2 | A wrong command line; for `audit` and `fleet`: not everything could be checked |

Commands over `ssh HOST …` have [their own codes](technical/CONSOLE.md#refusals).

## Variables

| Variable | Meaning |
| --- | --- |
| `WSOS_SSH_KEY` | Key for the console. Otherwise as `ssh` chooses |
| `WSOS_SSH_PORT` | Port of the console |
| `WSOS_SSH_PORT_NEW` | The port after a release that moves SSH, if it is forwarded |
| `WSOS_KNOWN_HOSTS` | Host keys, `~/.config/wsos/ssh/known_hosts` by default if it exists |
| `WSOS_RELEASE_KEY` | Key that signs releases, `~/.config/wsos/release/ed25519` by default |
| `WSOS_BOOT_TIMEOUT` | Seconds to wait after a reboot, 300 |
| `WSOS_MANIFEST`, `WSOS_BASE` | Instead of `--manifest`, `--base` |
| `WSOS_LISTEN`, `WSOS_PORT_OFFSET`, `WSOS_MEMORY`, `WSOS_SMP` | Defaults of `wsos dev` |
| `WSOS_KERNEL`, `WSOS_IMAGE_TOOL`, `WSOS_REPO`, `WSOS_QEMU` | Ready parts instead of a build, for [macOS](technical/OPERATIONS.md#deploy-and-roll-back). On Windows `WSOS_QEMU` names QEMU outside `PATH` and `Program Files` |
| `WSOS_CLANG` | clang for the build of `wsos-tls` on Windows, if `wsos` does not find it |
| `WSOS_TARGET_DIR` | Where builds go: `~/.cache/wsos/target`, on Windows `%LOCALAPPDATA%\wsos\target` |
| `WSOS_QEMU_ACCEL` | `auto`, `kvm` or `tcg` |
| `WSOS_DEV_CONSOLE_TIMEOUT`, `WSOS_DEV_APP_TIMEOUT` | Seconds to wait in `wsos dev`, for slow computers |

## Files

**In the project:**

| Path | What it is |
| --- | --- |
| `wsos.toml` | The manifest; belongs in Git |
| `out.toml` | Rules of the outbound gateway; belongs in Git |
| `.wsos/` | State of development: never in Git |
| `.wsos/keys/` | Development keys. A production server does not accept them |
| `.wsos/secrets/program/PROGRAM/NAME` | Secrets for `wsos dev` |
| `.wsos/data.img` | The volume of `wsos dev` |
| `.wsos/run/` | The running machine: its log is `console.log` |
| `.wsos/deploy/release.img` | The last release sent to a server; `wsos update` and `wsos audit --release` use it |
| `.wsos/drill/` | Logs of the last rehearsal |

**On your computer,** `~/.config/wsos/` (`%APPDATA%\wsos` on Windows): console keys in
`ssh/`, the release key in `release/`, secrets of images in `secrets/`, the servers of
`wsos ui` in `servers`. See
[Installing](INSTALL.md#keys-and-secrets).
