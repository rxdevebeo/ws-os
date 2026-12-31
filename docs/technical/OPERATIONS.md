# Operations: what to do and with which command

`HOST` is the address of the SSH console, `app` is a program name from the
manifest. Scenarios go from daily to rare. `ssh HOST help` lists every command
open to your key; [CONSOLE.md](CONSOLE.md) describes the console.

A test (`manifest/tests/commands.rs`) checks the `ssh HOST …` lines of this
file: a command that does not exist cannot get in here.

## Look

| What | Command |
| --- | --- |
| Is everything all right | `tools/wsos status HOST` |
| The same for a script | `tools/wsos status HOST --json` |
| What happened and why: likely causes, then releases, crashes and restarts in order | `tools/wsos doctor HOST` (`--since 6h`, one hour by default) |
| What loads the machine right now, what is close to its limit | `tools/wsos top HOST` |
| Live logs | `tools/wsos logs HOST` |
| Program errors in the last hour, stack traces whole | `tools/wsos logs HOST --program app --since 1h --grep error` |
| Every request: who, what, status, time | `tools/wsos logs HOST --requests` ([below](#logs-of-programs-and-requests)) |
| Kernel warnings | `ssh HOST log warnings` |
| Programs, their memory and restarts | `ssh HOST ps` |
| Which paths are slow or fail, and why | `tools/wsos requests HOST` |
| Single slow requests by phase | `ssh HOST trace slow 20` |
| Counters | `ssh HOST metrics` |
| Why the machine rebooted | `ssh HOST boot` |
| Who changed what (needs `audit = true`) | `ssh HOST log --since 7d --grep ssh-command` |
| Known vulnerabilities in what runs | `tools/wsos audit HOST` |

### Logs of programs and requests

What a program writes to stdout and stderr goes to one log with the messages of
the kernel, whatever the runtime. `tools/wsos logs HOST` follows it; `--program`,
`--since` and `--grep` select. A stack trace of PHP, Python, Node.js, Ruby, Java
or Go is found and shown as one message, and a number of lines counts messages.

**Every request.** Off by default: `trace` keeps only the last requests, in
memory. To keep a log of all of them on the volume:

```toml
access_log_mib = 16
```

`tools/wsos logs HOST --requests` follows it with the same selection and `--json`.
A line has the time, status, duration, address of the visitor, method, site, path
and program; parameters of the path are never written, they may hold secrets.
16 MiB is about 200 thousand requests, then the oldest go. The log is kept in
memory too, takes effect with a reboot and is not sent by `wsos-out`. Addresses of
visitors are personal data in many countries: turn it on when you need it.

**Log files in `/data`.** A program that insists on its own file needs a limit,
or the file takes the place of the data:

```toml
[program.app]
log_files = ["/data/log/*.log"]
log_files_mib = 32
```

Every 30 seconds a file longer than a quarter of `log_files_mib` is moved to
`NAME.1` and begun anew, and while all of them take more than `log_files_mib`, the
oldest are deleted, except empty ones. The program does not have to reopen the file,
but must open it for appending, as loggers do. A file that the program renames at that
moment, or keeps mapped for writing (`mmap`), is left as it is until the next time.
A mapped file is not deleted either: its room would not come back. If the logs then
stay over the limit, the log has a warning.
When `/data` has no room for the new `NAME.1`, the old one goes first, then the lines
of the file too, with a warning in the log. `wsos init` sets this for Laravel and Symfony. Look
into a file with `tools/wsos data HOST app /data/log/app.log`.

**Charts and alerts in Prometheus and Grafana.** Counters are never served to
the internet, so Prometheus takes them through a bridge on its own computer:

```sh
tools/wsos prometheus wsos@SERVER1 wsos@SERVER2
```

The bridge keeps one SSH session per server and answers only at `127.0.0.1`; on
start it prints what to add to `prometheus.yml`. A key with `can=status` is
enough. Two servers behind one address differ by port: `ssh://wsos@SERVER:2222`.
A server that does not answer has `up == 0` in Prometheus, never old numbers. The
key must already be known to `ssh` (`ssh wsos@SERVER1 uptime` works without
questions). Run it as a service of that computer: it reconnects by itself.

To watch from outside, poll `/.wsos/healthz`; for a cloud that replaces machines,
[`/.wsos/alive`](../MONITORING.md#health-of-the-machine). To receive warnings by webhook,
use the program `wsos-out` ([EGRESS.md](EGRESS.md)).

**Known vulnerabilities.** A release carries the list of packages it was built
from: runtimes and libraries of the base, packages of the application.
`tools/wsos audit HOST` reads that list from the server
(`ssh HOST release components`) and asks the [OSV](https://osv.dev) database about it. Your computer
asks, the server does not: it needs no way out for this, and it never updates
itself. Run it daily from cron or CI; a key with `role=deploy` is enough:

```sh
tools/wsos audit --hosts servers.txt --accept accepted.txt --fixable
```

| Exit code | Meaning |
| --- | --- |
| 0 | Nothing found |
| 1 | Vulnerabilities found; with `--fixable`, only if a fixed version is out |
| 2 | Not everything could be checked: no answer from a server or from the database |

- `servers.txt` has a server per line. `accepted.txt` has the findings you looked
  into, each with a last day and a reason:
  `CVE-2026-1234 openssl 2027-03-01 no QUIC here`. After that day the finding is
  reported again.
- Only names and versions of packages leave your computer. `--private @company/`
  keeps names with that beginning back.
- `NOT checked, origin unknown` lists programs and libraries whose origin the
  build could not tell, and WordPress plugins and themes, which OSV does not
  cover: follow their news yourself.
- The kernel is not on the list: `ssh HOST version` names its version.
- The list is only as honest as the server. If you suspect a break-in, check the
  file you deployed: `tools/wsos audit --release .wsos/deploy/release.img`.

**Fix them.** A package of the application (`app` in the report): update it in the
project and deploy. A package of the base (`base`): get a new version of this
repository and put the running release on a new base:

```sh
tools/wsos update HOST --check https://example.com/
```

- The application, the manifest and the kernel stay as they are. They come from
  the release file `.wsos/deploy/release.img` that the last deployment left, so
  unfinished work in the project directory does not get to the server. If the
  server runs another release, the command stops; `--release FILE` names its file.
- It shows which packages change, runs `wsos dev test --quick` with the new base,
  deploys and waits for a 2xx from `--check`. If the test or the page fails, the
  server keeps or gets back the previous release.
- `--plan` only shows the packages.
- The machine reboots: a base cannot change without that.
- A base with an older version of a package is refused; `--allow-older` permits it.
- Repeat `wsos audit` afterwards. "Nothing to update" means that this repository
  still builds the same base.

**Watching from outside.** A server that was taken over can stay silent or lie,
so another machine checks it: the one that has its serial port in a file, for
example the virtualization host.

```sh
tools/wsos watchdog run serial.log --vm web --health-url https://SITE/healthz \
  --key-file secrets/audit/key --state watch/state --archive watch/archive
```

It believes only the signed audit stream, expects `ok` from the address, writes
alerts to `watch/state/alerts.ndjson` and keeps the log in archives with
checksums. `--canary SECRET` raises an alert when a program reads a secret that
nobody should need, also when that happened while the watchdog was not running;
`--recipient-cert CERT.pem` encrypts the archives, so the
watching machine cannot read them later. To notice that the watchdog itself died,
run `tools/wsos watchdog check watch/state/status.json` from cron: exit code 1
means trouble. `tools/wsos watchdog verify-archive SEGMENT.zip` checks an archive.

## Deploy and roll back

**Deploy a version without a reboot:**

```sh
tools/wsos deploy HOST --manifest wsos.toml --app . --live --check https://example.com/
```

New instances start next to the old ones, requests move over to them, and the
old ones finish their work. If they did not start, or `--check` got no 2xx in
120 s, the previous version stays. The 120 s, like the 5 minutes before a release
confirms itself, start when the `before` jobs end, so a long migration is not cut
off; its own limit is `timeout_s` of the job. Without `--live` the same is done through a
reboot; it is needed when the base, the volume, the network or the TLS terminator changes.

| What | Command |
| --- | --- |
| What will change in program rights | `tools/wsos rights HOST --manifest wsos.toml` |
| Confirm the release without waiting 5 minutes | `tools/wsos confirm HOST` |
| Return to the previous release | `tools/wsos rollback HOST` |
| Return code and data to the state before a migration | `ssh HOST release rollback --data` |

While a release is on trial, rolling back needs no reboot. After confirmation it
does. A rollback with data erases everything written after the snapshot.

**Move SSH to another port:** set `ssh_port = 2222` at the top of the manifest,
open that port in the firewall of the provider and deploy through a reboot:

```sh
tools/wsos deploy HOST --manifest wsos.toml --app .
```

`tools/wsos` follows to the new port by itself. If you connect through a
forwarded port, name the one that leads to the new port in `WSOS_SSH_PORT_NEW`.
When nobody logs in on the new port within 5 minutes, the release is cancelled
and the machine returns to the old port. Afterwards set the port in
`~/.ssh/config` or `WSOS_SSH_PORT`. Set it back before `tools/wsos rollback` to a
release with another port. A machine without a data volume does not remember
the confirmed port: with a port other than 22 every trial there needs a login.

**Update the kernel** with the same release; the machine does not have to be
reinstalled:

```sh
tools/wsos deploy HOST --manifest wsos.toml --app . --kernel out/wsos-uefi.kernel --check https://example.com/
```

The image must allow it (the `release/kernel` secret). If the new kernel twice
fails to reach confirmation, the machine returns to the previous one by itself.
`--image-kernel` instead of `--kernel` returns to the kernel of the image.

From then on every release carries its kernel. To deploy one without a reboot,
pass the kernel that runs now: `--live --kernel out/wsos-uefi.kernel`. Another
kernel is refused before the upload.

**A new project:** `tools/wsos init` writes `wsos.toml` and asks only for what has
no safe default. `wsos dev` gives its HTTPS sites a self-signed certificate and
never asks Let's Encrypt; the server asks when its domain points to it. A
MariaDB project gets a random password in `.wsos/secrets`, for development only.
On a server the programs wait until `secret set` gives them the secrets `db_init`
of `mariadb` and `db_password` of `app`: do it right after the first deployment.
For a recognised framework it prints a `secret set` command for every secret; a
secret of several programs (`app` and `queue`) must have the same value in each.

**Directories of a program:** it starts in `/`, or in `workdir`: a directory of
its release (`workdir = "/app"`), `/data` or `/tmp`. `HOME` is `/run/home`: private
to each process, writable, empty at every start. What must survive goes to `/data`.

**After a power loss:** a database keeps what it confirmed. MariaDB of `wsos init`
writes each transaction to the disk before the answer
(`innodb_flush_log_at_trx_commit = 1`); SQLite does it with `synchronous = FULL`,
its default, but some frameworks set `NORMAL`, which may lose the last writes.
Ordinary files written without `fsync` may lose the last 5 seconds. Sessions of PHP
are in `/data/php-sessions`, common to the instances of a program; for another place
set `-d session.save_path=` in `command`.

**In a browser:** `tools/wsos ui [DIR]` serves a page on 127.0.0.1 of the
developer's computer; there is no web panel on the server. The link works once,
for 10 minutes, and a new link closes the page opened before. The page can start only `dev`,
`dev test --quick`, `rights`, `status` and `deploy`; its Servers tab
[only reads](../MONITORING.md#in-a-browser). It never reads keys or
`.wsos`. A deployment that changes rights is refused (`--same-rights`) until you
mark that you compared them. The commands have no terminal: a signing key with a
passphrase must be in `ssh-agent`, or run the shown command yourself. The server
must already run WS-OS: the page does not write images.

**`wsos` on Windows itself:** [`tools\wsos.cmd`](../GETTING-STARTED.md#windows) builds
the kernel and the base there. A base built on Windows is another archive than the one
of Linux with the same runtime: the first deployment from the other system sends it again.

**`wsos` on macOS itself, without the container,** or on Windows with ready parts: take
the kernel and the base from the container build,

```sh
docker build -f tools/docker/Dockerfile --target artifacts -o artifacts .
```

build the commands with `cargo build --release -p wsos-cli -p wsos-image`, and
set `WSOS_REPO` to the checkout, `WSOS_KERNEL` to `artifacts/wsos-kernel`,
`WSOS_BASE` to `artifacts/bun.base` (keep `bun.base.components` beside it) and `WSOS_IMAGE_TOOL` to the built
`wsos-image`. QEMU must be installed; on Windows `WSOS_QEMU` names it. `wsos
deploy` takes the same base from `--base`.

**What runs now, and does a release fit it:**

| What | Command |
| --- | --- |
| Version, commit, contracts and security epoch of the kernel | `ssh HOST version` |
| The version that a manifest needs | `tools/wsos check wsos.toml` |
| Every key a manifest may have, with bounds and defaults | `tools/wsos schema` |

`tools/wsos deploy` writes into the release the lowest version of WS-OS that
knows every key of the manifest. A machine with an older kernel refuses the
release before storing it and names the key: update the kernel first, then
deploy. If your program relies on a fix that the manifest does not show, raise
the version yourself with `wsos = "1.4"` at the top of the manifest.

`tools/wsos schema --json-schema > wsos.schema.json` writes a JSON Schema: an
editor that checks TOML against one then completes the keys and marks mistakes.
Rules that tie keys together are checked by `tools/wsos check` only.

The security epoch grows with a fix that must not be undone. After a kernel is
confirmed, the data volume remembers its epoch: a release or a rollback with a
kernel of a lower epoch is refused, and an old image on that volume does not
start programs until it gets a newer kernel.

## Change a setting or a secret

| What | Command |
| --- | --- |
| An environment variable | `ssh HOST env set app LOG_LEVEL=debug` |
| Return to the manifest value | `ssh HOST env del app LOG_LEVEL` |
| A secret | `ssh HOST secret set app stripe_key < key.txt` |
| Apply to a running program | `ssh HOST restart app` |
| The TLS certificate | `cat fullchain.pem privkey.pem \| ssh HOST tls set` |

Instances restart one at a time: with more than one there is no downtime. The
file in `/run/secrets` is updated at once, the environment only after `restart`.
Changes survive reboots and releases.

### Edit a config file

`my.cnf`, `php.ini` or a `Caddyfile` of the release can change without a release
if the manifest names it:

```toml
[program.db]
config = ["/app/my.cnf"]
config_check = ["/bin/mariadbd", "--defaults-file=/app/my.cnf", "--verbose", "--help"]
config_check_error = "[ERROR]"
```

| What | Command |
| --- | --- |
| Edit in your editor, see the difference, send | `tools/wsos config edit HOST db /app/my.cnf` |
| Files, their source and hash | `ssh HOST config` |
| Take the file | `ssh HOST config get db /app/my.cnf > my.cnf` |
| Send a new one | `ssh HOST config set db /app/my.cnf < my.cnf` |
| Return to the file of the release | `ssh HOST config reset db /app/my.cnf` |

- **Check first.** The server runs `config_check` with the new file at its usual
  path, with the profile of the program but without its `/data` and the network, for 60 s at
  most. A non-zero exit code, or the text of `config_check_error` in the output,
  refuses the file; the running program is not touched. `config_check` is
  optional, but without it a mistake that does not stop the program from starting
  goes unnoticed.
- **PHP and Caddy.** For `php.ini` use `["/bin/php", "-c", "/app/php.ini", "-v"]`
  with `config_check_error = "syntax error"`: PHP skips a broken file and still
  ends with code 0. For a `Caddyfile` in FrankenPHP use
  `["/bin/frankenphp", "validate", "--config", "/app/Caddyfile"]`.
- **Then a restart**, one instance at a time. If the program does not come up,
  the previous file returns. The new one is saved on the volume only after the
  restart: if the power fails before that, the server boots with the previous
  file. `--no-restart` saves it at once and leaves the restart to you.
- **Limits.** UTF-8 text up to 64 KiB, 16 files per program. The program itself
  can only read the file. The journal gets the name and the SHA-256, not the
  text.
- **Rights.** A config file can make a program run other code, so only an admin
  key or one with the group `app-config` may change it; a deploy key may not.

An edit survives reboots and belongs to the file it was made from. When a new
release brings another version of that file, the deployment stops before anything
is stored and names the file. Copy the edit to the repository and deploy again,
or choose: `tools/wsos deploy … --config release` takes the file of the release,
`--config keep` keeps the edit (an admin key only). The choice is about the edit of
that moment: if the edit changes while the release is being uploaded, the release is
refused, and you repeat the command. The same check repeats when a
stored release is applied with `release live`; its answer names the choice and says
if it was not saved on the volume. A rollback brings back the old file
together with its edit. `status` reminds you of edits that are not in the release.

`state export` holds only the hash of an edited file, not its text: move the
files themselves with `config get` and `config set`.

### The vault key in the TPM

On a machine with a TPM the image holds no secrets. They are on the volume under
a key that only the right kernel can open.

| What | Command |
| --- | --- |
| Is the key sealed, was the spare one taken | `ssh HOST vault` |
| Send secrets to a new machine | `HOST_FINGERPRINT=SHA256:… tools/secrets-send.sh HOST` |
| Take the spare key (once) | `ssh HOST vault spare` |
| Open the secrets after a new image, a moved disk, a lost TPM, a change of the UEFI drivers or an older copy of the volume | `ssh HOST vault recover < spare.txt` |
| No spare key: start with a new one and send the secrets again | `ssh HOST vault reset confirm` |

The key is sealed to these registers of the TPM: 2 (UEFI drivers and option ROMs), 4 (boot
loader), 7 (Secure Boot keys), 9 (kernel and ramdisk of the image) and 11 (the running
kernel). `ssh HOST boot` shows them. Kernels that do not know register 2 get a copy sealed
to the other four. The firmware (register 0) is
[left out on purpose](../SECRETS.md#tpm).

Before writing a new image, make sure the spare key is at hand: without it the
secrets have to be sent again. Releases, including those with a new kernel, do
not need it.

With [encrypted disks](../SECRETS.md#encrypted-disks) the key opens the data too:
`vault recover` ends with a reboot, and `vault reset confirm` erases the volume. The
system files are then not in the volume but in an open area of its disk: two slots of
4 MiB, each in two places, all in the first 128 MiB. `volume export --system` takes them
from there.

The TPM also keeps a counter (NV index `0x01805753`). The signed file `.wsos/index` holds
its value and the hashes of the files with revoked keys, floors, quarantine, login keys
and accepted releases. Every change of them moves the counter. An older copy locks the
key. The counter starts when the first boot is confirmed.

NV index `0x01805754` holds the SHA-256 of the accepted releases of the code-only key, at
most three. The kernel of the image reads it before it starts a release: at that moment the
signature of the file on the volume cannot be checked yet. `.wsos/release-accepted` alone
is trusted only without a TPM, or once the vault key is open.

After `vault reset confirm`, releases signed by the code-only key do not start
any more: the server cannot prove which of them it had accepted. Store such a
release again with `release set`.

## Access and network

| What | Command |
| --- | --- |
| A key for CI for 90 days | `ssh HOST "key add role=deploy expires=90d ssh-ed25519 AAAA… ci"` |
| Remove a key | `ssh HOST key del SHA256:…` |
| Allow SSH from your own network only | `ssh HOST allow ssh add 203.0.113.0/24` |
| Keep this rule (from a new connection, within 10 minutes) | `ssh HOST rules confirm` |
| Ban an address for an hour | `ssh HOST ban 198.51.100.7 3600 hard` |
| Lift the ban | `ssh HOST unban 198.51.100.7` |
| Export the changes made from the console (of edited config files, only the hash) | `ssh HOST state export > web.state` |
| How the server differs from the file | `ssh HOST state diff < web.state` |
| Bring the server to the file | `ssh HOST state apply < web.state` |
| The same for many servers | `tools/wsos fleet HOSTS status`, `diff`, `apply`; `HOSTS` is a file with a line `ADDRESS[:PORT] [STATE_FILE]` per server. Nothing is applied until every server accepts its file |
| Deny a program an outbound connection | `ssh HOST outbound app del api.example.com:443` |
| Return this rule (a new one needs a release) | `ssh HOST outbound app add api.example.com:443` |
| What the outbound HTTP gateway sent, what waits, which addresses the application added | `ssh HOST out` |
| Allow such an address at once; deny its host | `ssh HOST out approve hooks t0123456789abcdef`; `ssh HOST out deny hooks t0123456789abcdef` |
| Check whether a connection goes through | `ssh HOST connect app api.example.com:443` |

**Packets in Wireshark.** `capture` sends the frames of the network card as they
come, so Wireshark shows them live. On Linux and macOS:

```bash
ssh HOST capture 100000 --for 10m tcp port 443 | wireshark -k -i -
```

On Windows, from any shell:

```powershell
cmd /c 'ssh HOST capture 100000 --for 10m tcp port 443 | "C:\Program Files\Wireshark\Wireshark.exe" -k -i -'
```

`cmd` is there on purpose: Windows PowerShell 5.1 turns the output of programs
into text, which spoils a capture or an archive, in a pipe and with `>` alike.
PowerShell 7.4 and later do not. To save a file instead, end the command with
`> f.pcap`. The capture needs a key with the right `capture`; your own SSH
session is not in it. Without a filter the frames hold the data of visitors that
is not encrypted, so do not pass the file on.

Confirm SSH access rules from a **new** session: that shows access is not lost.
Without confirmation the previous rules return after 10 minutes or a reboot.

A change that the data volume did not take is in effect, but only until the
reboot. The answer says `not saved`, the command fails with the code `not-saved`
(exit code 1), and `status` shows the problem `not-saved`.
When the disk works again, repeat the command: it saves what is left, even if
there is nothing else to change.

## Data

| What | Command |
| --- | --- |
| Copy `/data` to your computer | `tools/wsos backup HOST data.tar --data-only` |
| Keep a history of copies on another machine | `tools/wsos backups pull HOST DIR` from cron, with a console key of `role=backup`; `--store db` for `/db`. Every copy is checked with its SQLite databases, old ones are removed by steps. `backups check DIR` fails without a fresh good copy |
| See in which copy the rows were lost | `tools/wsos backups list DIR --area PROGRAM`, `tools/wsos backups diff DIR OLD NEW` |
| Check that the application starts from a copy | `tools/wsos drill data.tar --manifest wsos.toml --app .` |
| Return the data of one program | `tools/wsos restore HOST data.tar --area app --replace` |
| A snapshot before a risky change | `ssh HOST volume snapshot before-fix` |
| Return to the snapshot | `ssh HOST volume restore before-fix` |
| Look at the files | `ssh HOST volume ls .apps/app` (the `/data` directory of the program `app`) |
| Look into a file or an SQLite table | `tools/wsos data HOST app /data/app.db --table users --row 7`; without `--table` it lists the tables and the [free space](../DATA.md#free-space-in-the-database), without a file the directory. It reads a snapshot, not the live database, and changes nothing |
| One query to MariaDB | `tools/wsos sql HOST db-read "SELECT id, total FROM orders LIMIT 5"` ([below](#query-the-database)) |
| One query to SQLite | `tools/wsos sql HOST app --db /data/app.db "SELECT count(*) FROM users"` ([below](#query-an-sqlite-database)) |
| Fetch a file | `ssh HOST volume get .apps/app/app.db > app.db` |
| How much space there is | `ssh HOST volume status` |
| Take the space after growing the disk | `ssh HOST volume grow` |
| Run an application job | `ssh HOST run migrate` |

Returning to a snapshot or a copy replaces the current data and reboots the
machine. `volume restore` keeps the replaced files in a snapshot `before-...`.
While both that snapshot and the one you returned to exist, the second cannot be
dropped, and a kernel older than contract `volume 2` (see `version`) does not
open the volume: drop `before-...` before going back to such a kernel.

A snapshot is on the same disk and does not help if the disk is lost: keep
copies with history on another machine. `/files` and `/db` have copies of
their own: `ssh HOST files export > files.tar` and `ssh HOST db export > db.tar`.

**Rehearse the recovery.** A copy that was never restored is a hope. On a
computer with QEMU:

```sh
tools/wsos drill copies/ --manifest wsos.toml --app . --check /orders
```

starts a new machine with the application and the newest copy in `copies/`
(or `data.tar`; `--db db.tar` adds the copy of `/db`, `--files files.tar` that of
`/files`) and fails if the page does not answer with 2xx. Choose a page that
reads the data, or test it with a command: `--verify ./check.sh`.

- The server is not contacted. Its keys and rules in the copy are left out, and
  the secrets of programs come from `.wsos/secrets`.
- Use the manifest and the code of the release that made the copy.
- The machine cannot connect anywhere, so the application does not mail your
  customers. `--online` lets it.
- The data is erased from the computer at the end. The log of the machine stays
  in `.wsos/drill`: it holds what the programs printed.
- Without `--files` the drill says so and `/files` is empty on that machine.
  `tools/files-backup.py tar DIR > files.tar` makes the archive from a history of
  copies.

### Query the database

There is no database shell and no forwarded port on the machine. A query is run
by a job of the release: the client of the database, with a database user of its
own. `tools/wsos init` with MariaDB writes the job `db-read`; in another manifest
add it yourself:

```toml
[job.db-read]
command = ["/bin/mariadb", "--defaults-file=/run/secrets/db_read", "--batch", "--sandbox", "--skip-local-infile", "--skip-ssl", "--default-character-set=utf8mb4"]
profile = "mariadb"
noexec = true
outbound = ["127.0.0.1:3306"]
secrets = ["db_read"]
console = true
sql = "read"
timeout_s = 30
```

The secret `db_read` is a file of client options, set with
`ssh HOST secret set db-read db_read < FILE`:

```ini
[client]
host=127.0.0.1
port=3306
user=app_read
password=...
database=app
```

| What | Command |
| --- | --- |
| A query | `tools/wsos sql HOST db-read "SELECT COUNT(*) FROM orders"` |
| A query from a file | `tools/wsos sql HOST db-read < query.sql` |
| Without `wsos` | `ssh HOST sql db-read < query.sql` |
| Which jobs there are | `tools/wsos sql HOST` |
| Change data, by a job with `sql = "write"` | `tools/wsos sql HOST db-write --write < fix.sql` |

- **The database keeps the promise.** `sql = "read"` only names what the user of
  the job may do; nobody parses the query. Create that user with nothing but
  `GRANT SELECT`: `CREATE USER 'app_read'@'127.0.0.1' IDENTIFIED BY '...' WITH
  MAX_USER_CONNECTIONS 2; GRANT SELECT, SHOW VIEW ON app.* TO 'app_read'@'127.0.0.1';`
- **A reader can still hold rows** with `SELECT ... FOR UPDATE` until its session
  ends. The kernel ends it after `timeout_s`, or when you close the connection.
  The database may go on with a heavy query for a while after that.
- **Rights.** `sql` needs the group `sql`, `sql write` the group `data`. Of the
  roles only an administrator has them: give a person or an agent
  `can=sql`. `run` does not start such a job.
- **Limits.** A query up to 64 KiB, an answer up to 8 MiB (64 KiB with `--json`,
  which only `sql write` has), one query of a job at a time.
- **Where the rows go.** To your session, not to the log. The audit journal gets
  the key, the job, the SHA-256 and length of the query and the size of the
  answer, not the text.
- `ssh HOST sql` prints rows as they are; `tools/wsos sql` escapes control
  characters that visitors may have put into the data.

A project created by an older `wsos init` has no user `app_read`: add the two
statements above to the secret `db_init`, and build the base again, because the
older one has no `/bin/mariadb`.

### Query an SQLite database

```sh
tools/wsos sql HOST app --db /data/app.db "SELECT name, created FROM users ORDER BY id DESC LIMIT 5"
```

There is no client for it on the machine and nothing to add to the manifest.
`wsos` copies the database with its `-wal` or `-journal` out of a snapshot and
runs the query in the copy, with the SQLite of Python 3 on your computer.

- **Only reading.** The live database is not touched, so there is no `--write`:
  `INSERT`, `ATTACH` and the like are refused. Change data with a job of the
  application.
- **The whole file comes to your computer**, up to 1 GiB, whatever the query is.
  It stays in memory; Python older than 3.11 puts it into a temporary file that
  is removed before the query starts.
- **Rights.** The key needs the group `data`, which can also change data: `sql`
  is not enough. The audit journal gets the reading of the file, not the query.
- **Several queries to the same moment:** `ssh HOST volume snapshot look`, then
  `--snapshot look`, then `ssh HOST volume drop look`.
- **Limits.** The query runs up to 30 seconds and prints up to 8 MiB.
- A database that needs an extension or a collation of the application may answer
  with an error; `tools/wsos data` still shows its tables.

## Something broke

| What you see | What to do |
| --- | --- |
| Something is wrong and it is not clear what | `tools/wsos doctor HOST` names the likely cause and the next command; `--save FILE.tar` puts the report, the log and the state into a file for somebody who helps, without secrets and without the output of programs |
| Errors after a deploy | `tools/wsos rollback HOST` |
| A program crashes in a loop | `ssh HOST log --program app 100`; the reason is in the `killed:` line; then roll back or fix |
| A program hangs | `ssh HOST restart app` |
| A program seems to be captured | `ssh HOST quarantine app`; then fix it, deploy and lift the quarantine |
| Not enough memory | `ssh HOST budgets` and `ssh HOST pressure` |
| A program reports `No space left on device`, `Too many open files` or cannot allocate memory | The program log names the limit: `app[7]: data_files is used up: 30000 of 30000 (ENOSPC)`. Raise that manifest key, or look for a leak. "Of this machine" in that line means the machine is too small, not the key |
| A program cannot connect somewhere | `ssh HOST rules`; the refusal is also in the program log |
| `status` shows `not-saved` | Repeat the command that was not saved: `ssh HOST quarantine app`, `ssh HOST release key revoke SHA256:…` |
| `status` shows `vault-locked` | `ssh HOST vault recover < spare.txt` ([details](#the-vault-key-in-the-tpm)) |
| The machine reboots by itself | `ssh HOST boot crash`, the kernel crash report |
| The machine does not answer at all | The provider's serial console |
| The release signing key leaked | `ssh HOST release key revoke`, then sign with the spare one |

There is no shell on the machine, on purpose. One-off work is done by a manifest
job with `console = true`.

### A captured program keeps a release from being confirmed

A program crash during the trial cancels the release: this is how a broken one
is caught. But a captured program can crash on purpose to block the fix. So the
trial is not cancelled by:

- crashes of the previous generation before and during a live swap;
- trouble with a program that had already crashed at least twice in 10 minutes
  before the live swap. The trial then waits for the owner (`trial-held`), and
  other programs cancel it as usual.

A program that started crashing only on trial cancels the release: the kernel
cannot tell it from a broken one. The reason and the program name are in the log
and the journal. If the release is not to blame, deploy it again with `--hold`:

```sh
tools/wsos deploy HOST --manifest wsos.toml --app . --live --hold
```

With `--hold` (`release set --hold`, `release live --hold`) crashes, 5xx errors
and programs that are not ready do not cancel the trial: it waits for
`release confirm` or `release cancel`. A healthy release is still confirmed by
itself after 5 minutes. The option covers one trial and survives the reboot into
it, but a third boot without confirmation returns the previous release. Only an
administrator may use it: for a deploy key it would switch the rollback off.

If the program does not start and blocks the swap itself, deploy with a reboot
(`--hold` without `--live`) or stop it first with `quarantine NAME`, and run
`quarantine lift NAME` after the deploy.

`release set` erases the previous release in the slot a rollback leads to only
when the new one has been received and fully checked: signature, manifest,
rights, kernel. A broken transfer or a refusal leaves the slot alone. There are
two exceptions: the release carries a new base and the break hit that part, or
the application does not fit in memory while it is received: it is larger than a
quarter of the free memory or than 256 MiB, which the kernel warns about in the
log, or the memory runs out on the way. The slot then stays empty; repeat `release set`.
The second exception is only for an admin key: a deploy key gets a refusal, and
the slot stays, because the size comes from a header nobody has checked yet.
