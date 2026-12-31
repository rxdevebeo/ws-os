# SSH console

The kernel console over SSH (port 22, or `ssh_port` of the manifest). A ring 3 process (`sshd`, the
[sunset](https://github.com/mkj/sunset) 0.6 library) runs the protocol. The
kernel owns the connections, the host key and the login decision
(`kernel/src/ssh.rs`) and runs the commands (`kernel/src/console.rs`). For
ready-made recipes see [OPERATIONS.md](OPERATIONS.md).

## Commands

Interactive (`ssh host`, with a PTY: echo, Backspace, Ctrl-C, Ctrl-D) or one
command (`ssh host metrics`). `help` lists them all, `commands` shows what your
key may do.

| Area | Commands |
| --- | --- |
| State | `status` (health, release, programs, problems), `metrics`, `ps`, `watch [SECONDS] --json` (all three as a stream; the screen for a person is `wsos top HOST`), `budgets` (peaks since boot), `syscalls`, `params`, `forecast`, `history`, `signals`, `uptime`, `version`, `time` |
| Log | `log [N]` (with `--json` or `--logfmt`; earlier boots too if there is a volume), `log -f` (new lines, Ctrl-C to stop), `log [--program NAME] [--since 10m] [--grep TEXT]` (`--grep` goes last and finds a stack trace whole; `N` counts matching messages), `log requests` with the same options (every request, needs `access_log_mib` in the manifest), `log warnings` (the last 32 of this boot), `journal` |
| Attacks | `breaches` (forbidden actions of programs and the requests they were serving), `scanners` (who knocks on closed ports, a daily count that outlives a reboot if there is a volume), `bans`, `ban`, `unban`, `quarantine`, `quarantine NAME`, `quarantine lift NAME [--same-release]`, `noexec NAME` (the program no longer runs files it wrote; lifted by a release or `rules reset`) |
| Network | `net`, `resolve NAME` (answers of all DNS servers), `connect PROGRAM HOST:PORT` and `probe PROGRAM http://…` (by the program's `outbound` rules), `capture` (frames as pcap) |
| Rules | `rules`, `rules confirm`, `rules reset`, `allow`, `outbound`, `out`, `out approve CHANNEL ADDRESS`, `out deny CHANNEL ADDRESS` ([EGRESS.md](EGRESS.md#application-addresses-to--dynamic)) |
| Programs | `restart`, `start` (a program stopped by its own restart policy), `jobs`, `run`, `cache`, `purge` |
| Databases | `sql JOB < QUERY`, `sql write JOB < QUERY` ([OPERATIONS.md](OPERATIONS.md#query-the-database)) |
| Settings and secrets | `env`, `env set`, `env del`, `config`, `config get`, `config set`, `config reset` ([files the manifest allows](OPERATIONS.md#edit-a-config-file)), `secrets`, `secret`, `tls`, `tls set`, `tls reset`, `tls renew` |
| Keys | `keys`, `key`, `audit rekey`, `vault` (is the vault key sealed and for which kernels), `vault spare [new]`, `vault recover < KEY`, `vault reset [confirm]` |
| Releases | `release`, `release manifest`, `release gateway [PATH]` (SHA-256 of the files of `wsos-out`, `wsos-tls` and `wsos-acme`, or the text of the rules of `wsos-out`), `release components` (packages and versions in the running release), `release set`, `release live [--exclusive]` (both take `--config release` or `--config keep`), `release confirm`, `release cancel`, `release rollback [--data [SNAPSHOT]]`, `release key [revoke [FINGERPRINT]]` |
| Boot | `boot`, `boot crash`, `boot confirm` (while a trial release runs, for `role=admin` only: other keys use `release confirm`, which checks the health), `boot clear` (`--no-volume` starts the programs without the data volume; `--lost`, for `role=admin` only, starts them although system files of the volume are lost; when the volume does not take the new count, the programs start all the same, but the command fails: the old count returns after a reboot; the report of a kernel failure, `boot crash`, is hidden only by a key with `role=admin`), `reboot` (in the interactive shell, `reboot now`: a word typed by accident does not take the machine down) |
| Changes by request | `propose COMMAND`, `proposals`, `approve`, `reject`, `plan`, `plan check`, `plan propose` |
| Diagnostics | `trace [last, slow or errors] [N]` (single requests with the time of each phase), `trace watch [SECONDS] --json` (sums by path as a stream; the screen for a person is `wsos requests HOST`), `locks`, `locks order`, `locks reset`, `profile [seconds]` (samples of CPU 0 at 1 kHz, up to 16 s; names come from `tools/profile.py`), `signal` |

## How it is protected

| | |
| --- | --- |
| Boundary | Each connection has its own process. Parsing packets of an anonymous client, key exchange and the cipher run there, not in the kernel. Its profile has six calls (`read`, `write`, `poll`, `shutdown`, `getrandom`, `exit_group`): no files, no network, no new memory. The process has no host key: the kernel signs the exchange hash for it, once per connection before login. The kernel verifies the client's signature itself and accepts a command only after that; a violation of the order ends the session and goes to the journal (`ssh-process`). The program is built into the kernel, so the console works in recovery mode too |
| What it does not give | A captured process controls its own connection. Whoever captured it and also sits between the administrator and the server can pass the server an administrator login made within those 10 s. After a login the process may ask the kernel for more signatures with the host key, for repeated key exchanges (4 at once, then one per 16 KiB passed or per minute, 256 at most), and the kernel does not see what it signs: whoever has captured the process of a logged-in connection can use them to pose as this server to another client |
| Login | By an ed25519 key only, in a file or on a FIDO2 device; there are no passwords |
| Limits | Login within 10 s and at most 5 failed attempts; 6 sessions and 2 places in the queue; keys with a role other than `admin` get at most 4 of the sessions, one such key at most 3; 3 connections from one IP, one of them not logged in; 10 minutes without input, a day at most. A key has rights, an expiry and addresses |
| Algorithms | Key exchange curve25519-sha256 (and the ML-KEM hybrid), host key ssh-ed25519, cipher chacha20-poly1305. The cryptography is RustCrypto and dalek in software: the build target has no SSE/AVX |
| Random numbers | Seeded from RDSEED/RDRAND and virtio-rng, whichever is there, then a ChaCha20 generator that erases its key after every output. Fresh bytes go into the key once a minute, from virtio-rng where there is no RDRAND. Without a source SSH does not start. QEMU without KVM has no RDRAND, so `tools/qemu.sh` attaches virtio-rng |
| Exit | A command closes the channel with an exit code: 0 or the reason for a refusal ([below](#refusals)) |

## Keys

Keys are taken from `~/.config/wsos/ssh` (`WSOS_SSH_DIR`): `host_ed25519` is the
private host key without a passphrase, `authorized_keys` lists who may log in.

```bash
mkdir -p ~/.config/wsos/ssh && ssh-keygen -t ed25519 -N "" -C wsos-host -f ~/.config/wsos/ssh/host_ed25519
```

```bash
cp ~/.ssh/YOUR_KEY.pub ~/.config/wsos/ssh/authorized_keys
```

`ssh-keygen -lf ~/.config/wsos/ssh/host_ed25519.pub` prints the host key
fingerprint; the client shows the same one on the first connection. Local builds
embed the keys in the kernel image, so do not publish such an image.
`tools/hetzner.sh deploy` puts the host key into the image secrets instead. What
is missing the machine obtains on the first boot
([below](#one-image-without-keys)); without login keys SSH is off. On a running
machine keys are added and revoked with `key add` and `key del`. The test is
`tools/test-ssh.sh`.

## Answers for programs and AI agents

`--json` after a command gives an answer that does not have to be parsed word by
word. The schema is [console.schema.json](console.schema.json), the test is
`tools/test-console.sh`.

| Command | Answer |
| --- | --- |
| `status --json` | Server summary: health, release and trial, programs, problems with codes |
| `commands --json` | Commands open to this key and the effects of each |
| `release --json` | Slots, the running release and trial, `before_jobs` — the `before` jobs running now |
| `ps --json`, `metrics --json`, `rules --json`, `keys --json` | The same as the text |
| `watch [SECONDS] --json` | `status`, `ps` and `metrics` together, one line every 1 to 60 s (2) until the input ends; with `< /dev/null` one line |
| `trace watch [SECONDS] --json` | Requests finished since the previous line, summed by path; the same stream rules as `watch` ([below](#requests-in-trace-watch---json)) |
| `proposals --json` | Proposals: command, effects, confirmation code, outcome |
| `plan --json` | Task plan: steps, checks, where it stopped |
| `state diff --json` | Differences from a state file |
| `log --json`, `log requests --json` | Log lines or requests, one object each |
| Commands that change something | `{"schema":1,"ok":true,"text":"…"}` or a refusal |
| The rest | `no-json`: the answer is text only |

`--json` goes right after the words of the command or last. For `env set`,
`key add` and `propose` it goes only right after the words
(`env set --json PROGRAM NAME=VALUE`): at the end it would become part of the
value, and such a command is refused.

`schema` is the format number. Fields are only added, so skip unknown ones. If a
field is removed or changes its meaning, the number changes.

### Processor and memory in `ps --json`

- `cpu[]` has one account per program: all its instances, threads and restarts
  together. `used_us` is processor time and `throttled_us` the time its threads
  waited for the quota, both since boot. The load is the difference of two
  answers divided by the difference of their `uptime_us`; 1.0 is one processor.
  `limit_percent` is the quota in percent of one processor, 0 means no limit.
- `memory` is the memory of the machine for programs; `cpus` is the number of
  processors.
- `processes[].budgets[]` has `used` and `limit` (0: no limit) in the units of
  the kernel: `memory_mib` in pages of 4 KiB, `kernel_heap_kib`, `tmp_mib` and
  `data_mib` in bytes, the others are counts.

To follow these numbers use `watch`, not a loop of commands: it is one login and
one record in the signed journal however long it runs.

### Requests in `trace watch --json`

The first line covers all requests the server still remembers (the last 2048),
each next line the time since the previous one: `span_us`.

- `paths[]` has at most 64 paths, those that took the most time and the slowest
  ones, and one line `(other)` for the rest. `errors` counts 5xx and cut off
  answers, `refused` 4xx, `hits` answers from the cache.
- `domain` is the first `server_name` of the server that took the request (the
  name of its section if it has none), `program` the program. Both come from the
  manifest, never from the visitor. `domain` is empty without `server` sections
  or for an unknown host, `program` when the gateway answered itself: a file, a
  redirect, a refusal.
- `phases_us` is where the time went: `route`, `cache`, `queue` (waits for a free
  place), `connect`, `send`, `app` (the program works), `reply` (the answer goes
  to the visitor; for a WebSocket or an event stream, as long as it is open).
- `latency_us` is a list of `[LONGEST, REQUESTS]`: so many requests took at most
  so many microseconds. The steps are exact to a quarter.
- `counted` is less than `requests` when more than 2048 requests finished in one
  period. Slow requests (from 250 ms) and errors are remembered apart, 512 of
  each, and get in first.

A path comes from a visitor, so the server closes it before sending: a part that
does not look like a word (it has digits, `@`, `%`, or is long) becomes `*`, a
path that the program answered with 404 is `(not found)`, one refused before the
program is `(refused)`. Query parameters and visitor addresses are never there.
A name of letters only, as in `/user/ivan`, looks like a word and stays: do not
hand this output to outsiders if your site has such paths. `trace last`, `slow`
and `errors` show whole paths and addresses to the same keys.

### The `status --json` summary

One command with everything to know before acting. It has no lines from visitors
or programs: only names from the manifest and words of the kernel.

- `build` tells which sources the running kernel is made of: `commit` (with
  `+dirty` if the sources were changed after it, `unknown` if the build had no
  Git), `date` of that commit, `kernel_from` (`image` or the slot of the
  release), `epoch`, the security epoch of the system, and `contracts`, the
  numbers of the formats and interfaces it speaks. A number grows only with a
  change that breaks them. `base` lists the runtimes in the base of the running
  release: `version` of the runtime and `revision` of the base built around it.
  The command `version` prints the same.
- `health` is `ok`, `unhealthy` or `recovery` (programs are not started).
- `programs[].state` is `running`, `partial` (not all instances work),
  `not-ready`, `starting`, `stopped`, `waiting`, `job-failed`, `quarantine`,
  `off`.
- `vault` is the vault key. `state`: `sealed` in the TPM, `image` if it is not
  and secrets come from the image, `locked` if it did not open, `until-reboot`
  if it was opened with the spare key but is not sealed. `spare_taken` tells
  whether the spare key was taken, `encrypted` lists the mounted disks that are
  encrypted (`/data`, `/db`, `/files`), `reason` why the key is not sealed, is
  locked or has no copy for a release whose slot does not read. A key that is not sealed or a spare one not taken does not make the
  machine unhealthy: watch these fields.
- `journal` is the signed journal: `off` in the manifest, `no-key` if it waits for
  `audit rekey`, `image-key` if it started from the key in the image, `own-key` after
  `audit rekey`. It does not make the machine unhealthy either.
- `problems[]` has `code`, the program, an explanation and `next`, the command
  to start with.
- `revision` is the state number. It grows with changes of the release, rules,
  keys, secrets, settings, quarantine, program states and the problem list, not
  with counters or time. Compare numbers only with the same `boot_id`: the count
  starts again with every boot.

| Problem | What it means |
| --- | --- |
| `recovery` | Recovery mode |
| `manifest`, `data-format`, `image` | The manifest is invalid, the data format is newer than the release, the image was not verified |
| `migration` | The programs are held: `/data` is not back to its state before an exclusive migration, there is no snapshot to start one, or the confirmed release that ran it is no longer on the release disk |
| `job-failed`, `waiting` | A `before` job failed; a program waits for another |
| `ssh-port` | A release on trial moved SSH to another port, and nobody has logged in there yet |
| `not-listening`, `not-ready` | A program does not listen on its port; `ready` does not answer 2xx |
| `crash-loop`, `crashed`, `error-rate` | A program keeps crashing; it crashed; many 5xx answers |
| `certificate`, `volume-full` | The certificate expires soon; the volume is almost full |
| `volume-error` | The volume does not save data: the disk reports errors or is detached; programs get an error from `fsync` |
| `not-saved` | Changes from the console (quarantine, rules, settings, keys) are in effect but not on the data volume, so they last until the reboot: repeat the command. Also a quarantine on a machine without a volume |
| `db-rolled-back`, `files-rolled-back` | The newest state of `/db` or `/files` was damaged and the previous one is mounted: the last commit is lost |
| `vault-locked` | The vault key did not open, or the volume is older than the TPM remembers: no secrets, TLS, console settings or `key add` until `vault recover` |
| `tpm-required` | The manifest has `tpm = "required"` and the key is not sealed: programs are not started |
| `disk-encryption` | The manifest has `encrypt = true`, and a disk is not encrypted or did not open, or the spare key is not taken: programs are not started |
| `trial-held` | The trial waits for the owner and will not confirm itself: the profile or `outbound` was violated, a program that crashed before the release crashes again, or the release is unhealthy and `--hold` is set ([OPERATIONS.md](OPERATIONS.md#a-captured-program-keeps-a-release-from-being-confirmed)) |

### Refusals

```json
{"schema":1,"ok":false,"error":{"code":"no-trial","text":"no trial release is running","retry":false,"retry_after_s":null,"next":"release"}}
```

`retry` tells whether the same command may help later, `retry_after_s` in how
many seconds, if known, and `next` which command comes next. Without `--json` the
code and the next command are in the last line of the text. The exit code of
`ssh HOST command` names the kind of refusal:

| Exit | Kind | Codes |
| --- | --- | --- |
| 0 | Done | |
| 1 | It failed | `failed`, `program-failed` (a job or a program), `bad-release` (the release is invalid), `bad-input` (stdin data), `not-saved` (the change is in effect, but the data volume did not take it: it lasts until reboot; repeat the command when the disk works) |
| 2 | Wrong command | `usage`, `unknown-command`, `no-json` |
| 3 | No rights | `denied`, `key-revoked` (the key was revoked or expired, the session is closed) |
| 4 | Something else first | `needs-reboot` (cannot be applied live), `needs-data-rollback` (only together with data), `unhealthy`, `recovery`, `trial-running`, `no-trial`, `no-release`, `release-too-old`, `not-found`, `already`, `stale` (the server changed after the proposal) |
| 5 | Busy, try again | `busy`, `rate-limited` (the rate limit of the key) |

255 is an error of `ssh` itself: there is no connection.

From the moment a restart is ordered until the machine goes down, every command
except `log`, `watch`, `ps` and `metrics` is refused with `busy`: repeat it when the
machine is back.

### Commands and effects

`commands` prints the table by which the kernel parses a line and checks the
rights of a key (`manifest/src/commands.rs`), so the two cannot differ. Columns:

- `group`: the group of rights;
- `effect`: `read` (changes nothing), `undo` (can be reversed), `final`
  (cannot);
- `stops`: what restarts, `nothing`, `programs` or `machine`;
- `level`: who should do it, `agent`, `approve` (an agent prepares it and a
  person confirms) or `human`. This is advice: access is decided by the rights
  of the key.

### Rate limits

In an hour a restricted key may write or switch on a release 20 times
(confirmation does not count), cancel or roll back 10 times, reboot 6 times,
propose a command or a plan 20 times and make 60 other changes. It may run 120
reading commands a minute; `watch` and `log -f` count as one. The refusal is
`rate-limited` with the time to the next attempt (`retry_after_s`). Reboots are
remembered on the volume, the other counts start again with a boot. An
administrator key has no limits.

`release cancel` during the trial of a release that migrated `/data` in
exclusive mode returns the data to the snapshot too, so everything written since
the trial began is lost. Without the snapshot the command is refused while the
programs still run. If the disk fails on the way, the answer says what is already
returned and what to repeat; programs stay stopped until the reboot. A key with `role=agent` gets `needs-data-rollback` instead,
unless it also has `can=data`. A deploy key may do it: `wsos deploy --check`
cancels a failed deploy this way.

### Proposal and confirmation

A key without the right to a command can propose it, and another key that has
the right carries it out. An AI agent prepares an action this way and a person
decides.

```text
ssh HOST propose restart web --why "web does not answer"   # the agent's key
ssh HOST proposals                                         # a person's key: what is proposed and what it does
ssh HOST approve 3 5f1c09ab                                # number and code from the list
ssh HOST reject 3
```

- The server does nothing before confirmation. The command is kept in memory for
  half an hour and no longer than this boot.
- The server describes the effects: whether it can be reversed, what restarts,
  the state of the program or the release. The words after `--why` come from the
  proposer: they are shown in quotes and the server does not trust them.
- A proposal is confirmed once, by another key that has the right to the command
  itself. It runs with the rights of the one who confirmed.
- If the server changed (`revision`), the code is `stale` and the command has to
  be proposed again. Any change counts, a program restart included.
- One command of level `approve` (`commands`) without stdin data can be
  proposed. Keys, secrets, writing a release, `approve` and `propose` itself
  cannot.
- The exception is `config set`: the new text of a config file is proposed as a
  whole, `ssh HOST propose config set db /app/my.cnf --why "…" < my.cnf`.
  `proposals` shows the lines that go (`-`) and come (`+`) against the file in
  use, to a key that may read the file; characters that do not show are written
  as `\u{…}`. `config_check` runs after confirmation, as with a direct
  `config set`: a file that fails it changes nothing. It cannot be a step of a
  plan.
- At most 16 proposals wait, at most 4 from one key. A proposer sees their own,
  others see those they could confirm.
- The journal has `proposal` records with the key: who proposed, who decided and
  what.

`role=agent` includes `propose`; give it to another key with `can=propose`. The
test is `tools/test-propose.sh`.

### Task plan

When several commands are needed, an agent sends a plan: steps and checks of the
result. A person confirms it as a whole. One command is a proposal, a sequence
is a plan.

```text
plan 1
goal Move web to the new database
state 4f0c…9a 42
step env set web DB=db2.internal
step restart web
check health ok
check program web running
```

```text
ssh HOST plan check < plan.txt     # is it valid, what each step does; nothing is stored
ssh HOST plan propose < plan.txt   # the agent's key
ssh HOST approve 4 1c22d09be1f03a77   # a person's key
ssh HOST plan 4                    # the report
```

| Line | What it means |
| --- | --- |
| `goal` | The words of the person the plan was made for. The server shows them but does not interpret them |
| `state` | `boot_id` and `revision` from `status --json`: the plan fits only this server in this state |
| `release` | The start of a release id or SHA-256, 16 characters or more. Required if the plan switches on or keeps a release, or reboots into another one |
| `step` | A command that can be proposed. At most 16; one that reboots goes last |
| `check` | `health ok`, `program NAME running`, `release ID`. At most 16 |

- The confirmation code is the start of the SHA-256 of the file:
  `sha256sum plan.txt`. A changed file is another plan.
- The right to every step is needed, and it is checked again before the step.
- After a step the server waits up to 2 minutes for programs to start. An error,
  a new problem or someone else's changing command stops the plan. **What is done
  stays done**: there is no automatic rollback, the report shows what ran.
- A broken session does not interrupt a plan. After a reboot at the end of a plan
  the server runs the checks itself and waits up to 5 minutes. This needs a
  volume.
- The file has no conditions, loops, variables or comments: an unknown line is an
  error.

The lifetime, the number waiting, the journal and the bans are those of a
proposal. The parser is the `approval` crate (fuzzer: `tools/fuzz.sh plan`), the
test is `tools/test-plan.sh`.

## One image without keys

Keys in an image make it secret and different for every machine. With `ssh_keys`
in the manifest the image has no keys and one file fits everyone
(`kernel/src/firstboot.rs`):

```toml
volume = true                       # the keys taken and the host key are kept here
ssh_keys = ["metadata", "disk"]     # whom to ask, in order
```

```bash
MANIFEST=manifests/ssh-firstboot.toml PROFILE=release tools/build.sh
```

| | |
| --- | --- |
| `metadata` | The metadata service `169.254.169.254` of Hetzner, Google (and the compatible Yandex Cloud), DigitalOcean, Azure, OpenStack, EC2 (IMDSv2): the keys chosen when the server was created. If it does not answer or has no keys, the kernel asks again for 15 minutes with pauses of up to a minute; the reason is in the log (`ssh: no login keys yet: …`) |
| `disk` | Any disk that starts with the line `# wsos ssh keys`, followed by `authorized_keys` lines, up to 4 KiB in all. For your own hardware and QEMU: `{ echo '# wsos ssh keys'; cat ~/.ssh/id_ed25519.pub; } > keys.img; truncate -s 1M keys.img`. The disk is only read |
| Which keys | Only `ssh-ed25519` and `sk-ssh-ed25519@openssh.com` without options at the start of the line: the kernel does not enforce `from=…` and `command=…`, so it does not take such a key. Temporary Google keys (`google-ssh`) are not taken. All keys taken are administrator keys |
| Once | The keys are written to the volume and nobody is asked again: a key added to the cloud panel later gives no access, use `key add`. Revoking (`key del`) works. To start over, change the `rules_reset` label. Without a volume this happens on every boot, with a new host key each time |
| Host key | The machine makes it if neither the secrets nor the build has one. The fingerprint is in the serial console (`ssh: listening …, host key ed25519 SHA256:…`) and in `ssh HOST keys`: check it on the first login, a connection can be forged only before that |
| Keys in the image | They take precedence: if there are any, `ssh_keys` is not used. `tools/build.sh` does not embed keys from `~/.config/wsos/ssh` when the manifest has `ssh_keys`; an explicit `WSOS_SSH_DIR` does embed them |

Use `metadata` only where the network belongs to the cloud: in someone else's
local network anyone may answer at `169.254.169.254` and gain an administrator
login. So the kernel does not go there without this manifest key. Programs still
have no access to that address.
