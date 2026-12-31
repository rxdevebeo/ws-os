# Deploying

The server must already [run WS-OS](INSTALL.md) and have a release disk.

## One command

```bash
wsos deploy HOST --manifest wsos.toml --app . --live --check https://example.com/
```

It builds a release from the directory (`--app`), shows how the rights of programs
change, signs it, uploads it to the free slot, starts it beside the running one, waits
up to 120 s for a 2xx from the address and confirms the release. If anything
fails, the previous version stays.

- The code must have run in `wsos dev` or `wsos dev test` without a refused system
  call, because on the server it would be killed. `--untested` skips this check.
- Everything in `--app` becomes `/app`. Keep secrets, tests and `node_modules` for
  other systems out of that directory. Files such as `.env`, `.npmrc`, `.netrc`,
  `.ssh`, `.aws`, `id_ed25519` and `master.key` are left out, and `wsos` says so. So
  are `.git`, `.hg`, `.svn` and the state of `wsos` itself, `.wsos` or the directory
  you named with `--dir`. It warns when another file holds a private key.
- The base with runtimes is uploaded only when it changed; usually a deployment is
  as small as your code.

| Option | Meaning |
| --- | --- |
| `--live` | Without a reboot. Without this option through a reboot |
| `--check URL` | Confirm after a 2xx, cancel without it. Redirects are followed. Your computer asks the page with `curl`: if there is no `curl` or the name does not resolve, nothing is deployed. Without `--check` the release confirms itself after 5 minutes without a fault |
| `--exclusive` | With `--live`: stop the old version during the [migration](#migrations) |
| `--same-rights` | Refuse if rights change; for CI and AI agents |
| `--drop-settings` | Lose settings of the machine that the server has and the new manifest does not name, such as `ssh_allow`, `ssh_port` or a key of `[network.NAME]`; without the option the deployment stops and prints them |
| `--no-reboot` | Only store. Apply later with `ssh HOST release live` or `ssh HOST reboot`; after 6 hours it is cancelled |
| `--hold` | Crashes do not cancel the trial, see [Operations](technical/OPERATIONS.md#a-captured-program-keeps-a-release-from-being-confirmed) |
| `--kernel FILE` | With a [new kernel](#updating-the-system) |
| `--config release` or `keep` | Which text of an edited [config file](SECRETS.md#config-files) wins |

## Live or through a reboot

| Live | Only through a reboot |
| --- | --- |
| Code, commands, profiles, `env`, `outbound`, budgets, `instances`, jobs | The base: another version of the runtime or its libraries |
| Secrets; for a new one [send the value first](#a-new-secret) | A release that itself needs a reboot: `secret set` for a new secret comes after it |
| New and removed programs, a new public port | The TLS terminator and `tls_port`; a removed public port |
| Sites, locations, certificates of new sites | The first site appears or the last one disappears |
| Limits of the gateway, `ssh_allow`, `trusted_proxies`, signals | `volume`, network, `ntp`, `log_mib`, `access_log_mib`, `cache_mib`, `audit`, `rules_reset`, the first `files` or `db` |

If a live deployment is impossible, the server names the reason. A reboot takes
from seconds to a minute, depending on the machine; visitors see it.

**How live replacement works.** New instances and `before` jobs start beside the old
ones. When all listen and are ready, requests go to them. The old ones finish what
they began, get `SIGTERM`, and stay in memory until the release is confirmed, so the
way back is instant. So:

- both versions work with the same `/data` for a short time;
- there must be memory for both; if not, the server keeps one instance of each
  program for that time and says so;
- a program that must not run twice, such as a database, has
  `replace = "stop-first"`. It is the default with `listen`. A database that did not
  change is not touched, unless the release has something to run before it: a new or
  changed `before` job, one with files from `/app`, or another `data_format`;
- such a program starts only after the old one has ended. If the old one does not end
  within 10 seconds after `SIGKILL`, the release is cancelled.

### A new secret

A name that only the new manifest has gets its value while the release is stored and
not yet running:

```bash
wsos deploy HOST --no-reboot
ssh HOST secret set app stripe_key < key.txt
ssh HOST release live
```

On a machine with a TPM `--live` without the value is refused and names the missing
secret. The release stays stored: send the value, then `ssh HOST release live`. On
other machines the program starts without it.

## Trial, confirmation, rollback

| State | How it ends |
| --- | --- |
| On trial | Confirmed after 5 minutes without a fault, by `--check` or by `wsos confirm HOST` |
| Something is wrong | Back to the previous release: a program crashed or does not listen, or more than 10 % of its answers are errors and clearly more than before |
| Two boots without confirmation | Back to the previous release |

```bash
wsos rollback HOST
```

During a trial it returns at once; later it starts the previous release from the
other slot through a reboot. `ssh HOST release` shows both slots.

To forbid the way back to a version with a vulnerability, raise `release_epoch` in
the manifest: once such a release is confirmed, older ones do not start.

## Migrations

A migration is a [job with `before`](JOBS-AND-HEALTH.md#before-a-program-migrations-and-setup).
Before it the server makes a snapshot of `/data`, and of `/db` if the job has
`db = true`.

**Compatible**, the default: the old version works during the migration. Write it in
two steps, so that the old code does not notice: first add columns and tables, and
remove old ones in a later release.

**Exclusive**, `mode = "exclusive"` on the job or `--exclusive`: the gateway holds
requests for up to 30 s, the old version stops, the migration runs, the new version
starts. Scheduled and console jobs that are still running stop too, also those that an
earlier release began; if a program or a job does not end, the migration does not start
and the old version serves again. After a failure code and data return together.
While `/data` takes less than about 1/9 of the memory of the machine, the replaced files
stay in a snapshot `before-…`. A larger `/data` is read in their place: they are gone,
requests wait longer, and the migration starts only if there is room for two snapshots.

| What | Command |
| --- | --- |
| What a rollback with data would lose | `ssh HOST release rollback --data` |
| Do it: code, `/data` and `/db` as before the migration | `ssh HOST release rollback --data migrate-…` with the name from the previous answer |

- The snapshot lives until the release is confirmed. It does not cover `/files` or a
  database on another machine. There use only compatible migrations, and make a
  backup first.
- The snapshot of `/db` holds the space of everything rewritten after it; `ssh HOST db`
  shows it. If the programs run out of space after a compatible migration, the server
  drops it and says so in the log: then a rollback with data is refused. After an
  exclusive one the snapshot stays, and the programs get "no space".
- `volume restore` returns only `/data`. To return `/db` too, use the commands above
  while the release is not confirmed.
- If the migration only reads, the snapshot is dropped at once: a rollback returns
  only the code. Any write, rename or connection keeps it.
- `data_format = 2` at the top of the manifest forbids releases with a lower number
  on data that the old code cannot read.

## Keys of releases

| Key | File in the image | For |
| --- | --- | --- |
| Working | `release/ed25519.pub` | You |
| Spare | `release/spare.pub` | Offline, for the day the working one leaks |
| Code only | `release/code.pub` | CI or an AI agent: accepted only if the manifest, the kernel and the [files of the WS-OS programs](#what-a-code-only-key-cannot-change) are the same as the running ones |

- `wsos` looks for the private key in `--key`, `WSOS_RELEASE_KEY`, then
  `~/.config/wsos/release/ed25519`.
- A key on a FIDO2 device (`ssh-keygen -t ed25519-sk`) asks for a touch at every
  release.
- **Leaked:** `ssh HOST release key revoke` shows what changes and how to confirm;
  then sign with the spare key: `WSOS_RELEASE_KEY=/path/to/spare wsos deploy …`. The
  leaked key can never be used again on this server.

### What a code-only key cannot change

- The manifest and the kernel.
- The [outbound gateway](EXTERNAL-APIS.md): the program `wsos-out`, its rules
  (`out.toml`) and files of the release named in its `OUT_*` variables.
- `wsos-tls` and `wsos-acme`, which hold the keys of your certificates, and files of the
  release named in their `TLS_*` and `ACME_*` variables.

This works when `command` starts these programs directly, not through a script. A new
base with another build of them therefore also needs the working key.
The same version of WS-OS gives the same files in any folder, but only on the same
Linux distribution: a base built on Windows, or on another distribution, differs. Build
releases for one server on one system, for example always in CI.

`wsos` writes the SHA-256 of these files into the release. `release set` compares them
with the running ones, and before the programs start the kernel compares them with the
files themselves. A release built by an older `wsos` has no such list: the server refuses
it if the manifest has one of these programs.

A code-only key is not a review of the code: bad code gets all the rights that the
program already has. Every other file of the release is code, also a script of a
`before` job.

The server remembers which releases of this key it accepted: in the TPM if there is one,
otherwise only on the data disk. A release that it does not remember does not start: the
server runs the image instead and says `release set of this server did not accept it`.
This also happens after the disks move to another machine: enter the
[spare vault key](SECRETS.md#tpm) and reboot, or store the release again. A full key does
not depend on this list. Without a TPM, a release of the code-only key that brings
its own kernel also does not start while the data disk cannot be read.

## From CI

1. A console key that can only deploy, for a limited time:

   ```bash
   ssh HOST "key add role=deploy expires=90d ssh-ed25519 AAAA… ci"
   ```

2. A code-only release key: put its public half into the image secrets as
   `release/code.pub`, the private one into the secrets of CI. Changes of the
   manifest then stay with a person.
3. The host key of the server, so that the connection is checked: a known_hosts file
   named in `WSOS_KNOWN_HOSTS`.
4. The step itself:

   ```bash
   WSOS_SSH_KEY=console_key WSOS_RELEASE_KEY=code_key wsos deploy HOST --manifest wsos.toml --app . --live --same-rights --check https://example.com/
   ```

   Run `wsos dev test --quick` in the same job before it, or add `--untested`
   knowingly. Exit code 0 means confirmed.

Add `from=NETWORK` to the key if your CI has fixed addresses.

## A release for named servers only

A release that fits a test server should not get to the production one by mistake.
Name the servers in the image secret `release/target` (`web-1 production`) and the
release in the manifest:

```toml
release_target = ["production"]
```

A server takes a release only if a name is common. Separate signing keys for the
two servers are stronger still.

## Many servers

`servers.txt` has a line per server, `ADDRESS[:PORT] [STATE_FILE]`:

```bash
wsos fleet servers.txt status
```

Deploy to them one after another, for example the first one, then the rest after
its confirmation. `wsos fleet servers.txt diff` and `apply` bring
[settings](SECRETS.md#moving-settings-between-servers) to the files.

## Updating the system

**Packages of the base** (Bun, PHP, OpenSSL): get a new version of the WS-OS
repository, then put the same release on a new base:

```bash
wsos update HOST --check https://example.com/
```

It shows which packages change, tests, deploys through a reboot and returns the
previous release if the page does not answer. `--plan` only shows. Find out whether
you need it with `wsos audit HOST`, see [Monitoring](MONITORING.md#known-vulnerabilities).

**The kernel**, without a new image:

```bash
PROFILE=release WSOS_SSH_EMBED_HOST_KEY=0 tools/build.sh
```

```bash
wsos deploy HOST --manifest wsos.toml --app . --kernel out/wsos-uefi.kernel --check https://example.com/
```

`PROFILE=release` matters: without it the build is for tests, and a server with a
release build does not store such a kernel. `WSOS_SSH_EMBED_HOST_KEY=0` keeps the private
SSH host key of your computer out of the kernel; with the key inside `wsos` refuses the
kernel. The server goes on with its own host key.

The image must allow it (secret `release/kernel`). A kernel that does not reach
confirmation twice is replaced by the previous one. Details:
[Operations](technical/OPERATIONS.md#deploy-and-roll-back).

`ssh HOST version` shows what runs. Before 1.0 read the commits marked `Breaking:`
before an update.
