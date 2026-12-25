# How the system works

The ideas the other pages rely on.

## One machine, one manifest

A WS-OS machine has no users, packages or shell. It runs what one file,
`wsos.toml`, describes: programs, jobs, sites, networks. The kernel has no second,
unwritten set of rules: what the manifest does not grant does not exist for the
program. See [The manifest](MANIFEST.md).

```text
              ┌──────────────────────── machine ────────────────────────┐
 browser ──►  │ TLS terminator ─► gateway ─► app instance 1             │
 :443, :80    │ (ring 3)          (ring 3)   app instance 2 ─► database │
              │                              worker, jobs               │
              │                              wsos-out ──────────────────┼─► external APIs
 owner  ───►  │ SSH console                                             │
 :22          │ kernel: network, storage, budgets, rights, journal      │
              └─────────────────────────────────────────────────────────┘
```

## Programs, instances and jobs

- A **program** runs all the time. It is started by the kernel and cannot start
  other processes: there is no `fork` or `execve`.
- An **instance** is one process of a program. `instances = 4` runs four, and
  the gateway spreads requests over them.
- A **job** ends: a migration before a program starts, a scheduled task, or a
  command you run from the console.

Every program has its own files, budgets and rights. Programs do not see each
other's data, code or secrets, and talk only over loopback ports that the
manifest names.

## The gateway

Requests never reach a program directly. The gateway accepts them, applies limits
per address, chooses the site and the program, serves static files, caches
responses and measures time. The program listens on `127.0.0.1` and gets the
request with `X-Forwarded-For`. TLS ends in a separate program before the
gateway. See [Web](WEB.md).

## Files a program sees

| Path | What it is | Survives |
| --- | --- | --- |
| `/app` | Your release, read-only | Changes with a release |
| `/data` | Private files on the data volume, kept in memory and written to disk | Restarts, reboots, releases |
| `/files` | Write-once files on a separate disk: uploads, media | The same |
| `/db` | Database files on a separate disk | The same |
| `/tmp` | Temporary files in memory | Nothing: cleared on every start |
| `/run/secrets/NAME` | Secrets given to this program | Set from the console |
| `/run/home` | `HOME` of the process | Nothing |

See [Data and backups](DATA.md).

## Rights

Three things limit a program:

- **Profile.** The list of system calls of its runtime, for example `bun`. A call
  outside it kills the process. `seal = true` narrows the list further once the
  program listens on its port.
- **Outbound rules.** Where it may connect. Without `outbound`, nowhere.
- **Budgets.** Memory, CPU, threads, descriptors, disk, connections. A program at
  its limit gets an error or waits; its neighbours go on.

A forbidden action is a **breach**: it is logged with the requests the program was
serving at that moment. See [Security](SECURITY.md).

## Releases

A **release** is your application, the manifest and optionally a kernel, signed
with your key. Below it is the **base**: the runtime and libraries, uploaded only
when it changes.

The release disk has two **slots**. A new release goes to the free one and is on
**trial**:

```text
stored ──► on trial ──► confirmed      5 minutes without a fault, or --check, or wsos confirm
                  └───► cancelled      crash, errors, failed check: the previous release is back
```

- **Live** deployment starts new instances beside the old ones, moves requests
  over and stops the old ones when they are done. No reboot, no lost requests.
- **Through a reboot** when something changes that is read only at boot: the base,
  the volume, the network, the TLS terminator.

Before storing a release the server shows how the rights of programs change. See
[Deploying](DEPLOY.md).

## What changes without a release

From the console, recorded in the journal, kept across reboots:

- environment variables and secrets;
- config files that the manifest opens (`config`);
- certificates, SSH keys, allow lists and bans;
- outbound rules, but only narrower than in the manifest.

`ssh HOST state export` gives these changes as one file. See
[Settings and secrets](SECRETS.md).

## The console

The machine is managed over SSH with a fixed set of commands: no shell, no files
to edit, no passwords. A key can be limited to groups of commands, addresses and
a date. `wsos` on your computer uses the same console. See
[SSH console](technical/CONSOLE.md).

## When something fails

| Event | What happens |
| --- | --- |
| A program crashes | It restarts, with growing pauses after repeated crashes |
| It stops answering `health` | A soft restart of that instance |
| Every instance is down | The gateway answers 503 with `Retry-After` |
| A release on trial crashes or gives errors | The previous release returns |
| The machine crashes | It reboots; the report of the crash is kept |
| It crashes again and again | Recovery mode: programs stay off, the console works |

See [Jobs, health and restarts](JOBS-AND-HEALTH.md) and
[Troubleshooting](TROUBLESHOOTING.md).

## Glossary

| Word | Meaning |
| --- | --- |
| Base | Runtimes and libraries under the application |
| Breach | A forbidden action of a program, recorded with its requests |
| Data volume | The disk with `/data`, the log and the changes made from the console |
| Image | What is written to the boot disk: boot loader, kernel, a first release |
| Quarantine | A program killed and kept down until you lift it |
| Slot | One of two places for a release |
| Trial | The time in which a release can still be taken back by itself |
