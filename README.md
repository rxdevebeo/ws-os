![WS-OS logo](logo.svg)

# WS-OS

WS-OS is an x86-64 operating system for running web applications on a server,
built on the assumption that the applications on it will be attacked and some of
them captured. The kernel, drivers, network stack, storage and web gateway are
written in Rust. Your programs (Bun, Node.js, Python, PHP, Ruby, Go, a static
binary, or Java and C# compiled ahead of time) run in ring 3 on a layer
compatible with Linux system calls.

**Your application may be hacked one day. WS-OS leaves the attacker little to use:**
no shell, no connections outside the manifest, no changes to code, a CPU budget you can cap.

[Site](https://ws-os.org/en/) · [Try it](#quick-start) ·
[Documentation](docs/README.md) · [What it does not protect against](#what-it-does-not-protect-against)

## Status

Version 0.1, before production use.

- There is no promise of compatibility before 1.0.
- Every change goes through [`tools/ci.sh`](tools/ci.sh): tests, clippy, fuzzing and
  scenarios in QEMU.
- [ws-os.org](https://ws-os.org/en/) itself runs on WS-OS, with a
  [bug bounty](https://ws-os.org/en/bug-bounty/) on the same machine.

## Why it exists

AI has made attacks cheap. Finding a bug, writing an exploit for it and trying
it on thousands of servers now takes hours and costs almost nothing, while a
fix still has to be written, reviewed, released and installed by people. Systems
are broken faster than they are repaired, so a server has to stay safe in the
interval when it already runs vulnerable code.

A general-purpose server OS is not built for that interval. A captured web
application usually gets a shell, a compiler, a package manager, the whole
network, every file its user can write, and a place to hide that survives a
reboot. Each of these turns one bug into a foothold.

WS-OS starts from the opposite assumption: **every program will be captured
sooner or later**. The system is designed so that a capture

- is **hard**: there is little to attack, and the parts that face the network
  run with the fewest rights;
- is **unprofitable**: a captured program cannot be used for mining, proxying,
  spam, scanning, payments or reaching other machines;
- is **short-lived**: the attacker cannot change the code, hide or stay, and the
  owner sees the attack, expels the program and restores its data.

## Why a web server

- **It is attacked first.** A public web service is reachable by anyone, all the
  time, and automated scanners find it within minutes of its first answer. A new
  vulnerability in a framework or a library is tried against it before a patch
  exists.
- **Its job is narrow and known in advance.** It accepts HTTP, reads and writes
  its own data, talks to a database and calls a few external services. It has no
  interactive users, no desktop, and no need to start arbitrary programs, compile
  code or install packages at run time.
- **So its rights can be written down.** Everything a web application is allowed
  to do fits into a manifest, and everything else can be forbidden by default.
  On a general-purpose system the same rules would break ordinary work; here they
  cost nothing to the application.
- **Its code ships as a whole.** A web application is deployed as a unit: code,
  runtime, static files and settings. That makes it possible to sign the unit,
  keep it read-only while it runs and replace it only by another signed unit.
- **Specialization pays for security.** The gateway, TLS, response cache and
  storage are built for this one task, which leaves room for isolation and checks
  without losing speed against a general-purpose stack.

## Who it is for

WS-OS is for solo developers and small teams that run their own web services
but have no budget for separate security infrastructure and no dedicated
security engineer: no web application firewall, no intrusion detection, no
security operations team watching alerts at night.

For them the protection is part of the system rather than a set of products to
buy, configure and keep in step:

- **The rules are written once.** The manifest that describes the application
  is also its security policy. There are no separate firewall, sandbox and
  monitoring configurations to keep in agreement.
- **Safe defaults need no expertise.** System call profiles for each runtime,
  no outbound connections, memory budgets and read-only code work without tuning.
  `wsos init` also turns on `seal` for your program and the signed journal. Hard caps
  on CPU and traffic, `noexec` and the list of addresses for SSH are yours to set:
  [the checklist](docs/SECURITY.md#a-narrow-manifest).
- **A capture costs the attacker more than the owner.** When nobody watches the
  server around the clock, a captured program still cannot earn, spread or
  stay, and the owner meets the attack with a short list of console commands:
  see the breaches, quarantine the program, roll back, restore its data.

## Goals

The four goals have equal weight.

1. **Security.** A program cannot bring down the kernel or exceed its budgets;
   the kernel trusts neither clients nor programs.
2. **Performance** no worse than Ubuntu with nginx on the same hardware.
   Security measures are made cheaper, not switched off for speed.
3. **Convenience** no worse than familiar tools. Deploying and rolling back take
   one command, settings and secrets change without a rebuild, logs and state
   are visible at once.
4. **A captured program is useless and inconvenient to an attacker.** It earns
   nothing, leads nowhere, offers no place to stay or hide, is easy to expel,
   and its data is easy to restore.

## Advantages

- **The machine does only what was declared.** One manifest lists every program
  and everything it may do. Anything else is refused by the kernel, recorded and
  reported.
- **Code does not change after deployment.** Releases are signed; their files are
  read-only from the first instruction of every program. Persistence by writing
  to code is not possible.
- **No shell anywhere.** There is no `fork`, no `execve`, no interactive shell and
  no package manager on the server. The SSH console has a fixed set of commands.
- **Keys stay out of reach.** Payment, mail and webhook keys are held by a
  separate outbound gateway; the application never sees them.
- **Attacks are visible.** Forbidden actions are logged together with the HTTP
  requests that were being served at that moment, and the journal is signed.
- **Recovery is routine.** Quarantine, rollback of code and data, and restoring a
  program's data from a snapshot are console commands.
- **Deployment stays simple.** One command deploys, a failed release rolls itself
  back, and the update happens without a reboot or dropped requests.

## How it is different

### Everything follows the manifest

`wsos.toml` describes the whole machine: programs, their system call profiles,
memory, CPU, file and network budgets, ports, domains, allowed outbound
addresses, jobs and schedules. The kernel does not have a second, unwritten set
of rules: what the manifest does not grant does not exist for the program.

The manifest is part of the signed release. Before a release is written, the
server prints how its rights differ from the running one, line by line, so a
change of rights is never silent.

### What is fixed after deployment

| Part | After deployment |
| --- | --- |
| Program code, runtimes, libraries, the static site | Read-only for every program, including the one that owns them. Changes come only with a new signed release. The exception is the config files that the manifest opens to the administrator |
| The manifest and the rights it grants | Fixed by the release. The console can narrow rights, never widen them |
| The kernel | Its code and read-only data are checked while it runs. A new kernel arrives only inside a signed release |
| The boot loader and the image kernel | Change only when a new image is written |
| Program data in `/data` | Writable, but private to each program, within its byte and file quotas, with snapshots |

### Separate procedures for every kind of change

| Change | Procedure |
| --- | --- |
| Code, manifest, rights | A signed release: written to a spare slot, tried, confirmed or rolled back automatically. Old releases with known vulnerabilities cannot come back (`release_epoch`) |
| Data format | A migration job with a snapshot of `/data` and `/db` taken before it; until the release is confirmed, code and data can go back together. `/files` has no snapshot ([details](docs/DEPLOY.md#migrations)) |
| Ordinary settings | `env set` from the console, applied on restart. Variables that load code or change trust (`LD_*`, `NODE_OPTIONS`, proxies, roots) are set only by the release |
| Config files of applications | Only the files that the manifest names, with `wsos config edit` or `config set`: checked by the application's own command, then applied on restart; the previous file returns if the program does not come up. The program itself cannot write them |
| Secrets | `secret set` over SSH; they never enter the image if the machine has a TPM |
| Firewall lists | `allow` from the console. A change to SSH access is rolled back unless confirmed from a new session |
| Outbound rules | `outbound` from the console can only remove a rule or return one from the manifest |
| Release signing keys | Working, spare (offline) and code-only keys; revocation is recorded on the release disk |

Each procedure is recorded in the signed journal.

## Security mechanisms

### Small attack surface

- **HTTP is parsed in ring 3.** The web gateway, TLS termination and the SSH
  protocol each run as separate processes with narrow profiles. The TLS
  terminator has 62 system calls and no executable memory; each SSH connection
  gets its own process with six calls and no files or network. The kernel of a server
  parses no client protocols except TCP/IP; only test builds (`PROFILE=dev`,
  `tools/vm-image.sh`) have a small HTTP server in the kernel, on port 8080.
- **Gateway limits.** Per-address limits, SYN cookies, overload protection and
  address decisions (`bans`) apply before a request reaches a program.
- **Programs are filtered by system call.** Each runtime has a profile built from
  traces of real applications. A call outside the profile ends the process. Once
  a program listens on its ports, `seal` narrows the profile further to the calls
  it needs while running.
- **No new processes.** `fork`, `execve`, `ptrace` and `io_uring` are in no
  profile. Several processes are instances and jobs declared in the manifest.
- **Memory protection.** No new executable memory for programs with the profiles `go`,
  `native`, `tls` and `wsos`, and only files of the release as code with `cgo`, `python` and
  `mariadb`. Runtimes with a JIT (Bun, Node.js, PHP, Ruby) and Python with `jit = true` may
  have memory that is writable and executable at once. SMEP, SMAP and UMIP, a randomized
  kernel address on every boot, and speculative-execution mitigations chosen per
  CPU. On the measured servers they cost 1–3 % or less.

### What a captured program gets

| What an attacker wants | What stops it |
| --- | --- |
| Mining, long computations | A CPU budget shared by all instances, threads and generations of the program; a restart does not refill it. The kernel and system programs keep a reserve. Without `cpu_percent` the budget is almost the whole machine: set it for a hard cap |
| A proxy, scanner, botnet node | No outbound connections except the addresses in the manifest; DNS answers only names from those rules; optional limits on connections and bytes per program |
| Spam, payments, paid APIs | Outbound HTTP only through `wsos-out`: named channels, recipients, amounts and rates fixed in signed rules. The application holds no keys |
| Keys and other programs' data | Private `/data` and `/tmp` per program; code of other programs is invisible (`code`); secrets are delivered only to the program named in the manifest |
| Persistence | Release files are read-only; with `noexec` a library written by the program will not load; `/tmp` is cleared on restart |
| Hosting its own content | An optional limit on the response rate (`response_kib_s`); quarantine replaces the program's answers with a maintenance page |
| Mass damage to data | Write quotas, snapshots and migration snapshots outside the program's control |
| Taking down neighbours | Budgets for memory, kernel heap, threads, descriptors and disk; one program reaching its limit does not stop the others |

### Detection

- **Breaches.** Every forbidden action — a call outside the profile, a
  connection outside `outbound`, a write to release files, a request for another
  program's secret — is recorded together with the requests the instance was
  serving at that moment (`breaches`), raises an alert and can block the address
  that sent the request. A refused write to a file that is not code counts only
  when one client keeps causing it in new places: honest programs do it too.
- **Signed journal.** Boots, manifests, SSH logins and commands, restarts,
  refusals and address decisions form a hash chain whose key moves forward every
  64 records or 10 minutes. After `audit rekey` with a key that was never on the
  server, records that have left the machine cannot be forged afterwards; the first
  key, from the image, does not give this. Visitor addresses are stored only as salted HMACs.
- **Tripwires in the kernel.** Every CPU regularly compares its control
  registers, IDT and GDT with a reference, and the kernel code and read-only data
  are re-hashed every few seconds. A mismatch ends in a crash report and a
  reboot.
- **Known vulnerabilities.** A release lists the packages it was built from;
  `wsos audit` checks the list of a running server against the OSV database from
  the owner's computer or CI. The server itself neither asks nor updates.
- **Scanners.** Knocks on closed ports, trap paths and foreign `Host` names are
  counted daily (`scanners`).

### Expelling and restoring

- `quarantine NAME` kills the program at once, closes its HTTP, WebSocket and
  outbound connections, keeps it from starting again across reboots and releases,
  and leaves its data intact for investigation. Without a data volume, or when
  the disk does not take the write, it lasts until the reboot: the answer and
  `status` say so.
- `noexec NAME` forbids running files the program wrote, from the console.
- `release rollback --data` returns code, `/data` and `/db` to the snapshot made before
  a migration; per-program data comes back from volume snapshots.
- On QEMU, KVM, Hyper-V and Azure, a machine that was cloned or restored from a snapshot
  with memory notices it (ACPI VMGENID), reseeds its random number generator, closes the
  network and reboots. Support for VMware follows the tables of its firmware and has
  not been tried on a running machine; other hypervisors are not understood.

### Secrets and keys

- **Encrypted disks.** With a TPM, `encrypt = true` encrypts the disks of `/data`, `/db`
  and `/files` ([details](docs/SECRETS.md#encrypted-disks)).
- **Sealed in the TPM.** With TPM 2.0 the machine creates its own vault key and
  seals it to the measured boot chain. Secrets are delivered over SSH after the
  first boot and are not in the image; a copied disk, a replaced kernel or an
  added UEFI driver does not open them. The TPM also counts changes of revoked
  keys, login keys and quarantine: an older copy of the volume locks the secrets
  until the owner enters the spare key.
- **Signed releases.** Ed25519 keys, optionally on a FIDO2 device that asks for a
  touch per release. A code-only key for CI or an AI agent can change program
  files but not the manifest, the kernel, the programs `wsos-out`, `wsos-tls` and
  `wsos-acme`, or the rules of `wsos-out` (`out.toml`).
  Everything else a program runs or reads from the release is a program file: a script
  of a `before` job too. A release can be bound to named
  servers (`release_target`). The same rules apply when a release is stored and when
  it is booted, so a rewritten release disk alone does not get around them. A server
  with a TPM keeps the list of accepted code-only releases in it. Without a TPM the
  list is only on the data disk: whoever can rewrite both disks and also holds a
  code-only key can start their release.
- **The console has no shell.** Login is by key only. A key can have limited rights, an
  expiry and allowed addresses; such a key also has hourly rate limits, an administrator
  key has none. A key can only propose an
  action it has no right to perform; another key confirms it. A stolen console
  key cannot open new outbound addresses for a captured program.

### What it does not protect against

- A captured program can still misuse what its manifest allows: read its own
  data and call its permitted channels within their limits.
- An attacker who controls the kernel can switch off checks made by the kernel
  itself. Against that WS-OS relies on outside measures: measured boot and TPM
  sealing, an external journal with a heartbeat, restarting from read-only media.
- Programs that share one machine share the CPU, and timing side channels
  between them remain. Programs of owners who do not trust each other belong on
  different machines.

## Where it runs

| Platform | Status |
| --- | --- |
| QEMU, with or without KVM | Works; the main test environment |
| VirtualBox, VMware Workstation | Works |
| Kubernetes with KubeVirt | Works as a virtual machine in the cluster, not as a node or a container: [guide](docs/KUBERNETES.md) |
| Hetzner Cloud | Works: virtio |
| AWS Nitro | Works: ENA, NVMe |
| Google Cloud | Works: virtio or gVNIC, NVMe or virtio-scsi. gVNIC only on machine types whose card offers the DQO format (tested on C3); on others, such as N2, set `nic-type=VIRTIO_NET` |
| Azure | Works on generation 2 machines with SCSI disks (`Standard_B2ts_v2`, `Standard_D2s_v5`, `Standard_D2as_v5`), also with the virtual TPM and with accelerated networking on a MANA card |
| Hyper-V outside Azure | Drivers tested in OpenVMM only |

**Network addresses.** IPv4 comes from DHCP or from a static address in the
manifest or in a deployment secret. IPv6 comes from router advertisements
(SLAAC), from a DHCPv6 server when the router asks for it, as AWS and Google
Cloud do, or from a static address. Additional addresses (Floating IP,
failover IP) are declared per family.

## Applications that were tried

In December 2026 we ran 135 applications and framework samples on WS-OS. One of them does
not start: Gitea needs the `git` program.

**The full scenario: 116 applications.** 99 work, 16 work with remarks, 1 does not start.

| Runtime | Work | With remarks | Do not start | For example |
| --- | --- | --- | --- | --- |
| PHP | 32 | 6 | 0 | WordPress, Drupal, Magento, Moodle; Nextcloud with remarks |
| Node.js, Bun | 24 | 5 | 0 | Ghost, Strapi, Directus, Next.js; n8n with remarks |
| Python | 15 | 1 | 0 | Django, FastAPI, NetBox, Home Assistant |
| Go | 20 | 1 | 1 | Grafana, Mattermost, Prometheus, Loki; Gotify with remarks |
| Ruby | 6 | 0 | 0 | Rails, Discourse, Mastodon, Redmine |
| Rust, Java, C# | 2 | 3 | 0 | Lemmy, Spring PetClinic; Vaultwarden with remarks |

- **Checked:** installation, login, writing and reading data, a restart, a power reset, an
  update without a reboot and a rollback.
- **Common remarks:** the last write to SQLite may be lost in a power reset; after an
  update of the database the old version comes back only together with its data.
- **Not checked:** running for days, large volumes of data, every function of every
  application.
- Plugins and themes are installed when a release is built, not from the admin panel.

**Startup only: 18 blockchain nodes and BTCPay Server.** All 19 start and answer a request.

- **With the `cgo` profile (14):** Bitcoin Core, Litecoin Core, Dogecoin Core, Monero,
  Zcash, geth, BSC geth, Reth, Lighthouse, Avalanche, Cardano, Stellar, XRP Ledger, lnd.
- **With `unrestricted` (5):** Cosmos (gaiad), Polkadot, Tron, phoenixd, BTCPay Server.
  This profile turns the system call filter off, so do not use it in production.
- **Not checked:** load, sync with a live network, power resets, updates.
- A node connects to its peers over TCP, but does not accept connections from the
  internet. `/data` is kept in memory: the full chain of a large network does not fit.

The versions and the remarks for each application are on
[ws-os.org](https://ws-os.org/en/development/#application-support).
The recipes of the 116 applications of the full scenario are in
[`tools/apps/recipes/`](tools/apps/recipes). The programs of
the startup check have no recipe there.

## Limits

- No `fork` or `execve`: several processes are instances and jobs in the
  manifest.
- No HTTP/3.
- CPU 0 serves the network, changes to files and many other system calls;
  programs, and their file reads, run on all CPUs.
- Physical network cards: Intel e1000, e1000e and igb only.
- The kernel is built on Linux, WSL2 or [Windows](docs/GETTING-STARTED.md#windows);
  elsewhere, inside [a container](#without-linux).

## Quick start

You need Linux or WSL2 on x86-64; on Windows without WSL2 see
[Getting started](docs/GETTING-STARTED.md#windows). On Ubuntu:

```bash
sudo apt install qemu-system-x86 ovmf fdisk dosfstools mtools openssl openssh-client gcc libc6-dev binutils python3 curl
```

Install Rust with [rustup](https://rustup.rs); the toolchain version is pinned in
`rust-toolchain.toml` and is fetched by the first build.

Build the system, start an empty machine in QEMU, deploy an example to it and
wait for its answer:

```bash
tools/wsos try
```

The example stays in `wsos-try/` and answers at `http://127.0.0.1:11000/` until
you press Ctrl+C. The first run downloads the runtime and builds the kernel.

### Run your own application

In the directory of your application, new or existing, with `WSOS` as the path
to this repository:

```bash
$WSOS/tools/wsos init
```

It asks what the site runs on (static files, Bun, Node.js, PHP, Python, Go or
Ruby), its domain, database, outside services and memory, and writes `wsos.toml`. If
there is no code yet, it adds a small application.

Laravel, Symfony, WordPress, Django, FastAPI, Rails, Next.js and NestJS projects
are recognised by their files: migrations, the queue, writable directories, HTTPS
behind the gateway and the secrets are set up, and the build steps are printed.
Files of the project are not changed. The same without questions:

```bash
$WSOS/tools/wsos init --scenario php --database mariadb --domain example.com
```

Then start it:

```bash
$WSOS/tools/wsos dev --manifest wsos.toml
```

The command prints the address: guest ports are shifted by 8000, so port 3000
answers at `http://127.0.0.1:11000/`. Changed files are deployed to the running
machine within seconds. Then test the application against resets, power loss and
a broken network:

```bash
$WSOS/tools/wsos dev test --manifest wsos.toml --quick
```

### In the browser

The same steps, from an empty directory to a deployment, on a page that runs on
your computer:

```bash
$WSOS/tools/wsos ui
```

Open the link it prints; it works once, for 10 minutes. The page has the questions of
`wsos init`, a form for every key of `wsos.toml` with the file beside it, the
rights of every program in plain words, and buttons for `wsos dev`, `wsos dev
test` and `wsos deploy` with the equivalent command. `wsos.toml` stays the
source: comments and manual edits are kept.

On Windows with WSL2 run it from PowerShell and open the link in Windows:

```powershell
wsl -- /path/to/ws-os/tools/wsos ui /path/to/project
```

### Without Linux

Windows needs neither WSL2 nor Docker for Bun, Node.js, static programs and sites:
see [Getting started](docs/GETTING-STARTED.md#windows).

On macOS, or without Rust, build the `wsos-dev` image. The kernel and
the Bun base are built inside it:

```bash
docker build -t wsos-dev -f tools/docker/Dockerfile .
```

```bash
docker run --rm -it -e HOME=/app -v "$PWD:/app" -p 3000:3000 wsos-dev try
```

The example answers at `http://127.0.0.1:3000/`. For your own project replace
`try` with `init`, then with `dev --manifest wsos.toml`; an HTTPS site also needs
`-p 443:443`, a static one `-p 80:80`. The image has Bun only: PHP, Node.js and
Python need `tools/wsos` on Linux or WSL2. For the page of `wsos ui` add
`-p 127.0.0.1:7700:7700`. So far this path has been tested with
Docker on Linux only.

### Deploy

To a server that already runs WS-OS:

```bash
tools/wsos deploy HOST --manifest wsos.toml --app . --live --check https://example.com/
```

`tools/wsos help` lists every command.
More: [Installing on a server](docs/INSTALL.md), [Deploying](docs/DEPLOY.md).

## Documentation

[docs/README.md](docs/README.md) is the contents.

| Question | Page |
| --- | --- |
| First steps, and how the system works | [Getting started](docs/GETTING-STARTED.md), [Concepts](docs/CONCEPTS.md) |
| Describing a service | [The manifest](docs/MANIFEST.md), [every key](docs/MANIFEST-REFERENCE.md), [Runtimes](docs/RUNTIMES.md), [Java and C#](docs/JAVA-AND-DOTNET.md) |
| Sites, data, jobs, network, secrets | [Web](docs/WEB.md), [Data](docs/DATA.md), [Jobs and health](docs/JOBS-AND-HEALTH.md), [Network](docs/NETWORK.md), [Settings and secrets](docs/SECRETS.md), [External APIs](docs/EXTERNAL-APIS.md) |
| Running a server | [Installing](docs/INSTALL.md), [Deploying](docs/DEPLOY.md), [Monitoring](docs/MONITORING.md), [Security](docs/SECURITY.md), [Troubleshooting](docs/TROUBLESHOOTING.md) |
| Looking something up | [`wsos`](docs/CLI.md), [Limits](docs/LIMITS.md), [Operations](docs/technical/OPERATIONS.md), [SSH console](docs/technical/CONSOLE.md), [Outbound gateway](docs/technical/EGRESS.md) |

More manifests are in [`manifests/`](manifests).

## Repository

| Path | Contents |
| --- | --- |
| `kernel/` | The kernel: network, disks, storage, releases, programs |
| `httpd/`, `gateway/`, `http1/`, `h2/`, `web/`, `respcache/`, `control/` | The web gateway |
| `store/`, `files/`, `tmpfs/`, `tar/`, `fat/` | Storage and file formats |
| `manifest/` | The manifest, system call profiles, release format |
| `ena/`, `gve/`, `hyperv/` | Protocols of cloud network cards and VMBus |
| `sshd/`, `sshmon/`, `approval/`, `vault/`, `tpm/`, `cipher/` | The console, confirmations, secrets, disk encryption |
| `cli/` | The `wsos` command |
| `userland/` | Ring 3 programs, the TLS terminator, test applications |
| `tools/` | Build, QEMU, test and cloud scripts |
| `docs/` | Guides for users |
| `docs/technical/` | Technical documents that the build and tests depend on |
| `vendor/` | [Modified dependencies](vendor/README.md) |

`tools/ci.sh` runs the required checks. Comments in the code are in Russian.

## Contributing and security

- Tell us what you tried to run: [how to contribute](CONTRIBUTING.md).
- Report a vulnerability [privately](SECURITY.md), not in a public issue.

## License

[MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at your choice. Third-party
parts keep their own licenses: the Terminus font is under the
[OFL](docs/technical/licenses/OFL-Terminus.txt), the licenses of dependencies in
`vendor/` are in their directories.
