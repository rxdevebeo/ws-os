![WS-OS logo](logo.svg)

# WS-OS

WS-OS is a small x86-64 operating system for running web applications on a
server. The kernel, drivers, network stack, storage and web gateway are written
in Rust. Your programs (Bun, Node.js, Python, PHP, Ruby, Go or a static binary)
run in ring 3 on a layer compatible with Linux system calls.

**The project is experimental.** Interfaces, behaviour and storage formats still
change. Do not keep the only copy of your data on it.

## Goals

1. **Security.** A program cannot bring down the kernel or exceed its budgets;
   the kernel trusts neither clients nor programs.
2. **Performance** no worse than Ubuntu with nginx on the same hardware.
3. **Convenience.** Deploying and rolling back take one command, settings and
   secrets change without a rebuild, logs and state are visible at once.
4. **A captured program is of little use to an attacker.** It has no shell, no
   other programs to start and no free access to the network, and it is easy to
   isolate.

## What works

- **One manifest per machine.** `wsos.toml` describes programs, their system
  call profiles, memory, CPU and network budgets, ports, allowed outbound
  addresses, jobs and schedules.
- **Web gateway.** HTTP/1.1, and HTTP/2 to the client over TLS, with domains,
  ACME certificates, static files, a response cache, per-address limits and
  protection from overload. HTTP is parsed by a ring 3 process, not the kernel.
- **Signed releases.** A release can replace the running one without a reboot. If
  it does not answer or crashes on trial, the previous one comes back.
- **Storage.** `/data`, `/db` and `/files` with checksums, atomic commits, export
  and import; `/data` also has snapshots.
- **Outbound gateway.** Alerts, logs, mail, payments and webhooks go through
  `wsos-out`: the application sees neither addresses nor keys
  ([details](docs/technical/EGRESS.md)).
- **SSH console** with a fixed set of commands instead of a shell, JSON answers,
  and proposals that a person confirms
  ([details](docs/technical/CONSOLE.md)).

## Where it runs

| Platform | Status |
| --- | --- |
| QEMU, with or without KVM | Works; the main test environment |
| VirtualBox, VMware Workstation | Works |
| Hetzner Cloud | Works: virtio |
| AWS Nitro | Works: ENA, NVMe |
| Google Cloud | Works: gVNIC or virtio, NVMe or virtio-scsi |
| Azure, Hyper-V | Drivers tested in OpenVMM only, not on Azure itself |

## Limits

- No `fork` or `execve`: several processes are instances and jobs in the
  manifest.
- No HTTP/3 and no DHCPv6.
- The network and most system calls are served by CPU 0; programs run on all
  CPUs.
- Physical network cards: Intel e1000, e1000e and igb only.
- The kernel is built on Linux or WSL2 only.

## Quick start

You need Linux or WSL2 on x86-64. On Ubuntu:

```bash
sudo apt install qemu-system-x86 ovmf fdisk dosfstools mtools openssl openssh-client gcc libc6-dev binutils python3 curl
```

Install Rust with [rustup](https://rustup.rs); the toolchain version is pinned in
`rust-toolchain.toml` and is fetched by the first build.

Build the system and start it in QEMU:

```bash
tools/build.sh && tools/qemu.sh
```

The test server answers at `http://127.0.0.1:8080/`.

### Run your own application

Create `server.js`:

```js
Bun.serve({ port: 3000, fetch() { return new Response("ok"); } });
```

And `wsos.toml` next to it:

```toml
volume = true

[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
```

From that directory, with `WSOS` as the path to this repository:

```bash
$WSOS/tools/wsos check "$PWD/wsos.toml"
```

```bash
$WSOS/tools/wsos dev --manifest wsos.toml
```

The application answers at `http://127.0.0.1:11000/`: guest ports are shifted by
8000. Changed files are deployed to the running machine within seconds. Then test
the application against resets, power loss and a broken network:

```bash
$WSOS/tools/wsos dev test --manifest wsos.toml --quick
```

### Deploy

To a server that already runs WS-OS:

```bash
tools/wsos deploy HOST --manifest wsos.toml --app . --live --check https://example.com/
```

`tools/wsos help` lists every command.
[OPERATIONS.md](docs/technical/OPERATIONS.md) has a command for each everyday
task. More manifests are in [`manifests/`](manifests).

## Repository

| Path | Contents |
| --- | --- |
| `kernel/` | The kernel: network, disks, storage, releases, programs |
| `httpd/`, `gateway/`, `http1/`, `h2/`, `web/`, `respcache/`, `control/` | The web gateway |
| `store/`, `files/`, `tmpfs/`, `tar/`, `fat/` | Storage and file formats |
| `manifest/` | The manifest, system call profiles, release format |
| `ena/`, `gve/`, `hyperv/` | Protocols of cloud network cards and VMBus |
| `sshd/`, `sshmon/`, `approval/`, `vault/`, `tpm/` | The console, confirmations, secrets |
| `cli/` | The `wsos` command |
| `userland/` | Ring 3 programs, the TLS terminator, test applications |
| `tools/` | Build, QEMU, test and cloud scripts |
| `docs/technical/` | Technical documents that the build and tests depend on |
| `vendor/` | [Modified dependencies](vendor/README.md) |

`tools/ci.sh` runs the required checks. Comments in the code are in Russian.

## License

[MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at your choice. Third-party
parts keep their own licenses: the Terminus font is under the
[OFL](docs/technical/licenses/OFL-Terminus.txt), the licenses of dependencies in
`vendor/` are in their directories.
