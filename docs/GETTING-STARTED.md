# Getting started

From an empty computer to your own application in a real WS-OS machine under
QEMU. No server is needed. To put WS-OS on a server afterwards, see
[Installing on a server](INSTALL.md).

## What you need

- x86-64 with Linux or WSL2. Also [Windows without WSL2](#windows) and [Docker](#docker).
- About 2 GiB of free memory for the virtual machine. KVM makes it fast, but is
  not required.

On Ubuntu:

```bash
sudo apt install qemu-system-x86 ovmf fdisk dosfstools mtools openssl openssh-client gcc libc6-dev binutils python3 curl
```

Install Rust with [rustup](https://rustup.rs). The toolchain version is pinned
in `rust-toolchain.toml`; the first build fetches it.

```bash
git clone https://github.com/rxdevebeo/ws-os.git
```

On WSL2 keep the checkout in the Linux file system (`~/ws-os`), not under
`/mnt/c`: builds there are many times slower.

## Run the example

```bash
cd ws-os && tools/wsos try
```

The command builds the kernel, downloads the runtime, starts an empty machine,
sends it an example application as a signed release and waits for the answer. The
first run takes minutes, the next ones seconds. The example stays in `wsos-try/`
and answers at `http://127.0.0.1:11000/` until Ctrl+C.

`--once` stops the machine after the answer. `--scenario python` tries another
runtime: `static`, `bun`, `node`, `php`, `python`, `go` or `ruby`.

## Your own application

Set `WSOS` to the path of the checkout and work in the directory of your
application, new or existing:

```bash
$WSOS/tools/wsos init
```

`init` asks for the runtime, domain, database, outside services and memory, and
writes `wsos.toml`, the [manifest](MANIFEST.md). It never changes files that
exist. In an empty directory it adds a small application that answers. The manifest
turns on the volume and the [signed journal](MONITORING.md#the-signed-journal); before the
first deployment [fill in `ssh_allow`](INSTALL.md#the-first-application).

Without questions:

```bash
$WSOS/tools/wsos init --yes --scenario bun --database sqlite --domain example.com --outbound api.stripe.com
```

- `--database sqlite` turns on file locks; `mariadb` adds MariaDB, its seed job
  and development passwords in `.wsos/secrets`.
- `--domain` adds HTTPS with certificates from Let's Encrypt.
- `--outbound` adds the [outbound gateway](technical/EGRESS.md) and its rules
  in `out.toml`, so the application needs no keys of outside services.

Laravel, Symfony, WordPress, Django, FastAPI, Rails, Next.js and NestJS are
recognised by their files. `init` then sets up migrations, the queue, writable
directories and secrets, and prints the build steps and the `secret set`
commands for the server.

Check the manifest at any time; errors name the line:

```bash
$WSOS/tools/wsos check wsos.toml
```

## Develop

```bash
$WSOS/tools/wsos dev --manifest wsos.toml
```

This runs your application in WS-OS, with the same kernel and rules as a server.
The command prints the address. Ports of the machine are shifted by 8000:

| In the machine | On your computer |
| --- | --- |
| 3000, a program with `port = 3000` | `http://127.0.0.1:11000/` |
| 80 and 443, a site with domains | `http://127.0.0.1:8080/`, `https://127.0.0.1:8443/` |
| 22, the console | port 8022 |

- **Changes deploy live.** Save a file and the new version is running within
  seconds. A change that the kernel reads only at boot, such as `volume` or the
  network, reboots the machine.
- **Data stays** in `.wsos/data.img` between runs. `--fresh` starts empty.
- **HTTPS** gets a self-signed certificate; Let's Encrypt is never asked.
- **Secrets** are the files `.wsos/secrets/program/PROGRAM/NAME`.
- **The console:**

  ```bash
  ssh -p 8022 -i .wsos/keys/console_ed25519 -o IdentitiesOnly=yes -o UserKnownHostsFile=.wsos/run/known_hosts wsos@127.0.0.1 status
  ```

Keep `.wsos/` out of Git: it holds keys and data. `wsos` writes a `.gitignore`
into it.

### See what the application was refused

```bash
$WSOS/tools/wsos dev report
```

The report lists system calls outside the profile, refused outbound connections,
restarts and the peak use of every budget. Exit code 1 means refusals: on a
server that is a killed process or a refused connection. Fix them, or add the
address to `outbound`, before you deploy. Use the peaks to choose `memory_mib`.

### Test failures

```bash
$WSOS/tools/wsos dev test --manifest wsos.toml --quick
```

The machine is reset, killed, rebooted and cut off from the network. After every
fault the application must answer without 5xx and the data volume must be
mounted. Without `--quick` the power button, a pause of the machine and a crash
loop are added. `--check /path` chooses the page; `--verify COMMAND` runs your own
check. On Windows a script of the current directory needs its path: `.\check.cmd`.

`wsos deploy` expects that the code has run in `wsos dev` or `wsos dev test`.

## In the browser

```bash
$WSOS/tools/wsos ui
```

A page on your own computer with the questions of `init`, a form for every key
of `wsos.toml`, the rights of each program in plain words, and buttons for `dev`,
`dev test` and `deploy`. The printed link works once, for 10 minutes. `wsos.toml` stays the
source: comments and manual edits are kept.

The **Servers** tab shows [servers that already run](MONITORING.md#in-a-browser).

## Windows

**Without WSL2.** Install Git, [Rust](https://rustup.rs) with the C++ build tools that
its installer offers, and QEMU:

```powershell
winget install SoftwareFreedomConservancy.QEMU
```

Clone the repository as above, then in PowerShell:

```powershell
ws-os\tools\wsos.cmd try
```

`tools\wsos.cmd` takes the same commands as `tools/wsos`: `init`, `ui`, `dev`,
`dev test`, `deploy`, `update` and the rest. When a command needs the kernel or the
base, `wsos` builds them from the sources and pinned packages into
`%LOCALAPPDATA%\wsos`. The first build takes about ten minutes, the next ones seconds.

- The base has Bun, Node.js, or neither for static programs and sites. For PHP,
  Python, Ruby and MariaDB use WSL2.
- A manifest with `/bin/wsos-tls`, `/bin/wsos-acme` or `/bin/wsos-out` also needs
  clang: `winget install LLVM.LLVM`, or the clang component of Visual Studio.
- QEMU runs without hardware acceleration, so a boot takes longer than on Linux with KVM.
- Images for servers and `wsos dev test --wsos` are built on Linux or WSL2.

**With WSL2** run the same commands as on Linux inside it. From PowerShell:

```powershell
wsl -- /path/to/ws-os/tools/wsos ui /path/to/project
```

## Docker

On macOS, or without Rust:

```bash
docker build -t wsos-dev -f tools/docker/Dockerfile .
```

```bash
docker run --rm -it -e HOME=/app -v "$PWD:/app" -p 3000:3000 wsos-dev try
```

The example answers at `http://127.0.0.1:3000/`: in the container ports are not
shifted. For your project replace `try` with `init`, then with
`dev --manifest wsos.toml`. An HTTPS site also needs `-p 443:443`, a static one
`-p 80:80`.

The image has Bun only; other runtimes need `tools/wsos` on Linux or WSL2. So far
it has been tested with Docker on Linux.

## Next

- [How the system works](CONCEPTS.md)
- [The manifest](MANIFEST.md)
- [Your runtime](RUNTIMES.md)
- [Installing on a server](INSTALL.md)
