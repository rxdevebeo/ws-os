# Runtimes and frameworks

What each runtime needs on WS-OS and what is different from ordinary Linux.
`wsos init` writes most of this for you.

## Common to all

- **No child processes.** `fork` and `execve` do not exist. Several processes are
  `instances`, workers are `[program.*]`, one-off commands are `[job.*]`. A
  library that starts `ffmpeg`, `git` or a shell will not work.
- **`/app` is read-only.** Compile, bundle and cache at build time. What must be
  written goes to `/data`, `/tmp` or a directory in `writable`.
- **Listen on `127.0.0.1` and the port from `PORT`.** The gateway is in front.
- **The visitor's address** is in `X-Forwarded-For`, the scheme in
  `X-Forwarded-Proto`. The gateway sets them itself, so they can be trusted. Other names
  for the address, such as `CF-Connecting-IP`, `True-Client-IP` and `X-Real-IP`, do not
  reach the program: a visitor can write anything there.
- **A request with a body** may end the connection to the program. Some HTTP servers
  do not read a body that the program ignored and take it for the next request:
  `http.server` in Python does. The servers of Bun, Node.js, Go, PHP and Ruby are
  safe, and the gateway keeps their connections. With the other profiles it sends
  `Connection: close` with such a request and opens a new connection for the next one.
- **Native modules** must be built for x86-64 and the C library of the base,
  shown below. `wsos deploy` checks npm packages and stops if a build is missing.
- **File watching** (`inotify`) works for files of the release, which never change
  while the program runs, so no event arrives. A watch on anything that does
  change (`/data`, `/files`, `/db`, `/tmp`, `/run`, `writable`) is refused with
  `ENOSYS`, and the log says so: turn on polling in the library that needs it.
- **Dependencies are part of the release.** Install them before you deploy; the
  server never downloads packages.

| Runtime | `command` starts with | `profile` | C library |
| --- | --- | --- | --- |
| Bun | `/bin/bun` | `bun` | musl |
| Node.js 24 | `/bin/node` | `node` | musl |
| PHP 8.4 | `/bin/php` | `php` | musl |
| FrankenPHP | `/bin/frankenphp` | `frankenphp` | glibc |
| Python 3.12 and later | `/usr/bin/python3` | `python` | glibc |
| Ruby 3.4 | `/usr/bin/ruby` | `ruby` | musl |
| Go, static | your binary | `go` | none |
| Go with cgo | your binary | `cgo` | dynamic |
| Rust, C, C++, Java, C#, static | your binary | `native` | musl, static |
| MariaDB | `/bin/mariadbd` | `mariadb` | glibc |

`tools/wsos` builds a base with the runtimes that the manifest starts and
downloads what is missing, with pinned checksums. Not every set fits into one
base: Python and Ruby are each alone, and Node.js cannot be combined with PHP or
MariaDB. Bun fits with Node.js, PHP and MariaDB.

## Bun

```toml
[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
instances = 2
health = "/healthz"
memory_mib = 256
seal = true
```

- One instance uses about one core. Add `instances`, not threads.
- Install native packages for the server, not for your computer:

  ```bash
  bun install --production --os=linux --cpu=x64 --libc=musl
  ```

- SQLite (`bun:sqlite`) needs `file_locks = true`.
- `libsql`, `canvas` and `pg-native` do not work: they have no suitable build.
  `Bun.spawn` and `child_process` do not work.

## Node.js

```toml
[program.app]
command = ["/bin/node", "/app/server.mjs"]
profile = "node"
port = 3000
instances = 2
health = "/healthz"
memory_mib = 384
seal = true
```

- No `cluster` and `child_process`: use `instances`.
- `worker_threads` work; each needs memory of the kernel, so raise
  `kernel_heap_kib` if the log asks for it.
- Connect to neighbours by `127.0.0.1`, not `localhost`.
- **Next.js:** `output: "standalone"`; `init` adds the settings and prints the
  build steps. **NestJS:** build first and start `dist/main.js`.

## PHP

```toml
volume = true

[program.app]
command = ["/bin/php", "-d", "max_execution_time=20", "-q", "-S", "127.0.0.1:{PORT}", "-t", "/app/public"]
profile = "php"
port = 3000
instances = 4
health = "/healthz"
memory_mib = 320
file_locks = true
seal = true
```

- One PHP process answers one request at a time: `instances` is the number of
  simultaneous requests, as `pm.max_children` is in PHP-FPM.
- `file_locks = true` is always needed: sessions use locks. Sessions are in
  `/data/php-sessions`, shared by the instances.
- Give static files to the gateway with `root` and `try_files`: it is faster and
  source files are never sent. See [Web](WEB.md#static-files).
- `exec`, `shell_exec`, `proc_open` and `mail()` do not work. Send mail over the
  API of a mail service or SMTP to a host in `outbound`.
- **Laravel, Symfony:** the queue is a program with `restart_always = true`, the
  scheduler is a job with `schedule`, migrations are a job with `before`.
  `init` sets them up.
- **WordPress, Drupal, BookStack** can be built from recipes in `tools/php/`:
  a manifest that starts `/app/wordpress/…` builds it. Updating a CMS, its
  plugins and themes from the admin page does not work, because the code is
  read-only: update them in the release. The same goes for the settings of
  Drupal: `sites/default/settings.local.php` and `services.yml` are read from the
  release only, not from `/data/drupal`.

### FrankenPHP

One process with threads and a worker mode in which the framework stays loaded:
faster than PHP processes for Laravel Octane and Symfony. It carries its own PHP
version. The sample is [`manifests/frankenphp.toml`](../manifests/frankenphp.toml).

## Python

```toml
[program.app]
command = ["/usr/bin/python3", "/app/server.py"]
profile = "python"
port = 3000
instances = 2
health = "/healthz"
memory_mib = 256
seal = true
env = ["PYTHONPATH=/app/vendor", "PYTHONUNBUFFERED=1"]
```

- The base takes Python from the Linux on which `tools/wsos` runs. Install packages
  into the release with that same version:

  ```bash
  python3 -m pip install --target vendor -r requirements.txt
  ```

- One process per instance: no `gunicorn` with workers, no `uvicorn --workers`,
  no Celery `prefork` pool. Use `instances`, and `--pool threads` for Celery.
- `subprocess` and `multiprocessing` do not work; threads do.
- Packages that compile code while they run, such as Numba and PyTorch, and packages that
  use `ctypes` or `cffi` callbacks need [`jit = true`](MANIFEST.md).
  GeoDjango (`django.contrib.gis`) makes such a callback when it is imported.
  `strawberry-graphql-django` imports it, even if your project has no maps: NetBox needs
  the key for this reason.
- After a request with a body the gateway opens a new connection to the program.
  See [Common to all](#common-to-all).
- **Django, FastAPI:** `init` starts them with `uvicorn`, one process per
  instance, and adds the migrations. SQLite needs `file_locks = true`.

## Ruby

```toml
[program.app]
command = ["/usr/bin/ruby", "/app/server.rb"]
profile = "ruby"
port = 3000
health = "/healthz"
memory_mib = 256
seal = true
```

- Rails 8 on Puma in single mode: threads, no `workers`. More processes are
  `instances`.
- Vendor the gems (`bundle config set path vendor/bundle`) and precompile the
  assets.
- `SECRET_KEY_BASE` is a secret: `secret_env = ["SECRET_KEY_BASE=secret_key_base"]`.
- Solid Queue runs inside Puma in `:async` mode.
- Rails expects the current directory to be the application:
  `workdir = "/app"`. The full sample is
  [`manifests/ruby.toml`](../manifests/ruby.toml).

## Go

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o server .
```

```toml
[program.app]
command = ["/app/server"]
profile = "go"
port = 3000
health = "/healthz"
memory_mib = 256
seal = true
```

- With cgo use `profile = "cgo"`; the shared libraries must be in the release.
- One instance uses all the cores it is given. `os/exec` does not work.
- `net.Interfaces()` and `net.InterfaceAddrs()` answer with loopback only: the
  addresses of the server are not shown to programs.
- Ready programs in Go run too: Caddy, NATS and Litestream are in
  [`manifests/go.toml`](../manifests/go.toml).

## Rust, C and other static binaries

```bash
cargo build --release --target x86_64-unknown-linux-musl
```

Use `profile = "native"`. The binary must be static and must not create
executable memory, so a JIT does not work; a binary with a segment that is both writable
and executable does not start. Java with GraalVM Native Image and C#
with Native AOT are in [Java and C#](JAVA-AND-DOTNET.md).

A Haskell program built by GHC with the threaded runtime starts with
`profile = "cgo"`, without extra `+RTS` options. Checked with cardano-node
11.2.4, a static binary.

## WebAssembly

HTTP components of WASI run in `wasmtime` with an interpreter, because executable
memory is forbidden. `tools/wasm/app.sh COMPONENT.wasm` prepares the files; the
sample is [`manifests/wasm.toml`](../manifests/wasm.toml). It is slower than
native code.

## Static sites

```toml
[server.site]
default_server = true
root = "/app/public"
```

No program is needed: the gateway serves the files. See
[Web](WEB.md#static-files).

## Databases

| Database | How |
| --- | --- |
| SQLite | A file in `/data` or `/db`, `file_locks = true`. Suits most small services |
| MariaDB 12 | On the same machine: `wsos init --database mariadb` |
| PostgreSQL, MySQL, Redis, Kafka elsewhere | Over the network with an `outbound` rule, see [Network](NETWORK.md#an-external-database) |
| PostgreSQL on the same machine | Does not work: it starts a process for every connection |

See [Data and backups](DATA.md#choosing-a-place).

## Is my program compatible

1. `wsos dev --manifest wsos.toml` and use the application: pages, uploads,
   login, background work.
2. `wsos dev report` shows what was refused.
3. `ssh HOST syscalls` shows the calls each program has made.

If a program needs a call that its profile lacks, try another version or setting
of the library first: usually it has a fallback. What the kernel does not have at
all is in [Limits and compatibility](LIMITS.md).
