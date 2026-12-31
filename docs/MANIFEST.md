# The manifest

`wsos.toml` describes the whole machine and is also its security policy. It is
part of the signed release. `wsos init` writes a first version; this page explains
how to change it. Every key with its bounds and default is in the
[reference](MANIFEST-REFERENCE.md), or in the terminal:

```bash
wsos schema program
```

## A complete example

```toml
volume = true                         # keep /data on a disk

[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000                           # listens on 127.0.0.1:3000 behind the gateway
instances = 2
health = "/healthz"
memory_mib = 256
file_locks = true                     # SQLite needs them
seal = true
secrets = ["db_password"]             # /run/secrets/db_password
outbound = ["dns", "db.example.com:5432"]

[job.migrate]
data = "app"                          # works on the /data of app
command = ["/bin/bun", "/app/migrate.js"]
profile = "bun"
file_locks = true
before = "app"

[job.cleanup]
data = "app"
command = ["/bin/bun", "/app/cleanup.js"]
profile = "bun"
file_locks = true
schedule = "0 3 * * *"                # every day at 03:00 UTC

[program.tls]
command = ["/bin/wsos-tls"]
profile = "tls"
tls = true
seal = true

[program.acme]
command = ["/bin/wsos-acme"]
profile = "wsos"
port = 3900
acme = true
memory_mib = 64
outbound = ["dns", "acme-v02.api.letsencrypt.org:443"]

[server.site]
server_name = ["example.com", "www.example.com"]
default_server = true
ssl_certificate = "acme"
ssl_redirect = true
security_headers = true
proxy_pass = "app"

[location.assets]
server = "site"
path = "/assets/"
alias = "/app/public/assets/"
expires = "max"
```

## Structure

| Section | What it describes | More |
| --- | --- | --- |
| Top of the file | The machine: volume, addresses, SSH, release rules | [Network](NETWORK.md), [Data](DATA.md) |
| `[program.NAME]` | A program that runs all the time, up to 32 | below |
| `[job.NAME]` | A task that ends, up to 32 | [Jobs](JOBS-AND-HEALTH.md#jobs) |
| `[server.NAME]` | A site: names and what answers them | [Web](WEB.md) |
| `[location.NAME]` | A part of a site by path | [Web](WEB.md#locations) |
| `[network.NAME]` | A private network on another network card | [Network](NETWORK.md#private-networks) |
| `[signal.NAME]` | When to act against an address | [Security](SECURITY.md#addresses-that-misbehave) |

The file is TOML with string, number, boolean and list values. An unknown key, a
wrong value or a missing program is an error with a line number. `wsos check`
uses the same code as the kernel, so what it accepts the server accepts.

For completion in an editor that checks TOML against a JSON Schema:

```bash
wsos schema --json-schema > wsos.schema.json
```

## Programs

### Command

`command` is a list: an absolute path of the release, then arguments. There is no
shell, so `&&`, `$VAR` and `*` mean nothing. Your application is in `/app`,
runtimes are in `/bin` or `/usr/bin`. The program starts in `/`, or in
`workdir`.

Two ways to learn the port: the variable `PORT`, or `{PORT}` in an argument:

```toml
[program.app]
command = ["/bin/php", "-S", "127.0.0.1:{PORT}", "-t", "/app/public"]
profile = "php"
port = 3000
instances = 4
```

With several instances each gets its own port, so do not write the number into
the code. `WSOS_INSTANCE` is the number of the instance.

### Profile

`profile` names the set of system calls of the runtime: `bun`, `node`, `python`,
`php`, `ruby`, `go`, `cgo`, `native`, `frankenphp`, `mariadb`, `tls` or `wsos`. The last
two are for the programs of WS-OS: `tls` for `wsos-tls`, `wsos` for `wsos-out` and
`wsos-acme`. They allow no executable memory. A call outside it kills the process with code 159. While a release is on trial such a
call only fails and is logged, and the release waits for your decision.

`unrestricted` turns the protection off. Use it only to find out what a new
program needs, never on a server.

`seal = true` drops the calls needed only at the start once the program listens.
A dropped call then returns `ENOSYS`; `seal_keep` keeps the ones a program still
needs. `wsos dev report` lists them.

### Environment

`env` is part of the release and visible to everyone who can read it: never put
passwords there. Use `secrets` for files in `/run/secrets` and `secret_env` for
variables. See [Settings and secrets](SECRETS.md).

The kernel sets `PATH`, `HOME`, `TERM`, `PORT`, `WSOS_INSTANCE`, and
`NODE_ENV=production` for Bun and Node.js, `RAILS_ENV` and `RACK_ENV` for Ruby.

### Ports

| Key | Who can connect |
| --- | --- |
| `port` | Everyone, through the gateway. With `[server.*]` sections only the names listed there, on ports 80 and 443 |
| `listen` | Only programs of this machine with an `outbound` rule for it |
| neither | Nobody: a worker |

One program uses another by address:

```toml
[program.cache]
command = ["/app/cache"]
profile = "go"
listen = ["6379"]

[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
outbound = ["127.0.0.1:6379"]
after = ["cache"]                     # start when cache listens
```

### Rights to connect

Without `outbound` a program connects nowhere. The rules are in
[Network](NETWORK.md#outbound-rules).

### Budgets

| Key | At the limit |
| --- | --- |
| `memory_mib` | Allocation fails or the process is killed; the log says why |
| `cpu_percent` | The program waits; 100 is one core, shared by all instances |
| `threads`, `fds` | The call returns an error |
| `data_mib`, `data_files`, `tmp_mib`, `files_mib`, `db_mib` | Writing returns "no space" |
| `outbound_conns`, `outbound_conns_min` | The connection is refused |
| `outbound_kib_s`, `response_kib_s` | Sending slows down |
| `kernel_heap_kib` | No new sockets, and `mmap` of a file fails: raise it for thousands of connections or mapped files |

Defaults suit one program on a small machine. With several programs set at least
`memory_mib`, so that the shares are yours. The sum must leave room for the
kernel and for files in `/data` and `/tmp`, which live in memory. See what a
program really used:

```bash
ssh HOST budgets
```

When programs compete for the CPU, a program that waits for requests goes before
one that computes for longer than 2 ms. The computing programs share the rest
equally, however many threads each has, and always get a part of it. So a busy
program does not hold up the answers of its neighbours, and you need no key for
that. `cpu_percent` is for a hard cap. It counts the time in the program and the
time of the kernel for it: system calls, and checking and decrypting what the
program reads from `/files` and `/db`.

### Sharing data and code

- `data = "app"` gives a program or job the `/data`, `/files` and `/db` of `app`.
  `data_read_only = true` only for reading. A reader that maps a file with holes
  into memory pays for the pages of the holes from its own `tmp_mib`. At that limit
  the kernel stops the reader.
- `code = ["/app/shop"]` hides files of the release from other programs.
- `writable = ["/app/cache"]` is a private writable copy of a directory of the
  release, fresh on every start. For frameworks that insist on writing next to
  the code.
- `jit = true` is for Python packages that compile code while they run, such as Numba and
  PyTorch, that load a library they wrote, or that hand a Python function to C through
  `ctypes` or `cffi` callbacks. Without it Python runs only files of the release as code:
  the package gets an error (`MemoryError` for a callback), and the log names the key.
- `noexec = true` forbids running code from files the program wrote. Turn it on
  whenever the application does not compile or download code.

## Rights in a review

```bash
wsos rights HOST --manifest wsos.toml --app .
```

prints only the changes: `+` wider, `-` narrower, `~` other. `wsos deploy` shows
the same before it signs, and asks if rights grow. With `--app` the list also has the
changed lines of the rules file of the [outbound gateway](technical/EGRESS.md)
(`out.toml`).

## Growing a manifest

- **More traffic:** raise `instances` before `memory_mib`; see
  [Runtimes](RUNTIMES.md) for what one process of your runtime can do.
- **A second application:** another `[program.*]` and `[server.*]`; hide code
  with `code`. Applications of owners who do not trust each other belong on
  different machines.
- **Two environments:** two manifests and
  [`release_target`](DEPLOY.md#a-release-for-named-servers-only).
- **Samples** for many programs are in [`manifests/`](../manifests). They serve
  the tests of WS-OS, so copy the idea, not the limits.
