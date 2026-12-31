# Manifest reference

<!-- Generated from manifest/src/fields.rs, do not edit. Update:
WSOS_UPDATE_DOCS=1 cargo test -p wsos-manifest --test docs -->

Every key of `wsos.toml`. How to use them together is in [The manifest](MANIFEST.md).
`wsos schema` prints the same in the terminal, `wsos check` checks a file.

**Level:** *basic* keys are for everyone, *advanced* ones for load and environment,
*expert* ones for those who know how the system works inside. A dash in
"Default" means that the key is not set; the description says what happens then.

## Top of the file

The whole machine; these keys go before the first section.

| Key | Level | Default | Value | Meaning |
| --- | --- | --- | --- | --- |
| `volume` | basic | `false` | `true` or `false` | Keep data on a disk: programs get /data. The first disk with a WS-OS volume is used, or the first empty one. |
| `ssh_allow` | basic | — | list: 1..64 networks "a.b.c.d/n" or "2001:db8::/n" | Networks that may reach the SSH console. Without the key: all. Example: `ssh_allow = ["203.0.113.0/24"]` |
| `tls_port` | advanced | `443` | 1..65535 | Public port of the TLS terminator. |
| `ssh_port` | advanced | `22` | 1..49151 | Port of the SSH console. Changes only with a release and a reboot. |
| `ssh_keys` | advanced | — | list: "metadata", "disk" or both | Where to take SSH login keys on the first boot if the image has none: from the cloud or from a disk. Example: `ssh_keys = ["metadata", "disk"]` |
| `trusted_proxies` | advanced | — | list: 1..64 networks "a.b.c.d/n" or "2001:db8::/n" | Load balancers and CDNs in front of the machine: PROXY and X-Forwarded-For are accepted from them, limits count the client address. Example: `trusted_proxies = ["10.0.0.0/16"]` |
| `ipv4_address` | advanced | — | string: "a.b.c.d/n" (n 1..32) | Static IPv4 address. Used when DHCP does not answer; with dhcp = false it is the only one. Example: `ipv4_address = "203.0.113.10/32"` |
| `ipv4_gateway` | advanced | — | string: "a.b.c.d" | IPv4 gateway for the static address; may be outside its network. Needs `ipv4_address`. Example: `ipv4_gateway = "172.31.1.1"` |
| `ipv4_extra` | advanced | — | list: 1..4 different host addresses "a.b.c.d" or "a.b.c.d/n" (n 1..32) | More IPv4 addresses on the same interface: floating or failover IPs. Example: `ipv4_extra = ["198.51.100.7"]` |
| `ipv6_address` | advanced | — | string: "2001:db8::1/n" (n 1..128), not link-local | Static IPv6 address. Example: `ipv6_address = "2001:db8::1/64"` |
| `ipv6_gateway` | advanced | — | string: "fe80::1" or "2001:db8::1" | IPv6 gateway for the static address. Needs `ipv6_address`. Example: `ipv6_gateway = "fe80::1"` |
| `ipv6_extra` | advanced | — | list: 1..4 different host addresses "2001:db8::2" or "2001:db8::2/n" (n 1..128) | More IPv6 addresses on the same interface. Example: `ipv6_extra = ["2001:db8::2/64"]` |
| `slaac` | advanced | — | `true` or `false` | Take an IPv6 address from router advertisements, or from DHCPv6 when the router asks for it. Without the key: yes, unless ipv6_address is set. |
| `dns` | advanced | — | list: 1..4 addresses "a.b.c.d" or "2001:db8::53" | DNS servers for a machine with a static address. Needs `ipv4_address` or `ipv6_address` or `slaac`. Example: `dns = ["185.12.64.1"]` |
| `dhcp` | advanced | `true` | `true` or `false` | Ask DHCP for an IPv4 address. |
| `ntp` | advanced | — | list: up to 4 servers "name", "address" or with ":port" | Time servers. Without the key: from DHCP, the cloud or pool.ntp.org; an empty list turns synchronization off. Example: `ntp = ["ntp1.example.com", "192.0.2.1:123"]` |
| `log_mib` | advanced | — | 0..64 | Size of the log on the volume, MiB; 0: do not keep it. Without the key: 4 to 32 by the memory of the machine. At most 1/32 of the volume. |
| `access_log_mib` | advanced | `0` | 0..256 | Log of every request on the volume, MiB: time, address, path without parameters, status, duration. 0: off. At most 1/32 of the volume. Needs `volume`. |
| `cache_mib` | advanced | — | 0..4096 | Response cache of the gateway, MiB; 0: off. Without the key 1/64 of memory, 16 to 1024. |
| `audit` | advanced | `false` | `true` or `false` | Signed journal of boots, logins, commands and refusals. Needs the secret audit/key. |
| `precompress` | advanced | `true` | `true` or `false` | wsos puts .br and .gz copies of the text files of root and alias into the release; a copy of yours stays. |
| `tpm` | advanced | — | "required" | Start programs only when the vault key is sealed in the TPM. Needs `volume`. |
| `encrypt` | advanced | `false` | `true` or `false` | Encrypt the disks of /data, /db and /files (AES-256-GCM) with a key that the TPM keeps. Programs start once the spare key is taken. Only a blank disk becomes encrypted. Needs `tpm`. |
| `gateway_rate_per_ip` | advanced | — | 20..1000000 | Requests per second allowed from one address. |
| `gateway_burst_per_ip` | advanced | — | 40..2000000 | Requests from one address allowed in a burst; not below gateway_rate_per_ip. |
| `gateway_conns_per_ip` | advanced | — | 1..4096 | Connections allowed from one address. Without the key: 1/8 of all, 48 to 512. |
| `gateway_deadline_ms` | advanced | — | 0 (off) or 100..600000 | Time a program has to answer, ms, then 504; 0: an hour. Without the key: 30000, or a longer proxy_read_timeout. |
| `gateway_keepalive_s` | advanced | — | 1..3600 | How long an idle client connection stays open, s. Without the key: 75. |
| `data_format` | advanced | — | 1..4294967294 | Format of the data on the volume: after a release with a higher number, one with a lower number does not start. |
| `release_epoch` | advanced | — | 1..4294967294 | Release epoch: once a release is confirmed, releases with a lower epoch do not start. Raise it when fixing a vulnerability. |
| `release_target` | advanced | — | list: 1..16 names of letters, digits, '.', '_' and '-' | Servers this release is for; others refuse it. Example: `release_target = ["production"]` |
| `http_allow` | expert | — | list: 1..64 networks "a.b.c.d/n" or "2001:db8::/n" | Networks that may reach the kernel's own HTTP server on port 8080. Without the key: all. Example: `http_allow = ["10.0.0.0/8"]` |
| `slaac_router` | expert | — | string: a link-local address "fe80::1" | Accept router advertisements only from this router. Without the key: from the first one heard. Example: `slaac_router = "fe80::1"` |
| `acme_directory` | expert | — | string: "https://..." up to 256 | ACME server that issues certificates. Without the key: Let's Encrypt. Example: `acme_directory = "https://acme-v02.api.letsencrypt.org/directory"` |
| `gateway_limit_max` | expert | — | 4..4096 | Upper bound of simultaneous requests to one program. Without the key: 32 per instance, at least 128. |
| `gateway_queue_wait_ms` | expert | — | 200..10000 | How long a request may wait in the gateway queue, ms. |
| `trace_sample` | expert | — | 0..1000 | Gateway tracing: how many of every 1000 ordinary requests to record. |
| `rules_reset` | expert | — | string: 1..64 printable characters without spaces | A new value drops every change made from the console: firewall rules, SSH keys, thresholds, secrets. Example: `rules_reset = "2026-12-01"` |
| `wsos` | expert | — | string: "MAJOR.MINOR" | Lowest WS-OS version for this release. Only needed to ask for more than the keys themselves require. Example: `wsos = "0.0"` |

## [program.NAME]

A program that runs all the time.

| Key | Level | Default | Value | Meaning |
| --- | --- | --- | --- | --- |
| `command` | basic | **required** | list: absolute path first | Program of the release and its arguments. There is no shell. Example: `command = ["/bin/bun", "/app/server.js"]` |
| `profile` | basic | **required** | string: the name of a profile | Set of system calls the program may use, by runtime. "unrestricted" turns the protection off. Example: `profile = "bun"` |
| `workdir` | basic | — | string: a directory of the release ("/app/shop"), "/data" or "/tmp" | Directory the program starts in: relative paths are counted from it. Without the key: /. Example: `workdir = "/app"` |
| `outbound` | basic | — | list: "dns", "a.b.c.d[/n]:port", "[2001:db8::/n]:port", port "*", "*:port" or "name.example:port", in a [network.NAME] with "@NAME" | Where the program may connect. Without the key: nowhere. Example: `outbound = ["dns", "api.example.com:443", "127.0.0.1:6379"]` |
| `env` | basic | — | list: "NAME=value"; PORT, TLS_*, UPSTREAM_*, WSOS_INSTANCE are set by the kernel | Environment variables. Not for passwords: see secret_env. Example: `env = ["NODE_ENV=production"]` |
| `secrets` | basic | — | list: 1..32 names (a-z, 0-9, '_', '-', '.', not starting with '.', up to 64) | Secrets the program may read as /run/secrets/NAME. The values are set from the console. Example: `secrets = ["db_password"]` |
| `secret_env` | basic | — | list: "VARIABLE=secret" with a secret from secrets | Secrets passed as environment variables. Needs `secrets`. Example: `secret_env = ["DB_PASSWORD=db_password"]` |
| `memory_mib` | basic | — | 16..1048576 | Memory of one process, MiB. Without the key: an equal share of what is free. |
| `after` | basic | — | list: 1..8 program names | Start only when these programs listen on their ports. Example: `after = ["other"]` |
| `port` | basic | — | 1..65535 | Port where the gateway serves the program. The program itself listens on 127.0.0.1, see PORT. |
| `listen` | basic | — | list: ports 1..65535 | Ports for other programs of this machine only: databases, queues. Example: `listen = ["3306"]` |
| `health` | basic | — | string: "/path" (up to 128 characters) at a program with a port | Path polled every 10 s: an instance that does not answer 3 times in a row is restarted. Needs `port`. Example: `health = "/healthz"` |
| `file_locks` | advanced | `false` | `true` or `false` | Allow file locks (flock): databases and some frameworks need them. |
| `timezone` | advanced | — | string: a zone name like "Europe/Moscow" or "UTC" (/usr/share/zoneinfo) | Time zone of the process. Without the key: UTC. Example: `timezone = "Europe/Moscow"` |
| `cpu_percent` | advanced | — | 5..3200 | CPU for all instances together, 100 is one core. Without the key: all cores but the kernel's reserve, and the reserve too while it is idle. |
| `threads` | advanced | `256` | 1..256 | Threads of one process. |
| `fds` | advanced | `1024` | 16..4096 | Open files and connections of one process. Without the key: 1024, for the TLS terminator 4096. |
| `outbound_kib_s` | advanced | — | 16..16777216 | Outgoing traffic to other servers, KiB/s; above it the program waits. Without the key: no limit. |
| `outbound_conns` | advanced | — | 1..16777216 | Simultaneous outgoing connections. Without the key: no limit. |
| `outbound_conns_min` | advanced | — | 1..16777216 | New outgoing connections per minute. Without the key: no limit. |
| `response_kib_s` | advanced | — | 16..16777216 | Responses to clients, KiB/s; above it the program waits. Without the key: no limit. |
| `tmp_mib` | advanced | — | 1..65536 | Files in /tmp, MiB; cleared on restart. Without the key: half of the common limit. |
| `data_mib` | advanced | — | 1..65536 | Files in /data, MiB. Without the key: no limit for a single program, otherwise a share. |
| `data_files` | advanced | — | 16..1000000 | Number of files and directories in /data. |
| `log_files` | advanced | — | list: 1..16 files in /data ("/data/log/app.log", "/data/log/*.log"), one * at most, only in the name | Log files the program writes to /data. A long one is moved to NAME.1 and begun anew, the oldest are deleted. What the program prints goes to the common log by itself. Example: `log_files = ["/data/log/*.log"]` |
| `log_files_mib` | advanced | `32` | 1..1024 | Size of all log_files together, MiB. Needs `log_files`. |
| `files` | advanced | `false` | `true` or `false` | Give the program /files: write-once files on a separate disk, for uploads and media. |
| `files_mib` | advanced | — | 1..16777216 | Files in /files, MiB. Without the key: an equal share. Needs `files`. |
| `files_count` | advanced | — | 16..1000000 | Number of files in /files. Needs `files`. |
| `db` | advanced | `false` | `true` or `false` | Give the program /db: database files on a separate disk. |
| `db_mib` | advanced | — | 1..16777216 | Files in /db, MiB. Without the key: an equal share. Needs `db`. |
| `data` | advanced | — | string: the name of another program | Use /data of another program instead of an own one. Example: `data = "other"` |
| `data_read_only` | advanced | `false` | `true` or `false` | Only read the shared /data, /files and /db. Needs `data`. |
| `code` | advanced | — | list: 1..16 paths of the release ("/app/shop"), each once, not in /data, /tmp, /proc, /sys, /dev, /run | Files of the release that only this program sees. Example: `code = ["/app/shop"]` |
| `writable` | advanced | — | list: 1..16 directories of the release ("/app/shop/cache"), not nested, not in /data, /tmp, /proc, /sys, /dev, /run | Directories of the release the program may write to: a private copy, fresh on every start. Example: `writable = ["/app/shop/cache"]` |
| `jit` | advanced | `false` | `true` or `false` | Let the program make executable memory and run libraries it wrote, for Numba, PyTorch or ctypes callbacks. Only with profile = "python"; the runtimes with an own JIT need no key. |
| `noexec` | advanced | `false` | `true` or `false` | Never run code from files the program wrote to /data or /tmp. |
| `files_sandbox` | advanced | `true` | `true` or `false` | Files of /files that the gateway sends cannot run in the browser as a page of the site: HTML, SVG and XML are only downloaded. Needs `files`. |
| `instances` | advanced | `1` | 1..16 | Copies of the program; the gateway spreads requests over them. Needs `port`. |
| `allow` | advanced | — | list: 1..64 networks "a.b.c.d/n" or "2001:db8::/n" | Networks that may reach the public port. Without the key: all. Needs `port` or `tls`. Example: `allow = ["0.0.0.0/0", "::/0"]` |
| `ready` | advanced | — | string: "/path" (up to 128 characters) at a program with a port | Readiness path: while the answer is not 2xx, the instance gets no requests. Needs `port`. Example: `ready = "/ready"` |
| `restart` | advanced | `true` | `true` or `false` | Restart after a failure. A program with a port or tls is always restarted. |
| `restart_always` | advanced | `false` | `true` or `false` | Restart also after a normal exit (code 0): queue workers that end by themselves when the database restarts, after N tasks or on a new release. |
| `stop_timeout_s` | advanced | `10` | 1..300 | Time to finish before the program is killed on a stop, s. |
| `start_timeout_s` | advanced | `60` | 1..600 | Time to become ready after a start, s: a live release or a restart that takes longer is undone. |
| `replace` | advanced | — | "overlap" or "stop-first" | On a live release: run the old and the new version together, or stop the old one first. Without the key: stop-first for programs with listen, otherwise overlap. |
| `seal` | advanced | `false` | `true` or `false` | Drop the system calls needed only at the start once the program listens on its port. Needs `port` or `tls`. |
| `config` | advanced | — | list: 1..16 files of the release ("/app/my.cnf") without spaces, each once, not in writable, /data, /tmp, /proc, /sys, /dev, /run and not the command | Config files the owner may change from the console without a release. Example: `config = ["/app/my.cnf"]` |
| `config_check` | advanced | — | list: a command of the release ("/path", "arg"), only with config | Command that checks a changed config file; an exit code other than 0 rejects it. Needs `config`. Example: `config_check = ["/bin/mariadbd", "--help"]` |
| `tls` | advanced | `false` | `true` or `false` | This program is the TLS terminator: it listens on tls_port and gets the certificates. |
| `acme` | advanced | `false` | `true` or `false` | This program is the ACME client that issues certificates. Needs `port`. |
| `notify` | advanced | `false` | `true` or `false` | This program is the outbound gateway (wsos-out): it reads the whole log to send alerts. |
| `outbound_conns_to` | expert | — | list: "RULE=N" ("127.0.0.1:3306=8") | Limit of simultaneous connections for single outbound rules. Needs `outbound`. Example: `outbound_conns_to = ["127.0.0.1:6379=8"]` |
| `kernel_heap_kib` | expert | — | 256..1048576 | Kernel memory for the process (socket buffers and the like), KiB. Without the key: for a program with a port 1/16 of the kernel heap of the machine and at least 8192 if there is room, for one with only `listen` at least 8192 and up to the same 1/16, for background programs and jobs 2048, for a job with `before` 8192, for the TLS terminator a share of the machine. |
| `machine_stats` | expert | `false` | `true` or `false` | Let the program read counters, the journal and address decisions of the whole machine. |
| `seal_keep` | expert | — | list: with seal = true, calls the seal removes (profile.rs), each once | System calls to keep after the seal. Needs `seal`. Example: `seal_keep = ["ioctl"]` |
| `config_check_error` | expert | — | string: 1..128 bytes of the output that mean an error, only with config_check | Text in the output of config_check that also rejects the file. Needs `config_check`. Example: `config_check_error = "[ERROR]"` |
| `control` | expert | — | "shadow" or "active" | This program is the control process: shadow only records its proposals, active applies them. |

## [job.NAME]

A task: before a program starts, on a schedule or by a console command.

| Key | Level | Default | Value | Meaning |
| --- | --- | --- | --- | --- |
| `command` | basic | **required** | list: absolute path first | Program of the release and its arguments. There is no shell. Example: `command = ["/bin/bun", "/app/server.js"]` |
| `profile` | basic | **required** | string: the name of a profile | Set of system calls the program may use, by runtime. "unrestricted" turns the protection off. Example: `profile = "bun"` |
| `workdir` | basic | — | string: a directory of the release ("/app/shop"), "/data" or "/tmp" | Directory the program starts in: relative paths are counted from it. Without the key: /. Example: `workdir = "/app"` |
| `outbound` | basic | — | list: "dns", "a.b.c.d[/n]:port", "[2001:db8::/n]:port", port "*", "*:port" or "name.example:port", in a [network.NAME] with "@NAME" | Where the program may connect. Without the key: nowhere. Example: `outbound = ["dns", "api.example.com:443", "127.0.0.1:6379"]` |
| `env` | basic | — | list: "NAME=value"; PORT, TLS_*, UPSTREAM_*, WSOS_INSTANCE are set by the kernel | Environment variables. Not for passwords: see secret_env. Example: `env = ["NODE_ENV=production"]` |
| `secrets` | basic | — | list: 1..32 names (a-z, 0-9, '_', '-', '.', not starting with '.', up to 64) | Secrets the program may read as /run/secrets/NAME. The values are set from the console. Example: `secrets = ["db_password"]` |
| `secret_env` | basic | — | list: "VARIABLE=secret" with a secret from secrets | Secrets passed as environment variables. Needs `secrets`. Example: `secret_env = ["DB_PASSWORD=db_password"]` |
| `memory_mib` | basic | — | 16..1048576 | Memory of one process, MiB. Without the key: an equal share of what is free. |
| `after` | basic | — | list: 1..8 program names | Start only when these programs listen on their ports. Example: `after = ["other"]` |
| `before` | basic | — | string: no such program | Run before this program starts: migrations, setup. Example: `before = "other"` |
| `schedule` | basic | — | string: five cron fields | Run on a schedule: five cron fields, UTC. Example: `schedule = "0 3 * * *"` |
| `console` | basic | `false` | `true` or `false` | Run by the console command: run NAME. |
| `file_locks` | advanced | `false` | `true` or `false` | Allow file locks (flock): databases and some frameworks need them. |
| `timezone` | advanced | — | string: a zone name like "Europe/Moscow" or "UTC" (/usr/share/zoneinfo) | Time zone of the process. Without the key: UTC. Example: `timezone = "Europe/Moscow"` |
| `cpu_percent` | advanced | — | 5..3200 | CPU for all instances together, 100 is one core. Without the key: all cores but the kernel's reserve, and the reserve too while it is idle. |
| `threads` | advanced | `256` | 1..256 | Threads of one process. |
| `fds` | advanced | `1024` | 16..4096 | Open files and connections of one process. Without the key: 1024, for the TLS terminator 4096. |
| `outbound_kib_s` | advanced | — | 16..16777216 | Outgoing traffic to other servers, KiB/s; above it the program waits. Without the key: no limit. |
| `outbound_conns` | advanced | — | 1..16777216 | Simultaneous outgoing connections. Without the key: no limit. |
| `outbound_conns_min` | advanced | — | 1..16777216 | New outgoing connections per minute. Without the key: no limit. |
| `response_kib_s` | advanced | — | 16..16777216 | Responses to clients, KiB/s; above it the program waits. Without the key: no limit. |
| `tmp_mib` | advanced | — | 1..65536 | Files in /tmp, MiB; cleared on restart. Without the key: half of the common limit. |
| `data_mib` | advanced | — | 1..65536 | Files in /data, MiB. Without the key: no limit for a single program, otherwise a share. |
| `data_files` | advanced | — | 16..1000000 | Number of files and directories in /data. |
| `log_files` | advanced | — | list: 1..16 files in /data ("/data/log/app.log", "/data/log/*.log"), one * at most, only in the name | Log files the program writes to /data. A long one is moved to NAME.1 and begun anew, the oldest are deleted. What the program prints goes to the common log by itself. Example: `log_files = ["/data/log/*.log"]` |
| `log_files_mib` | advanced | `32` | 1..1024 | Size of all log_files together, MiB. Needs `log_files`. |
| `files` | advanced | `false` | `true` or `false` | Give the program /files: write-once files on a separate disk, for uploads and media. |
| `files_mib` | advanced | — | 1..16777216 | Files in /files, MiB. Without the key: an equal share. Needs `files`. |
| `files_count` | advanced | — | 16..1000000 | Number of files in /files. Needs `files`. |
| `db` | advanced | `false` | `true` or `false` | Give the program /db: database files on a separate disk. |
| `db_mib` | advanced | — | 1..16777216 | Files in /db, MiB. Without the key: an equal share. Needs `db`. |
| `data` | advanced | — | string: the name of another program | Use /data of another program instead of an own one. Example: `data = "other"` |
| `data_read_only` | advanced | `false` | `true` or `false` | Only read the shared /data, /files and /db. Needs `data`. |
| `code` | advanced | — | list: 1..16 paths of the release ("/app/shop"), each once, not in /data, /tmp, /proc, /sys, /dev, /run | Files of the release that only this program sees. Example: `code = ["/app/shop"]` |
| `writable` | advanced | — | list: 1..16 directories of the release ("/app/shop/cache"), not nested, not in /data, /tmp, /proc, /sys, /dev, /run | Directories of the release the program may write to: a private copy, fresh on every start. Example: `writable = ["/app/shop/cache"]` |
| `jit` | advanced | `false` | `true` or `false` | Let the program make executable memory and run libraries it wrote, for Numba, PyTorch or ctypes callbacks. Only with profile = "python"; the runtimes with an own JIT need no key. |
| `noexec` | advanced | `false` | `true` or `false` | Never run code from files the program wrote to /data or /tmp. |
| `sql` | advanced | — | "read" or "write" | The job is a database client for the console command sql: it gets the query on stdin and its output goes to that session, not to the log. read or write says what its database user may do: the database enforces it. Needs `console`. |
| `mode` | advanced | — | "compatible" or "exclusive" | exclusive: the old version is stopped during the job and the volume returns to its snapshot on failure. Without the key: compatible. Needs `before`. |
| `timeout_s` | advanced | `600` | 1..86400 | Time for the job, s; after it the job is killed and counts as failed. |
| `retries` | advanced | `0` | 0..10 | Repeats after a failure: in 10 s, then with doubling pauses. Needs `schedule`. |
| `outbound_conns_to` | expert | — | list: "RULE=N" ("127.0.0.1:3306=8") | Limit of simultaneous connections for single outbound rules. Needs `outbound`. Example: `outbound_conns_to = ["127.0.0.1:6379=8"]` |
| `kernel_heap_kib` | expert | — | 256..1048576 | Kernel memory for the process (socket buffers and the like), KiB. Without the key: for a program with a port 1/16 of the kernel heap of the machine and at least 8192 if there is room, for one with only `listen` at least 8192 and up to the same 1/16, for background programs and jobs 2048, for a job with `before` 8192, for the TLS terminator a share of the machine. |
| `machine_stats` | expert | `false` | `true` or `false` | Let the program read counters, the journal and address decisions of the whole machine. |

## [server.NAME]

A site: domain names and what answers them, as in nginx.

| Key | Level | Default | Value | Meaning |
| --- | --- | --- | --- | --- |
| `server_name` | basic | — | list: 1..64 names "example.com" or "*.example.com" (lowercase) | Domain names of the site. Required unless default_server is set. Example: `server_name = ["example.com", "www.example.com"]` |
| `ssl_certificate` | basic | — | "file", "acme" or "off" | Where the certificate comes from: the secrets, automatic issue over ACME, or none. Without the key: file if there is a TLS terminator. |
| `ssl_redirect` | basic | `false` | `true` or `false` | Redirect http to https. Needs `ssl_certificate`. |
| `proxy_pass` | basic | — | string: no such program with a port | Program that answers the requests. Example: `proxy_pass = "app"` |
| `root` | basic | — | string: a directory inside /app ("/app/public"), not /app itself, up to 256 | Serve files of the release from this directory. Example: `root = "/app/public"` |
| `security_headers` | basic | — | `true` or `false` | Add HSTS, nosniff and Referrer-Policy if the program did not set them. Without the key: no. |
| `csrf_protection` | basic | — | `true` or `false` | Refuse requests that change something, and WebSockets, when a page of another site sends them. Without the key: no. |
| `default_server` | advanced | `false` | `true` or `false` | Answer requests for names no other server has. |
| `ssl_client_keys` | advanced | — | list: 1..32 SHA-256 sums of public keys, 64 hex digits each | Close the site to everyone without a client certificate for one of these keys. Needs `ssl_certificate`. Example: `ssl_client_keys = ["9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"]` |
| `alias` | advanced | — | string: a directory inside /app ending with / | Like root, but the path of the location is cut off. Only in a location. Example: `alias = "/app/public/"` |
| `index` | advanced | — | list: 1..8 file names without / ("index.html") | Files that answer for a directory. Without the key: index.html. Needs `root` or `alias`. Example: `index = ["index.html"]` |
| `try_files` | advanced | — | string: "$uri", "$uri.html", "$uri/", then "=404", "/file" or "@program" | What to try for a request, in order. Without the key: "$uri $uri/ =404". Needs `root` or `alias`. Example: `try_files = "$uri $uri/ @app"` |
| `return` | advanced | — | string: "CODE" (2xx, 4xx, 5xx) or "301\|302\|303\|307\|308 URL" with $scheme, $host, $request_uri | Answer with a code or a redirect. Example: `return = "301 https://example.com$request_uri"` |
| `expires` | advanced | — | string: "epoch", "max" or 1s..365d ("10m", "1h", "30d") | How long browsers keep the files. Needs `root` or `alias`. Example: `expires = "30d"` |
| `allow` | advanced | — | list: 1..64 networks "a.b.c.d/n" or "2001:db8::/n" | Only these networks get an answer. Without the key: all. Example: `allow = ["203.0.113.0/24"]` |
| `deny` | advanced | — | list: 1..64 networks "a.b.c.d/n" or "2001:db8::/n" | These networks are refused; checked before allow. Example: `deny = ["198.51.100.0/24"]` |
| `limit_req` | advanced | — | string: "rate=Nr/s\|Nr/m [burst=N] [nodelay]" | Request rate from one address. Example: `limit_req = "rate=20r/s burst=40 nodelay"` |
| `limit_conn` | advanced | — | 1..64 | Connections from one address. |
| `client_max_body_size` | advanced | — | string: "0" (no limit), "N", "Nk", "Nm" or "Ng" up to 1024g | Largest request body. Example: `client_max_body_size = "10m"` |
| `request_buffer` | advanced | — | string: "16k" to "16m" | Receive a request body up to this size before the program gets the request: a slow visitor does not hold a worker of PHP. A body up to 64k is always received whole. Example: `request_buffer = "2m"` |
| `proxy_read_timeout` | advanced | — | string: 100ms..600s ("500ms", "30s", "2m") | Time the program has to answer, then 504. Example: `proxy_read_timeout = "30s"` |
| `proxy_cache` | advanced | — | `true` or `false` | Cache responses of the program when their headers allow it. Without the key: yes. |
| `stale_on_error` | advanced | — | string: 1s..168h ("10m", "24h") | Keep a copy of public pages and show it for this time while the program fails. Only for visitors without cookies. Example: `stale_on_error = "24h"` |
| `session_cookies` | advanced | — | list: 1..8 cookie names without __Host- and __Secure- | Login cookies of the program. The browser keeps them as __Host-NAME, only for this site and over HTTPS, and scripts do not see them. Example: `session_cookies = ["sessionid"]` |
| `auth_request` | advanced | — | string: "PROGRAM/PATH" or "off" | Ask this program about every request before the site answers. 2xx lets it through, a redirect, 401 and 403 go to the visitor, a failure closes access. Example: `auth_request = "auth/api/verify"` |
| `auth_headers` | advanced | — | list: 1..8 header names (not Cookie, Host and other names of the gateway) | Headers with the name of the visitor: the gateway takes them from the answer to auth_request and drops them from the visitor. Example: `auth_headers = ["Remote-User"]` |
| `error_page` | advanced | — | list: 1..8 "CODES /app/FILE.html", codes: 429, 502, 503, 504, quarantine, each once | Page of the release that a browser gets instead of a short answer of the gateway. Errors that the program answers itself stay. Example: `error_page = ["502 503 504 quarantine /app/public/down.html"]` |
| `add_header` | advanced | — | list: 1..16 "Name: value" (not Connection, Content-Length, Transfer-Encoding, Host, Location or other hop-by-hop) | Headers added to every response. Headers with one value, such as Permissions-Policy or X-Frame-Options, replace the ones of the program. Example: `add_header = ["X-Frame-Options: DENY"]` |
| `serve_files` | expert | — | list: endings from .php .php5 .phtml .phar .inc .py .rb .env .ini .conf .toml .yml .yaml .sql .sqlite .sqlite3 .log .pem .key .p12 .pfx | Serve files with these endings too. Without the key they are never sent: source code, settings, databases, keys. Needs `root` or `alias`. Example: `serve_files = [".sql"]` |

## [location.NAME]

Rules for a part of a site, by path; what is not set here comes from the server section.

| Key | Level | Default | Value | Meaning |
| --- | --- | --- | --- | --- |
| `server` | basic | **required** | string: no such server | The server section this location belongs to. Example: `server = "main"` |
| `path` | basic | **required** | string: "/prefix", "= /exact" or "^~ /prefix" without ?, #, . and .. segments, up to 256 | Requests this section applies to: a prefix, or an exact path after "= ". Example: `path = "/admin/"` |
| `proxy_pass` | basic | — | string: no such program with a port | Program that answers the requests. Example: `proxy_pass = "app"` |
| `root` | basic | — | string: a directory inside /app ("/app/public"), not /app itself, up to 256 | Serve files of the release from this directory. Example: `root = "/app/public"` |
| `security_headers` | basic | — | `true` or `false` | Add HSTS, nosniff and Referrer-Policy if the program did not set them. Without the key: no. |
| `csrf_protection` | basic | — | `true` or `false` | Refuse requests that change something, and WebSockets, when a page of another site sends them. Without the key: no. |
| `login_failed` | advanced | — | 400..499 | Answer code of the program that means a wrong password on this path. Each one is a signal login-failed against the address. |
| `alias` | advanced | — | string: a directory inside /app ending with / | Like root, but the path of the location is cut off. Only in a location. Example: `alias = "/app/public/"` |
| `index` | advanced | — | list: 1..8 file names without / ("index.html") | Files that answer for a directory. Without the key: index.html. Needs `root` or `alias`. Example: `index = ["index.html"]` |
| `try_files` | advanced | — | string: "$uri", "$uri.html", "$uri/", then "=404", "/file" or "@program" | What to try for a request, in order. Without the key: "$uri $uri/ =404". Needs `root` or `alias`. Example: `try_files = "$uri $uri/ @app"` |
| `return` | advanced | — | string: "CODE" (2xx, 4xx, 5xx) or "301\|302\|303\|307\|308 URL" with $scheme, $host, $request_uri | Answer with a code or a redirect. Example: `return = "301 https://example.com$request_uri"` |
| `expires` | advanced | — | string: "epoch", "max" or 1s..365d ("10m", "1h", "30d") | How long browsers keep the files. Needs `root` or `alias`. Example: `expires = "30d"` |
| `allow` | advanced | — | list: 1..64 networks "a.b.c.d/n" or "2001:db8::/n" | Only these networks get an answer. Without the key: all. Example: `allow = ["203.0.113.0/24"]` |
| `deny` | advanced | — | list: 1..64 networks "a.b.c.d/n" or "2001:db8::/n" | These networks are refused; checked before allow. Example: `deny = ["198.51.100.0/24"]` |
| `limit_req` | advanced | — | string: "rate=Nr/s\|Nr/m [burst=N] [nodelay]" | Request rate from one address. Example: `limit_req = "rate=20r/s burst=40 nodelay"` |
| `limit_conn` | advanced | — | 1..64 | Connections from one address. |
| `client_max_body_size` | advanced | — | string: "0" (no limit), "N", "Nk", "Nm" or "Ng" up to 1024g | Largest request body. Example: `client_max_body_size = "10m"` |
| `request_buffer` | advanced | — | string: "16k" to "16m" | Receive a request body up to this size before the program gets the request: a slow visitor does not hold a worker of PHP. A body up to 64k is always received whole. Example: `request_buffer = "2m"` |
| `proxy_read_timeout` | advanced | — | string: 100ms..600s ("500ms", "30s", "2m") | Time the program has to answer, then 504. Example: `proxy_read_timeout = "30s"` |
| `proxy_cache` | advanced | — | `true` or `false` | Cache responses of the program when their headers allow it. Without the key: yes. |
| `stale_on_error` | advanced | — | string: 1s..168h ("10m", "24h") | Keep a copy of public pages and show it for this time while the program fails. Only for visitors without cookies. Example: `stale_on_error = "24h"` |
| `session_cookies` | advanced | — | list: 1..8 cookie names without __Host- and __Secure- | Login cookies of the program. The browser keeps them as __Host-NAME, only for this site and over HTTPS, and scripts do not see them. Example: `session_cookies = ["sessionid"]` |
| `auth_request` | advanced | — | string: "PROGRAM/PATH" or "off" | Ask this program about every request before the site answers. 2xx lets it through, a redirect, 401 and 403 go to the visitor, a failure closes access. Example: `auth_request = "auth/api/verify"` |
| `auth_headers` | advanced | — | list: 1..8 header names (not Cookie, Host and other names of the gateway) | Headers with the name of the visitor: the gateway takes them from the answer to auth_request and drops them from the visitor. Example: `auth_headers = ["Remote-User"]` |
| `error_page` | advanced | — | list: 1..8 "CODES /app/FILE.html", codes: 429, 502, 503, 504, quarantine, each once | Page of the release that a browser gets instead of a short answer of the gateway. Errors that the program answers itself stay. Example: `error_page = ["502 503 504 quarantine /app/public/down.html"]` |
| `add_header` | advanced | — | list: 1..16 "Name: value" (not Connection, Content-Length, Transfer-Encoding, Host, Location or other hop-by-hop) | Headers added to every response. Headers with one value, such as Permissions-Policy or X-Frame-Options, replace the ones of the program. Example: `add_header = ["X-Frame-Options: DENY"]` |
| `serve_files` | expert | — | list: endings from .php .php5 .phtml .phar .inc .py .rb .env .ini .conf .toml .yml .yaml .sql .sqlite .sqlite3 .log .pem .key .p12 .pfx | Serve files with these endings too. Without the key they are never sent: source code, settings, databases, keys. Needs `root` or `alias`. Example: `serve_files = [".sql"]` |

## [network.NAME]

A private network on a second network card.

| Key | Level | Default | Value | Meaning |
| --- | --- | --- | --- | --- |
| `ipv4_address` | basic | — | string: "10.0.0.2/n" (n 8..32) | IPv4 address of the machine in the private network. Example: `ipv4_address = "10.0.0.2/32"` |
| `mac` | advanced | — | string: "86:00:00:12:34:56", not a group address | Network card of the private network. Without the key: the second one. Example: `mac = "86:00:00:12:34:56"` |
| `ipv4_gateway` | advanced | — | string: "a.b.c.d" | IPv4 gateway of the private network. Example: `ipv4_gateway = "10.0.0.1"` |
| `ipv6_address` | advanced | — | string: "fd00::2/n" (n 16..128), not link-local | IPv6 address of the machine in the private network. Example: `ipv6_address = "fd00::2/64"` |
| `ipv6_gateway` | advanced | — | string: "fe80::1" or "fd00::1" | IPv6 gateway of the private network. Example: `ipv6_gateway = "fd00::1"` |
| `routes` | advanced | — | list: 1..4 networks "10.0.0.0/16" (from /8) or "fd00::/48" (from /7), not loopback, link-local or multicast | Networks reached through the gateway of the private network. Needs `ipv4_gateway` or `ipv6_gateway`. Example: `routes = ["10.0.0.0/16"]` |
| `mtu` | expert | — | 1280..9216 | Largest packet of the network. |

## [signal.NAME]

When to act against an address: bad-request, login-failed, breach.

| Key | Level | Default | Value | Meaning |
| --- | --- | --- | --- | --- |
| `window_s` | expert | — | 10..86400 | Window in which signals from one address are counted, s. Without the key: 600 (breach: 3600). |
| `soft_at` | expert | — | 0 (off)..10000 | Soft decision at this signal; 0: never. Without the key: 10 (breach: 0). |
| `hard_at` | expert | — | 0 (off)..10000 | Hard decision at this signal, above soft_at; 0: never. Without the key: 50 (breach: 1). |
| `soft_ttl_s` | expert | — | 1..86400 | How long a soft decision lasts, s. Without the key: 600. |
| `hard_ttl_s` | expert | — | 1..86400 | How long a hard decision lasts, s. Without the key: 3600. |
