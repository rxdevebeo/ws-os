# Troubleshooting

Start with the command that names the likely cause and the next step:

```bash
wsos doctor HOST
```

In development: `wsos dev report`, and the log in `.wsos/run/console.log`.

## The program does not start

| What the log or `ssh HOST ps` says | Cause | What to do |
| --- | --- | --- |
| Waiting for a secret | A value from `secret_env` is missing | `ssh HOST secret set app NAME < file` |
| Waiting for its `before` job | The migration fails | `ssh HOST log --program migrate 50` |
| Waiting for another program | `after`: that one does not listen | Look at that program |
| No such file | The path in `command` is not in the release | `--app` is the directory that becomes `/app`; build the project before deploying |
| Killed, code 159 | A system call outside the profile | Is `profile` right? See [Is my program compatible](RUNTIMES.md#is-my-program-compatible) |
| `executable memory only from files of the release` in the log; Python says `MemoryError` or "permission denied" | A package compiles code while it runs, loads a library it wrote, or gives C a Python function | [`jit = true`](MANIFEST.md), if you trust the package: without the key the program runs only code of the release |
| Not listening | It listens on another port or address | `127.0.0.1` and the number from `PORT` |
| Error loading a `.node` or `.so` file | Built for another system | Install packages for Linux x86-64 and the right C library, see [Runtimes](RUNTIMES.md#common-to-all) |
| Read-only file system, permission denied under `/app` | The program writes next to its code | `/data`, `/tmp` or `writable` |

## The program cannot connect

`EACCES` or "permission denied" at once is a missing rule. The log names the address.

```bash
ssh HOST connect app api.example.com:443
```

| Answer | What to do |
| --- | --- |
| Denied | Add the address to `outbound` and deploy. A rule by name also needs `"dns"`. `"*:PORT"` does not lead to private addresses such as `10.0.0.5`: name the address or its network |
| The name does not resolve | `ssh HOST resolve api.example.com`. Is the name in the rules of this program? |
| Timeout | The firewall of the other side, or a private network without `@NAME` in the rule |
| Works here, fails in the program | It uses another name after a redirect, or connected before asking DNS |

`EADDRNOTAVAIL` means the limit of connections: `outbound_conns`, `outbound_conns_min`,
`outbound_conns_to`. Is a pool used?

A neighbour on the same machine needs `listen` there and `"127.0.0.1:PORT"` in `outbound`
here.

`wsos-out` answers `403` and `this port is for the program A, not B`: the section
`[app.NAME]` in its rules must have the name of the program from the manifest. Every program
and job has [its own port](technical/EGRESS.md) there.

## Visitors get an error

| Code | Meaning | What to do |
| --- | --- | --- |
| 403 `Cross-Site Request Refused` | A page of another site sent the request, and the site has `csrf_protection` | If it is a login or a payment page, [name its path](WEB.md#requests-from-other-sites) |
| 403 `Client Certificate Required`, or the browser shows `ERR_BAD_SSL_CLIENT_AUTH_CERT` | The site has `ssl_client_keys`, and the client came without a key from the list, over HTTP, or through a load balancer that ends TLS | Import the certificate into the browser and compare its sum with the list. [Login with a client certificate](WEB.md#login-with-a-client-certificate) |
| 413 | The body is larger than allowed | `client_max_body_size` |
| 421 | No site with this name | `server_name`, `default_server`, DNS |
| 429 | Too many requests from one address | `gateway_rate_per_ip`, `limit_req`. All visitors at once: the machine is behind a proxy, set [`trusted_proxies`](WEB.md#behind-a-load-balancer-or-cdn) |
| 431 | Headers too large, often cookies | Fewer cookies |
| 502 | The program closed the connection or answered nonsense | Its log; a crash |
| 503 `Login Check Failed` | The program from `auth_request` is down, slow, or answered something other than 2xx, a redirect, 401, 403 or 429 | Its log. [Login before the program](WEB.md#login-before-the-program) |
| 503 | No instance is ready, overload or quarantine | `ssh HOST ps`, `ssh HOST quarantine` |
| 504 | No answer in time | `wsos requests HOST`; `proxy_read_timeout` for long work |

## HTTPS

| What you see | What to do |
| --- | --- |
| No certificate from Let's Encrypt | `ssh HOST tls` and `ssh HOST log --program acme 50`. Does the name point to this server, and is port 80 open? |
| `the account is deactivated` in the log of `acme` | Nothing: the next try makes a new account. If a CAA record of the domain names the old account (`accounturi`), change the record |
| The issue was refused for too many attempts | Wait: the authority has limits. The client repeats by itself |
| A certificate warning in `wsos dev` | It is self-signed there |
| 443 does not answer at all | Is there a program with `tls = true`? Is the port open at the provider? |

## Deployment

| What you see | What to do |
| --- | --- |
| The code has not run in `wsos dev` | `wsos dev test --quick`, or `--untested` |
| Needs a reboot | The change [cannot be applied live](DEPLOY.md#live-or-through-a-reboot): leave out `--live` |
| `does not have settings that … runs with` | Copy the printed lines to the top of `wsos.toml`, those of a network under its `[network.NAME]`, or [lose them](INSTALL.md#the-first-application) with `--drop-settings` |
| `does not show its manifest: not checked whether …` | The server did not answer, or its kernel is too old. Compare the top of `wsos.toml` with the settings of the machine yourself: a release replaces them all |
| Rights grow, `--same-rights` | A person looks at `wsos rights HOST --manifest wsos.toml` and deploys |
| `files of the WS-OS programs change` | A [code-only key](DEPLOY.md#what-a-code-only-key-cannot-change) cannot do that: a person signs the release with the working key |
| `the release does not list the files of the WS-OS programs` | It was built by an older `wsos`: build it again with the version of the server |
| The release was cancelled | The reason is in `wsos doctor HOST` and `ssh HOST release` |
| A signature is not accepted | Another key than in the image: `ssh HOST release key` |
| `the kernel of the release is a test build` | Build it with `PROFILE=release tools/build.sh` |
| `the private SSH host key of your computer is inside` | Build the kernel with `PROFILE=release WSOS_SSH_EMBED_HOST_KEY=0 tools/build.sh` |
| `the exclusive migration does not start` | A large `/data` needs room for two snapshots to be [returned after a failure](DEPLOY.md#migrations): remove one with `ssh HOST volume drop NAME` |
| `programs held: release … was confirmed, and the release disk does not hold it any more` | The slot of the release in effect is damaged, and its migration has changed `/data`. The server does not choose for you. To keep the data: `ssh HOST volume drop migrate-…`, then deploy that release again. To return the data to the state before the migration: `ssh HOST volume restore migrate-…`, then `volume drop migrate-…` |
| `programs still stopping: …` | A program did not end in time, so its data was not replaced. After the reboot repeat the command |
| `… is still stopping`, the release is cancelled | The old program or a job did not end within its time, and the new one cannot run beside it. Look at it with `ssh HOST ps`, then deploy again |
| `was changed while the release was being stored` | Somebody edited a config file during the upload. Look at the edit with `ssh HOST config`, then repeat the command |
| `base … is not on the server` after `is not whole on the disk` in the log | The base layer in the slot is damaged. Send the release together with its base: `wsos deploy` does it |
| `one of the two release disks has failed` | The change is only on the other disk. Do not start the server from the failed disk alone: it may run a release that you cancelled. Replace the disk |
| `the trial release is not tried on this boot: block 0 is unreadable` | The release disk is failing. The server read a copy of its header, which may be older than a `release cancel`, and runs the release in effect. Replace the disk, then deploy again |
| No slots for releases | No empty disk for them: see [Disks](INSTALL.md#disks) |
| The release is for another server | [`release_target`](DEPLOY.md#a-release-for-named-servers-only) |
| A config file was edited on the server | `--config release` or `--config keep` |

## Console

| What you see | What to do |
| --- | --- |
| Permission denied (publickey) | The key is ed25519? Is it in `ssh HOST keys`? The server's log says why: expired, wrong address |
| No answer at port 22 | `ssh_allow`, the firewall of the provider, another `ssh_port`; your address may be banned for a while |
| The host key has changed | A new image or a machine without its volume. Compare the fingerprint in the serial console before you accept |
| `busy`, `rate-limited` | Repeat later; the answer names the time |
| Access is lost | [A new image](DATA.md#ssh-access-is-lost); the data stays |

## Memory, disk, limits

```bash
ssh HOST budgets
```

| What the log says | What to do |
| --- | --- |
| `memory_mib is used up` | Raise it, or look for a leak: does the peak grow every day? |
| `data_mib`, `data_files is used up` | Raise the key, or remove old files |
| `files in memory at …%` | `/data` and `/tmp` of all programs near a quarter of the memory: [what fills it](DATA.md#what-else-fills-the-memory) |
| `tmp_mib is used up` | Raise the key, or remove files from `/tmp`. The holes of another program's file that this program mapped count here too |
| "Of this machine" | The machine is too small, not the key |
| `fds`, `threads`, `kernel_heap_kib` is used up | Too many connections, or thousands of mapped files: a pool; then raise the key |
| Volume almost full | `ssh HOST volume status`, `ssh HOST volume snapshots`: old snapshots hold space. Enlarge the disk, then `ssh HOST volume grow` |

## The machine

| What you see | What to do |
| --- | --- |
| Recovery mode | `ssh HOST boot` names the reason. After fixing: `ssh HOST boot clear` |
| `… cannot be read: both copies of one superblock` in the log | The disk is failing. The server does not mount or change it. [Copy the disk](DATA.md#a-disk-does-not-mount-blocks-cannot-be-read), the copy mounts |
| `The firmware uses 5-level paging, which is not supported` on COM1 | Switch 5-level paging (57-bit addresses, LA57) off in the firmware or hypervisor settings |
| `the kernel heap of this machine is too small for the names in /files` in the log, `/files` answers `EIO` | The disk comes from a machine with more memory and holds too many files for this one. The disk is not changed. Use a machine with more memory |
| No data volume | The disk is not attached, or is not empty and not of WS-OS. `ssh HOST boot clear --no-volume` starts without data |
| `system files of the volume are lost` | The server has a TPM, and files with revoked keys, version floors, quarantine, an unfinished migration or login keys were damaged or changed past the kernel. Programs, or SSH, do not start. Restore the volume from a copy. If you accept the loss: `ssh HOST boot clear --lost` with a key of `role=admin`, then revoke the keys and set the quarantine again. `release rollback` is refused until then. If SSH is off, boot an image with your login keys and a new `rules_reset` |
| It rebooted by itself | `ssh HOST boot crash` |
| `not-saved` in `status` | The volume did not take a change: repeat the command when the disk works |
| `vault-locked` | See the reason in `ssh HOST vault`. After your own change of the image, the disks or the cards: `ssh HOST vault recover < spare.txt`. You changed nothing: [it may be an attack](SECURITY.md#the-idea) |
| `disk-encryption` in `status` | `encrypt = true`, but a disk is not encrypted, did not open, or the spare key is not taken. The text says which and what to do. See [Encrypted disks](SECRETS.md#encrypted-disks) |
| `the vault key is locked: vault recover first` for `key add` | A locked server does not take new login keys: open the vault key first |
| It does not answer at all | The screen or serial console at the provider shows the log of the boot |

## Development

| What you see | What to do |
| --- | --- |
| Very slow start | No KVM: add your user to the group `kvm`; on WSL2 turn on nested virtualization |
| `needs clang to build` on Windows | `winget install LLVM.LLVM`, or set `WSOS_CLANG` to `clang.exe` |
| `is not built on Windows yet` | The base with this runtime: run the command in WSL2 |
| `missing development tools` | Install the packages from [Getting started](GETTING-STARTED.md#what-you-need) |
| A port is busy | `--port-offset 18000` |
| Old data gets in the way | `--fresh` |
| The console does not come up in time | `WSOS_DEV_CONSOLE_TIMEOUT=600` |

## Asking for help

```bash
wsos doctor HOST --save report.tar
```

The file has the report, the log and the state, without secrets and without the output of
your programs. Look through it before you send it: addresses of visitors may be in the log.

Open an [issue](https://github.com/rxdevebeo/ws-os/issues); what to write is in
[Contributing](../CONTRIBUTING.md#report-a-problem). A vulnerability goes to a
[private report](../SECURITY.md).
