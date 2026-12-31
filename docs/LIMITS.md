# Limits and compatibility

What does not work on WS-OS, and the numbers that cannot be changed or are often asked
about. Settings with their bounds are in the [reference](MANIFEST-REFERENCE.md).

## What does not exist

| Missing | Instead |
| --- | --- |
| Starting processes: `fork`, `execve`, `system()`, `subprocess`, `child_process` | `instances`, `[program.*]`, `[job.*]`, or a library in the same process |
| Shell, `cron`, `systemd`, package manager, login of users | [Console](technical/CONSOLE.md), `schedule`, the manifest, releases |
| `ptrace`, `io_uring`, kernel modules, containers | None. Libraries fall back to `epoll` |
| Writing to `/app` | `/data`, `/tmp`, or a directory in `writable` |
| Named Unix sockets between programs | TCP on `127.0.0.1` with `listen` |
| Incoming UDP, HTTP/3 | HTTP/1.1 and HTTP/2 over TCP |
| Compression of answers in the gateway | Files of the site are [compressed in the release](WEB.md#static-files); the rest: the application |
| Regular expressions, `rewrite` and `auth_basic` in the gateway | The application |
| Encrypting a disk that has data, encryption without a TPM or with a mirror of `/data` | Blank disks with [`encrypt = true`](SECRETS.md#encrypted-disks) and a backup |
| A web panel on the server | `wsos ui` on your computer, `wsos top` |
| Clusters, moving programs between servers | Several servers behind a load balancer, state in an external database |

## What will not run

- PostgreSQL, and everything that starts a process per connection or task: use an external
  server.
- Headless browsers, `ffmpeg` and other programs as child processes. As an own
  `[program.*]` with a network interface a static binary may work.
- Applications that install plugins or update themselves on the server.
- Java and .NET with a JIT; ahead-of-time builds do run, see
  [Java and C#](JAVA-AND-DOTNET.md).
- LMDB and other databases on `mmap` in `/db`; in `/data` they work.
- Programs for ARM or 32-bit x86.

## Numbers

| What | Limit |
| --- | --- |
| Programs, jobs in a manifest | 32 each |
| Instances of a program | 16 |
| Servers, locations | 256, 512 |
| Threads of a process | 256 |
| Open files of a process | 4096 |
| Ports a program holds with `bind` alone, before `listen` or `connect` | 128 for all its processes, then `EADDRINUSE`. Ports from its manifest do not count |
| File locks of a program | 1024 for all its instances, then `ENOLCK`. All programs together have 4096, but the first 64 of each always fit |
| Memory areas of a process | 16,384. After the first 1024, every new mapping of a file in `/data` or `/tmp` takes 512 bytes of `kernel_heap_kib` |
| `/data` and `/tmp` together | A quarter of memory |
| Snapshots of `/data` | 16 |
| Names in `/db` | 65,536, fewer below 1 GiB of memory; names count as more when their paths are longer than 255 bytes on average |
| Disk of `/db` | 128 MiB to 4 TiB |
| A file in `/db` | At least 4 KiB more on the disk than its data. `db_mib` does not count it, but the disk of `/db` fills up sooner: many small files stop at the room kept for other programs |
| Private networks | 3 |
| Request headers | 16 KiB, 100 fields |
| Object in the response cache | 1 MiB |
| Console: sessions, keys | 6 at once, 32 keys |
| Console session | 10 minutes without input, a day at most |
| DNS questions of a program | 600 a minute |
| Outgoing connection attempt | 75 s |
| Sent data that the other side does not acknowledge | About 15 min, then the connection is closed |
| An environment value set from the console | 4096 bytes |
| Config file opened for editing | 64 KiB, 16 files for a program |

## Performance notes

- Processor 0 serves the network, changes to files and many system calls. Programs run on
  all processors. If only that one is busy (`wsos top`), more processors do not help:
  use the response cache and fewer, larger operations.
- `/data` is memory: reading is fast, but the size counts against the machine.
- `fsync` waits for the disk. On network disks of clouds it takes from a millisecond to
  15 ms: group writes into transactions.
- A program at its CPU quota waits. `ssh HOST pressure` tells this from a lack of
  processors.
- On a disk slower than 10 MiB/s, the first large write of a program after a pause can hold
  up the `fsync` of another one: about half a second at 5 MiB/s, most of it the disk itself.

## Hardware

- x86-64, BIOS or UEFI; a TPM 2.0 is optional. Firmware that switches on
  5-level paging (57-bit addresses) is refused with a message.
- Disks: virtio, NVMe, SATA (AHCI), SCSI of clouds. NVMe disks must be
  [named in the image](INSTALL.md#nvme-disks).
- Azure (`Standard_B2ts_v2` with Intel and `Standard_D2as_v5` with AMD) hides IBRS and
  IBPB from its machines, and Linux there does not get them either. The kernel protects its
  own jumps with retpolines, as Linux does, but one program can influence the branch
  prediction of another (Spectre v2). Do not put programs that must not trust each other on
  one such machine. `ssh HOST boot` lists what the processor of your machine does not cover.
- Network: virtio, AWS ENA, Google gVNIC, Intel e1000, e1000e and igb. On Azure
  the ordinary network, the MANA card of [accelerated
  networking](INSTALL.md#accelerated-networking-on-azure) and SCSI disks work. Mellanox
  cards and sizes that offer only NVMe (`v6`, `v7`) do not. On `Standard_D2s_v5`, with the
  same card, Ubuntu with nginx answered 1.2 to 1.5 times as many requests per second under
  full load, and twice as many for files of 1 KiB over HTTPS.

## Versions

Before 1.0 there is no promise of compatibility: a new version may need a change in the
manifest, and such commits have a line `Breaking:`. The server protects itself: it refuses
a release that needs a newer system, a kernel with an older security epoch, and data of a
newer format. `ssh HOST version` shows what runs.
