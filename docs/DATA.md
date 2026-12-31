# Data and backups

Where a program keeps data, what survives a failure, how to make copies and how
to get the data back.

## Choosing a place

| | `/data` | `/files` | `/db` | `/tmp` |
| --- | --- | --- | --- | --- |
| For | Small databases, settings, sessions | Uploads, media, reports | Databases and other changing files larger than memory | Temporary files |
| Where it lives | In memory, written to the data volume | On its own disk | On its own disk | In memory |
| Size | Up to a quarter of the machine's memory, together with `/tmp` | The disk | The disk, 128 MiB to 4 TiB | See `/data` |
| Writing | Anything | A whole file from beginning to end, then read-only | Anything except `mmap`; the `-shm` file of SQLite works | Anything |
| Turned on by | `volume = true` | `files = true` | `db = true` | always there |
| Snapshots | Yes | No | Only before a [migration](DEPLOY.md#migrations) | No |
| Copies | `wsos backup` | `ssh HOST files export` | `ssh HOST db export` | none |

Every program has its own `/data`, `/files` and `/db`; the others do not see
them. `data = "app"` shares them on purpose.

## Disks

Attach **empty** disks to the machine and reboot. The kernel takes them in this
order: `/data`, `/files`, `/db`, and one more for
[releases](INSTALL.md#disks). It formats a disk only if its beginning is zeros: a
disk with partitions or a file system is never touched. NVMe disks, so all disks of
AWS Nitro, must be [named in the image](INSTALL.md#nvme-disks) instead.

If `volume = true` and there is no disk, programs do not start: the machine is in
recovery mode, because everything written would be lost.
`ssh HOST boot clear --no-volume` starts them anyway. Quarantine, rules and login
keys changed from the console are on the volume too, so without it they do not apply: a
program that was in quarantine starts as well, and a deleted key of the image opens the
console again.

On a machine with a TPM `encrypt = true` [encrypts all three](SECRETS.md#encrypted-disks),
if it is there when the kernel formats them.

After you enlarge a disk at the provider, `ssh HOST volume grow`,
`ssh HOST files grow` or `ssh HOST db grow` takes the new space without a reboot.
Disks cannot shrink.

## What survives a failure

- **`fsync` keeps its promise.** When it returns, the data is on the disk. This
  was tested by switching servers off in the middle of writes.
- An error from `fsync` or `close` does not mean that nothing was saved: the disk
  may have failed right after the write. Read the state before you repeat an
  operation that must not run twice.
- Without `fsync` changes are written every 5 seconds: a power cut may lose the
  last ones, but never leaves half of a change.
- The space of a deleted file in `/data` counts against `data_mib` until the deletion is
  on the disk. A write that needs this space waits for it; it does not fail.
- `/tmp` is empty after every start of the program.
- Blocks have checksums. A damaged file gives a read error instead of wrong data,
  and `status` names the problem.

SQLite is safe with `synchronous = FULL`, its default. Some frameworks set
`NORMAL`, which may lose the last transactions, not the database.

## SQLite

```toml
volume = true

[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
file_locks = true
data_mib = 512
```

Open `/data/app.db` in WAL mode. For a database larger than a quarter of memory set
`db = true` and use `/db/app.db`; leave `PRAGMA mmap_size` at 0.

Look into it without copying: `wsos data HOST app /data/app.db --table users`, or
run a query: `wsos sql HOST app --db /data/app.db "SELECT count(*) FROM users"`.

### Free space in the database

Rows that you delete leave free pages in the file. SQLite uses them for new rows, but
the file does not get shorter. In `/data` these pages take **memory**, in `/db` only the
disk. The system does not compact a database itself: that locks it for writing, and only
the application knows when it may wait. See how much there is:

```bash
wsos data HOST app /data/app.db
```

The last line is `in memory: 600 MiB, free pages 380 MiB, -wal 1024 KiB
(auto_vacuum: none)`. For `/db` see `wsos backups list DIR --area app`: the check of a
copy counts free pages too. If the application adds as much as it deletes, do nothing.

**A new database in `/data`.** Set this in the application, in this order: after
`journal_mode` the first line has no effect.

```js
db.run("PRAGMA auto_vacuum = INCREMENTAL");
db.run("PRAGMA journal_mode = WAL");
db.run("PRAGMA journal_size_limit = 1048576");
db.run("PRAGMA busy_timeout = 5000");
```

Without `journal_size_limit` the `-wal` file keeps its largest size, in memory too. A
job returns the free pages in small steps, while the application works:

```toml
volume = true

[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
file_locks = true

[job.compact]
data = "app"
command = ["/bin/bun", "/app/compact.js"]
profile = "bun"
file_locks = true
schedule = "30 3 * * *"
```

```js
import { Database } from "bun:sqlite";

const db = new Database("/data/app.db", { readwrite: true });
db.run("PRAGMA busy_timeout = 5000");
if (db.query("PRAGMA auto_vacuum").get().auto_vacuum !== 2) throw new Error("auto_vacuum is not INCREMENTAL");
const free = () => db.query("PRAGMA freelist_count").get().freelist_count;
const before = free();
while (free() > 256) {
  db.query("PRAGMA incremental_vacuum(256)").all(); // all(): one row is one page
  await Bun.sleep(50); // the program writes meanwhile
}
db.query("PRAGMA wal_checkpoint(TRUNCATE)").all();
console.log(`compact: ${before} free pages, now ${free()}`);
```

**An old database in `/data`.** `auto_vacuum` does not turn on by itself in a database
that has tables. Rebuild it once, with a job that runs before the application:

```toml
volume = true

[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
file_locks = true

[job.compact-once]
data = "app"
command = ["/bin/bun", "/app/compact-once.js"]
profile = "bun"
file_locks = true
before = "app"
mode = "exclusive"
```

```js
import { Database } from "bun:sqlite";
import fs from "node:fs";

const [path, fresh] = ["/data/app.db", "/data/app.db.new"];
if (!fs.existsSync(path)) process.exit(0);
const db = new Database(path, { readwrite: true });
if (db.query("PRAGMA auto_vacuum").get().auto_vacuum === 2) process.exit(0); // done before
// Fails while the program has the database open: its writes would be lost.
db.query("PRAGMA journal_mode = DELETE").get();
fs.rmSync(fresh, { force: true });
db.run("PRAGMA auto_vacuum = INCREMENTAL");
db.run(`VACUUM INTO '${fresh}'`);
db.close();
const fd = fs.openSync(fresh, "r+");
fs.fsyncSync(fd);
fs.closeSync(fd);
fs.renameSync(fresh, path);
console.log("compact-once: done");
```

It needs room in `/data` for one more copy without the free pages. A plain `VACUUM`
needs two: a temporary one in `/tmp`, which is in memory and smaller, and one in `-wal`.
Make a backup first. See [Migrations](DEPLOY.md#migrations). Remove the job in the next
release.

**A database in `/db`.** Run `VACUUM` at a quiet time. Writers wait until it ends, so
give the application a `busy_timeout` longer than that. The disk needs room for two more
copies without the free pages. `SQLITE_TMPDIR` puts the temporary one on the disk;
without it the copy goes to `/tmp` and fails when `tmp_mib` ends.

```toml
[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
file_locks = true
db = true

[job.compact-db]
data = "app"
command = ["/bin/bun", "/app/compact-db.js"]
profile = "bun"
file_locks = true
db = true
env = ["SQLITE_TMPDIR=/db"]
schedule = "30 3 * * 0"
```

```js
import { Database } from "bun:sqlite";

const db = new Database("/db/app.db", { readwrite: true });
db.run("PRAGMA busy_timeout = 5000");
const { freelist_count: free } = db.query("PRAGMA freelist_count").get();
const { page_count: all } = db.query("PRAGMA page_count").get();
if (free * 4 > all) {
  db.run("VACUUM");
  db.query("PRAGMA wal_checkpoint(TRUNCATE)").all();
}
console.log(`compact-db: ${free} of ${all} pages were free`);
```

## What else fills the memory

Everything in `/data` and `/tmp` is in memory, needed or not:

- **Log files.** Write to the output, or set `log_files`: see
  [Operations](technical/OPERATIONS.md#logs-of-programs-and-requests).
- **Caches, sessions, exports.** Give them a lifetime and delete the old ones. Large
  files belong to `/files`.
- **Many small files.** A file takes at least 8 KiB of memory, even with one byte:
  10,000 sessions are 80 MiB. A table is smaller.
- **Deleted files that a program keeps open.** Their memory returns when it closes them.

At 80 % of the memory for files the log says `files in memory at 80%`, and the warning
reaches your [alerts](MONITORING.md#alerts).

## MariaDB

`wsos init --database mariadb` adds the server, the first start and the users. On
a server set its secrets right after the first deployment; `init` prints the
commands. For large databases put `--datadir` on `/db`.

Queries from your computer go through a job of the manifest with
`sql = "read"`; see [Operations](technical/OPERATIONS.md#query-the-database).

An external database is in [Network](NETWORK.md#an-external-database).

## Files for uploads

```toml
[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
files = true
files_mib = 20480
files_count = 100000
```

- Write the file from beginning to end. It appears when it is closed, whole. To
  replace it write a new one, or use `rename`. Appending and changing in the
  middle are refused.
- To tell a visitor that the upload is safe, call `fsync` before the answer. In
  Bun and Node.js:

  ```js
  await Bun.write(path, file);
  const f = await fs.promises.open(path);
  try {
    await f.sync();
  } finally {
    await f.close();
  }
  ```

  If the disk reports an error before the file is saved, `sync` fails with `EIO`.
  Write the whole file again: a second `sync` does not help.

- To send a file, check the rights and answer with `X-Accel-Redirect`:

  ```js
  return new Response(null, {
    headers: {
      "X-Accel-Redirect": `/files/${encodeURIComponent(name)}`,
      "Content-Type": "application/pdf",
    },
  });
  ```

  The gateway sends it from the disk, with ranges and `ETag`; the program is free
  at once. The kernel opens only the file that the program itself named in this
  answer, so a captured gateway process cannot read the other files.
- **A file of a visitor does not run as your site.** A page or an SVG with a script
  would read the cookies of whoever opens it. So the gateway sends HTML, SVG and XML
  from `/files` only for download, all files except PDF with
  `Content-Security-Policy: sandbox`, and all with `nosniff`. Pictures in `<img>`,
  video and PDF work as usual. If the files are your own pages, turn it off with
  `files_sandbox = false`. A file that the program sends itself is not protected.
- The gateway accepts bodies up to 64 MiB; raise `client_max_body_size` for larger
  uploads. Or let the browser send parts, see
  [below](#large-uploads-that-continue).
- A page with dozens of pictures can exceed 20 requests per second from one
  visitor: raise `gateway_rate_per_ip` and set `Cache-Control`.

Files that are edited in place and are large belong to `/db`. Up to 65,536 names
fit there, and 90 % of the disk can be used. A path counts as one more name for
each 256 bytes of its length. A machine with less than 1 GiB of memory holds fewer:
16,384 with 256 MiB.

### Large uploads that continue

A video of a gigabyte from a phone rarely arrives in one piece. With the
[tus](https://tus.io) protocol the browser asks how much has arrived and sends the
rest, after a lost connection, a restart or a deploy. `/files` cannot append, so the
unfinished file grows in `/db`, and the finished one goes to `/files`.

A ready handler for Bun without packages is
[userland/js/uploads.js](../userland/js/uploads.js). Copy it into the application and
replace the function `who` with your login. The browser needs a client, such as
`tus-js-client` or Uppy:

```js
new tus.Upload(file, {
  endpoint: "/uploads",
  chunkSize: 32 * 1024 * 1024, // less than client_max_body_size
  retryDelays: [0, 1000, 5000, 15000, 60000],
}).start();
```

```toml
[program.app]
command = ["/bin/bun", "/app/uploads.js"]
profile = "bun"
port = 3000
files = true
db = true
db_mib = 20480
```

- `/files` and `/db` need a data disk each.
- What the server confirmed is on the disk: a power cut does not lose it.
- Somebody else's upload answers 404, for reading, writing and deleting.
- A visitor has at most 10 unfinished uploads of up to 2 GiB each, and an abandoned
  one is deleted after a day. The numbers are at the top of the file. `db_mib` limits
  all of them together.
- While a finished file is copied, it takes space on both disks.
- Run one instance of this program: a second one does not know which connection
  writes the file.

## Snapshots

A snapshot keeps the state of `/data` on the same disk. It takes no time and no
space until files change. Up to 16 are kept.

| What | Command |
| --- | --- |
| Make one | `ssh HOST volume snapshot before-fix` |
| List with sizes | `ssh HOST volume snapshots` |
| Files in it | `ssh HOST volume ls .apps/app before-fix` |
| Return everything to it | `ssh HOST volume restore before-fix` |
| Return one program | `ssh HOST volume restore before-fix --area app` |
| Remove | `ssh HOST volume drop before-fix` |

Returning reboots the machine; the replaced files stay in a snapshot `before-…`.
Before every migration the system makes a snapshot itself, see
[Deploying](DEPLOY.md#migrations). These snapshots do not cover `/files` and `/db`, and do
not help when the disk is lost.

## Backups

### One copy

```bash
wsos backup HOST data.tar --data-only
```

It is taken from a snapshot, so a database that is being written is consistent.
An older `data.tar` is replaced only when the new one is complete and on the disk.
Without `--data-only` the archive also has secrets, login keys, certificates and the
account key of the ACME client: store it like a key. A server restored without the
account key makes a new account by itself.

### Copies with history

A captured program can spoil data little by little, and the damage gets into
every new copy. Keep the history on another machine that the server knows nothing
about.

1. On that machine, Linux with Python, create a key and give it to the server.
   The key can only take copies:

   ```bash
   ssh-keygen -t ed25519 -N '' -f ~/.ssh/wsos-backup
   ```

   ```bash
   ssh HOST "key add role=backup expires=never $(cat ~/.ssh/wsos-backup.pub)"
   ```

2. Run daily from cron:

   ```bash
   WSOS_SSH_KEY=~/.ssh/wsos-backup wsos backups pull HOST /srv/copies
   ```

   Every copy is read completely and its SQLite databases are checked. Kept are the
   last 7, then one for each of 14 days, 8 weeks and 12 months. Of the copies that
   failed the check only the last 3 are kept. `wsos backups verify DIR` checks them
   again; a copy that fails is `BAD` for `list`, `check` and `wsos drill` too. A copy
   whose description (the `.json` file) is lost is `UNKNOWN`: `check` does not count it
   and `pull` does not remove it until `verify` has written the description again.
   A description that exists but cannot be read, for example without the rights to it,
   is left as it is: `verify` reports an error, for it may hold the only good checksum.

3. Check separately that copies are fresh, and connect the exit code to an alert:

   ```bash
   wsos backups check /srv/copies --max-age-hours 26
   ```

A directory is for one store of one server; `pull` refuses another one. For `/db` use
another directory and `--store db`. If a new server took the place of the old one, add
`--moved` once. For `/files`:

```bash
python3 -I tools/files-backup.py pull HOST /srv/files --key ~/.ssh/wsos-backup --known-hosts ~/.ssh/known_hosts
```

It takes only new files, and again those whose length in the copy is wrong. While
`files-backup.py tar` reads a copy, `pull` removes nothing old. If a database refers to
files, copy the database first.

A file with damaged blocks does not stop an export. It goes on to the end and then
fails; the names of the damaged files are in the log. In an archive of `/files` or `/db`
such a file has zeros in place of the lost data, an archive of `/data` does not have it.
`files-backup.py` leaves these files out of the new copy, lists them and exits with an
error; the earlier copies still hold them. Such a copy is marked as incomplete, it does
not remove the last complete one, and `files-backup.py tar DIR` takes the last complete
one unless you name another. `wsos backup` and `wsos backups pull` do not keep such an
archive. To save what can still be read, run `ssh HOST volume export > data.tar` or
`ssh HOST db export > db.tar`. After that delete the damaged files or write them anew:
until then every export fails.

A database on another server needs its own backups.

### Rehearse

A copy that was never restored is a hope:

```bash
wsos drill /srv/copies --manifest wsos.toml --app . --check /orders
```

starts a new machine in QEMU with the newest copy and checks that the page
answers. Your server is not contacted, and the application cannot reach your
customers. See [Operations](technical/OPERATIONS.md#data).

## Recovery

### Before anything happens

1. Copies on another machine, as above.
2. The directory `~/.config/wsos` in two places: host key, login keys, secrets,
   release key. Without it a new server cannot take your releases.
3. The spare release key and, with a TPM, the [spare vault key](SECRETS.md#tpm)
   offline.
4. An address that outlives the server, so DNS need not change.

### The data of one program is spoiled

1. Stop it: `ssh HOST quarantine app`.
2. Find the last good copy:

   ```bash
   wsos backups list /srv/copies --area app
   ```

   ```bash
   wsos backups diff /srv/copies 20261201T030000Z 20261202T030000Z --area app
   ```

   If one of the copies did not pass its check, `diff` compares what is known about it,
   warns and ends with an error.

3. Return only this program. The machine reboots:

   ```bash
   wsos restore HOST /srv/copies/20261201T030000Z.tar --replace --area app
   ```

4. Let it run: `ssh HOST quarantine lift app`. If it was captured, deploy a fixed
   release first: see [Security](SECURITY.md#when-a-program-is-captured).

### The server is lost, the disk is alive

Create a new server, attach the data disk and
[install](INSTALL.md) the same image. The volume mounts by itself. On a machine
with a TPM run `ssh HOST vault recover < spare.txt`. [Encrypted](SECRETS.md#encrypted-disks)
disks open after the reboot that follows. Without the spare key their data is lost.

### A disk does not mount: blocks cannot be read

The log says `blocks 0 and 16384 of 4096 bytes cannot be read: both copies of one
superblock` (or 1 and 16385). The server does not touch such a disk: the blocks may
hold the newest state. It does not format an empty disk in its place either. The
data is still there, and a copy of the disk mounts:

1. Stop the server and attach the disk to a Linux machine, together with a new disk
   that is not smaller. Do not mount them.
2. Copy the disk. Check the names with `lsblk` first: the disk after `of=` is
   overwritten.

   ```bash
   dd if=/dev/OLD of=/dev/NEW bs=4096 conv=noerror,sync,fsync iflag=fullblock
   ```

   Blocks that cannot be read become zeros in the copy.
3. Attach the new disk to the server instead of the old one and start it. With a TPM
   you may need `ssh HOST vault recover < spare.txt`.
4. Check the data. If the lost superblock was the newest one, the copy shows the
   state before the last commit, and the server cannot tell you that. Files whose
   blocks were lost give a read error. Keep the old disk until you are sure.

### Everything is lost

1. Create a server with empty disks and install the image with the same keys and
   secrets.
2. Load the archive:

   ```bash
   wsos restore HOST data.tar --system --keys
   ```

   `--system` also returns secrets, rules and certificates from a full archive; leave
   it out for an archive made with `--data-only`. Of login keys it takes only what
   forbids: revoked keys and narrower rights. `--keys` also brings the login keys that
   the archive adds: use it only for an archive you trust. A key revoked on this server
   stays revoked either way. The answer and the audit journal list every change of the
   login keys.
3. Load `/files` and `/db` if you use them:

   ```bash
   ssh HOST files import < files.tar
   ```

   ```bash
   ssh HOST db import < db.tar
   ```

   `db import` replaces the files of a program all at once or not at all, and then
   the server restarts. It refuses when the program has files in `/db`, also when
   they appear during the upload; `--replace` deletes them. When the disk is too full
   to change all the names at once, the old files stay: delete some of them first.
   An archive that has the same file twice is refused.
   Files keep their modification time, to the second.
   `files import` compares a file that has the same size and time with the one in the
   archive, and writes it again when the content differs, cannot be read, or may be
   damaged by a disk error. It stores the files one by one: after an error the answer
   says how many files of the archive are in place, and the same command continues.
   A file that a program replaces while the same file is imported stays as the program
   wrote it, and the import ends with an error that names it. A directory of the
   archive does not replace a file with that name.
4. Deploy the application and check it.

In tests on a small cloud server the first two cases took about two to three
minutes, plus the time to upload the data.

### SSH access is lost

Put a new public key into `~/.config/wsos/ssh/authorized_keys`, build the image and
write it to the boot disk again. Do not touch the data disk: data, releases and
console settings stay.

### Snapshots of the provider

A snapshot of the disk is like a power cut at that moment: safe. A server with a TPM
notices that its volume is an older copy and asks for the
[spare vault key](SECRETS.md#tpm). A machine
returned from a snapshot **with memory** notices it where the hypervisor tells it
(VMGENID, understood on QEMU, KVM, Hyper-V and Azure; on VMware not tried yet),
changes its random numbers and reboots. The log of the start says `VM generation …`
where the device was found. Never run two clones with one address and one disk.
