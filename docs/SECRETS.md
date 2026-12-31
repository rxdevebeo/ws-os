# Settings and secrets

| What | Where it is set | Changes |
| --- | --- | --- |
| Ordinary settings | `env` in the manifest | With a release, or `ssh HOST env set` |
| Passwords and keys | `secrets` in the manifest, values from the console | `ssh HOST secret set` |
| Config files of programs | `config` in the manifest | `wsos config edit` |
| Keys of outside APIs | Program `wsos-out`, not the application | `ssh HOST secret set out …` |
| Certificates | ACME or `ssh HOST tls set` | See [Web](WEB.md#https) |

## Environment variables

```toml
[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
env = ["LOG_LEVEL=info", "PUBLIC_URL=https://example.com"]
```

```bash
ssh HOST env set app LOG_LEVEL=debug
```

```bash
ssh HOST restart app
```

`ssh HOST env` lists the variables of every program and where each comes from;
`ssh HOST env del app LOG_LEVEL` returns the value of the manifest. A value set
from the console survives reboots and releases.

Variables through which code, settings of the runtime or a foreign proxy get into
a program (`LD_*`, `NODE_OPTIONS`, `PHP*`, `RUBY*`, `HTTPS_PROXY` and similar) are
refused in the console: only a signed release sets them.

## Secrets

The manifest has only names:

```toml
[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
secrets = ["db_password", "session_key"]
secret_env = ["SESSION_KEY=session_key"]
```

```bash
ssh HOST secret set app db_password < password.txt
```

- The program reads `/run/secrets/db_password`. The file changes at once. A
  variable from `secret_env` changes after `ssh HOST restart app`.
- Other programs get "no such file" and the attempt is recorded.
- A program with `secret_env` waits until the values are there, so send them right
  after the first deployment. Later a new secret can be sent
  [before its release starts](DEPLOY.md#a-new-secret).
- One line break at the end is cut off.
- A secret of several programs is set for each of them.
- `ssh HOST secrets` shows names, sources and lengths, never values. Nothing in
  the console shows a value.
- `ssh HOST secret del app db_password` returns the value of the image, if there
  is one.

On the volume secrets are encrypted. In development they are files:
`.wsos/secrets/program/app/db_password`.

Prefer files to variables: libraries like to print the environment in error
reports.

### Do not give the application a key at all

Whatever a program can read, someone who captured it can read too. Keys of
payment, mail and messenger services belong to the outbound gateway: the
application sends plain HTTP to `127.0.0.1`, and the gateway adds the key and
enforces the limits. See [External APIs](EXTERNAL-APIS.md) and
[EGRESS.md](technical/EGRESS.md).

## Config files

A config file of the release can be opened for editing on the server:

```toml
[program.db]
command = ["/bin/mariadbd", "--defaults-file=/app/my.cnf"]
profile = "mariadb"
listen = ["3306"]
config = ["/app/my.cnf"]
config_check = ["/bin/mariadbd", "--defaults-file=/app/my.cnf", "--verbose", "--help"]
config_check_error = "[ERROR]"
```

```bash
wsos config edit HOST db /app/my.cnf
```

The server checks the new text, restarts the program and returns the old file if
it does not come up. Details:
[Operations](technical/OPERATIONS.md#edit-a-config-file).

## Moving settings between servers

`ssh HOST state export > web.state` writes everything changed from the console:
rules, thresholds, environment, and the names, not the values, of keys and secrets.
`ssh HOST state diff < web.state` compares, `ssh HOST state apply < web.state` makes
another server the same. For many servers use `wsos fleet`.

## Secrets of the machine

They come with the image, from `~/.config/wsos/secrets` on the computer that builds
it:

| File | What it is |
| --- | --- |
| `vault/key` | Encrypts secrets on the volume |
| `audit/key` | First key of the [signed journal](MONITORING.md#the-signed-journal) |
| `release/ed25519.pub` | Who may sign releases |
| `release/spare.pub`, `release/code.pub` | [Spare and code-only keys](DEPLOY.md#keys-of-releases) |
| `release/kernel` | `allow`: a release may bring a kernel |
| `release/target` | [Names of this server](DEPLOY.md#a-release-for-named-servers-only) |
| `program/PROGRAM/NAME` | First values of program secrets |
| `tls/cert.pem`, `tls/key.pem` | The common certificate; `tls/SERVER/` for one server |
| `net/ipv4` | A static address of this server |
| `storage/nvme-data` and others | [Which NVMe disk is for what](INSTALL.md#nvme-disks) |

An image with these files is itself a secret: never publish or share it. How to
create them: [Installing](INSTALL.md#keys-and-secrets).

## TPM

On a machine with TPM 2.0, UEFI and a volume, secrets need not be in the image.
The machine creates its key, seals it to the UEFI drivers, the boot loader and the
kernel it started, and gets the secrets over SSH. A copied disk, a changed kernel or an
added UEFI driver does not open them.

1. Put `volume = true` and `tpm = "required"` at the top of the manifest, and build
   the image with `SEAL=1`.
2. After the first boot read the fingerprint of the host key in the serial console
   of the machine (`host key ed25519 SHA256:…`) and send the secrets:

   ```bash
   HOST_FINGERPRINT=SHA256:… tools/secrets-send.sh HOST
   ```

   If another key is already known for this address, for example of the machine
   you replaced, nothing is sent: the script says how to forget the old key.

3. Take the spare key once and keep it away from the server:

   ```bash
   ssh HOST vault spare
   ```

The spare key is needed after a new image, a moved disk, a lost TPM or a change of the
UEFI drivers. Releases, also with a new kernel, do not need it. If it got to a stranger, `vault spare new` gives
another one, and the old one does not fit this volume any more. The vault key itself stays
the same, so the old spare key together with an older copy of the volume still opens it,
and with it the secrets of today. Delete the snapshots made before. If the stranger may
have such a copy, put the applications on a new server with a new volume and give them new
[values of the secrets](#rotating-a-secret). The commands are in
[Operations](technical/OPERATIONS.md#the-vault-key-in-the-tpm).

While the key is locked, the server works without secrets and nobody can add a login key.
What you forbade still holds: revoked keys do not log in, and a FIDO2 key with
`pin=required` still needs its PIN.
`ssh HOST vault` names the reason. Besides a new image and a moved disk, these lock it:

- **The volume is not the last one.** From the first confirmed boot the TPM counts the
  changes of revoked keys, login keys, quarantine, accepted releases and version floors.
  An older copy of the volume, for example a disk snapshot of the provider, does not match.
  If you returned the copy yourself, enter the spare key. Then check `ssh HOST keys` and
  `ssh HOST quarantine`: what you revoked after that copy was made is allowed again.
- **The volume is empty**, but this TPM has already kept a key. If you attached a new disk
  yourself, run `ssh HOST vault reset confirm` and send the secrets again.
- **An older kernel without this counter** ran after it and changed those files.
- **Other UEFI drivers ran before the boot loader** (PCR 2 of the TPM). On your own
  hardware this can happen after you add, remove or replace a card, or update its firmware.
  You changed nothing: [it may be an attack](SECURITY.md#the-idea), do not enter the spare key.

If the list of revoked keys is damaged and the image has login keys, `vault recover` keeps
only the key you logged in with. Add the others again. If the quarantine or the revoked
release keys are damaged, programs that wait for secrets do not start until you accept the
loss: `ssh HOST boot clear --lost`.

The counter does not cover secrets, environment and access rules set from the console.

**The firmware itself is not checked.** The key is not sealed to PCR 0, the register of the
UEFI firmware. A provider updates the firmware without asking you, and each update would
lock the machine until you enter the spare key. So replaced firmware on your own hardware
can take the key. In a cloud the firmware and the TPM both belong to the provider.

Older kernels do not check the UEFI drivers. They go on working: the first boot of a newer
kernel seals the key again, with the drivers. While the image or a stored release still has
an older kernel, the volume also keeps a copy of the key without this check. A copy of the
volume made before the update has it too, and it still opens on this machine. To rule that
out, move the applications to a new server.

The key crosses the bus of the TPM encrypted, so listening to the bus gives nothing. WS-OS
does not check who made the TPM: a device soldered between the processor and the chip can
pretend to be one and get a key that the machine seals while it is there. This needs hands
on the server. In a cloud the TPM is a part of the hypervisor, which can read the memory
of the machine anyway.

This has been tested with a virtual TPM in Google Cloud, in Azure and in QEMU. Hetzner Cloud
has no TPM: there the secrets are in the image.

## Encrypted disks

`encrypt = true` encrypts the disks of `/data`, `/db` and `/files` with AES-256-GCM. Each
disk has its own random key, which the vault key closes, so it opens only on this machine
or with the spare key.

```toml
volume = true
tpm = "required"
encrypt = true
```

Put it into the manifest of the **first image**. Only a blank disk becomes encrypted, and
the first boot formats the disk. Programs start once you have taken the spare key
(`ssh HOST vault spare`): without it a new image or a lost TPM would cost you all data.

| On a disk that somebody took | |
| --- | --- |
| Encrypted | Files of programs and their names, the log and the access log |
| Encrypted as before, with the vault key | Secrets, certificates, the journal key, the host key of SSH |
| **Open**, but signed: a change is noticed | Settings made from the console: `env`, rules, public login keys, quarantine, edited config files |
| Open | The sizes and times of writes, the report about a crash of the kernel, the release disk |

So passwords belong in `secret`, not in `env`. The kernel needs the open part before the
key: it holds the copies of the vault key and the list of revoked login keys.

- **A disk with data.** The kernel does not encrypt it in place. With `encrypt = true` such a
  disk is mounted, but programs do not start and `status` says `disk-encryption`. Make a
  [backup](DATA.md#backups), attach blank disks and load the backup. A new image also
  needs `vault recover` with the spare key, and on the same machine blank disks need
  `ssh HOST vault reset confirm`: its TPM remembers the old key. A new server needs neither.
- **Taking `encrypt` out** does not decrypt anything: encrypted disks keep working, new
  ones are not encrypted.
- **While the vault key is locked** the data is closed: no `/data`, no export. After
  `vault recover` the server reboots by itself and opens the disks.
- **`vault reset confirm` loses the data for good.** The volume starts empty. The disks of
  `/db` and `/files` stay closed with the lost key: wipe them or attach blank ones.
- **It needs a TPM.** Without one the blank disk is not formatted and programs do not
  start. It does not work with a mirror of the data disk.
- **The price is small** when the processor has AES instructions; `ssh HOST log` says which
  way is used. On Azure (`Standard_D2s_v5`, Premium SSD) a write with `fsync` took the same
  3–5 ms with and without encryption, and a load of small writes, 48 MiB files and
  reads took about 4% more processor time.
- An archive from `wsos backup` is not encrypted by this. See `--recipient-cert` in
  [Operations](technical/OPERATIONS.md).

It protects a disk, a snapshot or a returned drive. It does not hide data from a captured
program, from the console, or from whoever reads the memory of the machine.

## Rotating a secret

1. Create the new value at the service, keep the old one working.
2. `ssh HOST secret set app NAME < new.txt`, then `ssh HOST restart app`.
3. Check the application, then revoke the old value.

If a program was captured, count as known everything it could read: its secrets,
sessions and the data of users.
