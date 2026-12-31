# Installing on a server

WS-OS replaces the operating system of a server. You build an image on your
computer, with your keys inside, write it to the boot disk, and then deploy
applications over SSH. After that the image is needed again only to change its
keys or boot loader.

You need the checkout on Linux or WSL2, as in
[Getting started](GETTING-STARTED.md#what-you-need). The installation scripts print
their messages in Russian.

## Choose a server

| Platform | How | State |
| --- | --- | --- |
| Hetzner Cloud | [`tools/hetzner.sh`](#hetzner-cloud) through the rescue system | Works |
| Any provider with ordinary Linux and SSH | [`tools/vps-deploy.sh`](#another-provider) over the running Linux | Tested in QEMU; needs virtio, DHCP or a static IPv4 |
| AWS (Nitro), Google Cloud | [An own image](#aws-and-google-cloud) | Works |
| Azure | [An own image](#aws-and-google-cloud) | Works on `Standard_B2ts_v2`, `Standard_D2s_v5` and `Standard_D2as_v5`, also with the virtual TPM. Sizes with SCSI disks only: [limits](LIMITS.md#hardware) |
| VMware Workstation, VirtualBox | [`tools/vm-image.sh`](#a-virtual-machine-on-your-computer) | Works |
| Kubernetes | [A virtual machine of KubeVirt](KUBERNETES.md) | Works on one node; moving between nodes not tested |

- x86-64. Two cores and 4 GiB of memory suit a small service; Bun needs a
  processor with AVX2.
- Physical servers work only with Intel network cards of the e1000, e1000e and igb
  families.

## Disks

| Disk | For | Size |
| --- | --- | --- |
| Boot disk | The image | Comes with the server |
| Data | `/data`, the log, console settings | 10 GB is enough: `/data` is at most a quarter of memory |
| Releases | Two slots for releases | 2 GB or more; the smallest the provider has |
| Files, databases | Only for [`files` and `db`](DATA.md#choosing-a-place) | As much as you need |

Attach the data and release disks **empty** before the first boot. Without the
release disk new versions cannot be deployed. Attach the disks for `/files` and
`/db` when you deploy the manifest that asks for them.

The kernel finds virtio, SATA and SCSI disks itself. An NVMe disk it uses only if
the image names it: see [NVMe disks](#nvme-disks).

## Keys and secrets

Everything is in `~/.config/wsos` on your computer. Create it once and keep a copy
in another place.

```bash
umask 077 && mkdir -p ~/.config/wsos/{ssh,release,secrets/{vault,audit,release}}
```

**The console: the key of the server and who may log in.**

```bash
ssh-keygen -t ed25519 -N "" -C wsos-host -f ~/.config/wsos/ssh/host_ed25519
```

```bash
cp ~/.ssh/id_ed25519.pub ~/.config/wsos/ssh/authorized_keys
```

Only ed25519 keys are accepted, also on a FIDO2 device.

**Releases: your signing key, with a passphrase, and a spare one to keep
offline.**

```bash
ssh-keygen -t ed25519 -C wsos-release -f ~/.config/wsos/release/ed25519
```

```bash
ssh-keygen -t ed25519 -C wsos-spare -f ~/.config/wsos/release/spare
```

```bash
cp ~/.config/wsos/release/ed25519.pub ~/.config/wsos/release/spare.pub ~/.config/wsos/secrets/release/
```

Move the private file `release/spare` to an offline medium. The server takes
releases only from these two keys.

**Encryption of secrets on the volume, and the journal.**

```bash
openssl rand -hex 32 > ~/.config/wsos/secrets/vault/key
```

```bash
openssl rand -hex 32 > ~/.config/wsos/secrets/audit/key
```

**Kernel updates without a new image.**

```bash
echo allow > ~/.config/wsos/secrets/release/kernel
```

What else may be there is in
[Settings and secrets](SECRETS.md#secrets-of-the-machine). The image contains all of
it: do not publish it or upload it to a shared place.

## The first image

The image needs only a manifest that turns on the volume. Applications come with
the first deployment. `install.toml`:

```toml
volume = true
audit = true
ssh_allow = ["203.0.113.0/24"]        # your network; leave the line out to allow all
```

The first deployment replaces this manifest with `wsos.toml` of the application, so these
lines must be there too: see [The first application](#the-first-application).

On a machine with a TPM decide now whether to
[encrypt the disks](SECRETS.md#encrypted-disks): the first boot formats them, and later
only blank ones can become encrypted.

## Hetzner Cloud

1. Create a server with any Linux and your SSH key, and two empty volumes, attached
   but not formatted.
2. Start the rescue system: in the console of Hetzner *Rescue → Enable rescue &
   power cycle*, or with an API token in `HETZNER_API_TOKEN`:

   ```bash
   SSH_KEY=~/.ssh/id_ed25519 tools/hetzner.sh rescue HOST
   ```

3. Look at the machine and compare the fingerprint of the rescue system with the
   one Hetzner shows:

   ```bash
   tools/hetzner.sh probe HOST
   ```

4. Write the image. Everything on the boot disk is erased; the script asks you to
   type the address:

   ```bash
   RESCUE_FINGERPRINT=SHA256:… BUN=1 MANIFEST=install.toml tools/hetzner.sh deploy HOST server bios
   ```

   `server` is the server's own disk; the script never writes to a volume. `BUN=1`
   adds the base with runtimes. The first build of the image tool takes about three
   minutes without output. Use `uefi` instead of `bios` where `probe` says so.

The server reboots into WS-OS by itself.

## Another provider

For any VPS where you can log in to an ordinary Linux with SSH.

```bash
SSH_KEY=~/.ssh/id_ed25519 tools/vps-deploy.sh probe HOST
```

The answer shows the firmware, disk, network driver and whether the address comes
from DHCP. Get the fingerprint of the server from the provider's console
(`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`), then:

```bash
SSH_KEY=~/.ssh/id_ed25519 HOST_FINGERPRINT=SHA256:… BUN=1 MANIFEST=install.toml tools/vps-deploy.sh deploy HOST
```

- The script writes over the disk of the running system and reboots. There is no
  way back except reinstalling Linux at the provider.
- A static IPv4 address is carried over by itself.
- A login other than root: `SSH_USER=ubuntu`, with `sudo` without a password.
- An unusual network card or disk is refused; check it with the provider first.

## AWS and Google Cloud

Build an image for the platform, upload it with the tools of the cloud and create a
machine from it with two empty extra disks:

```bash
PLATFORM=gce PROFILE=release MANIFEST=install.toml SECRETS=$HOME/.config/wsos/secrets OUT=out/wsos-gce.img tools/build.sh
```

`PLATFORM` is `aws`, `gce` or `azure`.

- **Google Cloud:** the image needs the features `UEFI_COMPATIBLE` and `GVNIC`. Use
  `nic-type=GVNIC` only on machine types whose card offers the DQO format (tested on
  C3), and `VIRTIO_NET` on the others, such as N2.
- **AWS:** Nitro instances. Import the image as a snapshot and register it. All
  disks there are NVMe: [name them](#nvme-disks) before you build the image.
- **Azure:** make a fixed-size VHD with
  `python3 -I tools/vhd.py out/wsos.vhd --image out/wsos-azure.img`, upload it as a page
  blob and create an image of generation 2 from it. Create the machine with the security
  type `Standard` and without the Azure agent. Disks must be SCSI, not NVMe.
  [Accelerated networking](#accelerated-networking-on-azure) may be on.
- **Azure with a virtual TPM**, for [sealed secrets](SECRETS.md#tpm) and
  [encrypted disks](SECRETS.md#encrypted-disks): the security type is `TrustedLaunch` with
  Secure Boot **off**, because the loader is not signed for it. Tested this way: make a
  disk from the page blob and start the machine from that disk, with your login key in
  the image.

  ```bash
  az disk create -g GROUP -n wsos-os --source BLOB_URL --source-storage-account-id STORAGE_ID \
    --os-type Linux --hyper-v-generation V2 --security-type TrustedLaunch
  az disk create -g GROUP -n wsos-data --size-gb 4 --sku Premium_LRS
  az vm create -g GROUP -n wsos --size Standard_D2s_v5 --attach-os-disk wsos-os --os-type Linux \
    --security-type TrustedLaunch --enable-secure-boot false --enable-vtpm true \
    --accelerated-networking true --attach-data-disks wsos-data
  ```
- Do not put login keys into an image that several people can use. With
  `ssh_keys = ["metadata", "disk"]` in the manifest the machine takes them from the
  cloud on the first boot and makes its own host key: see
  [One image without keys](technical/CONSOLE.md#one-image-without-keys).
- Open ports 22, 80 and 443 in the firewall of the cloud.
- Google Cloud machines have a virtual TPM: [secrets need not be in the
  image](SECRETS.md#tpm).

### Accelerated networking on Azure

With `--accelerated-networking true` Azure gives the machine a second way for the same
network card: frames go past the host, which is faster. The kernel has a driver for the
MANA card, which machines such as `Standard_D2s_v5` get. On older hardware Azure gives a
Mellanox card instead: the kernel does not use it, and frames go through the host. With
`false` a `Standard_D2s_v5` got the MANA card all the same.

Nothing has to be set up. The log says `mana: frames go through the card`, and the metric
`mana_active` is 1. When Azure takes the card away for maintenance or the card fails, frames
go through the host again; connections stay open. The kernel then tries to open the card
again by itself.

### NVMe disks

Name each NVMe disk in a small file in `~/.config/wsos/secrets/storage` before you
build the image:

| File | Disk |
| --- | --- |
| `nvme-data` | `/data` |
| `nvme-releases` | Releases |
| `nvme-files` | `/files` |
| `nvme-db` | `/db` |

The file has four lines: the PCI address or `*` for any, the disk, the number of
the namespace, and what the kernel may do with the disk:

| Word | The kernel formats |
| --- | --- |
| `mount` | Nothing |
| `format` | A disk of zeros |
| `new` | Also a new EBS volume: zeros in the first 4 KiB, then random bytes |

A disk that already holds a WS-OS store is used as it is with any of them. With `new`
the kernel checks the beginning, the end and one more place of the disk, and leaves
the disk alone if it finds anything but zeros and random bytes. Do not use `new` for a
disk with old data whose beginning you have erased.

**AWS.** The disk is `ebs` and the device name you give when you attach the volume.
This names four volumes, attached as `/dev/sdf`, `/dev/sdg`, `/dev/sdh` and
`/dev/sdi`:

```bash
mkdir -p ~/.config/wsos/secrets/storage && cd ~/.config/wsos/secrets/storage
printf '*\nebs sdf\n1\nnew\n' > nvme-data
printf '*\nebs sdg\n1\nnew\n' > nvme-releases
printf '*\nebs sdh\n1\nnew\n' > nvme-files
printf '*\nebs sdi\n1\nnew\n' > nvme-db
```

**Google Cloud**, for disks attached with the NVMe interface. The disk is
`nvme_card-pd`, and the namespaces go in the order of the disks: the boot disk is 1,
the next one 2.

```bash
printf '*\nnvme_card-pd\n2\nformat\n' > nvme-data
printf '*\nnvme_card-pd\n3\nformat\n' > nvme-releases
```

Write all four files at once, even if you need `/files` and `/db` later: the names are
in the image, and a deployment does not change them. A file for a disk that is not
attached does no harm. If a named disk is missing or wrong, the kernel does not take
another one instead: the log says why, `/files` and `/db` answer `EIO`.

Do not name the local disks of an instance (*instance store*, *local SSD*): the
cloud erases them when the machine stops.

## A virtual machine on your computer

```bash
tools/content.sh && tools/vm-image.sh
```

Then in Windows, with VMware Workstation or VirtualBox installed:

```powershell
powershell -ExecutionPolicy Bypass -File tools\wsos-vm.ps1
```

The site answers at `http://127.0.0.1:8080/` and the console at port 2222. For
development `wsos dev` is better. This is a test build with an HTTP server in the
kernel: do not put it on a server.

## The first login

Tell `ssh` the key of the server, so that it does not ask:

```bash
echo "HOST $(cut -d' ' -f1,2 ~/.config/wsos/ssh/host_ed25519.pub)" >> ~/.config/wsos/ssh/known_hosts
```

`wsos` uses this file. For plain `ssh` add to `~/.ssh/config`:

```text
Host web
    HostName 203.0.113.10
    User wsos
    IdentityFile ~/.ssh/id_ed25519
    UserKnownHostsFile ~/.config/wsos/ssh/known_hosts
```

```bash
ssh HOST status
```

`ssh HOST release` must show two empty slots, `ssh HOST volume status` a mounted
volume.

## The first application

1. Copy the settings of the machine from `install.toml` to the top of `wsos.toml`: the new
   manifest replaces the old one as a whole. `wsos init` writes `volume` and `audit`, and
   `ssh_allow` as a comment, because it does not know your network. Fill it in, and add
   `tpm`, `encrypt`, `ssh_keys`, `ssh_port`, the addresses and `[network.NAME]` if
   `install.toml` has them. If you forget one, the deployment stops before signing and prints the lines to
   copy. `--drop-settings` deploys without them; without `ssh_allow` the console opens to
   every address.
2. From the project, through a reboot, because sites and TLS appear for the first
   time:

   ```bash
   wsos deploy HOST --manifest wsos.toml --app .
   ```

3. Send the secrets the manifest names. Programs wait for them:

   ```bash
   ssh HOST secret set app db_password < password.txt
   ```

4. Point DNS to the server. Certificates arrive by themselves within minutes:
   `ssh HOST tls`.
5. Check and confirm:

   ```bash
   wsos status HOST
   ```

   ```bash
   wsos confirm HOST
   ```

   Do not wait too long with the secrets: a release that never becomes healthy is
   cancelled after two boots.

## After the installation

`wsos doctor HOST` names the steps for the journal key and the spare key of a TPM until
they are done.

- [ ] Limit SSH to your addresses: `ssh_allow` or `ssh HOST allow ssh add`.
- [ ] Give the journal a key that is not in the image, and keep it on your side:

      openssl rand -hex 32 > journal.hex; ssh HOST audit rekey < journal.hex

- [ ] Set up [backups](DATA.md#copies-with-history) and rehearse one recovery.
- [ ] Watch `/.wsos/healthz` from outside and set up [alerts](MONITORING.md#alerts).
- [ ] Make a [separate key for CI](DEPLOY.md#from-ci).
- [ ] Add a second administrator key.

## Secure Boot

For machines with UEFI where you control the keys of the firmware:

```bash
tools/secure-boot-keys.sh
```

```bash
SECURE_BOOT=$HOME/.config/wsos/secure-boot PROFILE=release tools/build.sh
```

The boot loader is signed (this needs `sbsign`) and checks the kernel. Keep `PK.key`
and `KEK.key` offline.

## A new image later

Needed for a new boot loader, other keys of releases, or lost SSH access. Write it
the same way to the boot disk; data and releases are on the other disks and stay.
With a TPM take the [spare key](SECRETS.md#tpm) first. A new kernel comes with a
[release](DEPLOY.md#updating-the-system), not with an image.
