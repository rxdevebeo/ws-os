#!/usr/bin/env bash
# Builds the single-file VM image out/wsos-vm/wsos.img for VMware Workstation
# and VirtualBox (tools/wsos-vm.ps1): UEFI bootloader, kernel and the site
# ramdisk (out/content.img). Demo SSH keys live in out/wsos-vm/ssh and are
# generated on the first run; the image embeds them, so do not publish it.
# Needs: cargo (toolchain from rust-toolchain.toml), python3, ssh-keygen,
# out/content.img (tools/content.sh) and wsos-image (built here if missing).
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh

# В образе — ключ хоста SSH: файлы только для владельца.
umask 077
bundle=out/wsos-vm
ssh_dir=$bundle/ssh
img=$bundle/wsos.img
content=out/content.img
profile=${PROFILE:-dev}
[[ $profile == dev ]] && profile_dir=debug || profile_dir=$profile

[[ -f $content ]] || { echo "нет $content: соберите его tools/content.sh" >&2; exit 1; }

mkdir -p "$ssh_dir"
if [[ ! -f $ssh_dir/host_ed25519 || ! -f $ssh_dir/id_ed25519 ]]; then
    ssh-keygen -q -t ed25519 -N "" -C wsos-host -f "$ssh_dir/host_ed25519"
    ssh-keygen -q -t ed25519 -N "" -C wsos-vm -f "$ssh_dir/id_ed25519"
fi
[[ -f $ssh_dir/authorized_keys ]] || cp "$ssh_dir/id_ed25519.pub" "$ssh_dir/authorized_keys"

# Те же послабления, что у tools/build.sh для dev: клиенты NAT приходят с адреса шлюза.
export WSOS_SSH_HOST_KEY=$(python3 -I tools/ssh-keys.py host-seed "$ssh_dir/host_ed25519")
export WSOS_SSH_AUTHORIZED_KEYS=$(python3 -I tools/ssh-keys.py authorized "$ssh_dir/authorized_keys")
export WSOS_TRUST_GATEWAY=${WSOS_TRUST_GATEWAY:-1}
export WSOS_TEST_ROUTES=${WSOS_TEST_ROUTES:-1}

source tools/build-id.sh
cargo --config kernel/mitigations.toml build -q -p wsos-kernel --target x86_64-unknown-none --profile "$profile" --target-dir "$WSOS_TARGET_DIR"

image=target/release/wsos-image
if [[ ! -f $image && ! -f $image.exe ]]; then
    cargo build -q --release -p wsos-image
fi
[[ -f $image ]] || image=$image.exe

"$image" "$WSOS_TARGET_DIR/x86_64-unknown-none/$profile_dir/wsos-kernel" "$img" "$content"
echo "образ: $img ($(du -h "$img" | cut -f1))"
