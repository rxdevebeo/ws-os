#!/usr/bin/env bash
# Build an isolated EFI image with one disposable Vault canary and audit key.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
mkdir -p out
run=$(mktemp -d out/vault-audit.XXXXXX)
umask 077
mkdir -p "$run/root/bin" "$run/secrets/audit" "$run/secrets/program/owner"
python3 - "$run" <<'PY'
from pathlib import Path
import secrets
import sys

run = Path(sys.argv[1])
(run / "secrets/audit/key").write_text(secrets.token_hex(32) + "\n", encoding="ascii")
(run / "secrets/program/owner/canary").write_text(secrets.token_hex(16), encoding="ascii")
PY

"${CC:-cc}" -O2 -static -o "$run/root/bin/vault-audit" userland/c/vault-audit.c
cat >"$run/manifest.toml" <<'EOF'
audit = true

[program.owner]
command = ["/bin/vault-audit"]
profile = "unrestricted"
restart = false
secrets = ["canary", "empty"]
secret_env = ["WSOS_MONITOR_CANARY=canary"]

[job.peek]
command = ["/bin/vault-audit", "denied"]
profile = "unrestricted"
before = "owner"
EOF

export WSOS_TRUST_GATEWAY=0 WSOS_TEST_ROUTES=0
unset WSOS_SSH_HOST_KEY WSOS_SSH_AUTHORIZED_KEYS
python3 -I tools/bundle.py "$run/ramdisk" --rootfs "$run/root" --secrets "$run/secrets" --manifest "$run/manifest.toml"
cargo --config kernel/mitigations.toml build -q -p wsos-kernel --target x86_64-unknown-none --target-dir "$WSOS_TARGET_DIR"
cargo run -q -p wsos-image --release --target-dir "$WSOS_TARGET_DIR" -- \
    "$WSOS_TARGET_DIR/x86_64-unknown-none/debug/wsos-kernel" "$run/boot.img" "$run/ramdisk"
printf '%s\n' "$run"
