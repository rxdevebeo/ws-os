#!/usr/bin/env bash
# Build two local comparison images from the same kernel and test HTTP application.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
mkdir -p out
run=$(mktemp -d out/request-trace.XXXXXX)
umask 077
mkdir -p "$run/root/bin" "$run/secrets/audit"
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$run/secrets/audit/key"
"${CC:-cc}" -O2 -static -o "$run/root/bin/request-trace" userland/c/request-trace.c
sample=1
if [[ ${TRACE_DRILL:-0} == 1 ]]; then
    sample=1000
    mkdir -p "$run/secrets/program/fixture" "$run/secrets/tls"
    python3 -c 'import secrets, sys; sys.stdout.write(secrets.token_hex(16))' >"$run/secrets/program/fixture/incident_canary"
    # The normal health probe warns when a certificate has less than seven days left.
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 14 -subj /CN=wsos.test \
        -addext subjectAltName=DNS:wsos.test,IP:127.0.0.1 -keyout "$run/secrets/tls/key.pem" -out "$run/secrets/tls/cert.pem"
    tls_bin=$(bash tools/tls-rs.sh)
    cp "$tls_bin" "$run/root/bin/wsos-tls"
fi

export WSOS_TRUST_GATEWAY=1 WSOS_TEST_ROUTES=1
unset WSOS_SSH_HOST_KEY WSOS_SSH_AUTHORIZED_KEYS
cargo --config kernel/mitigations.toml build -q -p wsos-kernel --target x86_64-unknown-none --release --target-dir "$WSOS_TARGET_DIR"
for mode in off on; do
    manifest="$run/$mode.toml"
    if [[ $mode = on ]]; then
        printf 'trace_sample = %s\n' "$sample" >"$manifest"
    fi
    cat >>"$manifest" <<'EOF'
audit = true
dhcp = false
ipv4_address = "10.0.2.15/24"
ipv4_gateway = "10.0.2.2"

[program.fixture]
command = ["/bin/request-trace"]
profile = "unrestricted"
port = 3000
EOF
    if [[ ${TRACE_DRILL:-0} == 1 ]]; then
        cat >>"$manifest" <<'EOF'
secrets = ["incident_canary"]

[program.tls]
command = ["/bin/wsos-tls"]
profile = "tls"
tls = true
seal = true
env = ["TLS_TRACE_CONNECTIONS=1"]

[job.peek]
command = ["/bin/request-trace", "check-isolation"]
profile = "unrestricted"
before = "fixture"
EOF
    fi
    cargo run -q -p wsos-manifest --example check --target-dir "$WSOS_TARGET_DIR/host" -- "$manifest" >/dev/null
    python3 -I tools/bundle.py "$run/$mode.ramdisk" --rootfs "$run/root" --secrets "$run/secrets" --manifest "$manifest"
    cargo run -q -p wsos-image --release --target-dir "$WSOS_TARGET_DIR" -- \
        "$WSOS_TARGET_DIR/x86_64-unknown-none/release/wsos-kernel" "$run/$mode.img" "$run/$mode.ramdisk"
done
printf '%s\n' "$run"
