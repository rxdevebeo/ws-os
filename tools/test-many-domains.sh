#!/usr/bin/env bash
# 256 блоков server, у 255 из них свой сертификат, в QEMU: у клиентов сервиса
# свои домены. Терминатор отдаёт каждому имени его сертификат, запрос
# попадает в свой блок, tls set одного домена остальных не трогает.
set -euo pipefail
cd "$(dirname "$0")/.."
tls_bin=$(tools/tls-rs.sh) || { (($? == 3)) || { echo "FAIL many-domains: userland/tls-rs не собирается"; exit 1; }; echo "skip many-domains: зависимости tls-rs не в кэше cargo"; exit 0; }
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip many-domains: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN TLS_BIN=$tls_bin ROOTFS=${WSOS_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/target}/rootfs-tls tools/bun-rootfs.sh)
source tools/qemu-server.sh

dir=out/test-many-domains
rm -rf "$dir"
mkdir -p "$dir/secrets/tls" "$dir/ssh"
trap 'rm -rf "$dir"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
cert() { # cert ИМЯ ФАЙЛ — самоподписанный P-256
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=$1" \
        -addext "subjectAltName=DNS:$1" -keyout "$2/key.pem" -out "$2/cert.pem" 2>/dev/null
}
{
    cat <<'TOML'
[program.tls]
command = ["/bin/wsos-tls"]
profile = "tls"
tls = true
seal = true

[server.common]
server_name = ["common.test"]
ssl_certificate = "off"
return = "204"
default_server = true
TOML
    for ((i = 1; i < 256; i++)); do
        name=d$i.test
        ((i % 5)) || name="*.d$i.test"
        mkdir -p "$dir/secrets/tls/d$i"
        cert "$name" "$dir/secrets/tls/d$i"
        printf '\n[server.d%d]\nserver_name = ["%s"]\nreturn = "302 https://site%d.test/"\nlimit_req = "rate=100r/s burst=100 nodelay"\n' "$i" "$name" "$i"
    done
} >"$dir/manifest.toml"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$dir/ssh/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$dir/ssh/client"
cp "$dir/ssh/client.pub" "$dir/ssh/authorized_keys"
export WSOS_SSH_DIR=$dir/ssh ROOTFS=$rootfs SECRETS=$dir/secrets MANIFEST=$dir/manifest.toml MEMORY=${MEMORY:-1G} \
    CPU=max TIMEOUT=600 APP_PORT=80 TLS_PORT=443
console() {
    timeout 200 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$dir/ssh/client" wsos@127.0.0.1 "$@"
}
start_server many-domains
# Каждому имени — его сертификат и его блок.
visit() {
    python3 -I - "$((HOST_PORT + 3))" "$dir/secrets/tls" <<'PY'
import os, socket, ssl, sys, time
port, certs = int(sys.argv[1]), sys.argv[2]
end = time.monotonic() + 180
wrong = []
for i in range(1, 256):
    name = f"d{i}.test" if i % 5 else f"www.d{i}.test"
    ctx = ssl.create_default_context(cafile=os.path.join(certs, f"d{i}", "cert.pem"))
    while True:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=30) as tcp:
                with ctx.wrap_socket(tcp, server_hostname=name) as s:
                    s.sendall(f"GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
                    got = b""
                    while part := s.recv(65536):
                        got += part
            break
        except ssl.SSLCertVerificationError as e:
            got = str(e).encode()
            break
        except OSError as e:
            got = str(e).encode()
            # Терминатор ещё запускается.
            if i > 1 or time.monotonic() > end:
                break
            time.sleep(1)
    if not got.startswith(b"HTTP/1.1 302 ") or f"https://site{i}.test/".encode() not in got:
        wrong.append((name, got[:120]))
print(f"имён с чужим ответом: {len(wrong)}", wrong[:3])
sys.exit(bool(wrong))
PY
}
visit || fail "не всем именам свой сертификат и блок"
echo "ok   many-domains: 255 имён, каждому — его сертификат и блок"
mkdir "$dir/new"
cert d7.test "$dir/new"
cat "$dir/new/cert.pem" "$dir/new/key.pem" | console tls set d7 >"$dir/out" 2>&1 || fail "tls set: $(cat "$dir/out")"
cp "$dir/new/cert.pem" "$dir/secrets/tls/d7/cert.pem"
visit || fail "после tls set не всем именам свой сертификат"
echo "ok   many-domains: сертификат одного домена заменён, остальные прежние"
log_lacks "EXCEPTION\|panic" || fail "ошибка в логе ядра"
exit 0
