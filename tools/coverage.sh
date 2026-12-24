#!/usr/bin/env bash
# Покрытие хостовых крейтов и терминатора TLS. Нужны cargo-llvm-cov и llvm-tools-preview.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh

out=${1:-out/coverage}
mkdir -p "$out"
export CARGO_TARGET_DIR="$WSOS_TARGET_DIR/coverage"
# The CLI and reload tests stop real child processes. LLVM must keep their counters on disk.
WSOS_CONTINUOUS_COVERAGE=1 RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-Cllvm-args=-runtime-counter-relocation" \
    cargo llvm-cov --locked --workspace \
    --exclude wsos-kernel --exclude wsos-userland --exclude wsos-image \
    --json --summary-only --output-path "$out/host.json"
WSOS_TLS_CONTINUOUS_COVERAGE=1 RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-Cllvm-args=-runtime-counter-relocation" \
    CARGO_TARGET_DIR="$WSOS_TARGET_DIR/tls-coverage" cargo llvm-cov --locked \
    --manifest-path userland/tls-rs/Cargo.toml \
    --json --summary-only --output-path "$out/tls.json"

python3 - "$out/host.json" "$out/tls.json" <<'PY'
import json
from pathlib import Path
import sys

def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))["data"][0]


def source_lines(report, relative):
    base = Path(relative).resolve()
    counted = {"count": 0, "covered": 0}
    for file in report["files"]:
        if Path(file["filename"]).resolve().is_relative_to(base):
            for key in counted:
                counted[key] += file["summary"]["lines"][key]
    return counted


report = read(sys.argv[1])
tls = source_lines(read(sys.argv[2]), "userland/tls-rs/src")
total = report["totals"]["lines"]
cli = source_lines(report, "cli/src")

failed = False
for area, lines, minimum in (("Host workspace", total, 94), ("CLI", cli, 94), ("TLS programs", tls, 95)):
    if not lines["count"]:
        sys.exit(f"{area}: no measured lines")
    percent = 100 * lines["covered"] / lines["count"]
    print(f"{area}: {percent:.2f}% ({lines['covered']}/{lines['count']}, minimum {minimum}%)")
    failed |= percent < minimum
sys.exit(int(failed))
PY
