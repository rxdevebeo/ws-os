#!/usr/bin/env bash
# Модели TLA+ (docs/models): все состояния перебирает TLC. Вторая проверка —
# что модель видит известную ошибку: с эпохой, записанной без заголовка,
# свойство ActiveNotCutOff обязано нарушиться.
#   JAVA  java 11 или новее; TLA_JAR  tla2tools.jar (иначе скачивается)
set -euo pipefail
cd "$(dirname "$0")/.."

JAVA=${JAVA:-java}
command -v "$JAVA" >/dev/null || { echo "skip models: нет java"; exit 0; }
jar=${TLA_JAR:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/tla/tla2tools.jar}
sum=936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88
if [[ ! -s $jar ]]; then
    mkdir -p "$(dirname "$jar")"
    curl -fsSL -o "$jar" https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar
fi
echo "$sum  $jar" | sha256sum -c --quiet || { echo "FAIL models: чужой tla2tools.jar" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp docs/technical/models/*.tla docs/technical/models/*.cfg "$work"
tlc() { (cd "$work" && "$JAVA" -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers auto -config "$1" "${2:-MCRelease}.tla") >"$work/$1.log" 2>&1; }

tlc Release.cfg || { tail -n 80 "$work/Release.cfg.log"; echo "FAIL models: Release" >&2; exit 1; }
grep -E "distinct states found" "$work/Release.cfg.log" | tail -n 1
echo "ok   models: выпуски, проба, откат, отзыв, сбой питания"
sed 's/EpochNeedsHeader = TRUE/EpochNeedsHeader = FALSE/' "$work/Release.cfg" >"$work/Bug.cfg"
! tlc Bug.cfg && grep -q "Invariant ActiveNotCutOff is violated" "$work/Bug.cfg.log" ||
    { tail -n 40 "$work/Bug.cfg.log"; echo "FAIL models: известная ошибка не найдена" >&2; exit 1; }
echo "ok   models: известная ошибка находится"

tlc Seal.cfg Seal || { tail -n 80 "$work/Seal.cfg.log"; echo "FAIL models: Seal" >&2; exit 1; }
grep -E "distinct states found" "$work/Seal.cfg.log" | tail -n 1
echo "ok   models: запечатанный ключ при обновлении, откате и смене образа"
sed 's/SealFirst = TRUE/SealFirst = FALSE/' "$work/Seal.cfg" >"$work/SealLate.cfg"
! tlc SealLate.cfg Seal && grep -q "Invariant NeverLocked is violated" "$work/SealLate.cfg.log" ||
    { tail -n 40 "$work/SealLate.cfg.log"; echo "FAIL models: обратный порядок записей не отвергнут" >&2; exit 1; }
echo "ok   models: копия ключа после заголовка — ядро без ключа, модель это видит"
