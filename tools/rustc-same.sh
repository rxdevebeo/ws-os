#!/usr/bin/env bash
# RUSTC_WRAPPER для tools/tls-rs.sh: cargo подмешивает в имена символов полный
# путь крейтов вне рабочего пространства, и в другой папке выходит другой
# файл. Здесь вместо этого — имя и версия пакета.
for arg; do
    shift
    [[ $arg != metadata=* ]] || arg=metadata=$CARGO_PKG_NAME-$CARGO_PKG_VERSION
    set -- "$@" "$arg"
done
exec "$@"
