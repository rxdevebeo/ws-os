#!/bin/sh
# Запуск экземпляра на стенде (bench@.service): run.sh load-3001 —
# /opt/bench/load.js на порту 3001.
name=${1%%-*}
PORT=${1#*-}
export PORT
exec /usr/local/bin/bun "/opt/bench/$name.js"
