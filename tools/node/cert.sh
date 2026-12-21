#!/usr/bin/env bash
# Самоподписанный сертификат для userland/node/check.mjs: cert.sh КАТАЛОГ
set -euo pipefail
mkdir -p "$1"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=node.test \
    -addext subjectAltName=DNS:node.test,IP:127.0.0.1 -keyout "$1/key.pem" -out "$1/cert.pem" 2>/dev/null
