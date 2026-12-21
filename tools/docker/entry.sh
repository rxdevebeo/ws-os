#!/bin/sh
# Entry point of the wsos-dev image.
#   WSOS_LIBC=musl|glibc  which Bun base to run the app on (default musl)
#   WSOS_DEBUG=1          the debug kernel: assertions, lock order and overflow
#                         checks; slower
root=${WSOS_REPO:-/opt/wsos}
case ${WSOS_LIBC:-} in
"") ;;
musl) export WSOS_BASE="$root/base" ;;
glibc) export WSOS_BASE="$root/base-glibc" ;;
*)
    echo "WSOS_LIBC: expected musl or glibc, got $WSOS_LIBC" >&2
    exit 2
    ;;
esac
case ${WSOS_DEBUG:-0} in
0 | "") ;;
*) export WSOS_KERNEL="$root/kernel/wsos-kernel-debug" ;;
esac
id -un >/dev/null 2>&1 || echo "wsos:x:$(id -u):$(id -g):wsos:${HOME:-/app}:/bin/sh" >>/etc/passwd
exec "$root/bin/wsos" "$@"
