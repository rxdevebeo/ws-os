# wsos-dev image: QEMU, a prebuilt WS-OS kernel, the Bun base and the wsos
# command. App development without Rust or building the kernel and base.
#
#   docker run --rm -it --device /dev/kvm --user "$(id -u):$(id -g)" \
#       -e HOME=/app -v "$PWD:/app" -p 3000:3000 -p 2222:22 \
#       wsos-dev dev --manifest wsos.toml
#
# Guest ports are published unshifted (WSOS_PORT_OFFSET=0) on 0.0.0.0 of the
# container: -p HOST:GUEST_PORT. Development keys and the volume live in
# /app/.wsos (the project directory); the image has none. Without /dev/kvm
# QEMU runs on TCG, several times slower.
# -e WSOS_LIBC=glibc takes the glibc base, -e WSOS_DEBUG=1 the debug kernel.
# The build context is the directory tools/docker-image.sh prepares.
# The digest pins the base; update it together with the tag's new release.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

RUN export DEBIAN_FRONTEND=noninteractive \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        qemu-system-x86 qemu-utils seabios openssh-client curl python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY opt/wsos /opt/wsos
# docker run --user UID:GID keeps .wsos owned by the project owner, but such a
# user has no /etc/passwd entry and ssh refuses to run without one ("No user
# exists for uid"). The entry point adds it (tools/docker/entry.sh); /etc/passwd is world-writable,
# which is fine for a development image, not for deployment.
RUN ln -s /opt/wsos/bin/wsos /usr/local/bin/wsos \
    && chmod 0666 /etc/passwd

ENV WSOS_REPO=/opt/wsos \
    WSOS_KERNEL=/opt/wsos/kernel/wsos-kernel \
    WSOS_IMAGE_TOOL=/opt/wsos/bin/wsos-image \
    WSOS_BASE=/opt/wsos/base \
    WSOS_LISTEN=0.0.0.0 \
    WSOS_PORT_OFFSET=0 \
    WSOS_TARGET_DIR=/tmp/wsos-target

WORKDIR /app
ENTRYPOINT ["/opt/wsos/bin/wsos-entry"]
CMD ["help"]
