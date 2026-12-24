# check=skip=FromPlatformFlagConstDisallowed
# wsos-dev image: QEMU, a prebuilt WS-OS kernel, the Bun base and the wsos
# command. Everything is built inside: the machine needs only Docker, on Linux,
# macOS or Windows. From the repository:
#
#   docker build -t wsos-dev -f tools/docker/Dockerfile .
#
# From nothing to an answering app, then your own project:
#
#   docker run --rm -it -e HOME=/app -v "$PWD:/app" -p 3000:3000 wsos-dev try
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
# For wsos on the host itself (docs/technical/OPERATIONS.md), the kernel and the
# Bun base as files:
#
#   docker build -f tools/docker/Dockerfile --target artifacts -o DIR .
#
# tools/docker-image.sh build passes a stage built on the host instead of the
# "staged" one below. The digest pins the base; update it together with the tag's new release.
FROM --platform=linux/amd64 debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS system

# The kernel, the bases and the commands from the sources. The toolchain is the
# one rust-toolchain.toml names; downloads are checked against pinned sums.
FROM system AS staged
RUN export DEBIAN_FRONTEND=noninteractive \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        rustup gcc libc6-dev binutils python3 curl ca-certificates tzdata \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY rust-toolchain.toml ./
RUN cargo --version
COPY . .
# What the kernel calls itself: --build-arg WSOS_COMMIT=$(git rev-parse HEAD)
ARG WSOS_COMMIT= WSOS_COMMIT_DATE=
# A small machine: --build-arg CARGO_BUILD_JOBS=2
ARG CARGO_BUILD_JOBS
RUN --mount=type=cache,target=/root/.cargo/registry \
    --mount=type=cache,target=/root/.cache/wsos \
    export TLS_RS_ONLINE=1 \
    && { [ -x /root/.cache/wsos/bun-musl/bun-linux-x64-musl/bun ] || tools/fetch-musl.sh; } \
    && tools/docker-image.sh stage /staged \
    && /staged/opt/wsos/bin/wsos bundle /tmp/bun --base /staged/opt/wsos/base \
    && mv /tmp/bun.base /tmp/bun.base.components /staged/

FROM scratch AS artifacts
COPY --from=staged /staged/opt/wsos/kernel/wsos-kernel /staged/opt/wsos/image.lock /staged/bun.base /staged/bun.base.components /

FROM system
RUN export DEBIAN_FRONTEND=noninteractive \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        qemu-system-x86 qemu-utils seabios openssh-client curl python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=staged /staged/opt/wsos /opt/wsos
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
