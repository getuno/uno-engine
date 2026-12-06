# uno-vmm build stand in a container (docs/LINUX_HOST.md, Docker stand): Ubuntu 24.04 with the
# apt packages the earlier test stand had, plus QEMU 11.1.2 built from source into /opt/uno/qemu-11.1.2
# (scripts/linux/install-qemu.sh, sha256 + PGP as on the server). Rust, Python and the Microkit SDK are
# NOT in the image: run.sh installs them into the mounted $HOME/opt on first use (install-rust.sh,
# install-python.sh, make deps), so cargo's registry and the toolchains survive between containers.
# Build context: scripts/linux (run.sh does it):  docker build -f scripts/linux/docker/Dockerfile scripts/linux
FROM ubuntu:24.04
ARG DEBIAN_FRONTEND=noninteractive
ARG JOBS=6
# docs/LINUX_HOST.md "apt packages" (both servers) + what ubuntu:24.04 lacks against a full server
# install: perl (shasum), xz-utils, e2fsprogs (mke2fs), wget, gnupg/dirmngr (keyserver), pkg-config,
# libfdt-dev (QEMU >= 8.1 needs the system libfdt for aarch64-softmmu), libxml2-utils (xmllint: the seL4 kernel
# build), uuid-runtime (uuidgen), file, less, procps.
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential clang lld libclang1-18 cmake ninja-build device-tree-compiler mtools cpio acpica-tools \
      git curl wget gnupg dirmngr ca-certificates patch python3 python3-venv perl xz-utils bzip2 file less procps \
      zlib1g-dev libssl-dev libelf-dev bc golang-go \
      libglib2.0-dev libpixman-1-dev libslirp-dev libfdt-dev pkg-config flex bison dosfstools gdisk e2fsprogs tmux \
      libxml2-utils uuid-runtime \
    && rm -rf /var/lib/apt/lists/*
# QEMU 11.1.2 (aarch64-softmmu, x86_64-softmmu, slirp) -> /opt/uno/qemu-11.1.2, by the stand's own script.
# ROOT for the script is /tmp/uno (its ../..): downloads land in /tmp/uno/vendor/_downloads and are removed.
COPY lib.sh install-qemu.sh /tmp/uno/scripts/linux/
RUN mkdir -p /opt/uno && UNO_OPT=/opt/uno JOBS=$JOBS sh /tmp/uno/scripts/linux/install-qemu.sh \
    && rm -rf /tmp/uno && /opt/uno/qemu-11.1.2/bin/qemu-system-x86_64 --version | head -1
# hw-check (scripts/hw/test-grub-gen.sh) needs grub-script-check: grub-common, in its own layer after the QEMU
# build so that adding a tool does not rebuild QEMU (28.10: make hw-batch-next built all 8 images and failed here).
RUN apt-get update && apt-get install -y --no-install-recommends grub-common && rm -rf /var/lib/apt/lists/*
# Secure Boot checks (make mok-test-key, efi-sign, efi-sb-vars, efi-sb-test): openssl, sbsign/sbverify, OVMF, virt-fw-vars
RUN apt-get update && apt-get install -y --no-install-recommends openssl sbsigntool ovmf python3-virt-firmware \
    && rm -rf /var/lib/apt/lists/*
# a home for whatever uid run.sh starts us with (it bind-mounts the real one over this)
RUN mkdir -p /home/build /work && chmod 1777 /home/build /work
ENV HOME=/home/build LANG=C.UTF-8
WORKDIR /work
