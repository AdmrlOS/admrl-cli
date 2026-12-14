# admrl build tools: Debian 13 with exactly the userspace tools the standalone
# assembler runs (it checks their versions again at start) and python3 for the
# device tree SDK of `admrl board check`. admrl builds this image on the
# user's machine; it holds no Admiral code: the assembler binary is mounted
# read-only at run time. The base is pinned by digest and the packages by a
# snapshot.debian.org date, so every machine builds the same image. apt
# verifies the snapshot's signed Release files (plain http needs no CA
# certificates before they are installed).
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN printf '%s\n' \
      'deb http://snapshot.debian.org/archive/debian/20261201T000000Z trixie main' \
      'deb http://snapshot.debian.org/archive/debian-security/20261201T000000Z trixie-security main' \
      > /etc/apt/sources.list \
 && rm -f /etc/apt/sources.list.d/debian.sources \
 && apt-get -o Acquire::Check-Valid-Until=false update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates e2fsprogs btrfs-progs mtools xorriso fdisk \
      python3-minimal libpython3.13-stdlib \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/*
ENV MTOOLS_SKIP_CHECK=1
