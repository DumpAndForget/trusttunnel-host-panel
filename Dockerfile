# syntax=docker/dockerfile:1.7
# TrustTunnel Host Panel: endpoint (built from source + patches), panel (Go),
# certbot, s6-overlay supervision

ARG GO_VERSION=1.26
ARG RUST_VERSION=1
ARG DEBIAN_SUITE=bookworm
ARG TT_VERSION=1.0.41
# Git ref to build from. Empty = v${TT_VERSION} tag. This commit includes
# TrustTunnel#138 fix needed for shared-ip; move to tag when released.
ARG TT_REF=e93c90fa379ce8df66f96084d6899a31a2cde9a8
ARG S6_OVERLAY_VERSION=3.2.0.2


########################################
# Stage 1: panel (Go)
########################################
FROM golang:${GO_VERSION}-${DEBIAN_SUITE} AS panel-build

WORKDIR /src
COPY panel/go.mod panel/go.su[m] ./
RUN go mod download
COPY panel/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/panel ./cmd/panel


########################################
# Stage 2: build the endpoint from source
########################################
# Clone and build upstream, applying local patches (./patches/*.patch).
FROM rust:${RUST_VERSION}-${DEBIAN_SUITE} AS tt-build

ARG TT_VERSION
ARG TT_REF
ARG TT_COMMIT
ARG TT_REPO_URL=https://github.com/TrustTunnel/TrustTunnel.git

# The TLS/QUIC crates (ring, aws-lc-rs, openssl-sys, …) build vendored native
# code and need a C toolchain, cmake, perl and pkg-config. The `rust` image
# already ships gcc + git.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      git patch cmake clang pkg-config perl libssl-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
# TT_REF defaults to v${TT_VERSION}. TT_COMMIT (optional) pins exact commit.
RUN set -eux; \
    ref="${TT_REF:-v${TT_VERSION}}"; \
    echo "==> cloning ${TT_REPO_URL} @ ${ref}"; \
    git init -q .; \
    git remote add origin "${TT_REPO_URL}"; \
    git fetch -q --depth 1 origin "${ref}"; \
    git checkout -q --detach FETCH_HEAD; \
    head="$(git rev-parse HEAD)"; \
    echo "==> checked out ${head}"; \
    if [ -n "${TT_COMMIT:-}" ] && [ "${head}" != "${TT_COMMIT}" ]; then \
      echo "FATAL: checked-out ${head} != pinned TT_COMMIT ${TT_COMMIT}" >&2; \
      exit 1; \
    fi

# Patches applied in lexical order (0001-*.patch, 0002-*.patch, etc.)
COPY patches/ /patches/
RUN set -eux; \
    patches="$(find /patches -maxdepth 1 -name '*.patch' | sort)"; \
    # NNNN- prefix enforced: unnumbered files get applied twice if renamed.
    for p in ${patches}; do \
      b="$(basename "${p}")"; \
      case "${b}" in \
        [0-9][0-9][0-9][0-9]-*) ;; \
        *) echo "FATAL: patches/${b} must be named NNNN-description.patch." >&2; \
           echo "       Unnumbered files make the apply order ambiguous, and a leftover copy of a" >&2; \
           echo "       renamed patch would be applied twice. Rename or delete it." >&2; \
           exit 1 ;; \
      esac; \
    done; \
    for p in ${patches}; do \
      echo "==> applying $(basename "${p}")"; \
      # --forward: fail on already-applied or reversed patches (--batch would silently reverse security fixes)
      patch -p1 --forward --no-backup-if-mismatch < "${p}"; \
    done

# Run patch tests when TT_RUN_PATCH_TESTS=1 (doubles build time; run when bumping TT_REF)
# Filters are substrings, so this stays cheap and targeted.
ARG TT_RUN_PATCH_TESTS=0
RUN set -eux; \
    if [ "${TT_RUN_PATCH_TESTS}" = "1" ]; then \
      cargo test -p trusttunnel --lib -- \
        set_forwarded_for configured_destination private_network_disallowed \
        --nocapture; \
    else \
      echo "==> skipping patch tests (build with --build-arg TT_RUN_PATCH_TESTS=1 to run them)"; \
    fi

# Build the workspace and lift out the same two binaries the prebuilt tarball
# shipped. Cargo.lock is committed upstream, so this is deterministic unless a
# patch changes dependencies (in which case cargo updates the lock as needed).
RUN set -eux; \
    cargo build --release; \
    mkdir -p /out; \
    for b in trusttunnel_endpoint setup_wizard; do \
      src="$(find target/release -maxdepth 1 -type f -name "${b}" -print -quit)"; \
      [ -n "${src}" ] || { echo "FATAL: ${b} not produced by the build" >&2; exit 1; }; \
      install -m 0755 "${src}" "/out/${b}"; \
    done; \
    /out/trusttunnel_endpoint --version


########################################
# Stage 3: runtime
########################################
FROM debian:${DEBIAN_SUITE}-slim AS runtime

ARG S6_OVERLAY_VERSION
ARG TARGETARCH

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates certbot openssl curl xz-utils iproute2 tzdata \
 && rm -rf /var/lib/apt/lists/*

# s6-overlay: dependency ordering + `s6-svc -r` single-service restart
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) S6_ARCH=x86_64 ;; \
      arm64) S6_ARCH=aarch64 ;; \
      *) echo "FATAL: unsupported TARGETARCH=${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    base="https://github.com/just-containers/s6-overlay/releases/download/v${S6_OVERLAY_VERSION}"; \
    curl -fsSL --retry 3 -o /tmp/s6-noarch.tar.xz "${base}/s6-overlay-noarch.tar.xz"; \
    curl -fsSL --retry 3 -o /tmp/s6-arch.tar.xz   "${base}/s6-overlay-${S6_ARCH}.tar.xz"; \
    tar -C / -Jxpf /tmp/s6-noarch.tar.xz; \
    tar -C / -Jxpf /tmp/s6-arch.tar.xz; \
    rm -f /tmp/s6-noarch.tar.xz /tmp/s6-arch.tar.xz

COPY --from=tt-build    /out/trusttunnel_endpoint /usr/local/bin/trusttunnel_endpoint
COPY --from=tt-build    /out/setup_wizard         /usr/local/bin/setup_wizard
COPY --from=panel-build /out/panel                /usr/local/bin/panel

COPY docker/s6-rc.d/  /etc/s6-overlay/s6-rc.d/
COPY docker/scripts/  /usr/local/lib/tt-panel/
COPY docker/fixtures/ /usr/local/share/tt-panel/fixtures/

# ACME webroot, shared between the challenge responder and certbot --webroot.
RUN mkdir -p /var/www/acme/.well-known/acme-challenge

RUN chmod -R 0755 /usr/local/lib/tt-panel \
 && find /etc/s6-overlay/s6-rc.d -name run -o -name up | xargs -r chmod 0755

# Endpoint config + generated TOML live here; certs under /etc/letsencrypt.
WORKDIR /trusttunnel_endpoint
VOLUME ["/trusttunnel_endpoint", "/etc/letsencrypt"]

# tcp+udp: endpoint.  8444: panel TLS.  80: ACME HTTP-01.
EXPOSE 8443/tcp 8443/udp 8444/tcp 80/tcp

ENV S6_KEEP_ENV=1 \
    S6_BEHAVIOUR_IF_STAGE2_FAILS=2 \
    S6_CMD_WAIT_FOR_SERVICES_MAXTIME=0

ENTRYPOINT ["/init"]
