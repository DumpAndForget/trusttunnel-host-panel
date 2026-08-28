# Endpoint source patches

Every `*.patch` file in this directory is applied to the upstream
[TrustTunnel](https://github.com/TrustTunnel/TrustTunnel) source tree during the
Docker build (Stage 2, `tt-build`), **in lexical filename order**, from the
workspace root:

```sh
patch -p1 < patches/<name>.patch
```

An empty directory (just this README and `.gitkeep`) is a no-op — the build
produces a stock upstream binary.

## What is carried, and why

A patch in a build pipeline that nobody remembers the purpose of is a patch
nobody dares delete. This one exists for the `shared-ip` topology; a `dual-ip`
deployment does not need it, and carries it only so one image serves both.

| Patch | What it changes | Why it is not optional under `shared-ip` |
|---|---|---|
| `0002-reverse-proxy-forwarded-for.patch` | Sets `X-Forwarded-For` on the reverse-proxy hop from the address the endpoint observed | The origin is reached over a fresh loopback connection per stream, so every request otherwise looks like `127.0.0.1`. The panel's per-IP rate limiter would collapse to one global bucket — any single source could hold the panel at the stock `500` for everyone, admin included — and every session would record `127.0.0.1`. It **overwrites** and, when the address is unknown, **removes** the header, so a client-supplied value can never survive the hop. |

It ships its own upstream tests (`lib/src/reverse_proxy.rs`) — the reason the
security claim above is an assertion rather than an intention. The same build arg
also runs upstream's `tcp_forwarder.rs` cases for the fix that replaced the
retired `0001` (below), since the panel's origin now depends on them. They are **not**
run by a default build, which would pay for compiling the workspace's test
profile on every image. Run them when you bump `TT_REF`, which is when a patch
can still apply cleanly and no longer mean what it meant:

```sh
docker buildx build --build-arg TT_RUN_PATCH_TESTS=1 --target tt-build .
```

## Conventions

- **Name files `NNNN-short-description.patch`** (`0001-…`, `0002-…`) so the
  apply order is explicit and stable.
- Generate `-p1` patches from a checkout of the upstream repo, e.g.

  ```sh
  git clone https://github.com/TrustTunnel/TrustTunnel
  cd TrustTunnel && git checkout e93c90f      # match TT_REF
  # ...edit...
  git diff > /path/to/patches/0003-fix-thing.patch
  ```

  `git format-patch` output works too — `patch -p1` ignores the mail headers.
- A patch that fails to apply **fails the build** (no fuzzing, no partial
  apply). Regenerate the patch against the ref you are building (`TT_REF`, whose
  Dockerfile default is the pinned commit below) whenever you bump the version.
- **Numbers are never reused.** The sequence starts at `0002` because `0001` was
  retired, not because a file is missing — see below.

## What gets built

The build clones `TT_REPO_URL` at `TT_REF`, applies these patches, then runs
`cargo build --release` and installs `trusttunnel_endpoint` and `setup_wizard`
into the image.

`TT_REF` defaults to upstream commit
[`e93c90f`](https://github.com/TrustTunnel/TrustTunnel/commit/e93c90fa379ce8df66f96084d6899a31a2cde9a8)
— **not** the `v${TT_VERSION}` tag. That commit is v1.0.41 plus upstream's fix
for [#138](https://github.com/TrustTunnel/TrustTunnel/issues/138), and it is
pinned by full SHA so the build stays reproducible even as the branch moves.

## Retired: `0001-reverse-proxy-private-dest.patch`

It made the reverse-proxy origin reachable when
`allow_private_network_connections = false`, by exempting operator-configured
destinations — and only those — from the guard that keeps client traffic off the
private network. Without it the endpoint refuses to connect to the panel's
`127.0.0.1:8445` origin, and the only stock workaround, turning the guard off,
would open the private network to **every tunnel client**.

Upstream fixed this in `e93c90f` (issue #138, CHANGELOG `[Unreleased]`) with a
`TcpForwarder::new_for_configured_destination()` constructor that `reverse_proxy.rs`
uses instead of `TcpForwarder::new()` — a different mechanism, the same
separation of operator-configured destinations from client-initiated ones. The
patch was removed when `TT_REF` was pinned to that commit; it does not apply to
it, and would be redundant if it did.

**This is the only reason the build is pinned past a release tag.** No release
carries the fix as of v1.0.41 (2026-04-30). When one does, the pin can go back to
`TT_REF=` (empty ⇒ `v${TT_VERSION}`) — bump `TT_VERSION`, re-verify `0002` still
applies to the new tag, and that is the whole change. Until then, building a
stock release tag means restoring `0001` from git history
(`git log --diff-filter=D -- patches/0001-reverse-proxy-private-dest.patch`), or
the panel is unreachable under `shared-ip`.
