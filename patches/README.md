# Patches

Patches are applied to the upstream [TrustTunnel](https://github.com/TrustTunnel/TrustTunnel) source during Docker build (stage `tt-build`), in lexical filename order:

```sh
patch -p1 < patches/<name>.patch
```

## Current patches

| Patch | Purpose |
|---|---|
| `0002-reverse-proxy-forwarded-for.patch` | Sets `X-Forwarded-For` header for reverse-proxy requests. Without it, requests from `127.0.0.1` would bypass rate limiting and lose source IP in logs. |

## Conventions

- Name files `NNNN-short-description.patch` (e.g., `0002-…`, `0003-…`) for stable apply order.
- Generate `-p1` patches from the upstream repo:
  ```sh
  git clone https://github.com/TrustTunnel/TrustTunnel
  cd TrustTunnel && git checkout <TT_REF>
  # ...edit...
  git diff > /path/to/patches/NNNN-description.patch
  ```
- Patches that fail to apply fail the build. Regenerate against the current `TT_REF` when bumping versions.

## Testing patches

Run tests when bumping `TT_REF`:

```sh
docker buildx build --build-arg TT_RUN_PATCH_TESTS=1 --target tt-build .
```

## Build reference

`TT_REF` defaults to commit [`e93c90f`](https://github.com/TrustTunnel/TrustTunnel/commit/e93c90fa379ce8df66f96084d6899a31a2cde9a8) (v1.0.41 + fix for issue #138), pinned by SHA for reproducibility.
