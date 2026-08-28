# TrustTunnel Host Panel

A control panel for self-hosting a [TrustTunnel](https://trusttunnel.org) VPN endpoint. Manages users, IP rules, TLS certificates, and endpoint settings. One Docker image bundles the panel, the TrustTunnel endpoint, certbot, and supervision; Postgres holds the encrypted state.

## What It Is

A web-based management interface for a TrustTunnel VPN server. The panel:
- Creates and revokes tunnel user accounts
- Issues and auto-renews TLS certificates with zero downtime
- Manages IP-based access rules
- Generates QR codes and deep links for the mobile app
- Hides behind a generic cover page to obscure its existence

All sensitive data in the database is encrypted with a master secret.

## How to Use

Configure and start:

```bash
cp .env.example .env
# Edit .env with your settings (domain, IPs, database password, etc.)
make preflight  # Verify your network topology
make build      # Build the Docker image
make up         # Start the services
make logs       # Watch the startup log for the first admin passphrase
```

Sign in at `https://panel.<your-domain>` using the admin passphrase printed in the logs (printed once only — save it).

See [.env.example](.env.example) for all configuration options.

### Common operations

```bash
make backup                         # Encrypted database backup
make restore FILE=ttpanel-backup-….sql.enc
docker compose run --rm panel bootstrap-admin  # Create additional admin
make check-config                   # Validate all configuration
```

## How to Build

The panel is built from Go. To build and run locally:

```bash
make go-vet             # Run vet check
make go-fmt-check       # Check formatting
make go-test-integration# Run full test suite
make ci                 # Run everything CI runs
```

The Docker image bundles the panel with the TrustTunnel endpoint (built from upstream source). `make build` clones [github.com/TrustTunnel/TrustTunnel](https://github.com/TrustTunnel/TrustTunnel), applies patches, and compiles it.

## License

Apache License 2.0 — see [LICENSE](LICENSE).

The panel code and the patches under `patches/` are both Apache 2.0, the same license as upstream [TrustTunnel](https://github.com/TrustTunnel/TrustTunnel). Attributions are in [NOTICE](NOTICE).
