SHELL := /bin/sh
TT_VERSION ?= 1.0.41
# Git ref to build the endpoint from. Empty uses Dockerfile default (e93c90f).
# Pass explicitly to override.
TT_REF ?=
TT_REF_ARG := $(if $(TT_REF),--build-arg TT_REF=$(TT_REF),)
IMAGE ?= tt-panel:$(TT_VERSION)

.PHONY: help build up down logs shell restart-endpoint sighup-endpoint validate-config go-test go-vet go-fmt-check go-vuln ci deeplink preflight check-config backup restore

help:
	@echo "preflight         host-side checks before 'up' (two IPs must exist here)"
	@echo "build             build the image"
	@echo "up / down         start / stop the stack"
	@echo "check-config      validate the environment inside the image"
	@echo "logs              follow container logs"
	@echo "shell             shell into the running container"
	@echo "restart-endpoint  s6-svc -r (drops live tunnels)"
	@echo "sighup-endpoint   SIGHUP: reload hosts.toml only (tunnels survive)"
	@echo "validate-config   dry-run parse of the live config"
	@echo "deeplink          print the bootstrap user's tt:// link"
	@echo "go-test / go-vet  panel checks"

build:
	docker buildx build \
	  --build-arg TT_VERSION=$(TT_VERSION) \
	  $(TT_REF_ARG) \
	  -t $(IMAGE) --load .

# Host-side checks: publish addresses can't be verified inside the container
preflight:
	@set -eu; \
	. ./.env; \
	topology=$${PANEL_TOPOLOGY:-dual-ip}; \
	echo "  topology: $$topology"; \
	fail=0; \
	case "$$topology" in \
	  dual-ip)   vars="TT_LISTEN_IP PANEL_LISTEN_IP";; \
	  shared-ip) vars="TT_LISTEN_IP";; \
	  *) echo "  ✗ PANEL_TOPOLOGY=$$topology must be dual-ip or shared-ip"; exit 1;; \
	esac; \
	for var in $$vars; do \
	  eval "ip=\$$$$var"; \
	  if [ -z "$$ip" ]; then echo "  ✗ $$var is not set"; fail=1; continue; fi; \
	  if ip -o addr show 2>/dev/null | grep -qw "$$ip" || \
	     ifconfig 2>/dev/null | grep -qw "$$ip"; then \
	    echo "  ✓ $$var=$$ip is present on this host"; \
	  else \
	    echo "  ✗ $$var=$$ip is NOT on this host — docker will fail with 'cannot assign requested address'"; \
	    fail=1; \
	  fi; \
	done; \
	if [ "$$topology" = shared-ip ]; then \
	  if [ -n "$${PANEL_LISTEN_IP:-}" ] && [ "$${PANEL_LISTEN_IP}" != "$${TT_LISTEN_IP}" ]; then \
	    echo "  ✗ PANEL_LISTEN_IP=$$PANEL_LISTEN_IP must be empty or equal to TT_LISTEN_IP under shared-ip"; \
	    fail=1; \
	  fi; \
	  for var in PANEL_PUBLISH_IP ACME_PANEL_PUBLISH_IP; do \
	    eval "ip=\$$$$var"; \
	    case "$$ip" in \
	      127.*|::1) ;; \
	      "") echo "  ✗ $$var is unset — under shared-ip it must be 127.0.0.1, or compose will try to publish"; \
	          echo "    the panel on the same address:port as the endpoint and fail with 'port is already allocated'"; \
	          fail=1;; \
	      *)  echo "  ✗ $$var=$$ip is not a loopback address — under shared-ip the panel's own listener is"; \
	          echo "    break-glass only and must not be published to a routable address"; \
	          fail=1;; \
	    esac; \
	  done; \
	fi; \
	[ "$$fail" = 0 ] || exit 1
	@echo "  preflight OK"

check-config:
	docker compose run --rm --entrypoint /usr/local/bin/panel panel check-config

up: preflight
	docker compose up -d

down:
	docker compose down

logs:
	docker compose logs -f panel

shell:
	docker compose exec panel /bin/sh

# s6-overlay installs into /command, not on docker exec's PATH
S6 := /command

# Drops live tunnels
restart-endpoint:
	docker compose exec panel $(S6)/s6-svc -r /run/service/trusttunnel

# hosts.toml only — tunnels survive. Requires validate-config first: malformed
# hosts.toml panics the endpoint and starts a restart loop.
sighup-endpoint: validate-config
	docker compose exec panel $(S6)/s6-svc -h /run/service/trusttunnel

status:
	docker compose exec panel $(S6)/s6-svstat /run/service/trusttunnel

# Paths resolved relative to CWD (config dir)
validate-config:
	docker compose exec panel sh -c \
	  'cd /trusttunnel_endpoint && trusttunnel_endpoint vpn.toml hosts.toml \
	     -c "$${TT_M1_USER:-m1user}" -a "$${TT_HOSTNAME:-localhost}" -f toml >/dev/null' \
	  && echo "config OK"

deeplink:
	docker compose exec panel sh -c \
	  'cd /trusttunnel_endpoint && trusttunnel_endpoint vpn.toml hosts.toml \
	     -c "$${TT_M1_USER:-m1user}" -a "$${TT_HOSTNAME:-localhost}" -f deeplink'

# Unit tests only; DB-backed tests self-skip
go-test:
	cd panel && go test ./...

# Full suite with integration tests. -p 1 required: store and reconcile packages
# share one database and TRUNCATE it, causing parallel clobbering.
go-test-integration:
	docker rm -f tt-test-pg >/dev/null 2>&1 || true
	docker run -d --name tt-test-pg -e POSTGRES_PASSWORD=testpw -e POSTGRES_DB=ttpanel \
	  -e POSTGRES_USER=ttpanel -p 15432:5432 postgres:17-alpine >/dev/null
	@for i in $$(seq 1 30); do docker exec tt-test-pg pg_isready -U ttpanel >/dev/null 2>&1 && break; sleep 1; done
	cd panel && TEST_DATABASE_URL="postgres://ttpanel:testpw@localhost:15432/ttpanel?sslmode=disable" \
	  go test ./... -p 1; status=$$?; \
	  docker rm -f tt-test-pg >/dev/null 2>&1; exit $$status

go-fuzz-tomlstr:
	cd panel && go test ./internal/ttconf/ -run '^$$' -fuzz FuzzTomlBasicString -fuzztime 30s

go-vet:
	cd panel && go vet ./...

go-fmt-check:
	@out=$$(cd panel && gofmt -l .); [ -z "$$out" ] || { echo "gofmt needed:\n$$out"; exit 1; }

go-vuln:
	cd panel && go run golang.org/x/vuln/cmd/govulncheck@latest ./...

ci: go-fmt-check go-vet go-vuln go-test-integration

# Backup is encrypted with PANEL_SALT (same as database). Losing the salt means
# both live database and backups are unrecoverable.
backup:
	@ts=$$(date +%Y%m%d-%H%M%S); out="ttpanel-backup-$$ts.sql.enc"; \
	docker compose exec -T db pg_dump --no-owner --no-privileges --clean --if-exists \
	    -U "$${POSTGRES_USER:-ttpanel}" "$${POSTGRES_DB:-ttpanel}" \
	  | docker compose exec -T panel sh -c \
	      'openssl enc -aes-256-cbc -pbkdf2 -md sha256 -salt -pass env:PANEL_SALT' \
	  > "$$out"; \
	echo "wrote $$out"

restore:
	@[ -n "$(FILE)" ] || { echo "usage: make restore FILE=<backup.sql.enc>"; exit 1; }
	docker compose exec -T panel sh -c \
	    'openssl enc -d -aes-256-cbc -pbkdf2 -md sha256 -pass env:PANEL_SALT' < "$(FILE)" \
	  | docker compose exec -T db psql -U "$${POSTGRES_USER:-ttpanel}" "$${POSTGRES_DB:-ttpanel}"
