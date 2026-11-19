BIN      := bin/warden
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS  := -s -w -X main.version=$(VERSION)
export CGO_ENABLED=0

NUCLEI_TEMPLATES ?= v10.5.1

# Release architectures, from release-facts.env (the one list).
ARCHES   := $(shell . ./release-facts.env && echo $$WARDEN_ARCHES)

.PHONY: demo-v0.3 demo-mvp cve-pack build build-ui web web-check gen-types check-types dev dev-live dev-claude test vet lint cross itest smoke vm-lab vm-lab-matrix vm-lab-upgrade vm-lab-kit vm-lab-destroy replay clean corpus

build:
	go build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN) ./cmd/warden

# Dashboard: `make web` builds the React app into internal/web/dist, and
# `make build-ui` embeds it (-tags ui). Plain `make build` needs no Node.
web:
	cd web && pnpm install --frozen-lockfile && pnpm build

build-ui: web
	go build -trimpath -tags ui -ldflags '$(LDFLAGS)' -o $(BIN) ./cmd/warden

# Regenerate the dashboard's TypeScript types from the Go structs (tygo.yaml).
TYGO := github.com/gzuidhof/tygo@v0.2.21
gen-types:
	go run $(TYGO) generate

# Fails when web/src/api/gen is out of date with the Go structs.
check-types: gen-types
	git diff --exit-code -- web/src/api/gen

web-check:
	cd web && pnpm install --frozen-lockfile && pnpm lint && pnpm typecheck && pnpm test

# Dashboard over replayed sample data on http://127.0.0.1:9478 (token is printed).
dev: build-ui
	./$(BIN) replay -c testdata/dev.yaml --now 2026-11-18T12:00:00Z --serve 127.0.0.1:9478 \
		testdata/auth.log testdata/access.log:nginx testdata/auth-repeat.log:sshd

# A real daemon tailing tmp/dev/*.log while a script appends synthetic attack
# traffic, so the dashboard updates live. Dry-run actuator; nothing is blocked.
dev-live: build-ui
	mkdir -p tmp/dev
	@echo "dashboard: http://127.0.0.1:9478  (login token: $${WARDEN_WEB_TOKEN:-local-dev-token-0123456789})"
	WARDEN_WEB_TOKEN=$${WARDEN_WEB_TOKEN:-local-dev-token-0123456789} sh -c \
		'scripts/dev-traffic.sh tmp/dev & trap "kill $$!" EXIT INT TERM; ./$(BIN) daemon -c testdata/dev.yaml'

# Same, with the real chat agent. Needs ANTHROPIC_API_KEY (read from .env if present).
dev-claude: build-ui
	sed 's/module: chat.offline/module: chat.anthropic/' testdata/dev.yaml > bin/dev-claude.yaml
	set -a; [ -f .env ] && . ./.env; set +a; \
	./$(BIN) replay -c bin/dev-claude.yaml --now 2026-11-18T12:00:00Z --serve 127.0.0.1:9478 \
		testdata/auth.log testdata/access.log:nginx testdata/auth-repeat.log:sshd

test:
	go test -race -count=1 ./...

vet:
	go vet ./...
	GOOS=linux go vet ./...

lint:
	golangci-lint run

cross:
	@test -n "$(ARCHES)" || { echo "no WARDEN_ARCHES in release-facts.env" >&2; exit 1; }
	set -e; for a in $(ARCHES); do \
		GOOS=linux GOARCH=$$a go build -trimpath -ldflags '$(LDFLAGS)' -o dist/warden-linux-$$a ./cmd/warden; \
	done

# Linux integration tests for the nftables actuator (needs docker/orbstack).
itest:
	docker build -f deploy/docker/Dockerfile.itest -t warden-itest .
	docker run --rm --privileged warden-itest

# Two-process end-to-end smoke test with real nftables (needs docker/orbstack).
smoke:
	docker build -f deploy/docker/Dockerfile.itest -t warden-itest .
	docker run --rm --privileged warden-itest bash deploy/docker/smoke.sh

# The v0.3 milestone demo on Docker: feed sets in nftables, CDN edges, a CVE
# probe with KEV, a TAXII feed and STIX sightings, CrowdSec's bouncer on the
# decisions stream, OTLP / syslog export, feed expiry. Prints PASS / FAIL.
demo-v0.3:
	deploy/demo/v0.3/run.sh

# The v0.5 MVP demo (docs/milestones/v0.5-mvp.md) on two Lima VMs: host 1 with
# nginx, php-fpm, auditd and Docker, host 2 with warden-hub. Every step checks
# its output. FAKE=1 uses chat.offline and a recorded Jev answer; without it,
# ANTHROPIC_API_KEY and TYPESAFE_API_KEY must be set.
demo-mvp:
	FAKE=$(FAKE) deploy/demo/mvp/run.sh

# Full VM (Lima) with the real systemd units: checks that the unit hardening
# applies, then brute force -> nftables ban -> unban. WARDEN_VM_DISTRO picks the
# distro (default debian-12); vm-lab-matrix runs every distro in
# release-facts.env; vm-lab-upgrade upgrades a v0.3.0 package with a ban to this
# tree's package (needs goreleaser). See docs/vm-lab.md.
vm-lab:
	scripts/vm-lab.sh all

vm-lab-matrix:
	scripts/vm-lab.sh matrix

vm-lab-upgrade:
	scripts/vm-lab.sh upgrade

# The RareCloud first-boot kit on a fresh VM: recipe, apt remove, cloud-init,
# snapshot clone (needs goreleaser). See docs/rarecloud-pilot.md.
vm-lab-kit:
	scripts/vm-lab.sh kit

vm-lab-destroy:
	scripts/vm-lab.sh destroy

# Demo: replay the sample logs.
replay: build
	./$(BIN) replay -c testdata/replay.yaml --now 2026-11-18T12:00:00Z testdata/auth.log testdata/access.log:nginx testdata/auth-repeat.log:sshd

clean:
	rm -rf bin dist internal/web/dist

# Regenerate traffic corpora for rule tests: Nuclei and OWASP CRS attacks, a
# benign WordPress crawl (Docker, Go, network). CORPUS_SETS picks sets.
corpus:
	sh scripts/corpus.sh

# Regenerate packs/nuclei-cves.yaml from the pinned nuclei-templates release
# (downloads it; the benign corpus drops paths real sites serve).
cve-pack: build
	rm -rf tmp/nuclei-templates && mkdir -p tmp/nuclei-templates
	curl -fsSL "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/$(NUCLEI_TEMPLATES).tar.gz" | \
		tar -xz -C tmp/nuclei-templates --strip-components 1
	./$(BIN) packs gen nuclei --templates tmp/nuclei-templates --release $(NUCLEI_TEMPLATES) \
		--benign testdata/corpus/benign-wordpress.log.gz --out packs/nuclei-cves.yaml
	rm -rf tmp/nuclei-templates
