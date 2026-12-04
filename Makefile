BIN      := bin/warden
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS  := -s -w -X main.version=$(VERSION)
export CGO_ENABLED=0

NUCLEI_TEMPLATES ?= v10.5.1

# Curated YARA sets vendored by `make yara-packs` (I7c): source, GitHub
# repo, pinned commit, sha256 of GitHub's archive of that commit, pack file.
YARA_SETS := \
	signature-base,Neo23x0/signature-base,78d979eef87786a613659ee82e55abdd45572a78,220deb5fa03b7b44698062817b85c98cb021a89004080ef4e3db14611f9e1f73,yara-signature-base \
	reversinglabs,reversinglabs/reversinglabs-yara-rules,e0a0be54aa1e11ccfd6854e4f19e9476f328fd84,0fd2319ed56875772fe843e542520ca4c84e91c72857ed1ac3274a8685ebb4a3,yara-reversinglabs-linux \
	bartblaze,bartblaze/Yara-rules,5cc871d82361de8a80d387ec8bbd01fe4258b4a9,3909a4851941b04580bd45df823eb0b5912cd430467603cc5f33284e2655c758,yara-bartblaze

# Release architectures, from release-facts.env (the one list).
ARCHES   := $(shell . ./release-facts.env && echo $$WARDEN_ARCHES)

.PHONY: demo-v0.3 demo-mvp cve-pack yara-packs build build-ui web web-check gen-types check-types dev dev-live dev-claude test vet lint cross itest smoke vm-lab vm-lab-matrix vm-lab-upgrade vm-lab-kit vm-lab-destroy replay clean corpus notices check-notices vpsapps-tail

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

# THIRD_PARTY_NOTICES: the licences of the Go modules in the release binary,
# the dashboard's npm packages and the bundled data. Needs the Go module
# cache and web/node_modules, so vet and test don't run it.
notices:
	sh scripts/third-party-notices.sh THIRD_PARTY_NOTICES

# Fails when THIRD_PARTY_NOTICES is out of date.
check-notices:
	@mkdir -p tmp
	sh scripts/third-party-notices.sh tmp/THIRD_PARTY_NOTICES
	diff -u THIRD_PARTY_NOTICES tmp/THIRD_PARTY_NOTICES

web-check:
	cd web && pnpm install --frozen-lockfile && pnpm lint && pnpm typecheck && pnpm test

# The dev config: testdata/dev.yaml as a conf.d layer, under
# testdata/dev-llm.yaml when .env sets ANTHROPIC_API_KEY (chat and agent on
# Claude; warden.yaml wins over conf.d). The dev targets export .env, so
# TYPESAFE_API_KEY turns on the Jev scorer too. testdata/dev.yaml itself
# stays offline: the e2e tests and local-ci use it.
DEV_CFG = tmp/dev-cfg/warden.yaml
DEV_ENV = set -a; [ ! -f .env ] || . ./.env; set +a

dev-config:
	@mkdir -p tmp/dev-cfg/conf.d tmp/dev-cfg/packs tmp/dev/www/uploads && cp testdata/dev.yaml tmp/dev-cfg/conf.d/00-dev.yaml
	@sed "s|@REPO@|$(CURDIR)|g" testdata/dev-host.yaml > tmp/dev-cfg/conf.d/10-host.yaml && cp packs/yara-webshells.yaml tmp/dev-cfg/packs/
	@sed "s|@REPO@|$(CURDIR)|g" testdata/dev-intel.yaml > tmp/dev-cfg/conf.d/20-intel.yaml
	@cp testdata/dev-www/index.php tmp/dev/www/index.php && cp testdata/dev-www/shell.php.txt tmp/dev/www/uploads/shell.php
	@$(DEV_ENV); if [ -n "$${ANTHROPIC_API_KEY:-}" ]; then \
		cp testdata/dev-llm.yaml $(DEV_CFG); echo "dev: chat and agent on Claude (ANTHROPIC_API_KEY from .env)"; \
	else echo "{}" > $(DEV_CFG); echo "dev: no ANTHROPIC_API_KEY in .env; chat and agent use the offline script"; fi
	@$(DEV_ENV); if [ -n "$${TYPESAFE_API_KEY:-}" ]; then echo "dev: Jev scorer on (TYPESAFE_API_KEY from .env)"; \
	else echo "dev: no TYPESAFE_API_KEY in .env; the Jev scorer stays idle"; fi
	@if [ -x ./$(BIN) ]; then ./$(BIN) intel update -c $(DEV_CFG) >/dev/null && echo "dev: sample intel lists loaded (Intel page)"; fi

# Dashboard over replayed sample data on http://127.0.0.1:9478 (token is printed).
dev: build-ui dev-config
	$(DEV_ENV); ./$(BIN) replay -c $(DEV_CFG) --now 2026-11-18T12:00:00Z --serve 127.0.0.1:9478 \
		testdata/auth.log testdata/access.log:nginx testdata/auth-repeat.log:sshd

# A real daemon tailing tmp/dev/*.log while a script appends synthetic attack
# traffic, so the dashboard updates live. Dry-run actuator; nothing is blocked.
# Once it is up, one YARA scan and one host audit fill the Posture page.
dev-live: build-ui dev-config
	mkdir -p tmp/dev
	@echo "dashboard: http://127.0.0.1:9478  (login token: $${WARDEN_WEB_TOKEN:-local-dev-token-0123456789})"
	$(DEV_ENV); WARDEN_WEB_TOKEN=$${WARDEN_WEB_TOKEN:-local-dev-token-0123456789} sh -c \
		'scripts/dev-traffic.sh tmp/dev & trap "kill $$!" EXIT INT TERM; \
		(sleep 3; ./$(BIN) scan --submit -c $(DEV_CFG); ./$(BIN) ctl -c $(DEV_CFG) audit >/dev/null) & \
		./$(BIN) daemon -c $(DEV_CFG)'

# Kept for habit: make dev now uses Claude whenever .env has the key.
dev-claude: dev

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

# Regenerate deploy/rarecloud/warden-vpsapps-tail.sh, the vps-apps recipe
# tail, from warden-bootstrap.sh.
vpsapps-tail:
	sh scripts/render-vpsapps-tail.sh > deploy/rarecloud/warden-vpsapps-tail.sh.tmp
	mv deploy/rarecloud/warden-vpsapps-tail.sh.tmp deploy/rarecloud/warden-vpsapps-tail.sh

# Regenerate traffic corpora for rule tests: Nuclei and OWASP CRS attacks, a
# benign WordPress crawl (Docker, Go, network). CORPUS_SETS picks sets.
corpus:
	sh scripts/corpus.sh

# Regenerate packs/nuclei-cves.yaml from the pinned nuclei-templates release
# (downloads it; the benign corpus drops paths real sites serve).
# The vendored third-party YARA packs (packs/yara-*.yaml but yara-webshells).
# Each archive is checked against its pinned sha256 before it is unpacked;
# the rules are read, never run.
yara-packs: build
	@set -e; for s in $(YARA_SETS); do \
		set -- $$(echo "$$s" | tr , ' '); name=$$1 repo=$$2 ref=$$3 sum=$$4 out=$$5; \
		dir="tmp/yara/$$name"; rm -rf "$$dir"; mkdir -p "$$dir"; \
		curl -fsSL -o "$$dir.tar.gz" "https://codeload.github.com/$$repo/tar.gz/$$ref"; \
		got=$$( (command -v sha256sum >/dev/null && sha256sum "$$dir.tar.gz" || shasum -a 256 "$$dir.tar.gz") | cut -d' ' -f1); \
		[ "$$got" = "$$sum" ] || { echo "$$name: archive sha256 $$got, pinned $$sum" >&2; exit 1; }; \
		tar -xzf "$$dir.tar.gz" -C "$$dir" --strip-components 1; \
		./$(BIN) packs gen yara --source "$$name" --dir "$$dir" --ref "$$ref" --out "packs/$$out.yaml"; \
	done
	rm -rf tmp/yara

cve-pack: build
	rm -rf tmp/nuclei-templates && mkdir -p tmp/nuclei-templates
	curl -fsSL "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/$(NUCLEI_TEMPLATES).tar.gz" | \
		tar -xz -C tmp/nuclei-templates --strip-components 1
	./$(BIN) packs gen nuclei --templates tmp/nuclei-templates --release $(NUCLEI_TEMPLATES) \
		--benign testdata/corpus/benign-wordpress.log.gz --out packs/nuclei-cves.yaml
	rm -rf tmp/nuclei-templates
