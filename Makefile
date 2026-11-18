BIN      := bin/warden
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS  := -s -w -X main.version=$(VERSION)
export CGO_ENABLED=0

.PHONY: build test vet lint cross itest smoke replay clean

build:
	go build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN) ./cmd/warden

test:
	go test -race -count=1 ./...

vet:
	go vet ./...
	GOOS=linux go vet ./...

lint:
	golangci-lint run

cross:
	GOOS=linux GOARCH=amd64 go build -trimpath -ldflags '$(LDFLAGS)' -o dist/warden-linux-amd64 ./cmd/warden
	GOOS=linux GOARCH=arm64 go build -trimpath -ldflags '$(LDFLAGS)' -o dist/warden-linux-arm64 ./cmd/warden

# Linux integration tests for the nftables actuator (needs docker/orbstack).
itest:
	docker build -f deploy/docker/Dockerfile.itest -t warden-itest .
	docker run --rm --privileged warden-itest

# Two-process end-to-end smoke test with real nftables (needs docker/orbstack).
smoke:
	docker build -f deploy/docker/Dockerfile.itest -t warden-itest .
	docker run --rm --privileged warden-itest bash deploy/docker/smoke.sh

# Demo: replay the sample logs.
replay: build
	./$(BIN) replay -c testdata/replay.yaml --now 2026-11-18T12:00:00Z testdata/auth.log testdata/access.log:nginx testdata/auth-repeat.log:sshd

clean:
	rm -rf bin dist
