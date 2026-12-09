# Developer shortcuts. CI runs the same commands (.github/workflows/ci.yml).
#
#   make build       ./spoor for this machine
#   make test        Go tests (race detector) and npm launcher tests
#   make lint        gofmt, go vet, shellcheck
#   make snapshot    GoReleaser snapshot (archives, .deb, .rpm, SBOMs) into dist/, nothing signed or published
#   make docker      the container image spoor:dev
#   make npm-pack    npm packages from dist/ into dist/npm/*.tgz (after make snapshot)
#   make scripts-test  scripts/run.sh and install.sh against a fake release (after make snapshot)
#   make fp-test     false-positive integration test on clean debian:12, ubuntu:24.04, rockylinux:9, almalinux:9

GO ?= go
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
GORELEASER_IMAGE ?= goreleaser/goreleaser:v2.20.5
SHELLCHECK_IMAGE ?= koalaman/shellcheck:v0.12.0
DOCKER_IMAGE ?= spoor:dev
FP_IMAGES ?= debian:12 ubuntu:24.04 rockylinux/rockylinux:9 almalinux:9
SHELL_SCRIPTS := scripts/*.sh packaging/*.sh .github/scripts/*.sh test/integration/*.sh

.PHONY: all build test go-test npm-test lint fmt vet shellcheck snapshot docker npm-build npm-pack scripts-test fp-test clean

all: lint test build

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o spoor ./cmd/spoor

test: go-test npm-test

go-test:
	$(GO) test -race ./...

npm-test:
	node --test npm/test/*.test.mjs

lint: fmt vet shellcheck

fmt:
	@out=$$(gofmt -l $$(git ls-files '*.go' 2>/dev/null || find . -name '*.go' -not -path './dist/*')); \
	if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet:
	$(GO) vet ./...

shellcheck:
	docker run --rm --name spoor-test-shellcheck-$$$$ --label spoor-test=1 -v "$(CURDIR):/src:ro" -w /src $(SHELLCHECK_IMAGE) -s sh $(SHELL_SCRIPTS)

# Runs GoReleaser in its container as the current user; Go caches are kept in SNAPSHOT_CACHE.
SNAPSHOT_CACHE ?= $(HOME)/.cache/spoor-snapshot
snapshot:
	mkdir -p "$(SNAPSHOT_CACHE)"
	docker run --rm --name spoor-test-snapshot-$$$$ --label spoor-test=1 -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e GOCACHE=/cache/go-build -e GOMODCACHE=/cache/go-mod \
		-v "$(SNAPSHOT_CACHE):/cache" -v "$(CURDIR):/src" -w /src $(GORELEASER_IMAGE) release --snapshot --clean --skip=sign,publish

docker:
	docker build --build-arg VERSION=$(VERSION) -t $(DOCKER_IMAGE) .

npm-build:
	node npm/build.mjs --dist dist

npm-pack: npm-build
	for d in dist/npm/spoor-linux-x64 dist/npm/spoor-linux-arm64 dist/npm/spoor-cli; do \
		(cd $$d && npm pack --pack-destination ..) || exit 1; \
	done
	@ls -l dist/npm/*.tgz

scripts-test:
	scripts/test-release-scripts.sh dist

fp-test:
	@for img in $(FP_IMAGES); do \
		echo "== $$img"; test/integration/run.sh "$$img" || exit 1; \
	done

clean:
	rm -rf dist spoor cover.out
