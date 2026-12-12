# Ciphy build/quality entry points. `make verify` is the full local gate;
# CI runs the same underlying commands (see .github/workflows/).
GO ?= go
BIN_DIR ?= dist

.PHONY: all build test race vet fmt lint quality verify security release-check install clean check

all: build

build:
	$(GO) build ./...

test:
	$(GO) test ./...

race:
	$(GO) test -race ./internal/... ./tests/...

vet:
	$(GO) vet ./...

fmt:
	gofmt -l -w ./cmd ./internal ./tests ./benchmarks

lint:
	@if command -v golangci-lint >/dev/null 2>&1; then golangci-lint run ./...; \
	else echo "golangci-lint NOT VERIFIED: binary not on PATH"; exit 1; fi

quality:
	$(GO) run ./cmd/ciphers quality --quick

verify:
	$(GO) run ./cmd/ciphers quality --full

security:
	$(GO) run ./cmd/ciphers quality --security

release-check:
	bash scripts/release-check.sh

install:
	$(GO) build -o $(HOME)/.local/bin/ciphers ./cmd/ciphers
	$(GO) build -o $(HOME)/.local/bin/cipherserver ./cmd/cipherserver

check: vet test

clean:
	rm -rf $(BIN_DIR) quality/reports/latest
