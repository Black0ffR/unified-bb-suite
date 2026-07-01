BINARY  = nuclei-go
VERSION = $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
LDFLAGS = -s -w -X main.Version=$(VERSION)
GOFLAGS = CGO_ENABLED=0 GOOS=android GOARCH=arm64

.PHONY: all build cross install test test-unit test-e2e bench \
        profile profile-cpu size clean deps lint vet fmt check \
        templates-update templates-validate help

# ── Default ────────────────────────────────────────────────────────────────
all: deps build

## help: print this help
help:
	@echo "nuclei-go build targets"
	@echo ""
	@grep -E '^## ' Makefile | sed 's/## /  /'
	@echo ""
	@echo "Quick start (Termux):"
	@echo "  make deps && make install && nuclei-go update"

# ── Dependencies ───────────────────────────────────────────────────────────
## deps: download and tidy Go modules (run first in Termux)
deps:
	go mod download
	go mod tidy
	go mod verify

# ── Build ──────────────────────────────────────────────────────────────────
## build: static ARM64 binary (CGO_ENABLED=0, for Termux)
build:
	$(GOFLAGS) go build -ldflags="$(LDFLAGS)" -o $(BINARY) ./cmd/$(BINARY)

## cross: explicit cross-compile for ARM64 from any host
cross:
	$(GOFLAGS) go build -ldflags="$(LDFLAGS)" -o $(BINARY)-arm64 ./cmd/$(BINARY)

## build-debug: unstripped binary with full debug info for pprof
build-debug:
	$(GOFLAGS) go build -gcflags="all=-N -l" -o $(BINARY)-debug ./cmd/$(BINARY)

## build-amd64: build for Linux amd64 (useful for desktop testing)
build-amd64:
	CGO_ENABLED=0 GOOS=android GOARCH=amd64 \
	go build -ldflags="$(LDFLAGS)" -o $(BINARY)-amd64 ./cmd/$(BINARY)

# ── Install ────────────────────────────────────────────────────────────────
## install: build + install to $PREFIX/bin (Termux path: /data/data/com.termux/files/usr/bin)
install: build
	@DEST="$${PREFIX:-/usr/local}/bin/$(BINARY)"; \
	install -m 0755 $(BINARY) "$$DEST" && \
	echo "[+] Installed $$DEST" && \
	"$$DEST" version

## install-amd64: build and install amd64 binary to /usr/local/bin
install-amd64: build-amd64
	sudo install -m 0755 $(BINARY)-amd64 /usr/local/bin/$(BINARY)
	$(BINARY) version

# ── Tests ──────────────────────────────────────────────────────────────────
## test: run all unit tests with race detector (excludes e2e by default)
test: test-unit

## test-unit: unit tests only (fast, no network required)
test-unit:
	go test ./pkg/... -race -timeout 90s -count=1

## test-e2e: end-to-end tests against real httptest servers (requires network)
test-e2e:
	go test ./e2e/... -race -timeout 120s -count=1 -v

## test-all: unit + e2e
test-all: test-unit test-e2e

## test-cover: unit tests with HTML coverage report
test-cover:
	go test ./pkg/... -race -timeout 90s -coverprofile=coverage.out -covermode=atomic
	go tool cover -html=coverage.out -o coverage.html
	@echo "[+] Coverage report: coverage.html"

## test-verbose: verbose unit test output
test-verbose:
	go test ./pkg/... -race -timeout 90s -v 2>&1 | \
	  grep -E '^(=== RUN|--- (PASS|FAIL)|FAIL|ok )' | \
	  sed 's/^--- PASS/  ✓/; s/^--- FAIL/  ✗/'

# ── Benchmarks ─────────────────────────────────────────────────────────────
## bench: run all benchmarks (5s each)
bench:
	go test ./pkg/... -bench=. -benchmem -benchtime=5s -run=^$

## bench-template: template loader benchmarks only
bench-template:
	go test ./pkg/template/ -bench=. -benchmem -benchtime=5s -run=^$

## bench-matcher: matcher engine benchmarks only
bench-matcher:
	go test ./pkg/matcher/ -bench=. -benchmem -benchtime=5s -run=^$

# ── Profiling ──────────────────────────────────────────────────────────────
## profile: open heap profile in browser (requires mem.prof from a scan)
profile:
	@[ -f mem.prof ] || { echo "[!] Run a scan with GOPROF=mem first"; exit 1; }
	go tool pprof -http=:6060 mem.prof

## profile-cpu: open CPU profile in browser (requires cpu.prof)
profile-cpu:
	@[ -f cpu.prof ] || { echo "[!] Run a scan with GOPROF=cpu first"; exit 1; }
	go tool pprof -http=:6060 cpu.prof

# ── Code quality ───────────────────────────────────────────────────────────
## vet: run go vet on all packages
vet:
	go vet ./...

## fmt: format all Go source files
fmt:
	gofmt -w -s .
	@echo "[+] Formatted"

## check: vet + build (no external linter required)
check: vet build
	@echo "[+] Check passed"

# ── Template management ────────────────────────────────────────────────────
## templates-update: clone / pull official nuclei-templates + rebuild index
templates-update:
	@DEST="$${HOME}/.nuclei-go"; \
	BINARY_PATH="$${PREFIX:-/usr/local}/bin/$(BINARY)"; \
	if [ -x "$$BINARY_PATH" ]; then \
	  $$BINARY_PATH update; \
	else \
	  echo "[!] nuclei-go not installed — run make install first"; \
	  exit 1; \
	fi

## templates-validate: validate all templates in ~/.nuclei-go/templates
templates-validate:
	bash scripts/validate_templates.sh "$${HOME}/.nuclei-go/templates"

## templates-validate-testdata: validate the bundled testdata templates
templates-validate-testdata:
	bash scripts/validate_templates.sh testdata/templates

# ── Binary info ────────────────────────────────────────────────────────────
## size: show stripped binary size and top-10 symbol contributions
size: build
	@echo "Binary: $(BINARY)"
	@ls -lh $(BINARY)
	@echo ""
	@echo "Top 10 text symbols by size:"
	@go tool nm $(BINARY) 2>/dev/null | \
	  awk '$$2=="T"{print $$3,$$1}' | sort -k2 -rn 2>/dev/null | head -10 | \
	  awk '{printf "  %-60s %s\n", $$1, $$2}' || true

## version: print build version
version: build
	./$(BINARY) version

# ── Cleanup ────────────────────────────────────────────────────────────────
## clean: remove build artifacts and profiles
clean:
	rm -f $(BINARY) $(BINARY)-arm64 $(BINARY)-amd64 $(BINARY)-debug
	rm -f mem.prof cpu.prof coverage.out coverage.html
	go clean -testcache
