# nuclei-go

**Termux-native Nuclei-compatible vulnerability scanner**  
Architecture: [NucleiGo Blueprint v2.1](docs/BLUEPRINT.md) | Language: Go v1.0 | Target: ~85% nuclei template compatibility

```
nuclei-go scan -u https://target.com -t ~/.nuclei-go/templates/cves/ -s critical,high -stats
```

---

## Why nuclei-go?

[ProjectDiscovery's nuclei](https://github.com/projectdiscovery/nuclei) CI binaries crash on unrooted Android because they use `faccessat2` (syscall 439), which Android's seccomp filter blocks. `nuclei-go` is built **inside Termux** using Termux's own Go toolchain, which produces binaries that run fine without root.

It is also tuned for mobile constraints:
- 20 workers default (vs nuclei's 150)
- ResourceGovernor pauses workers under heap/battery pressure  
- Checkpoint/resume survives Android process kills
- 5 MB response body cap prevents OOM on large responses
- KeepAlive disabled by default (saves battery and file descriptors)

---

## Installation (Termux)

```bash
# One-shot installer
curl -fsSL https://raw.githubusercontent.com/user/nuclei-go/main/install.sh | bash

# Or manually:
pkg install golang git make
git clone --depth=1 https://github.com/user/nuclei-go ~/tools/nuclei-go
cd ~/tools/nuclei-go
go mod tidy
make install          # builds + copies to $PREFIX/bin/nuclei-go

nuclei-go update      # clone projectdiscovery/nuclei-templates + build index
nuclei-go version
```

---

## Usage

```
nuclei-go scan     -u/-l targets  -t templates  [flags]
nuclei-go validate -t template.yaml
nuclei-go list     [-tags] [-severity]
nuclei-go update   [--source url]
nuclei-go resume   -state scan.state
nuclei-go version
```

### Common scan patterns

```bash
# Single target, official CVE templates, high+ severity
nuclei-go scan -u https://target.com \
  -t ~/.nuclei-go/templates/cves/ \
  -s critical,high \
  -o results.json

# Multiple targets, tag filter, live stats, Termux notification
nuclei-go scan -l targets.txt \
  -t ~/.nuclei-go/templates/ \
  -tags rce,sqli \
  -c 15 \
  -stats -notify \
  -o results.json

# Proxy through Burp Suite
nuclei-go scan -u https://target.com \
  -t template.yaml \
  --proxy http://127.0.0.1:8080

# Resume after Android killed the process
nuclei-go resume -state ~/.nuclei-go/scans/scan-1234567890.state
```

### All scan flags

```
-u, --url         single target URL
-l, --list        file with one target per line
-t, --templates   template file or directory (repeatable)
    --tags        filter by tag  (comma-separated or repeatable)
    --etags       exclude by tag
-s, --severity    filter by severity (critical,high,medium,low,info)
-c, --concurrency worker count (default: 20 on Termux, 150 on desktop)
    --rate-limit  global req/s  (default: 50 on Termux)
    --timeout     HTTP timeout in seconds (default: 10)
-o, --output      write findings to JSONL file
-j, --jsonl       also stream JSONL to stdout
    --silent      suppress banner; findings only
    --stats       live throughput stats bar
    --notify      termux-notification on critical/high
    --notes       append findings to <dir>/nuclei-go.log
    --proxy       HTTP proxy URL
    --no-verify-tls  skip TLS cert check (default: true)
    --no-redirects   disable redirect following
    --retries     retry count (default: 2)
    --resume      resume from checkpoint state file
```

---

## Template compatibility

| Category | MVP | v0.2.0 | v1.0 |
|---|---|---|---|
| HTTP word/regex/status | ✅ ~92% | ~95% | ~98% |
| HTTP DSL matchers | ✅ basic | ~85% | ~92% |
| HTTP extractors (regex/kval/json) | ✅ | ~90% | ~95% |
| HTTP multi-request chain | ✅ | ~80% | ~90% |
| `matchers-condition` AND/OR | ✅ | ✅ | ✅ |
| `negative: true` matchers | ✅ | ✅ | ✅ |
| `stop-at-first-match` | ✅ | ✅ | ✅ |
| Variable interpolation | ✅ | ✅ | ✅ |
| DNS protocol | ✅ | ~90% | ~95% |
| TCP/TLS | ❌ | ❌ | ~70% |
| OOB / interactsh | ❌ | ~40% | ~70% |
| Workflows | ❌ | ❌ | ~60% |
| Headless browser | ❌ | ❌ | ❌ |

---

## Project structure

```
nuclei-go/
├── cmd/nuclei-go/
│   └── main.go              # cobra CLI: scan/validate/list/update/resume/version
├── pkg/
│   ├── config/              # Module 1: Termux env detection, safe defaults, GC settings
│   ├── template/            # Module 2: YAML streaming loader → ExecutionGraph compiler
│   ├── governor/            # Module 3: ResourceGovernor (OOM watchdog, battery throttler)
│   ├── transport/
│   │   ├── http.go          # Module 4: pooled HTTP client, 5MB body cap, retry backoff
│   │   └── dns.go           # Module 5: miekg/dns, system resolver, VPN-aware
│   ├── matcher/             # Module 6: status/word/regex/size/binary/DSL/header matchers
│   ├── scheduler/           # Module 7: errgroup worker pool, global+per-host rate limiter
│   ├── checkpoint/          # Module 8: checkpoint state, atomic flush, SIGTERM handler
│   ├── interp/              # Module 9: {{BaseURL}}, {{randstr}}, base64, md5, sha256...
│   ├── output/              # Module 10: NDJSON stream, severity colours, termux-notification
│   └── repo/                # Module 11: template repo manager, JSON index builder
├── testdata/templates/      # Sample templates for testing
│   ├── http/
│   └── dns/
├── Makefile
├── go.mod
├── install.sh
└── README.md
```

---

## Building

```bash
# Inside Termux (recommended — uses Termux's patched Go toolchain)
make install

# Cross-compile from Linux/macOS for ARM64
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -o nuclei-go ./cmd/nuclei-go

# Run tests
make test

# Memory profile (after a real scan with go tool pprof)
make profile
```

---

## Runtime environment

On startup, nuclei-go detects Termux and automatically applies:

| Setting | Termux | Desktop |
|---|---|---|
| `GOMEMLIMIT` | 500 MiB | unchanged |
| `GOGC` | 50 | unchanged |
| `GOMAXPROCS` | NumCPU/2 | NumCPU |
| Default concurrency | 20 | 150 |
| Default rate limit | 50 req/s | 150 req/s |
| KeepAlive | off | on |
| Wake lock | acquired | N/A |

---

## Roadmap

```
v0.1.0 (current): Tier 1 — Core HTTP scanner, matchers, extractors, DNS
v0.2.0:           Tier 3 — DSL (expr-lang), payloads, OOB polling, multi-request polish
v1.0.0:           Tier 4 — TCP/TLS, workflows, full pipeline integration
v2.0.0:           Rust transport + matcher hot-path rewrite (post-profiling gate)
```

**v2.0 decision gate:** After Week 3, run `make profile` against a real 3-hour scan.  
If GC pause p99 > 100 ms → scope Rust rewrite of `pkg/transport/` + `pkg/matcher/`.  
If p99 < 50 ms → Go is sufficient through v1.x.

---

## Safety

nuclei-go is a defensive security tool for authorised penetration testing and
bug bounty research on targets you have permission to test.

---

*NucleiGo Architecture Blueprint v2.1 | CGO_ENABLED=0 | ARM64 static binary*
