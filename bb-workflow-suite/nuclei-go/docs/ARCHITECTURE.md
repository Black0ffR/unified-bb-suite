# nuclei-go Architecture

*NucleiGo Blueprint v2.1 — Implementation Reference*

---

## Data flow

```
CLI flags + env
     │
     ▼
┌──────────────────────────────────────────────────────────────────┐
│  config.DetectTermux() → config.DefaultConfig()                  │
│  Sets GOMEMLIMIT=500MiB, GOGC=50, GOMAXPROCS=NumCPU/2 on Termux │
└──────────────────────┬───────────────────────────────────────────┘
                       │
     ┌─────────────────┼─────────────────────────────┐
     │                 │                             │
     ▼                 ▼                             ▼
checkpoint.New()  governor.New()            output.New()
(resume state)    (OOM watchdog)            (NDJSON stream)
     │                 │                             │
     └─────────────────┼─────────────────────────────┘
                       │
                       ▼
            ┌──────────────────────┐
            │  template.Stream()   │  ← streaming YAML walker,
            │  → ExecutionGraph    │    never loads full dir
            └──────────┬───────────┘
                       │ channel<*ExecutionGraph>
                       ▼
            ┌──────────────────────┐
            │  scheduler.Run()     │  ← errgroup worker pool
            │  20 workers default  │    global + per-host limiter
            │  rate: 50 req/s      │    checkpoint skip on resume
            └──────────┬───────────┘
                       │ per job: template × target
                       ▼
            ┌──────────────────────────────────────────┐
            │  executeHTTP() / executeDNS()            │
            │                                          │
            │  ① buildNodeRequests()                   │
            │    • interp.Interpolate() all vars       │
            │    • payload.Expand() → combos           │
            │    • transport.ParseRawRequest() if raw: │
            │                                          │
            │  ② transport.HTTPClient.Execute()        │
            │    • pooled http.Client (sync pool)      │
            │    • 5MB body cap                        │
            │    • exponential retry                   │
            │                                          │
            │  ③ matcher.RunExtractors()               │
            │    • regex, kval, json dot-path          │
            │                                          │
            │  ④ matcher.EvaluateMatchers()            │
            │    • dsl.RunProgram() → expr-lang O(1)   │
            │    • word, regex, status, size, binary   │
            │    • AND / OR / negative                 │
            │                                          │
            │  ⑤ output.Emit() + counters.AddFinding() │
            │    • dedup by templateID:matchedAt       │
            │    • NDJSON file + colored console       │
            │    • termux-notification on crit/high    │
            └──────────────────────────────────────────┘
```

---

## Package responsibilities

| Package | Responsibility | Blueprint module |
|---|---|---|
| `pkg/config` | Termux env detection, GC tuning, safe defaults | Module 1 |
| `pkg/template` | YAML streaming loader, ExecutionGraph compiler | Module 2 |
| `pkg/governor` | OOM watchdog, battery throttler, GC circuit-breaker | Module 3 |
| `pkg/transport/http` | Pooled HTTP client, 5MB cap, retry | Module 4 |
| `pkg/transport/dns` | `miekg/dns`, system resolver, VPN-aware | Module 5 |
| `pkg/transport/raw` | Raw HTTP request block parser | Module 4 ext |
| `pkg/transport/tcp` | TCP/TLS transport (v1.0) | Module 4 ext |
| `pkg/matcher` | All matcher types + extractor evaluation | Module 6 |
| `pkg/dsl` | `expr-lang/expr` bytecode DSL engine | Module 6 ext |
| `pkg/scheduler` | `errgroup` worker pool, rate limiters | Module 7 |
| `pkg/checkpoint` | Atomic state file, SIGTERM handler | Module 8 |
| `pkg/interp` | `{{Variable}}` interpolation, helper functions | Module 9 |
| `pkg/payload` | Batteringram / pitchfork / clusterbomb expansion | Module 9 ext |
| `pkg/output` | NDJSON stream, colors, dedup, notifications | Module 10 |
| `pkg/stats` | Live scan progress counters and reporter | Module 10 ext |
| `pkg/repo` | Template git manager, JSON index | Module 11 |
| `pkg/workflow` | Multi-step conditional workflow engine | v1.0 |
| `pkg/oob` | interact.sh polling client for OOB detection | v0.2.0 |

---

## Template execution graph

When a `.yaml` template is loaded, it is compiled once into an `ExecutionGraph`:

```
RawTemplate (YAML)
     │
     ▼  CompileFromReader()
ExecutionGraph {
    ID, Info, Protocol, Variables
    Requests: []*RequestNode   ← linked list via .Next pointer
    DNSBlocks: []*DNSNode
}

RequestNode {
    Method, Paths, RawRequests
    Headers, Body
    Matchers: []*CompiledMatcher   ← regex pre-compiled at load time
    Extractors: []*CompiledExtractor
    Payloads: map[string][]string
    Attack: batteringram|pitchfork|clusterbomb
    StopAtFirst: bool
    Next: *RequestNode              ← chain to next request
}

CompiledMatcher {
    Type: status|word|regex|dsl|size|binary|header
    DSLPrograms: []*dsl.Program    ← expr-lang bytecode (compiled once)
    Regexps: []*regexp.Regexp      ← pre-compiled
    ...
}
```

Everything that can be compiled at load time is compiled at load time.
Nothing is compiled at evaluation time.

---

## Concurrency model

```
main goroutine
    └── scheduler.Run(ctx)
            ├── fan-out goroutine: iterates templates × targets → jobs channel
            └── N worker goroutines (default 20 on Termux):
                    ├── gov.Acquire()       block if heap/battery pressure
                    ├── global limiter.Wait()
                    ├── per-host limiter.Wait()
                    └── handler(ctx, job)   → executeHTTP / executeDNS
                            └── output.Emit() → atomic dedup map
                                            → NDJSON file write (mutex)
                                            → termux-notification (goroutine)
```

All shared state uses either `sync.Map`, `sync.Mutex`, or `atomic.*`.
There are no channels between the handler and the output engine — `Emit` is a
synchronous call with an internal mutex, keeping the critical path simple.

---

## GC strategy (Termux)

```
startup:
  debug.SetMemoryLimit(500 * 1024 * 1024)  // hard heap ceiling
  debug.SetGCPercent(50)                    // smaller, more frequent GC cycles
  runtime.GOMAXPROCS(NumCPU / 2)           // leave headroom for Android

ResourceGovernor (background, every 5s):
  if heapInuse > 500MB:
    pause all workers  (atomic flag)
    runtime.GC()       force cycle
    debug.FreeOSMemory() return pages to OS
    sleep 2s
    resume workers

  if battery < 10%:
    pause until charged
```

The GC tuning targets p99 STW pause < 50ms under 3-hour scans.
If profiling shows sustained pressure above 100ms, the v2.0 Rust
rewrite of `pkg/transport` + `pkg/matcher` is the scoped next step.

---

## DSL evaluation path

```
Template load time:
  expr := "status_code == 200 && contains(body, \"admin\")"
  prog, err := dsl.CompileProgram(expr)   // expr-lang → bytecode
  matcher.DSLPrograms[i] = prog           // stored in CompiledMatcher

Evaluation time (per HTTP response):
  env := dsl.BuildEnv(resp.Status, resp.Body, resp.Raw, resp.Duration, extracted)
  result := dsl.RunProgram(prog, env)     // O(1) bytecode evaluation

Fallback (if compile failed):
  evalDSLExprFallback(expr, resp, extracted)   // legacy string parser
```

---

## v2.0 Rust rewrite scope (post-profiling gate)

After Week 3: run `make profile` against a real 3-hour scan.

**Proceed with Rust rewrite if:** GC p99 pause > 100ms

**Scope:** only `pkg/transport/http.go` + `pkg/matcher/matcher.go`

The interface boundary (stable across v1.0 → v2.0):
- `transport.HTTPResponse` struct
- `transport.PreparedRequest` interface  
- `matcher.CompiledMatcher` interface
- `output.Finding` struct

Everything else — CLI, template engine, scheduler, checkpoint, interpolation,
output — remains in Go. The Rust hot-path exposes these types via a thin
cgo or shared-library FFI. The channel of `Job` / `Finding` structs is
unchanged from v1.0.
