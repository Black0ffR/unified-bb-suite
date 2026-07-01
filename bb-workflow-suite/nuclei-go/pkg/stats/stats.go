// Package stats implements a live terminal progress reporter for nuclei-go.
// It aggregates throughput, findings, resource pressure, and ETA into a
// single compact status line written to stderr — compatible with Termux's
// small screen and tee piping.
package stats

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// Counters holds all atomic scan metrics updated concurrently by workers.
type Counters struct {
	Completed  atomic.Uint64 // jobs finished (template × target pairs)
	Total      atomic.Uint64 // total jobs (may be unknown until streaming ends)
	Findings   atomic.Uint64 // emitted findings
	Errors     atomic.Uint64 // failed requests
	Requests   atomic.Uint64 // HTTP requests sent

	// Per-severity finding counts
	Critical atomic.Uint64
	High     atomic.Uint64
	Medium   atomic.Uint64
	Low      atomic.Uint64
	Info     atomic.Uint64
}

// Reporter writes periodic status lines to an io.Writer (stderr by default).
type Reporter struct {
	counters  *Counters
	out       io.Writer
	interval  time.Duration
	startTime time.Time
	govStatus func() string // callback to ResourceGovernor.Status()
	silent    bool
}

// Config configures the Reporter.
type Config struct {
	Interval  time.Duration // update interval, default 2s
	Writer    io.Writer     // default os.Stderr
	Silent    bool
	GovStatus func() string // ResourceGovernor status string
}

// New creates a Reporter. Call Start() to begin periodic updates.
func New(c *Counters, cfg Config) *Reporter {
	if cfg.Interval <= 0 {
		cfg.Interval = 2 * time.Second
	}
	if cfg.Writer == nil {
		cfg.Writer = os.Stderr
	}
	govFn := cfg.GovStatus
	if govFn == nil {
		govFn = func() string { return "" }
	}
	return &Reporter{
		counters:  c,
		out:       cfg.Writer,
		interval:  cfg.Interval,
		startTime: time.Now(),
		govStatus: govFn,
		silent:    cfg.Silent,
	}
}

// Start launches the background reporting goroutine.
// It stops when the returned stop() function is called.
func (r *Reporter) Start() (stop func()) {
	if r.silent {
		return func() {}
	}
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(r.interval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				r.print(true) // final line
				return
			case <-ticker.C:
				r.print(false)
			}
		}
	}()
	return func() { close(done) }
}

// print writes one status line. final=true adds a newline (end of scan).
func (r *Reporter) print(final bool) {
	elapsed := time.Since(r.startTime)
	completed := r.counters.Completed.Load()
	total := r.counters.Total.Load()
	findings := r.counters.Findings.Load()
	requests := r.counters.Requests.Load()
	errors := r.counters.Errors.Load()

	// Requests per second
	rps := float64(0)
	if secs := elapsed.Seconds(); secs > 0 {
		rps = float64(requests) / secs
	}

	// ETA
	eta := ""
	if total > 0 && completed > 0 && completed < total {
		remaining := total - completed
		secsPerJob := elapsed.Seconds() / float64(completed)
		etaDur := time.Duration(float64(remaining)*secsPerJob) * time.Second
		eta = fmt.Sprintf(" ETA:%s", etaDur.Round(time.Second))
	}

	// Progress bar (30 chars wide)
	bar := ""
	if total > 0 {
		pct := float64(completed) / float64(total)
		filled := int(pct * 30)
		bar = "[" + strings.Repeat("█", filled) + strings.Repeat("░", 30-filled) + "] "
	}

	// Findings breakdown
	breakdown := ""
	if findings > 0 {
		parts := []string{}
		if n := r.counters.Critical.Load(); n > 0 {
			parts = append(parts, fmt.Sprintf("\033[1;31m%dC\033[0m", n))
		}
		if n := r.counters.High.Load(); n > 0 {
			parts = append(parts, fmt.Sprintf("\033[31m%dH\033[0m", n))
		}
		if n := r.counters.Medium.Load(); n > 0 {
			parts = append(parts, fmt.Sprintf("\033[33m%dM\033[0m", n))
		}
		if n := r.counters.Low.Load(); n > 0 {
			parts = append(parts, fmt.Sprintf("\033[36m%dL\033[0m", n))
		}
		breakdown = " [" + strings.Join(parts, " ") + "]"
	}

	govStr := r.govStatus()
	if govStr != "" {
		govStr = " | " + govStr
	}

	errStr := ""
	if errors > 0 {
		errStr = fmt.Sprintf(" err:%d", errors)
	}

	line := fmt.Sprintf("\r%s%d/%d | %.0f req/s | %d findings%s%s%s%s",
		bar, completed, total, rps, findings, breakdown, eta, errStr, govStr)

	// Trim to ~120 chars for narrow Termux screens
	if len(line) > 120 {
		line = line[:117] + "..."
	}

	fmt.Fprint(r.out, line)
	if final {
		fmt.Fprintln(r.out)
	}
}

// IncrCompleted increments the completed job counter.
func (c *Counters) IncrCompleted() { c.Completed.Add(1) }

// IncrRequest increments the HTTP request counter.
func (c *Counters) IncrRequest() { c.Requests.Add(1) }

// IncrError increments the error counter.
func (c *Counters) IncrError() { c.Errors.Add(1) }

// AddFinding increments the finding counters for the given severity.
func (c *Counters) AddFinding(severity string) {
	c.Findings.Add(1)
	switch strings.ToLower(severity) {
	case "critical":
		c.Critical.Add(1)
	case "high":
		c.High.Add(1)
	case "medium":
		c.Medium.Add(1)
	case "low":
		c.Low.Add(1)
	default:
		c.Info.Add(1)
	}
}

// SetTotal sets the total expected job count once it is known.
func (c *Counters) SetTotal(n uint64) { c.Total.Store(n) }

// Snapshot returns a point-in-time copy of all counters as a plain struct.
func (c *Counters) Snapshot() Snapshot {
	return Snapshot{
		Completed: c.Completed.Load(),
		Total:     c.Total.Load(),
		Findings:  c.Findings.Load(),
		Requests:  c.Requests.Load(),
		Errors:    c.Errors.Load(),
		Critical:  c.Critical.Load(),
		High:      c.High.Load(),
		Medium:    c.Medium.Load(),
		Low:       c.Low.Load(),
		Info:      c.Info.Load(),
	}
}

// Snapshot is a non-atomic point-in-time copy of Counters.
type Snapshot struct {
	Completed, Total, Findings, Requests, Errors uint64
	Critical, High, Medium, Low, Info            uint64
}

// SummaryLine returns a formatted end-of-scan summary string.
func (s Snapshot) SummaryLine(elapsed time.Duration) string {
	rps := float64(0)
	if secs := elapsed.Seconds(); secs > 0 {
		rps = float64(s.Requests) / secs
	}
	return fmt.Sprintf(
		"Scanned %d jobs | %d requests (%.0f req/s) | %d findings [%dC %dH %dM %dL] | %d errors | %s",
		s.Completed, s.Requests, rps,
		s.Findings, s.Critical, s.High, s.Medium, s.Low,
		s.Errors, elapsed.Round(time.Second),
	)
}
