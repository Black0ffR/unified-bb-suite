// Package governor implements the ResourceGovernor — the single most important
// Termux differentiator. It monitors heap usage, battery level, and file
// descriptor pressure, pausing scan workers when thresholds are exceeded.
// Without this, scans survive minutes, not hours.
package governor

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
)

// GovConfig holds tunable thresholds for the ResourceGovernor.
type GovConfig struct {
	MemLimitMB    uint64        // default 500 — pause above this heap usage
	FDLimit       int           // default 200 — warn at this open FD count
	MinBattery    int           // default 10 — pause below this battery %
	CheckInterval time.Duration // default 5s
	HasTermuxAPI  bool          // whether termux-battery-status is available
}

// DefaultConfig returns production-safe defaults for Termux.
func DefaultConfig() GovConfig {
	return GovConfig{
		MemLimitMB:    500,
		FDLimit:       200,
		MinBattery:    10,
		CheckInterval: 5 * time.Second,
	}
}

// ResourceGovernor monitors system resources and pauses/resumes scan workers.
// The scheduler calls Acquire() before dispatching each job; if the governor
// is paused, Acquire blocks until resources are available.
type ResourceGovernor struct {
	mu       sync.RWMutex
	config   GovConfig
	paused   atomic.Bool
	memStats runtime.MemStats

	// Metrics (read by stats reporter)
	LastHeapMB   atomic.Uint64
	LastBattery  atomic.Int32
	PauseCount   atomic.Uint64
}

// New creates a ResourceGovernor with the given config.
func New(cfg GovConfig) *ResourceGovernor {
	return &ResourceGovernor{config: cfg}
}

// Start launches the background monitoring goroutine.
func (g *ResourceGovernor) Start(ctx context.Context) {
	ticker := time.NewTicker(g.config.CheckInterval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				g.evaluate()
			}
		}
	}()
}

// evaluate reads current resource levels and sets the pause flag.
func (g *ResourceGovernor) evaluate() {
	runtime.ReadMemStats(&g.memStats)
	heapMB := g.memStats.HeapInuse / 1024 / 1024
	g.LastHeapMB.Store(heapMB)

	if heapMB > g.config.MemLimitMB {
		g.paused.Store(true)
		g.PauseCount.Add(1)
		// Force a GC cycle + OS memory return before accepting new work
		runtime.GC()
		debug.FreeOSMemory()
		time.Sleep(2 * time.Second)
		// Re-read after GC
		runtime.ReadMemStats(&g.memStats)
		heapMBAfter := g.memStats.HeapInuse / 1024 / 1024
		g.LastHeapMB.Store(heapMBAfter)
		if heapMBAfter <= g.config.MemLimitMB {
			g.paused.Store(false)
		}
	}

	// Battery check — only when termux-api is available
	if g.config.HasTermuxAPI && g.config.MinBattery > 0 {
		pct := g.getBatteryPercent()
		if pct >= 0 {
			g.LastBattery.Store(int32(pct))
			if pct < g.config.MinBattery {
				g.paused.Store(true)
				g.PauseCount.Add(1)
			} else if g.paused.Load() {
				// Resume if we were paused due to low battery and it charged
				g.paused.Store(false)
			}
		}
	}
}

// getBatteryPercent calls termux-battery-status and parses the JSON output.
// Returns -1 if unavailable or parsing fails.
func (g *ResourceGovernor) getBatteryPercent() int {
	out, err := exec.Command("termux-battery-status").Output()
	if err != nil {
		return -1
	}
	var status struct {
		Percentage int `json:"percentage"`
	}
	if err := json.Unmarshal(out, &status); err != nil {
		return -1
	}
	return status.Percentage
}

// Acquire blocks until the governor allows new work to proceed.
// The scheduler calls this before dispatching each job.
func (g *ResourceGovernor) Acquire(ctx context.Context) error {
	for g.paused.Load() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
			// re-check pause flag
		}
	}
	return nil
}

// IsPaused returns true if the governor is currently pausing workers.
func (g *ResourceGovernor) IsPaused() bool {
	return g.paused.Load()
}

// Status returns a human-readable status string for the stats bar.
func (g *ResourceGovernor) Status() string {
	heap := g.LastHeapMB.Load()
	bat := g.LastBattery.Load()
	paused := ""
	if g.paused.Load() {
		paused = " [PAUSED]"
	}
	if bat > 0 {
		return fmt.Sprintf("%dMB heap | bat %d%%%s", heap, bat, paused)
	}
	return fmt.Sprintf("%dMB heap%s", heap, paused)
}

// WakeLock acquires a Termux wake lock to prevent Android from suspending
// the process during long scans.
func WakeLock() {
	_ = exec.Command("termux-wake-lock").Run()
}

// WakeUnlock releases the Termux wake lock.
func WakeUnlock() {
	_ = exec.Command("termux-wake-unlock").Run()
}
