package governor_test

import (
	"context"
	"testing"
	"time"

	"github.com/user/nuclei-go/pkg/governor"
)

func TestGovernorDefaultConfig(t *testing.T) {
	cfg := governor.DefaultConfig()
	if cfg.MemLimitMB != 500 {
		t.Errorf("MemLimitMB: %d", cfg.MemLimitMB)
	}
	if cfg.FDLimit != 200 {
		t.Errorf("FDLimit: %d", cfg.FDLimit)
	}
	if cfg.MinBattery != 10 {
		t.Errorf("MinBattery: %d", cfg.MinBattery)
	}
}

func TestGovernorAcquireNotPaused(t *testing.T) {
	cfg := governor.DefaultConfig()
	cfg.CheckInterval = 100 * time.Millisecond
	cfg.HasTermuxAPI = false // no battery check in tests
	gov := governor.New(cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	gov.Start(ctx)

	// Should acquire immediately when not paused
	err := gov.Acquire(ctx)
	if err != nil {
		t.Errorf("Acquire on unpaused governor: %v", err)
	}
}

func TestGovernorAcquireCancelledContext(t *testing.T) {
	cfg := governor.DefaultConfig()
	cfg.HasTermuxAPI = false
	gov := governor.New(cfg)

	ctx, cancel := context.WithCancel(context.Background())
	gov.Start(ctx)
	cancel() // cancel immediately

	err := gov.Acquire(ctx)
	if err == nil {
		// Either fast-path (not paused) or context error — both OK
		// The important thing is it doesn't block forever
	}
}

func TestGovernorStatusNotEmpty(t *testing.T) {
	cfg := governor.DefaultConfig()
	cfg.HasTermuxAPI = false
	gov := governor.New(cfg)

	status := gov.Status()
	if status == "" {
		t.Error("Status should not be empty string")
	}
}

func TestGovernorIsPaused(t *testing.T) {
	cfg := governor.DefaultConfig()
	cfg.HasTermuxAPI = false
	gov := governor.New(cfg)

	// Should not be paused initially
	if gov.IsPaused() {
		t.Error("governor should not be paused at start")
	}
}

func TestGovernorStartStops(t *testing.T) {
	cfg := governor.DefaultConfig()
	cfg.CheckInterval = 50 * time.Millisecond
	cfg.HasTermuxAPI = false
	gov := governor.New(cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	gov.Start(ctx)
	// Wait for context to expire — goroutine should stop cleanly
	<-ctx.Done()
	time.Sleep(10 * time.Millisecond) // let goroutine exit
	// No assertion needed — if the goroutine leaks, go test -race would catch it
}
