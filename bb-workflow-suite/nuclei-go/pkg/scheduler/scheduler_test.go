package scheduler_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/user/nuclei-go/pkg/scheduler"
	tmpl "github.com/user/nuclei-go/pkg/template"
)

// makeGraphs returns n minimal ExecutionGraph stubs.
func makeGraphs(n int) []*tmpl.ExecutionGraph {
	graphs := make([]*tmpl.ExecutionGraph, n)
	for i := range graphs {
		graphs[i] = &tmpl.ExecutionGraph{
			ID:       string(rune('A' + i)),
			Protocol: tmpl.ProtocolHTTP,
		}
	}
	return graphs
}

// chanFromSlice wraps a slice of graphs in a channel.
func chanFromSlice(graphs []*tmpl.ExecutionGraph) <-chan *tmpl.ExecutionGraph {
	ch := make(chan *tmpl.ExecutionGraph, len(graphs))
	for _, g := range graphs {
		ch <- g
	}
	close(ch)
	return ch
}

func TestJobDispatchCount(t *testing.T) {
	targets := []string{"https://a.com", "https://b.com", "https://c.com"}
	graphs := makeGraphs(4)

	var count atomic.Int64
	handler := func(ctx context.Context, job scheduler.Job) {
		count.Add(1)
	}

	sched := scheduler.New(scheduler.Config{
		Workers:    4,
		GlobalRPS:  1000,
		PerHostRPS: 1000,
	})

	ctx := context.Background()
	err := sched.Run(ctx, targets, chanFromSlice(graphs), handler)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	// Expected: 4 templates × 3 targets = 12 jobs
	if count.Load() != 12 {
		t.Errorf("job count: got %d want 12", count.Load())
	}
}

func TestContextCancellation(t *testing.T) {
	targets := []string{"https://a.com"}
	graphs := makeGraphs(100)

	var count atomic.Int64
	handler := func(ctx context.Context, job scheduler.Job) {
		time.Sleep(5 * time.Millisecond)
		count.Add(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	sched := scheduler.New(scheduler.Config{
		Workers:    2,
		GlobalRPS:  10,
		PerHostRPS: 10,
	})

	_ = sched.Run(ctx, targets, chanFromSlice(graphs), handler)

	// Should have processed far fewer than 100 jobs
	if count.Load() >= 100 {
		t.Errorf("context cancel did not stop scheduler; processed %d/100", count.Load())
	}
}

func TestZeroTargetsNoDispatch(t *testing.T) {
	graphs := makeGraphs(5)
	var count atomic.Int64
	handler := func(ctx context.Context, job scheduler.Job) {
		count.Add(1)
	}

	sched := scheduler.New(scheduler.Config{Workers: 2, GlobalRPS: 100})
	_ = sched.Run(context.Background(), nil, chanFromSlice(graphs), handler)

	if count.Load() != 0 {
		t.Errorf("zero targets: expected 0 jobs, got %d", count.Load())
	}
}

func TestRPSCalculation(t *testing.T) {
	sched := scheduler.New(scheduler.Config{Workers: 1, GlobalRPS: 1000})
	time.Sleep(10 * time.Millisecond)
	// RPS should be 0 before any jobs run
	rps := sched.RPS()
	if rps != 0 {
		t.Errorf("RPS before any work: expected 0, got %.2f", rps)
	}
}
