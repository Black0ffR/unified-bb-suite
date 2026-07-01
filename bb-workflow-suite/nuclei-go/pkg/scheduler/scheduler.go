// Package scheduler implements the NucleiGo worker pool.
// One goroutine fans out (template × target) jobs onto a bounded channel.
// N worker goroutines consume jobs, honouring the global rate limiter,
// per-host rate limiter, ResourceGovernor, and concurrency semaphore.
package scheduler

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"
	"golang.org/x/time/rate"

	"github.com/user/nuclei-go/pkg/checkpoint"
	"github.com/user/nuclei-go/pkg/governor"
	tmpl "github.com/user/nuclei-go/pkg/template"
)

// Job is a single unit of work: one template applied to one target.
type Job struct {
	Template *tmpl.ExecutionGraph
	Target   string
}

// JobHandler is the function called for each job.
// It is responsible for executing the template and emitting findings.
type JobHandler func(ctx context.Context, job Job)

// Scheduler manages the worker pool lifecycle.
type Scheduler struct {
	workers  int
	global   *rate.Limiter
	perHost  sync.Map // host string → *rate.Limiter
	hostRPS  float64
	gov      *governor.ResourceGovernor
	state    *checkpoint.State // may be nil

	// Metrics
	Dispatched atomic.Uint64
	Completed  atomic.Uint64
	StartTime  time.Time
}

// Config configures the Scheduler.
type Config struct {
	Workers      int     // goroutine count, default 20
	GlobalRPS    float64 // global requests per second
	PerHostRPS   float64 // per-host rate limit
	Governor     *governor.ResourceGovernor
	CheckpointState *checkpoint.State // nil = no resume
}

// New creates a Scheduler with the given config.
func New(cfg Config) *Scheduler {
	if cfg.Workers < 1 {
		cfg.Workers = 20
	}
	if cfg.GlobalRPS <= 0 {
		cfg.GlobalRPS = 50
	}
	if cfg.PerHostRPS <= 0 {
		cfg.PerHostRPS = 10
	}

	return &Scheduler{
		workers:  cfg.Workers,
		global:   rate.NewLimiter(rate.Limit(cfg.GlobalRPS), int(cfg.GlobalRPS)),
		hostRPS:  cfg.PerHostRPS,
		gov:      cfg.Governor,
		state:    cfg.CheckpointState,
		StartTime: time.Now(),
	}
}

// Run fans out (template × target) pairs and dispatches them to workers.
// templates is a channel produced by template.StreamTemplates.
// handler is called concurrently by all workers.
func (s *Scheduler) Run(
	ctx context.Context,
	targets []string,
	templates <-chan *tmpl.ExecutionGraph,
	handler JobHandler,
) error {
	g, ctx := errgroup.WithContext(ctx)
	jobs := make(chan Job, s.workers*2)

	// Fan-out goroutine: iterate all templates × all targets
	g.Go(func() error {
		defer close(jobs)
		for tpl := range templates {
			for _, target := range targets {
				// Skip already-completed jobs on resume
				if s.state != nil && s.state.ShouldSkip(tpl.ID, target) {
					s.Completed.Add(1)
					continue
				}
				select {
				case jobs <- Job{Template: tpl, Target: target}:
					s.Dispatched.Add(1)
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		}
		return nil
	})

	// Worker pool
	for i := 0; i < s.workers; i++ {
		g.Go(func() error {
			return s.worker(ctx, jobs, handler)
		})
	}

	return g.Wait()
}

// worker drains the jobs channel, honouring all limiters before dispatching.
func (s *Scheduler) worker(ctx context.Context, jobs <-chan Job, handler JobHandler) error {
	for {
		select {
		case job, ok := <-jobs:
			if !ok {
				return nil // channel closed
			}
			if err := s.dispatch(ctx, job, handler); err != nil {
				return err // only non-nil on context cancellation
			}
		case <-ctx.Done():
			return nil
		}
	}
}

// dispatch applies all rate/resource controls then calls the handler.
func (s *Scheduler) dispatch(ctx context.Context, job Job, handler JobHandler) error {
	// 1. Check ResourceGovernor (memory / battery pressure)
	if s.gov != nil {
		if err := s.gov.Acquire(ctx); err != nil {
			return nil // context cancelled; exit gracefully
		}
	}

	// 2. Global rate limiter
	if err := s.global.Wait(ctx); err != nil {
		return nil
	}

	// 3. Per-host rate limiter
	hostLimiter := s.getHostLimiter(extractHost(job.Target))
	if err := hostLimiter.Wait(ctx); err != nil {
		return nil
	}

	// 4. Execute
	handler(ctx, job)
	s.Completed.Add(1)

	// 5. Mark done in checkpoint state
	if s.state != nil {
		s.state.MarkDone(job.Template.ID, job.Target)
	}

	return nil
}

// getHostLimiter returns or creates a per-host rate limiter.
func (s *Scheduler) getHostLimiter(host string) *rate.Limiter {
	if v, ok := s.perHost.Load(host); ok {
		return v.(*rate.Limiter)
	}
	lim := rate.NewLimiter(rate.Limit(s.hostRPS), int(s.hostRPS)+1)
	actual, _ := s.perHost.LoadOrStore(host, lim)
	return actual.(*rate.Limiter)
}

// RPS returns the current effective requests-per-second based on elapsed time.
func (s *Scheduler) RPS() float64 {
	elapsed := time.Since(s.StartTime).Seconds()
	if elapsed < 1 {
		return 0
	}
	return float64(s.Completed.Load()) / elapsed
}

// StatusLine returns a formatted stats string for the stats bar.
func (s *Scheduler) StatusLine(total int, findings uint64) string {
	return fmt.Sprintf("[%d/%d | %d findings | %.0f req/s]",
		s.Completed.Load(), total,
		findings,
		s.RPS(),
	)
}

// extractHost extracts the hostname from a URL for per-host rate limiting.
// Falls back to the raw target string if parsing fails.
func extractHost(target string) string {
	for _, prefix := range []string{"https://", "http://"} {
		if len(target) > len(prefix) && target[:len(prefix)] == prefix {
			rest := target[len(prefix):]
			if idx := indexAny(rest, "/?#:"); idx >= 0 {
				return rest[:idx]
			}
			return rest
		}
	}
	return target
}

func indexAny(s, chars string) int {
	for i, c := range s {
		for _, ch := range chars {
			if c == ch {
				return i
			}
		}
	}
	return -1
}
