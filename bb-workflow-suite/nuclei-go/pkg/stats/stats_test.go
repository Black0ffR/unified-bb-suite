package stats_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/user/nuclei-go/pkg/stats"
)

func TestCountersIncrements(t *testing.T) {
	c := &stats.Counters{}
	c.IncrCompleted()
	c.IncrCompleted()
	c.IncrRequest()
	c.IncrError()
	c.AddFinding("critical")
	c.AddFinding("high")
	c.AddFinding("medium")
	c.AddFinding("low")
	c.AddFinding("info")

	snap := c.Snapshot()
	if snap.Completed != 2 {
		t.Errorf("Completed: %d", snap.Completed)
	}
	if snap.Requests != 1 {
		t.Errorf("Requests: %d", snap.Requests)
	}
	if snap.Errors != 1 {
		t.Errorf("Errors: %d", snap.Errors)
	}
	if snap.Findings != 5 {
		t.Errorf("Findings: %d", snap.Findings)
	}
	if snap.Critical != 1 {
		t.Errorf("Critical: %d", snap.Critical)
	}
	if snap.High != 1 {
		t.Errorf("High: %d", snap.High)
	}
	if snap.Medium != 1 {
		t.Errorf("Medium: %d", snap.Medium)
	}
	if snap.Low != 1 {
		t.Errorf("Low: %d", snap.Low)
	}
	if snap.Info != 1 {
		t.Errorf("Info: %d", snap.Info)
	}
}

func TestSetTotal(t *testing.T) {
	c := &stats.Counters{}
	c.SetTotal(500)
	snap := c.Snapshot()
	if snap.Total != 500 {
		t.Errorf("Total: %d", snap.Total)
	}
}

func TestReporterWritesToWriter(t *testing.T) {
	c := &stats.Counters{}
	c.SetTotal(100)
	c.IncrCompleted()
	c.IncrRequest()
	c.AddFinding("high")

	var buf bytes.Buffer
	r := stats.New(c, stats.Config{
		Interval: 10 * time.Millisecond,
		Writer:   &buf,
	})

	stop := r.Start()
	time.Sleep(25 * time.Millisecond)
	stop()

	out := buf.String()
	if len(out) == 0 {
		t.Error("reporter produced no output")
	}
	// Should contain job progress numbers
	if !strings.Contains(out, "1/100") {
		t.Errorf("expected progress in output, got: %q", out)
	}
}

func TestReporterSilentMode(t *testing.T) {
	c := &stats.Counters{}
	var buf bytes.Buffer
	r := stats.New(c, stats.Config{
		Interval: 5 * time.Millisecond,
		Writer:   &buf,
		Silent:   true,
	})
	stop := r.Start()
	time.Sleep(20 * time.Millisecond)
	stop()

	if buf.Len() > 0 {
		t.Errorf("silent mode: expected no output, got %q", buf.String())
	}
}

func TestSnapshotSummaryLine(t *testing.T) {
	snap := stats.Snapshot{
		Completed: 1000,
		Total:     1000,
		Findings:  5,
		Requests:  2500,
		Errors:    3,
		Critical:  1,
		High:      2,
		Medium:    2,
		Low:       0,
	}
	line := snap.SummaryLine(30 * time.Second)
	if !strings.Contains(line, "1000 jobs") {
		t.Errorf("summary missing jobs count: %q", line)
	}
	if !strings.Contains(line, "5 findings") {
		t.Errorf("summary missing findings: %q", line)
	}
	if !strings.Contains(line, "1C") {
		t.Errorf("summary missing critical count: %q", line)
	}
}

func TestConcurrentIncrements(t *testing.T) {
	c := &stats.Counters{}
	done := make(chan struct{})
	for i := 0; i < 100; i++ {
		go func() {
			c.IncrCompleted()
			c.IncrRequest()
			c.AddFinding("high")
		}()
	}
	// Give goroutines time to finish
	time.Sleep(50 * time.Millisecond)
	close(done)

	snap := c.Snapshot()
	if snap.Completed > 100 {
		t.Errorf("Completed overflow: %d", snap.Completed)
	}
}
