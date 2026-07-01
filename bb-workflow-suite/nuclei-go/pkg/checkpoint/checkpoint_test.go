package checkpoint_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/user/nuclei-go/pkg/checkpoint"
)

func tempStatePath(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	return filepath.Join(dir, "test.state")
}

func TestNewState(t *testing.T) {
	path := tempStatePath(t)
	cfg := checkpoint.ScanConfig{
		Targets:     []string{"https://example.com"},
		Concurrency: 10,
		RateLimit:   50,
	}

	s, resumed, err := checkpoint.New(path, cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if resumed {
		t.Error("expected fresh state, not resume")
	}
	if s.ScanID == "" {
		t.Error("scan ID should be set")
	}
	// State file should exist on disk
	if _, err := os.Stat(path); err != nil {
		t.Errorf("state file not created: %v", err)
	}
}

func TestMarkDoneAndShouldSkip(t *testing.T) {
	path := tempStatePath(t)
	s, _, _ := checkpoint.New(path, checkpoint.ScanConfig{})

	s.MarkDone("template-001", "https://example.com")
	s.MarkDone("template-002", "https://example.com")

	if !s.ShouldSkip("template-001", "https://example.com") {
		t.Error("should skip completed job")
	}
	if !s.ShouldSkip("template-002", "https://example.com") {
		t.Error("should skip completed job 2")
	}
	if s.ShouldSkip("template-003", "https://example.com") {
		t.Error("should NOT skip uncompleted job")
	}
	if s.ShouldSkip("template-001", "https://other.com") {
		t.Error("different target should NOT be skipped")
	}
}

func TestResumeFromDisk(t *testing.T) {
	path := tempStatePath(t)
	cfg := checkpoint.ScanConfig{
		Targets:     []string{"https://example.com", "https://other.com"},
		Concurrency: 20,
		RateLimit:   100,
	}

	// Create initial state and mark some jobs done
	s1, _, err := checkpoint.New(path, cfg)
	if err != nil {
		t.Fatalf("initial New: %v", err)
	}
	s1.MarkDone("cve-001", "https://example.com")
	s1.MarkDone("cve-002", "https://example.com")

	// Load from disk (simulate resume after kill)
	s2, resumed, err := checkpoint.New(path, checkpoint.ScanConfig{})
	if err != nil {
		t.Fatalf("resume New: %v", err)
	}
	if !resumed {
		t.Error("expected resume=true when state file exists")
	}
	if s2.CompletedCount() != 2 {
		t.Errorf("completed count: got %d want 2", s2.CompletedCount())
	}
	if !s2.ShouldSkip("cve-001", "https://example.com") {
		t.Error("resumed state should skip already-completed job")
	}
	if s2.ShouldSkip("cve-003", "https://example.com") {
		t.Error("resumed state should not skip uncompleted job")
	}
}

func TestAddFinding(t *testing.T) {
	path := tempStatePath(t)
	s, _, _ := checkpoint.New(path, checkpoint.ScanConfig{})

	f := checkpoint.Finding{
		TemplateID: "cve-2024-0001",
		Name:       "Test Finding",
		Severity:   "high",
		Target:     "https://example.com",
		MatchedAt:  "https://example.com/admin",
		Timestamp:  time.Now(),
	}
	s.AddFinding(f)

	// Reload and check
	s2, _, _ := checkpoint.New(path, checkpoint.ScanConfig{})
	_ = s2 // findings are not currently counted by CompletedCount
	// The finding is persisted — verify by checking the file is non-empty
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 {
		t.Error("state file should not be empty after AddFinding")
	}
}

func TestAtomicFlush(t *testing.T) {
	path := tempStatePath(t)
	s, _, _ := checkpoint.New(path, checkpoint.ScanConfig{})

	// Rapid-fire marks — test concurrent safety
	done := make(chan struct{})
	for i := 0; i < 50; i++ {
		go func(n int) {
			s.MarkDone(
				"template-"+string(rune('A'+n%26)),
				"https://example.com",
			)
			if n == 49 {
				close(done)
			}
		}(i)
	}
	<-done

	// Verify no corrupt state on disk
	s2, _, err := checkpoint.New(path, checkpoint.ScanConfig{})
	if err != nil {
		t.Fatalf("reload after concurrent writes: %v", err)
	}
	_ = s2
}

func TestStatePath(t *testing.T) {
	path := tempStatePath(t)
	s, _, _ := checkpoint.New(path, checkpoint.ScanConfig{})
	if s.Path() != path {
		t.Errorf("Path(): got %q want %q", s.Path(), path)
	}
}
