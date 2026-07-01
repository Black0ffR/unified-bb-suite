// Package checkpoint implements scan state persistence and resume.
// Android routinely kills background Termux processes; without checkpointing
// a 2-hour scan restarts from zero every time.
package checkpoint

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// ScanConfig is a serialisable snapshot of the scan configuration.
type ScanConfig struct {
	Targets       []string `json:"targets"`
	TemplatePaths []string `json:"template_paths"`
	Tags          []string `json:"tags"`
	Severities    []string `json:"severities"`
	Concurrency   int      `json:"concurrency"`
	RateLimit     int      `json:"rate_limit"`
}

// Finding is a serialisable scan finding (mirrors output.Finding for storage).
type Finding struct {
	TemplateID string            `json:"template-id"`
	Name       string            `json:"name"`
	Severity   string            `json:"severity"`
	Tags       []string          `json:"tags"`
	Target     string            `json:"host"`
	MatchedAt  string            `json:"matched-at"`
	Extracted  map[string]string `json:"extracted-results,omitempty"`
	Evidence   string            `json:"evidence,omitempty"`
	Timestamp  time.Time         `json:"timestamp"`
}

// State is the full persistent checkpoint state for a scan.
type State struct {
	ScanID    string            `json:"scan_id"`
	StartedAt time.Time         `json:"started_at"`
	Config    ScanConfig        `json:"config"`
	Completed map[string]bool   `json:"completed"` // "templateID:target" → true
	Findings  []Finding         `json:"findings"`

	path string
	mu   sync.Mutex
}

// New creates a new State at the given file path. If the file already exists,
// it is loaded (resume mode). Returns the State and a boolean indicating
// whether this is a resume.
func New(path string, cfg ScanConfig) (*State, bool, error) {
	// Ensure directory exists
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, false, fmt.Errorf("mkdir: %w", err)
	}

	// Try to resume from an existing state file
	if _, err := os.Stat(path); err == nil {
		s, err := load(path)
		if err == nil {
			s.path = path
			return s, true, nil
		}
		// Corrupt state — start fresh
	}

	s := &State{
		ScanID:    generateScanID(),
		StartedAt: time.Now(),
		Config:    cfg,
		Completed: make(map[string]bool),
		path:      path,
	}
	if err := s.flush(); err != nil {
		return nil, false, err
	}
	return s, false, nil
}

// load deserialises a State from disk.
func load(path string) (*State, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("state parse: %w", err)
	}
	if s.Completed == nil {
		s.Completed = make(map[string]bool)
	}
	return &s, nil
}

// key returns the deduplication key for a template+target pair.
func key(templateID, target string) string {
	return templateID + ":" + target
}

// ShouldSkip returns true if this template+target pair was already completed.
func (s *State) ShouldSkip(templateID, target string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Completed[key(templateID, target)]
}

// MarkDone records a completed template+target pair and flushes to disk.
func (s *State) MarkDone(templateID, target string) {
	s.mu.Lock()
	s.Completed[key(templateID, target)] = true
	s.mu.Unlock()
	_ = s.flush()
}

// AddFinding appends a finding to the state and flushes to disk.
func (s *State) AddFinding(f Finding) {
	s.mu.Lock()
	s.Findings = append(s.Findings, f)
	s.mu.Unlock()
	_ = s.flush()
}

// CompletedCount returns the number of completed jobs.
func (s *State) CompletedCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.Completed)
}

// flush writes the state to disk atomically using a temp file + rename.
// This prevents partial writes from corrupting the resume file.
func (s *State) flush() error {
	s.mu.Lock()
	data, err := json.Marshal(s)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path) // atomic on POSIX
}

// Flush is the exported version for explicit flushes (e.g. on SIGTERM).
func (s *State) Flush() error {
	return s.flush()
}

// Path returns the file path of this checkpoint state.
func (s *State) Path() string {
	return s.path
}

// InstallSignalHandler installs SIGTERM/SIGINT handlers that flush the
// checkpoint state, release the Termux wake lock, and exit cleanly.
func InstallSignalHandler(state *State, cancel context.CancelFunc) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		sig := <-ch
		fmt.Fprintf(os.Stderr, "\n[!] Caught %s — flushing checkpoint to %s...\n", sig, state.path)
		if err := state.Flush(); err != nil {
			fmt.Fprintf(os.Stderr, "[!] Checkpoint flush error: %v\n", err)
		}
		cancel()
		// Release wake lock before exit
		_ = exec.Command("termux-wake-unlock").Run()
		fmt.Fprintf(os.Stderr, "[*] Resume: nuclei-go resume -state %s\n", state.path)
		os.Exit(0)
	}()
}

func generateScanID() string {
	return fmt.Sprintf("scan-%d", time.Now().UnixNano())
}
