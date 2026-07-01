// Package config handles Termux environment detection, CLI configuration,
// and safe mobile defaults. This is always the first package initialized.
package config

import (
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"
)

// TermuxEnv describes the detected Termux runtime environment.
type TermuxEnv struct {
	IsTermux    bool
	Prefix      string // /data/data/com.termux/files/usr
	Home        string
	TmpDir      string
	HasAPI      bool   // termux-api package installed?
	BatteryPath string // path to termux-battery-status binary
}

// DetectTermux inspects environment variables to determine if we are running
// inside a Termux session. This runs before any scan logic.
func DetectTermux() TermuxEnv {
	prefix := os.Getenv("PREFIX")
	isTermux := prefix != "" && strings.Contains(prefix, "termux")

	batteryPath := ""
	if isTermux {
		batteryPath = filepath.Join(prefix, "bin", "termux-battery-status")
	}

	return TermuxEnv{
		IsTermux:    isTermux,
		Prefix:      prefix,
		Home:        os.Getenv("HOME"),
		TmpDir:      os.Getenv("TMPDIR"),
		HasAPI:      commandExists(batteryPath),
		BatteryPath: batteryPath,
	}
}

func commandExists(path string) bool {
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// ScanConfig is the validated, merged configuration used by the scanner.
type ScanConfig struct {
	// Targeting
	Target     string
	TargetList string

	// Templates
	TemplatePaths []string
	Tags          []string
	Severities    []string
	ExcludeTags   []string

	// Concurrency & rate limiting
	Concurrency int
	RateLimit   int // req/s global
	Timeout     time.Duration
	MaxRetries  int

	// Output
	OutputFile  string
	JSONLines   bool
	Silent      bool
	Stats       bool
	Notify      bool
	NotesDir    string
	Proxy       string

	// Resume
	ResumeState string

	// Resource limits
	MemLimitMB  uint64
	MinBattery  int
	FDLimit     int

	// TLS
	VerifyTLS      bool
	FollowRedirect bool
	MaxRedirects   int

	// Termux
	Env TermuxEnv
}

// DefaultConfig returns safe defaults, adjusted for Termux when detected.
func DefaultConfig(env TermuxEnv) ScanConfig {
	cfg := ScanConfig{
		Concurrency:    150,
		RateLimit:      150,
		Timeout:        10 * time.Second,
		MaxRetries:     2,
		VerifyTLS:      false,
		FollowRedirect: true,
		MaxRedirects:   10,
		MemLimitMB:     500,
		MinBattery:     10,
		FDLimit:        200,
		Env:            env,
	}

	if env.IsTermux {
		// Mobile-safe defaults — blueprint §Module 1
		cfg.Concurrency = 20
		cfg.RateLimit = 50
		ApplyGCSettings()
	}
	return cfg
}

// ApplyGCSettings tunes the Go GC for long-running mobile scans.
// GOMEMLIMIT caps heap before OOM killer triggers; GOGC=50 triggers
// more frequent but shorter GC pauses rather than one large STW pause.
func ApplyGCSettings() {
	debug.SetMemoryLimit(500 * 1024 * 1024) // 500 MiB
	debug.SetGCPercent(50)
	// Use half the CPUs — leave headroom for Android foreground tasks
	procs := runtime.NumCPU() / 2
	if procs < 1 {
		procs = 1
	}
	runtime.GOMAXPROCS(procs)
}

// TemplateDir returns the default template directory for the current env.
func (e TermuxEnv) TemplateDir() string {
	home := e.Home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	return filepath.Join(home, ".nuclei-go", "templates")
}

// StateDir returns the directory used for checkpoint state files.
func (e TermuxEnv) StateDir() string {
	home := e.Home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	return filepath.Join(home, ".nuclei-go", "scans")
}

// IndexPath returns the path to the template index JSON.
func (e TermuxEnv) IndexPath() string {
	home := e.Home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	return filepath.Join(home, ".nuclei-go", "index.json")
}
