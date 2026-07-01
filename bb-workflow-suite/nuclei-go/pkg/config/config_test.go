package config_test

import (
	"os"
	"testing"

	"github.com/user/nuclei-go/pkg/config"
)

func TestDetectTermuxFalse(t *testing.T) {
	// Unset PREFIX to simulate non-Termux env
	orig := os.Getenv("PREFIX")
	os.Unsetenv("PREFIX")
	defer os.Setenv("PREFIX", orig)

	env := config.DetectTermux()
	if env.IsTermux {
		t.Error("should not detect Termux when PREFIX unset")
	}
}

func TestDetectTermuxTrue(t *testing.T) {
	orig := os.Getenv("PREFIX")
	os.Setenv("PREFIX", "/data/data/com.termux/files/usr")
	defer os.Setenv("PREFIX", orig)

	env := config.DetectTermux()
	if !env.IsTermux {
		t.Error("should detect Termux when PREFIX contains 'termux'")
	}
	if env.Prefix != "/data/data/com.termux/files/usr" {
		t.Errorf("Prefix: %q", env.Prefix)
	}
}

func TestDefaultConfigTermux(t *testing.T) {
	env := config.TermuxEnv{IsTermux: true}
	cfg := config.DefaultConfig(env)

	if cfg.Concurrency > 25 {
		t.Errorf("Termux concurrency too high: %d", cfg.Concurrency)
	}
	if cfg.RateLimit > 60 {
		t.Errorf("Termux rate limit too high: %d", cfg.RateLimit)
	}
}

func TestDefaultConfigDesktop(t *testing.T) {
	env := config.TermuxEnv{IsTermux: false}
	cfg := config.DefaultConfig(env)

	// Desktop defaults should be closer to nuclei's defaults
	if cfg.Concurrency < 50 {
		t.Errorf("Desktop concurrency unexpectedly low: %d", cfg.Concurrency)
	}
}

func TestTemplateDirFallback(t *testing.T) {
	env := config.TermuxEnv{Home: "/home/user"}
	dir := env.TemplateDir()
	if dir != "/home/user/.nuclei-go/templates" {
		t.Errorf("TemplateDir: %q", dir)
	}
}

func TestStateDirFallback(t *testing.T) {
	env := config.TermuxEnv{Home: "/home/user"}
	dir := env.StateDir()
	if dir != "/home/user/.nuclei-go/scans" {
		t.Errorf("StateDir: %q", dir)
	}
}
