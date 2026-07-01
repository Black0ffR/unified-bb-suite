package payload_test

import (
	"testing"

	"github.com/user/nuclei-go/pkg/payload"
)

func collect(ch <-chan map[string]string) []map[string]string {
	var out []map[string]string
	for m := range ch {
		out = append(out, m)
	}
	return out
}

// ─── batteringram ──────────────────────────────────────────────────────────

func TestBatteringRamSingleSet(t *testing.T) {
	sets := []payload.Set{
		{Name: "word", Values: []string{"admin", "root", "test"}},
	}
	results := collect(payload.Expand(payload.BatteringRam, sets))
	if len(results) != 3 {
		t.Fatalf("batteringram: got %d want 3", len(results))
	}
	for i, m := range results {
		want := []string{"admin", "root", "test"}[i]
		if m["word"] != want {
			t.Errorf("[%d] word=%q want %q", i, m["word"], want)
		}
	}
}

func TestBatteringRamMultiVar(t *testing.T) {
	// Multiple sets: same value applied to ALL positions
	sets := []payload.Set{
		{Name: "user", Values: []string{"admin", "root"}},
		{Name: "pass", Values: []string{}}, // secondary sets ignored in batteringram
	}
	// Add pass to same set list as user but battering ram uses first set only
	setsActual := []payload.Set{
		{Name: "user", Values: []string{"admin"}},
		{Name: "pass", Values: []string{"anything"}},
	}
	results := collect(payload.Expand(payload.BatteringRam, setsActual))
	// Should produce 1 result (len of first set)
	if len(results) != 1 {
		t.Fatalf("multi-var batteringram: got %d want 1", len(results))
	}
	// Both vars get the SAME value (the value from the first set)
	if results[0]["user"] != results[0]["pass"] {
		t.Errorf("batteringram: user=%q pass=%q should be equal",
			results[0]["user"], results[0]["pass"])
	}
}

// ─── pitchfork ─────────────────────────────────────────────────────────────

func TestPitchForkLockstep(t *testing.T) {
	sets := []payload.Set{
		{Name: "user", Values: []string{"admin", "root", "guest"}},
		{Name: "pass", Values: []string{"password", "toor", "welcome"}},
	}
	results := collect(payload.Expand(payload.PitchFork, sets))
	if len(results) != 3 {
		t.Fatalf("pitchfork: got %d want 3", len(results))
	}
	// First combo: admin:password
	if results[0]["user"] != "admin" || results[0]["pass"] != "password" {
		t.Errorf("pitchfork[0]: %v", results[0])
	}
	// Third combo: guest:welcome
	if results[2]["user"] != "guest" || results[2]["pass"] != "welcome" {
		t.Errorf("pitchfork[2]: %v", results[2])
	}
}

func TestPitchForkShorterListWins(t *testing.T) {
	sets := []payload.Set{
		{Name: "a", Values: []string{"1", "2", "3", "4", "5"}},
		{Name: "b", Values: []string{"x", "y"}}, // shorter list
	}
	results := collect(payload.Expand(payload.PitchFork, sets))
	if len(results) != 2 {
		t.Fatalf("pitchfork short: got %d want 2", len(results))
	}
}

// ─── clusterbomb ───────────────────────────────────────────────────────────

func TestClusterBombProduct(t *testing.T) {
	sets := []payload.Set{
		{Name: "user", Values: []string{"admin", "root"}},
		{Name: "pass", Values: []string{"password", "123456", "secret"}},
	}
	results := collect(payload.Expand(payload.ClusterBomb, sets))
	// 2 × 3 = 6 combinations
	if len(results) != 6 {
		t.Fatalf("clusterbomb: got %d want 6", len(results))
	}

	// Verify all unique combinations exist
	seen := make(map[string]bool)
	for _, m := range results {
		key := m["user"] + ":" + m["pass"]
		if seen[key] {
			t.Errorf("duplicate combination: %s", key)
		}
		seen[key] = true
	}
	for _, u := range []string{"admin", "root"} {
		for _, p := range []string{"password", "123456", "secret"} {
			if !seen[u+":"+p] {
				t.Errorf("missing combination %s:%s", u, p)
			}
		}
	}
}

func TestClusterBombThreeSets(t *testing.T) {
	sets := []payload.Set{
		{Name: "a", Values: []string{"1", "2"}},
		{Name: "b", Values: []string{"x", "y"}},
		{Name: "c", Values: []string{"!", "@"}},
	}
	results := collect(payload.Expand(payload.ClusterBomb, sets))
	// 2 × 2 × 2 = 8
	if len(results) != 8 {
		t.Fatalf("3-set clusterbomb: got %d want 8", len(results))
	}
}

// ─── edge cases ────────────────────────────────────────────────────────────

func TestEmptySets(t *testing.T) {
	for _, mode := range []payload.AttackMode{
		payload.BatteringRam, payload.PitchFork, payload.ClusterBomb,
	} {
		results := collect(payload.Expand(mode, nil))
		if len(results) != 0 {
			t.Errorf("mode %s empty sets: got %d want 0", mode, len(results))
		}
	}
}

func TestEmptyValuesList(t *testing.T) {
	sets := []payload.Set{{Name: "x", Values: []string{}}}
	for _, mode := range []payload.AttackMode{
		payload.BatteringRam, payload.PitchFork, payload.ClusterBomb,
	} {
		results := collect(payload.Expand(mode, sets))
		if len(results) != 0 {
			t.Errorf("mode %s empty values: got %d want 0", mode, len(results))
		}
	}
}

func TestSingleValue(t *testing.T) {
	sets := []payload.Set{{Name: "x", Values: []string{"only"}}}
	for _, mode := range []payload.AttackMode{
		payload.BatteringRam, payload.PitchFork, payload.ClusterBomb,
	} {
		results := collect(payload.Expand(mode, sets))
		if len(results) != 1 {
			t.Errorf("mode %s single value: got %d want 1", mode, len(results))
		}
		if results[0]["x"] != "only" {
			t.Errorf("mode %s single value: got %q want %q", mode, results[0]["x"], "only")
		}
	}
}

// ─── Count ─────────────────────────────────────────────────────────────────

func TestCount(t *testing.T) {
	sets := []payload.Set{
		{Name: "a", Values: make([]string, 100)},
		{Name: "b", Values: make([]string, 50)},
	}
	tests := []struct {
		mode payload.AttackMode
		want int64
	}{
		{payload.BatteringRam, 100},
		{payload.PitchFork, 50},
		{payload.ClusterBomb, 5000},
	}
	for _, tt := range tests {
		got := payload.Count(tt.mode, sets)
		if got != tt.want {
			t.Errorf("Count(%s): got %d want %d", tt.mode, got, tt.want)
		}
	}
}

// ─── FromTemplatePayloads ──────────────────────────────────────────────────

func TestFromTemplatePayloads(t *testing.T) {
	raw := map[string][]string{
		"username": {"admin", "root"},
		"password": {"pass123", "secret"},
	}
	sets := payload.FromTemplatePayloads(raw)
	if len(sets) != 2 {
		t.Fatalf("got %d sets want 2", len(sets))
	}
	// Keys should be sorted: password, username
	if sets[0].Name != "password" || sets[1].Name != "username" {
		t.Errorf("sets not sorted: %v %v", sets[0].Name, sets[1].Name)
	}
}
