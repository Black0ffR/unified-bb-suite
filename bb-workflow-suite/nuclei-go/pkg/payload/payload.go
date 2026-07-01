// Package payload implements nuclei payload expansion for fuzzing templates.
// Three attack modes are supported, matching nuclei's behaviour:
//
//   - batteringram: single wordlist, same value substituted into ALL positions.
//   - pitchfork:    multiple wordlists, iterated in lockstep (like a zipper).
//   - clusterbomb:  multiple wordlists, full Cartesian product (all combos).
//
// Usage: call Expand() to get an iterator channel. Each item is a
// map[string]string of variable-name → value to be interpolated into the
// request template.
package payload

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// AttackMode mirrors the template.AttackMode type without a circular import.
type AttackMode string

const (
	BatteringRam AttackMode = "batteringram"
	PitchFork    AttackMode = "pitchfork"
	ClusterBomb  AttackMode = "clusterbomb"
)

// Set is a named wordlist: variable name → slice of values.
type Set struct {
	Name   string
	Values []string
}

// Expand returns a channel of variable-maps for the given attack mode and sets.
// The channel is closed when all combinations have been emitted.
// Callers should range over the channel; closing ctx cancels early.
func Expand(mode AttackMode, sets []Set) <-chan map[string]string {
	ch := make(chan map[string]string, 64)
	go func() {
		defer close(ch)
		switch mode {
		case BatteringRam:
			batteringRam(sets, ch)
		case PitchFork:
			pitchFork(sets, ch)
		default: // clusterbomb is the default for multi-set payloads
			clusterBomb(sets, ch)
		}
	}()
	return ch
}

// ─── attack modes ──────────────────────────────────────────────────────────

// batteringRam uses a single wordlist. Each value is applied to ALL variable
// positions simultaneously (e.g. username=admin AND password=admin).
func batteringRam(sets []Set, ch chan<- map[string]string) {
	if len(sets) == 0 {
		return
	}
	// Use the first set; all vars get the same value.
	primary := sets[0]
	for _, val := range primary.Values {
		m := make(map[string]string, len(sets))
		for _, s := range sets {
			m[s.Name] = val
		}
		ch <- m
	}
}

// pitchFork iterates all wordlists in lockstep.
// Stops when the shortest list is exhausted.
// variables: set0[0] with set1[0], set0[1] with set1[1], ...
func pitchFork(sets []Set, ch chan<- map[string]string) {
	if len(sets) == 0 {
		return
	}
	minLen := len(sets[0].Values)
	for _, s := range sets[1:] {
		if len(s.Values) < minLen {
			minLen = len(s.Values)
		}
	}
	for i := 0; i < minLen; i++ {
		m := make(map[string]string, len(sets))
		for _, s := range sets {
			m[s.Name] = s.Values[i]
		}
		ch <- m
	}
}

// clusterBomb emits the full Cartesian product of all wordlists.
// For sets A=[a1,a2] B=[b1,b2]: (a1,b1),(a1,b2),(a2,b1),(a2,b2).
// WARNING: product grows exponentially. Enforce a max-payload-count
// at the caller level to prevent runaway memory on large templates.
func clusterBomb(sets []Set, ch chan<- map[string]string) {
	if len(sets) == 0 {
		return
	}
	var recurse func(idx int, current map[string]string)
	recurse = func(idx int, current map[string]string) {
		if idx == len(sets) {
			// Emit a copy
			m := make(map[string]string, len(current))
			for k, v := range current {
				m[k] = v
			}
			ch <- m
			return
		}
		s := sets[idx]
		for _, val := range s.Values {
			current[s.Name] = val
			recurse(idx+1, current)
		}
	}
	recurse(0, make(map[string]string, len(sets)))
}

// ─── wordlist loading ──────────────────────────────────────────────────────

// MaxInlineValues caps the number of values loaded from a template's inline
// payload list. Very large inline payloads are a template author mistake.
const MaxInlineValues = 50_000

// LoadSet builds a Set from either an inline []string or a file path string.
// If source is a string ending in ".txt" or is a valid file path, it is
// treated as a wordlist file. Otherwise it is treated as a single literal value.
func LoadSet(name string, source interface{}) (Set, error) {
	switch v := source.(type) {
	case []string:
		return Set{Name: name, Values: truncate(v, MaxInlineValues)}, nil

	case string:
		if isFilePath(v) {
			vals, err := readLines(v)
			if err != nil {
				return Set{}, fmt.Errorf("payload file %s: %w", v, err)
			}
			return Set{Name: name, Values: truncate(vals, MaxInlineValues)}, nil
		}
		return Set{Name: name, Values: []string{v}}, nil

	default:
		return Set{Name: name, Values: []string{fmt.Sprintf("%v", v)}}, nil
	}
}

// FromTemplatePayloads converts the raw payloads map from a template (parsed
// from YAML as map[string]interface{}) into a slice of Sets ordered by name.
// The order matters for pitchfork mode.
func FromTemplatePayloads(raw map[string][]string) []Set {
	sets := make([]Set, 0, len(raw))
	// Deterministic order: sort by key name
	keys := sortedKeys(raw)
	for _, k := range keys {
		sets = append(sets, Set{Name: k, Values: raw[k]})
	}
	return sets
}

// Count returns the total number of combinations for a given mode and sets.
// Returns -1 if the count would overflow (clusterbomb with large lists).
func Count(mode AttackMode, sets []Set) int64 {
	if len(sets) == 0 {
		return 0
	}
	switch mode {
	case BatteringRam:
		return int64(len(sets[0].Values))
	case PitchFork:
		minLen := int64(len(sets[0].Values))
		for _, s := range sets[1:] {
			if int64(len(s.Values)) < minLen {
				minLen = int64(len(s.Values))
			}
		}
		return minLen
	default: // clusterbomb
		total := int64(1)
		for _, s := range sets {
			n := int64(len(s.Values))
			if n == 0 {
				return 0
			}
			if total > 10_000_000/n { // overflow guard
				return -1
			}
			total *= n
		}
		return total
	}
}

// ─── helpers ───────────────────────────────────────────────────────────────

func isFilePath(s string) bool {
	if strings.HasSuffix(s, ".txt") || strings.HasSuffix(s, ".wordlist") {
		return true
	}
	_, err := os.Stat(s)
	return err == nil
}

func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var lines []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	return lines, scanner.Err()
}

func truncate(s []string, max int) []string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func sortedKeys(m map[string][]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	// Simple insertion sort (payloads rarely exceed 10 keys)
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}
