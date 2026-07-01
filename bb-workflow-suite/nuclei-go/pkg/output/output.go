// Package output implements the NucleiGo output engine.
// Findings are streamed as NDJSON to stdout and optionally to a file.
// Deduplication prevents duplicate findings in the output.
// Termux notifications are sent for critical/high findings when -notify is set.
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fatih/color"
)

// Severity color functions
var (
	colorCritical = color.New(color.FgHiRed, color.Bold).SprintFunc()
	colorHigh     = color.New(color.FgRed).SprintFunc()
	colorMedium   = color.New(color.FgYellow).SprintFunc()
	colorLow      = color.New(color.FgCyan).SprintFunc()
	colorInfo     = color.New(color.FgWhite).SprintFunc()
	colorGreen    = color.New(color.FgGreen).SprintFunc()
	colorDim      = color.New(color.Faint).SprintFunc()
	colorBold     = color.New(color.Bold).SprintFunc()
)

// Finding is a single scanner finding — the primary output unit.
type Finding struct {
	TemplateID string            `json:"template-id"`
	Name       string            `json:"name"`
	Severity   string            `json:"severity"`
	Tags       []string          `json:"tags,omitempty"`
	Target     string            `json:"host"`
	MatchedAt  string            `json:"matched-at"`
	Extracted  map[string]string `json:"extracted-results,omitempty"`
	Evidence   string            `json:"evidence,omitempty"`
	Timestamp  time.Time         `json:"timestamp"`
	Duration   float64           `json:"duration"`
}

// OutputConfig controls the output engine's behaviour.
type OutputConfig struct {
	File     string // path to JSONL output file
	Silent   bool   // suppress all output except findings
	JSONOnly bool   // only emit JSONL, no colored console output
	Notify   bool   // send termux-notification for critical/high
	NotesDir string // append to <notesdir>/nuclei-go.log
}

// Engine is the singleton output engine for a scan run.
type Engine struct {
	config   OutputConfig
	console  io.Writer
	fileOut  *os.File
	fileEnc  *json.Encoder
	dedup    sync.Map
	mu       sync.Mutex

	// Stats counters
	TotalEmitted  atomic.Uint64
	BySeverity    sync.Map // severity → *atomic.Uint64
}

// New creates an Engine. Call Close() when the scan finishes.
func New(cfg OutputConfig) (*Engine, error) {
	e := &Engine{
		config:  cfg,
		console: os.Stdout,
	}

	if cfg.File != "" {
		f, err := os.OpenFile(cfg.File, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			return nil, fmt.Errorf("open output file: %w", err)
		}
		e.fileOut = f
		e.fileEnc = json.NewEncoder(f)
	}

	// Initialise severity counters
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		var c atomic.Uint64
		e.BySeverity.Store(sev, &c)
	}

	return e, nil
}

// Emit writes a finding to all configured outputs.
// Thread-safe; deduplicates by templateID+matchedAt.
func (e *Engine) Emit(f Finding) {
	dedupKey := f.TemplateID + ":" + f.MatchedAt
	if _, loaded := e.dedup.LoadOrStore(dedupKey, true); loaded {
		return // duplicate
	}

	e.TotalEmitted.Add(1)
	if v, ok := e.BySeverity.Load(strings.ToLower(f.Severity)); ok {
		v.(*atomic.Uint64).Add(1)
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if !e.config.Silent && !e.config.JSONOnly {
		e.printConsole(f)
	}

	if e.fileEnc != nil {
		_ = e.fileEnc.Encode(f)
	}

	if e.config.NotesDir != "" {
		e.appendNotes(f)
	}

	if e.config.Notify {
		sev := strings.ToLower(f.Severity)
		if sev == "critical" || sev == "high" {
			go e.sendNotification(f)
		}
	}
}

// printConsole writes a colored finding line to stdout.
func (e *Engine) printConsole(f Finding) {
	ts := f.Timestamp.Format("15:04:05")
	sev := formatSeverity(f.Severity)
	target := colorDim(f.Target)
	name := colorBold(f.Name)
	at := f.MatchedAt

	parts := []string{
		colorDim("[" + ts + "]"),
		sev,
		name,
		colorDim("@"),
		target,
	}

	if at != "" && at != f.Target {
		parts = append(parts, colorDim("→"), colorGreen(at))
	}

	if f.Evidence != "" {
		parts = append(parts, colorDim("//"), colorDim(truncate(f.Evidence, 80)))
	}

	fmt.Fprintln(e.console, strings.Join(parts, " "))
}

// appendNotes appends a plain-text finding line to the notes log.
func (e *Engine) appendNotes(f Finding) {
	logPath := e.config.NotesDir + "/nuclei-go.log"
	line := fmt.Sprintf("[%s] [%s] [%s] %s @ %s\n",
		f.Timestamp.Format("2006-01-02 15:04:05"),
		strings.ToUpper(f.Severity),
		f.TemplateID,
		f.Name,
		f.MatchedAt,
	)
	fh, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err == nil {
		_, _ = fh.WriteString(line)
		fh.Close()
	}
}

// sendNotification fires a termux-notification for high/critical findings.
func (e *Engine) sendNotification(f Finding) {
	_ = exec.Command("termux-notification",
		"--title", "nuclei-go: "+f.Severity+" found",
		"--content", f.Name+" @ "+f.MatchedAt,
		"--priority", "high",
	).Run()
}

// formatSeverity returns a colored severity badge.
func formatSeverity(sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		return colorCritical("[CRIT]")
	case "high":
		return colorHigh("[HIGH]")
	case "medium":
		return colorMedium("[MED] ")
	case "low":
		return colorLow("[LOW] ")
	default:
		return colorInfo("[INFO]")
	}
}

// PrintBanner prints the nuclei-go startup banner (suppressed with -silent).
func PrintBanner(version string, silent bool) {
	if silent {
		return
	}
	fmt.Println(colorBold("nuclei-go") + " " + colorDim("v"+version) + " | Termux-native scanner")
	fmt.Println(colorDim("  based on NucleiGo Architecture Blueprint v2.1"))
	fmt.Println()
}

// PrintStats prints a stats summary line. Called by -stats flag.
func PrintStats(scanned, total int, findings uint64, rps float64, govStatus string) {
	line := fmt.Sprintf("[%d/%d | %s findings | %.0f req/s | %s]",
		scanned, total,
		colorBold(fmt.Sprintf("%d", findings)),
		rps,
		govStatus,
	)
	fmt.Fprintf(os.Stderr, "\r%s", colorDim(line))
}

// Close flushes and closes all open file handles.
func (e *Engine) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.fileOut != nil {
		_ = e.fileOut.Sync()
		_ = e.fileOut.Close()
	}
}

// SeverityCounts returns a snapshot of per-severity finding counts.
func (e *Engine) SeverityCounts() map[string]uint64 {
	m := make(map[string]uint64)
	e.BySeverity.Range(func(k, v interface{}) bool {
		m[k.(string)] = v.(*atomic.Uint64).Load()
		return true
	})
	return m
}

// PrintSummary prints the end-of-scan summary.
func (e *Engine) PrintSummary(duration time.Duration, silent bool) {
	if silent {
		return
	}
	counts := e.SeverityCounts()
	total := e.TotalEmitted.Load()
	fmt.Println()
	fmt.Printf("%s scan complete in %s | %s total findings\n",
		colorGreen("[✓]"),
		colorBold(duration.Round(time.Second).String()),
		colorBold(fmt.Sprintf("%d", total)),
	)
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		if n := counts[sev]; n > 0 {
			fmt.Printf("  %s %d\n", formatSeverity(sev), n)
		}
	}
	if e.config.File != "" {
		fmt.Printf("  %s %s\n", colorDim("output:"), e.config.File)
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
