// nuclei-go — Termux-native Nuclei-compatible scanner
// Architecture: NucleiGo Blueprint v2.1
// Build: CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" ./cmd/nuclei-go
package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/user/nuclei-go/pkg/checkpoint"
	"github.com/user/nuclei-go/pkg/config"
	"github.com/user/nuclei-go/pkg/governor"
	"github.com/user/nuclei-go/pkg/interp"
	"github.com/user/nuclei-go/pkg/matcher"
	"github.com/user/nuclei-go/pkg/output"
	"github.com/user/nuclei-go/pkg/payload"
	"github.com/user/nuclei-go/pkg/repo"
	"github.com/user/nuclei-go/pkg/scheduler"
	"github.com/user/nuclei-go/pkg/stats"
	tmpl "github.com/user/nuclei-go/pkg/template"
	"github.com/user/nuclei-go/pkg/transport"
)

// Version is set via -ldflags at build time.
var Version = "dev"

func main() {
	if err := rootCmd().Execute(); err != nil {
		os.Exit(1)
	}
}

// ────────────────────────────────────────────────────────────────────────────
// Root command
// ────────────────────────────────────────────────────────────────────────────

func rootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "nuclei-go",
		Short: "Termux-native Nuclei-compatible vulnerability scanner",
		Long: `nuclei-go — fast, mobile-safe vulnerability scanner
Built for Termux / Android ARM64 (no root required)
Template-compatible with projectdiscovery/nuclei-templates`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	root.AddCommand(
		scanCmd(),
		validateCmd(),
		listCmd(),
		updateCmd(),
		resumeCmd(),
		versionCmd(),
	)
	return root
}

// ────────────────────────────────────────────────────────────────────────────
// scan subcommand
// ────────────────────────────────────────────────────────────────────────────

func scanCmd() *cobra.Command {
	var (
		target      string
		targetList  string
		templatePaths []string
		tags        []string
		excludeTags []string
		severities  []string
		concurrency int
		rateLimit   int
		timeout     int
		outputFile  string
		jsonLines   bool
		silent      bool
		stats       bool
		notify      bool
		notesDir    string
		proxy       string
		noVerifyTLS bool
		noRedirect  bool
		retries     int
		stateFile   string
	)

	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Run a scan against one or more targets",
		Example: `  nuclei-go scan -u https://target.com -t ~/.nuclei-go/templates/cves/ -s critical,high
  nuclei-go scan -l targets.txt -t templates/ -tags rce,sqli -c 15 -o results.json
  nuclei-go scan -u https://target.com -t template.yaml -stats -notify`,
		RunE: func(cmd *cobra.Command, args []string) error {
			// Collect targets
			targets, err := resolveTargets(target, targetList)
			if err != nil {
				return err
			}
			if len(targets) == 0 {
				return fmt.Errorf("no targets specified: use -u or -l")
			}

			// Detect Termux environment and build config
			env := config.DetectTermux()
			cfg := config.DefaultConfig(env)

			// Override defaults with CLI flags (only if explicitly provided)
			if cmd.Flags().Changed("c") {
				cfg.Concurrency = concurrency
			}
			if cmd.Flags().Changed("rl") {
				cfg.RateLimit = rateLimit
			}
			if cmd.Flags().Changed("timeout") {
				cfg.Timeout = time.Duration(timeout) * time.Second
			}
			cfg.Tags = flattenCSV(tags)
			cfg.ExcludeTags = flattenCSV(excludeTags)
			cfg.Severities = flattenCSV(severities)
			cfg.OutputFile = outputFile
			cfg.JSONLines = jsonLines
			cfg.Silent = silent
			cfg.Stats = stats
			cfg.Notify = notify
			cfg.NotesDir = notesDir
			cfg.Proxy = proxy
			cfg.VerifyTLS = !noVerifyTLS
			cfg.FollowRedirect = !noRedirect
			cfg.MaxRetries = retries
			cfg.ResumeState = stateFile

			// Resolve template paths
			if len(templatePaths) == 0 {
				templatePaths = []string{env.TemplateDir()}
			}

			return runScan(cfg, targets, templatePaths, env)
		},
	}

	f := cmd.Flags()
	f.StringVarP(&target, "url", "u", "", "target URL")
	f.StringVarP(&targetList, "list", "l", "", "file containing target URLs (one per line)")
	f.StringArrayVarP(&templatePaths, "templates", "t", nil, "template file or directory (repeatable)")
	f.StringArrayVarP(&tags, "tags", "T", nil, "filter templates by tag (comma-separated or repeatable)")
	f.StringArrayVar(&excludeTags, "etags", nil, "exclude templates by tag")
	f.StringArrayVarP(&severities, "severity", "s", nil, "filter by severity (critical,high,medium,low,info)")
	f.IntVarP(&concurrency, "concurrency", "c", 20, "number of concurrent workers")
	f.IntVar(&rateLimit, "rate-limit", 50, "max requests per second (global)")
	f.IntVar(&timeout, "timeout", 10, "HTTP request timeout in seconds")
	f.StringVarP(&outputFile, "output", "o", "", "write findings to JSONL file")
	f.BoolVarP(&jsonLines, "jsonl", "j", false, "output JSONL to stdout")
	f.BoolVar(&silent, "silent", false, "suppress banner and status; print findings only")
	f.BoolVar(&stats, "stats", false, "show live throughput stats bar")
	f.BoolVar(&notify, "notify", false, "send termux-notification on critical/high findings")
	f.StringVar(&notesDir, "notes", "", "append findings to <dir>/nuclei-go.log")
	f.StringVar(&proxy, "proxy", "", "HTTP proxy URL (e.g. http://127.0.0.1:8080)")
	f.BoolVar(&noVerifyTLS, "no-verify-tls", true, "skip TLS certificate verification (default true)")
	f.BoolVar(&noRedirect, "no-redirects", false, "disable HTTP redirect following")
	f.IntVar(&retries, "retries", 2, "number of retries for failed requests")
	f.StringVar(&stateFile, "resume", "", "resume from checkpoint state file")
	f.StringVar(&stateFile, "state", "", "alias for -resume")

	return cmd
}

// runScan orchestrates the full scan pipeline.
func runScan(cfg config.ScanConfig, targets, templatePaths []string, env config.TermuxEnv) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// ── Output engine ──────────────────────────────────────────────
	out, err := output.New(output.OutputConfig{
		File:     cfg.OutputFile,
		Silent:   cfg.Silent,
		JSONOnly: cfg.JSONLines,
		Notify:   cfg.Notify,
		NotesDir: cfg.NotesDir,
	})
	if err != nil {
		return err
	}
	defer out.Close()

	output.PrintBanner(Version, cfg.Silent)

	// ── Resource Governor ──────────────────────────────────────────
	govCfg := governor.DefaultConfig()
	govCfg.MemLimitMB = cfg.MemLimitMB
	govCfg.MinBattery = cfg.MinBattery
	govCfg.FDLimit = cfg.FDLimit
	govCfg.HasTermuxAPI = env.HasAPI
	gov := governor.New(govCfg)
	gov.Start(ctx)

	// Acquire wake lock to prevent Android from suspending the scan
	if env.IsTermux {
		governor.WakeLock()
		defer governor.WakeUnlock()
	}

	// ── Checkpoint state ───────────────────────────────────────────
	statePath := cfg.ResumeState
	if statePath == "" {
		statePath = filepath.Join(env.StateDir(), fmt.Sprintf("scan-%d.state", time.Now().Unix()))
	}
	checkState, resumed, err := checkpoint.New(statePath, checkpoint.ScanConfig{
		Targets:       targets,
		TemplatePaths: templatePaths,
		Tags:          cfg.Tags,
		Severities:    cfg.Severities,
		Concurrency:   cfg.Concurrency,
		RateLimit:     cfg.RateLimit,
	})
	if err != nil {
		return fmt.Errorf("checkpoint: %w", err)
	}
	if resumed && !cfg.Silent {
		fmt.Printf("[*] Resuming scan from %s (%d jobs already done)\n",
			statePath, checkState.CompletedCount())
	}

	// Install SIGTERM handler — must happen before any long-running work
	checkpoint.InstallSignalHandler(checkState, cancel)

	// ── HTTP transport ─────────────────────────────────────────────
	transCfg := transport.DefaultTransportConfig()
	transCfg.Timeout = cfg.Timeout
	transCfg.VerifyTLS = cfg.VerifyTLS
	transCfg.FollowRedirect = cfg.FollowRedirect
	transCfg.MaxRedirects = cfg.MaxRedirects
	transCfg.Proxy = cfg.Proxy
	httpClient := transport.NewHTTPClient(transCfg, cfg.Concurrency+4)
	dnsClient := transport.NewDNSClient()

	// ── Scheduler ─────────────────────────────────────────────────
	sched := scheduler.New(scheduler.Config{
		Workers:         cfg.Concurrency,
		GlobalRPS:       float64(cfg.RateLimit),
		PerHostRPS:      float64(cfg.RateLimit) / float64(len(targets)+1),
		Governor:        gov,
		CheckpointState: checkState,
	})

	// ── Template filter ────────────────────────────────────────────
	filter := tmpl.Filter{
		Severities:  cfg.Severities,
		Tags:        cfg.Tags,
		ExcludeTags: cfg.ExcludeTags,
	}

		// Diagnostic: show active filters
		if !cfg.Silent {
			fmt.Fprintf(os.Stderr, "[*] Active filters: tags=%v etags=%v sev=%v\n", cfg.Tags, cfg.ExcludeTags, cfg.Severities)
		}


	// ── Stats counters & reporter ─────────────────────────────────
	counters := &stats.Counters{}
	scanStart := time.Now()
	reporter := stats.New(counters, stats.Config{
		Silent:    cfg.Silent || !cfg.Stats,
		GovStatus: gov.Status,
	})
	stopStats := reporter.Start()

	// ── Job handler ────────────────────────────────────────────────
	handler := makeJobHandler(httpClient, dnsClient, out, checkState, cfg, counters)

	// ── Fan out templates across all template paths ────────────────
	merged := mergeTemplateStreams(templatePaths, filter)
	if err := sched.Run(ctx, targets, merged, handler); err != nil && err != context.Canceled {
		stopStats()
		return err
	}

	stopStats()
	snap := counters.Snapshot()
	if !cfg.Silent {
		fmt.Fprintf(os.Stderr, "\n%s\n", snap.SummaryLine(time.Since(scanStart)))
	}
	out.PrintSummary(time.Since(scanStart), cfg.Silent)
	return nil
}

// makeJobHandler returns the closure executed per job.
// Increments stats.Counters atomically on each completed job and finding.
func makeJobHandler(
	httpClient *transport.HTTPClient,
	dnsClient *transport.DNSClient,
	out *output.Engine,
	state *checkpoint.State,
	cfg config.ScanConfig,
	counters *stats.Counters,
) scheduler.JobHandler {
	return func(ctx context.Context, job scheduler.Job) {
		switch job.Template.Protocol {
		case tmpl.ProtocolHTTP:
			executeHTTP(ctx, job, httpClient, out, state, cfg, counters)
		case tmpl.ProtocolDNS:
			executeDNS(ctx, job, dnsClient, out, state, cfg, counters)
		}
		counters.IncrCompleted()
	}
}

// executeHTTP runs all HTTP request nodes for a template against one target.
// Handles standard path templates, raw request blocks, and payload expansion
// for all three attack modes (batteringram, pitchfork, clusterbomb).
func executeHTTP(
	ctx context.Context,
	job scheduler.Job,
	client *transport.HTTPClient,
	out *output.Engine,
	state *checkpoint.State,
	cfg config.ScanConfig,
	counters *stats.Counters,
) {
	extracted := make(map[string]string)
	for k, v := range job.Template.Variables {
		extracted[k] = v
	}

	for _, node := range job.Template.Requests {
		for k, v := range node.Variables {
			extracted[k] = v
		}

		// Build the full set of PreparedRequests for this node,
		// expanding payloads and resolving raw request blocks.
		requests := buildNodeRequests(node, job.Target, extracted)

		matched := false
		for _, req := range requests {
			resp, err := client.ExecuteWithRetry(ctx, req, cfg.MaxRetries)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[ERR] request failed: %v\n", err); counters.IncrError()
				continue
			}
			counters.IncrRequest()

			// Run extractors first — values feed subsequent chained requests
			newExtracted := matcher.RunExtractors(node.Extractors, resp)
			for k, v := range newExtracted {
				extracted[k] = v
			}

			hit, evidence := matcher.EvaluateMatchers(
				node.Matchers, node.MatcherCond, resp, extracted,
			)

			if hit {
				f := output.Finding{
					TemplateID: job.Template.ID,
					Name:       job.Template.Info.Name,
					Severity:   job.Template.Info.Severity,
					Tags:       job.Template.Info.Tags,
					Target:     job.Target,
					MatchedAt:  resp.URL,
					Extracted:  nonInternalExtracted(node.Extractors, extracted),
					Evidence:   evidence,
					Timestamp:  time.Now(),
					Duration:   resp.Duration.Seconds(),
				}
				out.Emit(f)
				counters.AddFinding(f.Severity)
				if state != nil {
					state.AddFinding(checkpoint.Finding{
						TemplateID: f.TemplateID, Name: f.Name,
						Severity: f.Severity, Tags: f.Tags,
						Target: f.Target, MatchedAt: f.MatchedAt,
						Extracted: f.Extracted, Evidence: f.Evidence,
						Timestamp: f.Timestamp,
					})
				}
				matched = true
			}

			if node.StopAtFirst && matched {
				return
			}
		}
	}
}

// buildNodeRequests expands a single RequestNode into its full set of
// PreparedRequests after payload substitution and variable interpolation.
// Supports path-based templates, raw request blocks, and all three payload
// attack modes.
func buildNodeRequests(
	node *tmpl.RequestNode,
	target string,
	extracted map[string]string,
) []*transport.PreparedRequest {
	var reqs []*transport.PreparedRequest

	// Get the list of payload variable-maps (one empty map if no payloads).
	combos := expandPayloads(node)

	for _, combo := range combos {
		// Merge payload vars into the extracted vars for this iteration.
		vars := mergeStringMaps(extracted, combo)

		if len(node.RawRequests) > 0 {
			// Raw request blocks (nuclei's `raw:` key).
			for _, rawTmpl := range node.RawRequests {
				cleaned := transport.NormaliseRawRequest(rawTmpl)
				rawInterp, _ := interp.Interpolate(cleaned, target, vars)
				parsed, err := transport.ParseRawRequest(rawInterp, urlExtractHost(target))
				if err != nil {
					continue
				}
				pr, err := parsed.ToPreparedRequest(target)
				if err != nil {
					continue
				}
				reqs = append(reqs, pr)
			}
		} else {
			// Standard path-based requests.
			paths := node.Paths
			if len(paths) == 0 {
				paths = []string{"{{BaseURL}}/"}
			}
			for _, pathTmpl := range paths {
				targetURL, _ := interp.Interpolate(pathTmpl, target, vars)
				headers := interp.InterpolateHeaders(node.Headers, target, vars)
				body, _ := interp.Interpolate(node.Body, target, vars)
				reqs = append(reqs, &transport.PreparedRequest{
					Method:  node.Method,
					URL:     targetURL,
					Headers: headers,
					Body:    body,
				})
			}
		}
	}

	return reqs
}

// expandPayloads converts a node's payload sets into the list of variable-maps
// to iterate. Returns []map[string]string{{}} (one empty combo) for nodes with
// no payloads — ensures the request loop always executes at least once.
func expandPayloads(node *tmpl.RequestNode) []map[string]string {
	if len(node.Payloads) == 0 {
		return []map[string]string{{}}
	}

	sets := payload.FromTemplatePayloads(node.Payloads)
	mode := payload.AttackMode(node.Attack)
	if mode == "" {
		if len(sets) == 1 {
			mode = payload.BatteringRam
		} else {
			mode = payload.ClusterBomb
		}
	}

	var combos []map[string]string
	for combo := range payload.Expand(mode, sets) {
		combos = append(combos, combo)
	}
	if len(combos) == 0 {
		return []map[string]string{{}}
	}
	return combos
}

// mergeStringMaps creates a new map that is base ∪ override.
// Keys in override take precedence over base.
func mergeStringMaps(base, override map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(override))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range override {
		out[k] = v
	}
	return out
}

// executeDNS runs DNS protocol blocks for a template.
func executeDNS(
	ctx context.Context,
	job scheduler.Job,
	client *transport.DNSClient,
	out *output.Engine,
	state *checkpoint.State,
	cfg config.ScanConfig,
	counters *stats.Counters,
) {
	_ = ctx
	_ = cfg
	_ = state

	extracted := make(map[string]string)
	target := job.Target
	// Strip scheme for DNS queries
	for _, prefix := range []string{"https://", "http://"} {
		target = strings.TrimPrefix(target, prefix)
	}
	// Strip port if present
	if idx := strings.LastIndex(target, ":"); idx > strings.LastIndex(target, ".") {
		target = target[:idx]
	}
	// Strip path
	if idx := strings.Index(target, "/"); idx >= 0 {
		target = target[:idx]
	}

	for _, block := range job.Template.DNSBlocks {
		fqdn := target
		if block.Name != "" {
			interpolated, _ := interp.Interpolate(block.Name, job.Target, extracted)
			fqdn = interpolated
		}

		resp, err := client.Query(fqdn, block.QueryType)
		if err != nil {
			continue
		}

		// Run extractors
		newExtracted := matcher.RunDNSExtractors(block.Extractors, resp)
		for k, v := range newExtracted {
			extracted[k] = v
		}

		// Evaluate matchers
		hit, evidence := matcher.EvaluateDNSMatchers(
			block.Matchers,
			block.MatcherCond,
			resp,
			extracted,
		)

		if hit {
			f := output.Finding{
				TemplateID: job.Template.ID,
				Name:       job.Template.Info.Name,
				Severity:   job.Template.Info.Severity,
				Tags:       job.Template.Info.Tags,
				Target:     job.Target,
				MatchedAt:  fqdn,
				Extracted:  extracted,
				Evidence:   evidence,
				Timestamp:  time.Now(),
			}
			out.Emit(f)
			counters.AddFinding(f.Severity)
		}
	}
}

// nonInternalExtracted returns extracted values whose extractor is not marked internal.
func nonInternalExtracted(extractors []*tmpl.CompiledExtractor, values map[string]string) map[string]string {
	if len(values) == 0 {
		return nil
	}
	internalKeys := make(map[string]bool)
	for _, ex := range extractors {
		if ex.Internal {
			internalKeys[ex.Name] = true
		}
	}
	result := make(map[string]string)
	for k, v := range values {
		if !internalKeys[k] {
			result[k] = v
		}
	}
	if len(result) == 0 {
		return nil
	}
	return result
}

// mergeTemplateStreams fans in template streams from multiple paths into a
// single channel. Supports both individual files and directories.
func mergeTemplateStreams(paths []string, filter tmpl.Filter) <-chan *tmpl.ExecutionGraph {
	merged := make(chan *tmpl.ExecutionGraph, 64)
	go func() {
		defer close(merged)
		for _, p := range paths {
			info, err := os.Stat(p)
			if err != nil {
				continue
			}
			if info.IsDir() {
				for g := range tmpl.StreamTemplates(p, filter) {
					merged <- g
				}
			} else {
				// Single file
				g, err := tmpl.LoadAndCompile(p)
				if err == nil && filter.Matches(g) {
					merged <- g
				}
			}
		}
	}()
	return merged
}

// ────────────────────────────────────────────────────────────────────────────
// validate subcommand
// ────────────────────────────────────────────────────────────────────────────

func listCmd() *cobra.Command {
	var severities, tags []string

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List templates with optional tag/severity filtering",
		RunE: func(cmd *cobra.Command, args []string) error {
			env := config.DetectTermux()
			root := env.TemplateDir()
			if _, err := os.Stat(root); os.IsNotExist(err) {
				return fmt.Errorf("template dir not found: %s\nRun: nuclei-go update", root)
			}
			return repo.PrintList(root, flattenCSV(severities), flattenCSV(tags))
		},
	}

	cmd.Flags().StringArrayVarP(&severities, "severity", "s", nil, "filter by severity")
	cmd.Flags().StringArrayVarP(&tags, "tags", "T", nil, "filter by tag")
	return cmd
}

// ────────────────────────────────────────────────────────────────────────────
// update subcommand
// ────────────────────────────────────────────────────────────────────────────

func updateCmd() *cobra.Command {
	var src string

	cmd := &cobra.Command{
		Use:   "update",
		Short: "Clone or update the nuclei-templates repository",
		RunE: func(cmd *cobra.Command, args []string) error {
			env := config.DetectTermux()
			dst := env.TemplateDir()

			if src == "" {
				src = repo.OfficialTemplates
			}

			if err := repo.UpdateTemplates(src, dst); err != nil {
				return fmt.Errorf("update failed: %w", err)
			}

			fmt.Println("[*] Building template index...")
			idx, err := repo.BuildIndex(dst)
			if err != nil {
				return fmt.Errorf("index build: %w", err)
			}
			if err := repo.SaveIndex(idx, env.IndexPath()); err != nil {
				return fmt.Errorf("index save: %w", err)
			}
			fmt.Printf("[+] %d templates indexed → %s\n", idx.Total, env.IndexPath())
			return nil
		},
	}

	cmd.Flags().StringVar(&src, "source", "", "template source URL (default: official)")
	return cmd
}

// ────────────────────────────────────────────────────────────────────────────
// resume subcommand
// ────────────────────────────────────────────────────────────────────────────

func validateCmd() *cobra.Command {
	var templatePaths []string
	cmd := &cobra.Command{
		Use:   "validate -t <template.yaml>",
		Short: "Validate one or more template files",
		Example: `  nuclei-go validate -t template.yaml
  nuclei-go validate -t templates/`,
		RunE: func(cmd *cobra.Command, args []string) error {
			paths := templatePaths
			if len(paths) == 0 {
				return fmt.Errorf("specify templates with -t")
			}
			total, ok, failed := 0, 0, 0
			for _, p := range paths {
				info, err := os.Stat(p)
				if err != nil {
					fmt.Printf("[SKIP] %s: %v\n", p, err)
					continue
				}
				var files []string
				if info.IsDir() {
					_ = filepath.WalkDir(p, func(fp string, d os.DirEntry, e error) error {
						if e == nil && !d.IsDir() && strings.HasSuffix(fp, ".yaml") {
							files = append(files, fp)
						}
						return nil
					})
				} else {
					files = []string{p}
				}
				for _, f := range files {
					total++
					g, err := tmpl.LoadAndCompile(f)
					if err != nil {
						fmt.Printf("[FAIL] %s: %v\n", f, err)
						failed++
						continue
					}
					if errs := tmpl.Validate(g); len(errs) > 0 {
						for _, e := range errs {
							fmt.Printf("[WARN] %s: %s\n", f, e)
						}
					} else {
						fmt.Printf("[ OK ] %s (%s)\n", f, g.ID)
						ok++
					}
				}
			}
			fmt.Printf("\nTotal: %d | OK: %d | Failed: %d\n", total, ok, failed)
			if failed > 0 {
				return fmt.Errorf("%d templates failed validation", failed)
			}
			return nil
		},
	}
	cmd.Flags().StringArrayVarP(&templatePaths, "templates", "t", nil, "template file or directory")
	return cmd
}

func resumeCmd() *cobra.Command {
	var stateFile string

	cmd := &cobra.Command{
		Use:   "resume",
		Short: "Resume a scan from a checkpoint state file",
		Example: `  nuclei-go resume -state ~/.nuclei-go/scans/scan-1234567890.state`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if stateFile == "" {
				return fmt.Errorf("specify state file with -state")
			}
			// Load the state to extract original config
			s, _, err := checkpoint.New(stateFile, checkpoint.ScanConfig{})
			if err != nil {
				return fmt.Errorf("load state: %w", err)
			}

			env := config.DetectTermux()
			cfg := config.DefaultConfig(env)
			cfg.ResumeState = stateFile
			cfg.Severities = s.Config.Severities
			cfg.Tags = s.Config.Tags
			cfg.Concurrency = s.Config.Concurrency
			cfg.RateLimit = s.Config.RateLimit

			fmt.Printf("[*] Resuming %s — %d already done\n", stateFile, s.CompletedCount())
			return runScan(cfg, s.Config.Targets, s.Config.TemplatePaths, env)
		},
	}

	cmd.Flags().StringVar(&stateFile, "state", "", "checkpoint state file path")
	return cmd
}

// ────────────────────────────────────────────────────────────────────────────
// version subcommand
// ────────────────────────────────────────────────────────────────────────────

func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version and build info",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("nuclei-go %s\n", Version)
			fmt.Println("Architecture: NucleiGo Blueprint v2.1")
			fmt.Println("Build target: CGO_ENABLED=0 GOOS=linux GOARCH=arm64")
		},
	}
}

// ────────────────────────────────────────────────────────────────────────────
// Helpers
// ────────────────────────────────────────────────────────────────────────────

// resolveTargets returns a deduplicated slice of target URLs.
// Single target (-u) and list file (-l) are merged.
func resolveTargets(single, listFile string) ([]string, error) {
	seen := make(map[string]bool)
	var targets []string

	add := func(t string) {
		t = strings.TrimSpace(t)
		if t == "" || strings.HasPrefix(t, "#") {
			return
		}
		// Normalise: ensure scheme
		if !strings.HasPrefix(t, "http://") && !strings.HasPrefix(t, "https://") {
			t = "https://" + t
		}
		if !seen[t] {
			seen[t] = true
			targets = append(targets, t)
		}
	}

	if single != "" {
		add(single)
	}

	if listFile != "" {
		f, err := os.Open(listFile)
		if err != nil {
			return nil, fmt.Errorf("open target list %s: %w", listFile, err)
		}
		defer f.Close()
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			add(scanner.Text())
		}
		if err := scanner.Err(); err != nil {
			return nil, fmt.Errorf("read target list: %w", err)
		}
	}

	return targets, nil
}

// flattenCSV takes a []string where each element may be comma-separated
// and returns a flat, trimmed slice. Handles both -s "critical,high"
// and -s critical -s high usage patterns.
func flattenCSV(in []string) []string {
	var out []string
	for _, s := range in {
		for _, part := range strings.Split(s, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

// urlExtractHost extracts the hostname from a URL string for use in raw
// request parsing. Differs from scheduler.extractHost (unexported, different pkg).
func urlExtractHost(target string) string {
	for _, prefix := range []string{"https://", "http://"} {
		if strings.HasPrefix(target, prefix) {
			rest := target[len(prefix):]
			if idx := strings.IndexAny(rest, "/?#"); idx >= 0 {
				rest = rest[:idx]
			}
			// strip port
			if idx := strings.LastIndex(rest, ":"); idx > strings.LastIndex(rest, ".") {
				return rest[:idx]
			}
			return rest
		}
	}
	return target
}
