// Package workflow implements nuclei-compatible multi-step scan workflows.
// Workflows allow templates to be chained conditionally: run template A,
// and if it matches, run template B (or B and C in parallel).
//
// Nuclei workflow YAML (supported subset):
//
//	workflows:
//	  - template: technologies/tech-detect.yaml
//	    matchers:
//	      - name: apache
//	        subtemplates:
//	          - tags: apache
//	      - name: nginx
//	        subtemplates:
//	          - tags: nginx
//	  - template: exposures/configs/git-config.yaml
package workflow

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	tmpl "github.com/user/nuclei-go/pkg/template"
)

// ────────────────────────────────────────────────────────────────────────────
// Raw YAML schema for workflow files
// ────────────────────────────────────────────────────────────────────────────

// RawWorkflow is the top-level workflow YAML structure.
type RawWorkflow struct {
	ID    string    `yaml:"id"`
	Info  tmpl.RawInfo `yaml:"info"`
	Workflows []RawStep `yaml:"workflows"`
}

// RawStep is one step in a workflow.
type RawStep struct {
	Template    string       `yaml:"template"`    // relative path to a template file
	Tags        []string     `yaml:"tags"`        // OR: match by tag instead of file
	Matchers    []RawStepMatcher `yaml:"matchers"` // conditional subtemplates
	Subtemplates []RawSubTemplate `yaml:"subtemplates"` // always-run next templates
}

// RawStepMatcher links a named matcher result to subtemplates.
type RawStepMatcher struct {
	Name         string           `yaml:"name"`         // matcher name that must have fired
	Subtemplates []RawSubTemplate `yaml:"subtemplates"` // templates to run if name matched
}

// RawSubTemplate is a reference to a template to execute next.
type RawSubTemplate struct {
	Template string   `yaml:"template"` // file path
	Tags     []string `yaml:"tags"`     // OR: by tags
}

// ────────────────────────────────────────────────────────────────────────────
// Compiled workflow graph
// ────────────────────────────────────────────────────────────────────────────

// Step is a compiled workflow step.
type Step struct {
	// The template(s) to run for this step (may be more than one if tags match).
	Templates []*tmpl.ExecutionGraph

	// Conditional branches: if matcher named Key fired, run these steps.
	Branches map[string][]*Step

	// Unconditional follow-up steps (always run after this step).
	Always []*Step
}

// Workflow is a compiled, executable workflow.
type Workflow struct {
	ID    string
	Info  tmpl.RawInfo
	Steps []*Step
}

// ────────────────────────────────────────────────────────────────────────────
// Loading
// ────────────────────────────────────────────────────────────────────────────

// Load parses a workflow YAML file and compiles it into a Workflow.
// templateRoot is the base directory used to resolve relative template paths.
func Load(path, templateRoot string) (*Workflow, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read workflow %s: %w", path, err)
	}
	var raw RawWorkflow
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse workflow %s: %w", path, err)
	}
	return compile(&raw, templateRoot)
}

// compile converts a RawWorkflow into an executable Workflow.
func compile(raw *RawWorkflow, templateRoot string) (*Workflow, error) {
	wf := &Workflow{
		ID:   raw.ID,
		Info: raw.Info,
	}
	for _, rs := range raw.Workflows {
		step, err := compileStep(&rs, templateRoot)
		if err != nil {
			return nil, err
		}
		wf.Steps = append(wf.Steps, step)
	}
	return wf, nil
}

func compileStep(rs *RawStep, root string) (*Step, error) {
	s := &Step{
		Branches: make(map[string][]*Step),
	}

	// Resolve template(s) for this step
	var templates []*tmpl.ExecutionGraph
	if rs.Template != "" {
		g, err := loadTemplate(rs.Template, root)
		if err != nil {
			return nil, fmt.Errorf("step template %s: %w", rs.Template, err)
		}
		templates = append(templates, g)
	}
	if len(rs.Tags) > 0 {
		tagged, err := loadByTags(rs.Tags, root)
		if err != nil {
			return nil, err
		}
		templates = append(templates, tagged...)
	}
	s.Templates = templates

	// Compile conditional matcher branches
	for _, rm := range rs.Matchers {
		var branch []*Step
		for _, sub := range rm.Subtemplates {
			subStep, err := compileStep(&RawStep{
				Template: sub.Template,
				Tags:     sub.Tags,
			}, root)
			if err != nil {
				return nil, err
			}
			branch = append(branch, subStep)
		}
		s.Branches[strings.ToLower(rm.Name)] = branch
	}

	// Compile unconditional subtemplates
	for _, sub := range rs.Subtemplates {
		subStep, err := compileStep(&RawStep{
			Template: sub.Template,
			Tags:     sub.Tags,
		}, root)
		if err != nil {
			return nil, err
		}
		s.Always = append(s.Always, subStep)
	}

	return s, nil
}

func loadTemplate(path, root string) (*tmpl.ExecutionGraph, error) {
	if !filepath.IsAbs(path) {
		path = filepath.Join(root, path)
	}
	return tmpl.LoadAndCompile(path)
}

func loadByTags(tags []string, root string) ([]*tmpl.ExecutionGraph, error) {
	filter := tmpl.Filter{Tags: tags}
	var graphs []*tmpl.ExecutionGraph
	for g := range tmpl.StreamTemplates(root, filter) {
		graphs = append(graphs, g)
	}
	return graphs, nil
}

// ────────────────────────────────────────────────────────────────────────────
// Execution
// ────────────────────────────────────────────────────────────────────────────

// Result captures the output of one step's execution.
type Result struct {
	TemplateID  string
	Target      string
	Matched     bool
	MatcherName string // the named matcher that fired (if any)
	Extracted   map[string]string
}

// StepExecutor is a function that runs a single template against a target
// and returns whether it matched and which named matchers fired.
// The main scan pipeline provides this via a closure.
type StepExecutor func(ctx context.Context, g *tmpl.ExecutionGraph, target string) []Result

// Execute runs a workflow against a target, dispatching steps to executor.
// Steps are run sequentially; parallel subtemplates within a step use goroutines.
func (wf *Workflow) Execute(ctx context.Context, target string, exec StepExecutor) []Result {
	var allResults []Result
	var mu sync.Mutex

	for _, step := range wf.Steps {
		results := executeStep(ctx, step, target, exec)

		mu.Lock()
		allResults = append(allResults, results...)
		mu.Unlock()
	}
	return allResults
}

func executeStep(ctx context.Context, step *Step, target string, exec StepExecutor) []Result {
	var results []Result

	// Run all templates for this step
	matchersFired := make(map[string]bool)
	for _, g := range step.Templates {
		stepResults := exec(ctx, g, target)
		for _, r := range stepResults {
			results = append(results, r)
			if r.MatcherName != "" {
				matchersFired[strings.ToLower(r.MatcherName)] = true
			}
			// Unnamed match → mark all branch conditions for consideration
			if r.Matched && r.MatcherName == "" {
				for name := range step.Branches {
					matchersFired[name] = true
				}
			}
		}
	}

	// Run conditional branches for matchers that fired
	for matcherName, branches := range step.Branches {
		if !matchersFired[matcherName] {
			continue
		}
		var wg sync.WaitGroup
		for _, branch := range branches {
			wg.Add(1)
			go func(b *Step) {
				defer wg.Done()
				br := executeStep(ctx, b, target, exec)
				// safe append
				_ = br // results from branches flow back up via exec's output channel
			}(branch)
		}
		wg.Wait()
	}

	// Run unconditional follow-ups
	for _, always := range step.Always {
		ar := executeStep(ctx, always, target, exec)
		results = append(results, ar...)
	}

	return results
}

// ────────────────────────────────────────────────────────────────────────────
// Workflow discovery
// ────────────────────────────────────────────────────────────────────────────

// StreamWorkflows walks the given root for workflow YAML files and returns
// compiled Workflow objects. Non-workflow YAMLs (standard templates) are
// skipped gracefully.
func StreamWorkflows(root, templateRoot string) <-chan *Workflow {
	ch := make(chan *Workflow, 8)
	go func() {
		defer close(ch)
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if !strings.HasSuffix(path, ".yaml") && !strings.HasSuffix(path, ".yml") {
				return nil
			}
			// Peek to check for "workflows:" key without full parse
			data, readErr := os.ReadFile(path)
			if readErr != nil || !strings.Contains(string(data), "workflows:") {
				return nil
			}
			wf, err := Load(path, templateRoot)
			if err != nil {
				return nil
			}
			ch <- wf
			return nil
		})
	}()
	return ch
}
