package workflow_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	tmpl "github.com/user/nuclei-go/pkg/template"
	"github.com/user/nuclei-go/pkg/workflow"
)

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return p
}

func minimalTmpl(id, name string) string {
	return fmt.Sprintf(`id: %s
info:
  name: %s
  severity: info
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers:
      - type: status
        status: [200]
`, id, name)
}

func TestWorkflowLoad(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "detect.yaml", minimalTmpl("tech-detect", "Tech Detect"))

	wfYAML := `id: test-workflow
info:
  name: Test Workflow
  severity: info
workflows:
  - template: detect.yaml
    subtemplates: []
`
	wfPath := writeFile(t, dir, "workflow.yaml", wfYAML)

	wf, err := workflow.Load(wfPath, dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if wf.ID != "test-workflow" {
		t.Errorf("id: %q", wf.ID)
	}
	if len(wf.Steps) != 1 {
		t.Fatalf("steps: %d", len(wf.Steps))
	}
	if len(wf.Steps[0].Templates) != 1 {
		t.Errorf("step[0] templates: %d", len(wf.Steps[0].Templates))
	}
}

func TestWorkflowExecuteCallsExecutor(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.yaml", minimalTmpl("tmpl-a", "Template A"))

	wfYAML := `id: exec-workflow
info:
  name: Exec Workflow
  severity: info
workflows:
  - template: a.yaml
`
	wfPath := writeFile(t, dir, "wf.yaml", wfYAML)
	wf, err := workflow.Load(wfPath, dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	called := 0
	executor := func(ctx context.Context, g *tmpl.ExecutionGraph, target string) []workflow.Result {
		called++
		return []workflow.Result{{TemplateID: g.ID, Target: target, Matched: true}}
	}

	results := wf.Execute(context.Background(), "https://example.com", executor)
	if called != 1 {
		t.Errorf("executor called %d times, want 1", called)
	}
	if len(results) != 1 {
		t.Errorf("results: %d", len(results))
	}
	if len(results) > 0 && results[0].TemplateID != "tmpl-a" {
		t.Errorf("result templateID: %q", results[0].TemplateID)
	}
}

func TestWorkflowBranchOnMatch(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "detect.yaml", minimalTmpl("detect", "Detect"))
	writeFile(t, dir, "exploit.yaml", minimalTmpl("exploit", "Exploit"))

	wfYAML := `id: branch-workflow
info:
  name: Branch Workflow
  severity: high
workflows:
  - template: detect.yaml
    matchers:
      - name: vuln
        subtemplates:
          - template: exploit.yaml
`
	wfPath := writeFile(t, dir, "branch.yaml", wfYAML)
	wf, err := workflow.Load(wfPath, dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	var executed []string
	executor := func(ctx context.Context, g *tmpl.ExecutionGraph, target string) []workflow.Result {
		executed = append(executed, g.ID)
		return []workflow.Result{{TemplateID: g.ID, Target: target, Matched: true, MatcherName: "vuln"}}
	}

	wf.Execute(context.Background(), "https://target.com", executor)

	detectRan, exploitRan := false, false
	for _, id := range executed {
		if id == "detect" {
			detectRan = true
		}
		if id == "exploit" {
			exploitRan = true
		}
	}
	if !detectRan {
		t.Error("detect template did not run")
	}
	if !exploitRan {
		t.Error("exploit template did not run despite branch condition being met")
	}
}

func TestWorkflowBranchNoMatchSkipsSub(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "detect.yaml", minimalTmpl("detect", "Detect"))
	writeFile(t, dir, "follow.yaml", minimalTmpl("follow", "Follow"))

	wfYAML := `id: no-branch-workflow
info:
  name: No Branch
  severity: info
workflows:
  - template: detect.yaml
    matchers:
      - name: specific-matcher
        subtemplates:
          - template: follow.yaml
`
	wfPath := writeFile(t, dir, "nobranch.yaml", wfYAML)
	wf, err := workflow.Load(wfPath, dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	var executed []string
	executor := func(ctx context.Context, g *tmpl.ExecutionGraph, target string) []workflow.Result {
		executed = append(executed, g.ID)
		// Fires with a DIFFERENT matcher name — branch should not trigger
		return []workflow.Result{{TemplateID: g.ID, Target: target, Matched: true, MatcherName: "other-matcher"}}
	}

	wf.Execute(context.Background(), "https://target.com", executor)

	for _, id := range executed {
		if id == "follow" {
			t.Error("follow template ran despite branch condition not being met")
		}
	}
}

func TestWorkflowAlwaysSubtemplates(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "main.yaml", minimalTmpl("main-tmpl", "Main"))
	writeFile(t, dir, "always.yaml", minimalTmpl("always-tmpl", "Always"))

	wfYAML := `id: always-workflow
info:
  name: Always Workflow
  severity: info
workflows:
  - template: main.yaml
    subtemplates:
      - template: always.yaml
`
	wfPath := writeFile(t, dir, "always.yaml", wfYAML)
	// Rewrite — the workflow YAML should be at a different path
	wfPath = writeFile(t, dir, "workflow-always.yaml", wfYAML)

	wf, err := workflow.Load(wfPath, dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	var executed []string
	executor := func(ctx context.Context, g *tmpl.ExecutionGraph, target string) []workflow.Result {
		executed = append(executed, g.ID)
		return []workflow.Result{{TemplateID: g.ID, Matched: false}} // NOT matched
	}

	wf.Execute(context.Background(), "https://target.com", executor)

	// "always" subtemplates run regardless of match result
	alwaysRan := false
	for _, id := range executed {
		if id == "always-tmpl" {
			alwaysRan = true
		}
	}
	if !alwaysRan {
		t.Error("always subtemplate should run even when parent does not match")
	}
}
