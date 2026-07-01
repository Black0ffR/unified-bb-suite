package repo_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/user/nuclei-go/pkg/repo"
)

func writeYAML(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

func TestBuildIndex(t *testing.T) {
	dir := t.TempDir()

	writeYAML(t, dir, "a.yaml", `
id: tmpl-a
info:
  name: A
  severity: high
  tags: [rce, cve]
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers:
      - type: status
        status: [200]
`)
	writeYAML(t, dir, "b.yaml", `
id: tmpl-b
info:
  name: B
  severity: critical
  tags: [sqli]
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers:
      - type: status
        status: [200]
`)
	writeYAML(t, dir, "c.yaml", `
id: tmpl-c
info:
  name: C
  severity: info
  tags: [exposure]
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers:
      - type: status
        status: [200]
`)

	idx, err := repo.BuildIndex(dir)
	if err != nil {
		t.Fatalf("BuildIndex: %v", err)
	}

	if idx.Total != 3 {
		t.Errorf("Total: %d want 3", idx.Total)
	}
	if _, ok := idx.ByID["tmpl-a"]; !ok {
		t.Error("tmpl-a missing from ByID")
	}
	if len(idx.BySeverity["high"]) != 1 {
		t.Errorf("BySeverity[high]: %d want 1", len(idx.BySeverity["high"]))
	}
	if len(idx.BySeverity["critical"]) != 1 {
		t.Errorf("BySeverity[critical]: %d want 1", len(idx.BySeverity["critical"]))
	}
	if len(idx.ByTag["rce"]) != 1 {
		t.Errorf("ByTag[rce]: %d want 1", len(idx.ByTag["rce"]))
	}
	if len(idx.ByTag["sqli"]) != 1 {
		t.Errorf("ByTag[sqli]: %d want 1", len(idx.ByTag["sqli"]))
	}
}

func TestSaveAndLoadIndex(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "t.yaml", `
id: save-test
info:
  name: Save Test
  severity: medium
  tags: [web]
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers:
      - type: status
        status: [200]
`)

	idx, err := repo.BuildIndex(dir)
	if err != nil {
		t.Fatalf("BuildIndex: %v", err)
	}

	indexPath := filepath.Join(t.TempDir(), "index.json")
	if err := repo.SaveIndex(idx, indexPath); err != nil {
		t.Fatalf("SaveIndex: %v", err)
	}
	if _, err := os.Stat(indexPath); err != nil {
		t.Fatalf("index file not created: %v", err)
	}

	loaded, err := repo.LoadIndex(indexPath)
	if err != nil {
		t.Fatalf("LoadIndex: %v", err)
	}
	if loaded.Total != idx.Total {
		t.Errorf("loaded Total: %d want %d", loaded.Total, idx.Total)
	}
	if _, ok := loaded.ByID["save-test"]; !ok {
		t.Error("save-test missing after round-trip")
	}
}

func TestFilterPathsBySeverity(t *testing.T) {
	idx := &repo.TemplateIndex{
		BySeverity: map[string][]string{
			"critical": {"/tmp/a.yaml", "/tmp/b.yaml"},
			"high":     {"/tmp/c.yaml"},
			"medium":   {"/tmp/d.yaml"},
		},
		ByTag: map[string][]string{},
		ByID:  map[string]string{},
	}

	paths := repo.FilterPaths(idx, []string{"critical", "high"}, nil)
	if len(paths) != 3 {
		t.Errorf("FilterPaths(critical,high): %d want 3", len(paths))
	}

	onlyCrit := repo.FilterPaths(idx, []string{"critical"}, nil)
	if len(onlyCrit) != 2 {
		t.Errorf("FilterPaths(critical): %d want 2", len(onlyCrit))
	}
}

func TestFilterPathsByTag(t *testing.T) {
	idx := &repo.TemplateIndex{
		ByTag: map[string][]string{
			"rce":  {"/tmp/rce1.yaml", "/tmp/rce2.yaml"},
			"sqli": {"/tmp/sqli1.yaml"},
		},
		BySeverity: map[string][]string{},
		ByID:       map[string]string{},
	}

	paths := repo.FilterPaths(idx, nil, []string{"rce"})
	if len(paths) != 2 {
		t.Errorf("FilterPaths(tag:rce): %d want 2", len(paths))
	}
}

func TestFilterPathsNoFilter(t *testing.T) {
	idx := &repo.TemplateIndex{
		ByID: map[string]string{
			"a": "/tmp/a.yaml",
			"b": "/tmp/b.yaml",
			"c": "/tmp/c.yaml",
		},
		BySeverity: map[string][]string{},
		ByTag:      map[string][]string{},
	}

	paths := repo.FilterPaths(idx, nil, nil)
	if len(paths) != 3 {
		t.Errorf("FilterPaths(no filter): %d want 3", len(paths))
	}
}

func TestBuildIndexIgnoresNonYAML(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "valid.yaml", `
id: valid
info:
  name: Valid
  severity: info
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers: [{type: status, status: [200]}]
`)
	// Non-YAML files should be ignored
	os.WriteFile(filepath.Join(dir, "README.md"), []byte("# readme"), 0644)
	os.WriteFile(filepath.Join(dir, "data.json"), []byte(`{}`), 0644)

	idx, err := repo.BuildIndex(dir)
	if err != nil {
		t.Fatalf("BuildIndex: %v", err)
	}
	if idx.Total != 1 {
		t.Errorf("Total: %d want 1 (non-YAML should be skipped)", idx.Total)
	}
}
