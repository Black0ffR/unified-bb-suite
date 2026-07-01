package template_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tmpl "github.com/user/nuclei-go/pkg/template"
)

const testdataDir = "../../testdata/templates"

// TestSampleTemplatesLoad verifies that every template in testdata/ parses and
// compiles without error. This acts as a smoke test for the loader and compiler.
func TestSampleTemplatesLoad(t *testing.T) {
	if _, err := os.Stat(testdataDir); os.IsNotExist(err) {
		t.Skipf("testdata dir not found: %s", testdataDir)
	}

	loaded := 0
	_ = filepath.WalkDir(testdataDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".yaml") {
			return nil
		}

		t.Run(filepath.Base(path), func(t *testing.T) {
			g, err := tmpl.LoadAndCompile(path)
			if err != nil {
				t.Errorf("compile %s: %v", path, err)
				return
			}
			errs := tmpl.Validate(g)
			for _, e := range errs {
				t.Errorf("validate %s: %s", path, e)
			}
			loaded++
		})
		return nil
	})

	if loaded == 0 {
		t.Error("no templates loaded from testdata")
	}
}

// TestStreamTemplatesFilter verifies tag/severity filtering via StreamTemplates.
func TestStreamTemplatesFilter(t *testing.T) {
	if _, err := os.Stat(testdataDir); os.IsNotExist(err) {
		t.Skipf("testdata dir not found: %s", testdataDir)
	}

	filter := tmpl.Filter{Severities: []string{"critical"}}
	var criticals []*tmpl.ExecutionGraph
	for g := range tmpl.StreamTemplates(testdataDir, filter) {
		criticals = append(criticals, g)
		if strings.ToLower(g.Info.Severity) != "critical" {
			t.Errorf("filter: got non-critical template %s (severity=%s)", g.ID, g.Info.Severity)
		}
	}

	// jenkins template is critical
	found := false
	for _, g := range criticals {
		if g.ID == "http-default-credentials-jenkins" {
			found = true
		}
	}
	if !found {
		t.Error("expected to find http-default-credentials-jenkins in critical results")
	}
}

// TestStreamTemplatesTagFilter verifies tag-based filtering.
func TestStreamTemplatesTagFilter(t *testing.T) {
	if _, err := os.Stat(testdataDir); os.IsNotExist(err) {
		t.Skipf("testdata dir not found: %s", testdataDir)
	}

	filter := tmpl.Filter{Tags: []string{"dns"}}
	var dnsTemplates []*tmpl.ExecutionGraph
	for g := range tmpl.StreamTemplates(testdataDir, filter) {
		dnsTemplates = append(dnsTemplates, g)
	}
	if len(dnsTemplates) == 0 {
		t.Error("expected at least one dns-tagged template")
	}
	for _, g := range dnsTemplates {
		hasDNS := false
		for _, tag := range g.Info.Tags {
			if strings.ToLower(tag) == "dns" {
				hasDNS = true
			}
		}
		if !hasDNS {
			t.Errorf("template %s has dns tag filter but tag list: %v", g.ID, g.Info.Tags)
		}
	}
}

// TestExcludeTagsFilter verifies ExcludeTags removes templates.
func TestExcludeTagsFilter(t *testing.T) {
	if _, err := os.Stat(testdataDir); os.IsNotExist(err) {
		t.Skipf("testdata dir not found: %s", testdataDir)
	}

	filter := tmpl.Filter{ExcludeTags: []string{"dns"}}
	for g := range tmpl.StreamTemplates(testdataDir, filter) {
		for _, tag := range g.Info.Tags {
			if strings.ToLower(tag) == "dns" {
				t.Errorf("excluded tag 'dns' found in template %s", g.ID)
			}
		}
	}
}
