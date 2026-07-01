package template_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tmpl "github.com/user/nuclei-go/pkg/template"
)

// Run with: go test ./pkg/template/ -bench=. -benchmem -benchtime=5s

func BenchmarkCompileSimple(b *testing.B) {
	yaml := `
id: bench-simple
info:
  name: Bench Simple
  severity: info
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers:
      - type: status
        status: [200]
`
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := tmpl.CompileFromReader(strings.NewReader(yaml), "bench.yaml"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCompileComplex(b *testing.B) {
	yaml := `
id: bench-complex
info:
  name: Bench Complex
  severity: high
http:
  - method: POST
    path: ["{{BaseURL}}/api/v1/login"]
    headers:
      Content-Type: "application/json"
    matchers-condition: and
    matchers:
      - type: status
        status: [200, 201]
      - type: word
        words: ["access_token", "Bearer"]
        part: body
      - type: regex
        part: body
        regex:
          - "eyJ[a-zA-Z0-9_-]+\\.eyJ[a-zA-Z0-9_-]+"
      - type: dsl
        dsl:
          - "status_code == 200 && contains(body, \"access_token\")"
    extractors:
      - type: json
        name: token
        json: ["access_token"]
      - type: kval
        name: cookie
        kval: ["Set-Cookie"]
`
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := tmpl.CompileFromReader(strings.NewReader(yaml), "bench.yaml"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStreamTemplates100(b *testing.B) {
	dir := b.TempDir()
	n := 100
	for i := 0; i < n; i++ {
		content := fmt.Sprintf(`
id: bench-stream-%03d
info:
  name: Bench %d
  severity: info
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers:
      - type: status
        status: [200]
`, i, i)
		p := filepath.Join(dir, fmt.Sprintf("t%03d.yaml", i))
		if err := os.WriteFile(p, []byte(content), 0644); err != nil {
			b.Fatal(err)
		}
	}
	filter := tmpl.Filter{}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		count := 0
		for range tmpl.StreamTemplates(dir, filter) {
			count++
		}
		if count != n {
			b.Fatalf("streamed %d want %d", count, n)
		}
	}
}

func BenchmarkFilterSeverity(b *testing.B) {
	graphs := make([]*tmpl.ExecutionGraph, 1000)
	severities := []string{"info", "low", "medium", "high", "critical"}
	for i := range graphs {
		graphs[i] = &tmpl.ExecutionGraph{
			ID:   fmt.Sprintf("tmpl-%d", i),
			Info: tmpl.RawInfo{Severity: severities[i%5], Tags: []string{"web", "api"}},
		}
	}
	filter := tmpl.Filter{Severities: []string{"high", "critical"}}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		n := 0
		for _, g := range graphs {
			if filter.Matches(g) {
				n++
			}
		}
		_ = n
	}
}
