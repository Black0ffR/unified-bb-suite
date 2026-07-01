package template_test

import (
	"strings"
	"testing"

	tmpl "github.com/user/nuclei-go/pkg/template"
)

// ─── helpers ───────────────────────────────────────────────────────────────

func mustCompile(t *testing.T, yaml string) *tmpl.ExecutionGraph {
	t.Helper()
	g, err := tmpl.CompileFromReader(strings.NewReader(yaml), "test.yaml")
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}
	return g
}

// ─── loader tests ──────────────────────────────────────────────────────────

func TestMinimalHTTPTemplate(t *testing.T) {
	raw := `
id: test-http-001
info:
  name: Test HTTP
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: status
        status: [200]
`
	g := mustCompile(t, raw)
	if g.ID != "test-http-001" {
		t.Errorf("id: got %q want %q", g.ID, "test-http-001")
	}
	if g.Protocol != tmpl.ProtocolHTTP {
		t.Errorf("protocol: got %q", g.Protocol)
	}
	if len(g.Requests) != 1 {
		t.Fatalf("requests: got %d want 1", len(g.Requests))
	}
	if len(g.Requests[0].Matchers) != 1 {
		t.Errorf("matchers: got %d want 1", len(g.Requests[0].Matchers))
	}
}

func TestMultipleMatcherTypes(t *testing.T) {
	raw := `
id: multi-matcher
info:
  name: Multi
  severity: medium
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers-condition: and
    matchers:
      - type: status
        status: [200, 201]
      - type: word
        words: ["admin", "login"]
        part: body
      - type: regex
        regex: ["(?i)powered by"]
        part: body
      - type: dsl
        dsl: ["status_code == 200"]
`
	g := mustCompile(t, raw)
	req := g.Requests[0]
	if len(req.Matchers) != 4 {
		t.Errorf("want 4 matchers, got %d", len(req.Matchers))
	}
	if req.MatcherCond != tmpl.ConditionAND {
		t.Errorf("want AND condition")
	}

	m := req.Matchers[0]
	if m.Type != tmpl.MatcherStatus {
		t.Errorf("first matcher type: %q", m.Type)
	}
	if len(m.Statuses) != 2 {
		t.Errorf("statuses: %v", m.Statuses)
	}

	re := req.Matchers[2]
	if len(re.Regexps) != 1 {
		t.Errorf("regex not compiled: %v", re.Regexps)
	}
}

func TestDNSTemplate(t *testing.T) {
	raw := `
id: dns-mx-check
info:
  name: DNS MX
  severity: info
dns:
  - name: "{{Host}}"
    type: MX
    matchers:
      - type: word
        words: ["mail", "smtp"]
`
	g := mustCompile(t, raw)
	if g.Protocol != tmpl.ProtocolDNS {
		t.Errorf("protocol: got %q want dns", g.Protocol)
	}
	if len(g.DNSBlocks) != 1 {
		t.Fatalf("dns blocks: %d", len(g.DNSBlocks))
	}
	if g.DNSBlocks[0].QueryType != "MX" {
		t.Errorf("query type: %q", g.DNSBlocks[0].QueryType)
	}
}

func TestChainedRequests(t *testing.T) {
	raw := `
id: chained-001
info:
  name: Chained
  severity: high
http:
  - method: GET
    path: ["{{BaseURL}}/login"]
    extractors:
      - type: regex
        name: csrf_token
        regex: ["csrf_token[\"\\s]+value=[\"\\s]+([a-f0-9]+)"]
        group: 1
  - method: POST
    path: ["{{BaseURL}}/admin"]
    headers:
      X-CSRF-Token: "{{csrf_token}}"
    matchers:
      - type: status
        status: [302]
`
	g := mustCompile(t, raw)
	if len(g.Requests) != 2 {
		t.Fatalf("want 2 request nodes, got %d", len(g.Requests))
	}
	// Verify chain linkage
	if g.Requests[0].Next != g.Requests[1] {
		t.Error("chain: first.Next should point to second node")
	}
	if g.Requests[1].Next != nil {
		t.Error("chain: last.Next should be nil")
	}
}

func TestInvalidRegexFails(t *testing.T) {
	raw := `
id: bad-regex
info:
  name: Bad
  severity: info
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers:
      - type: regex
        regex: ["[invalid(regex"]
`
	_, err := tmpl.CompileFromReader(strings.NewReader(raw), "test.yaml")
	if err == nil {
		t.Error("expected error for invalid regex, got nil")
	}
}

func TestMissingIDFails(t *testing.T) {
	raw := `
info:
  name: No ID
  severity: info
http:
  - method: GET
    path: ["{{BaseURL}}/"]
`
	_, err := tmpl.CompileFromReader(strings.NewReader(raw), "test.yaml")
	if err == nil {
		t.Error("expected error for missing id, got nil")
	}
}

func TestExtractorCompile(t *testing.T) {
	raw := `
id: extractor-test
info:
  name: Extractor
  severity: low
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    extractors:
      - type: regex
        name: version
        regex: ["version[:\\s]+([0-9.]+)"]
        group: 1
        part: body
      - type: kval
        name: server
        kval: ["Server", "X-Powered-By"]
      - type: json
        name: token
        json: ["data.access_token"]
`
	g := mustCompile(t, raw)
	exs := g.Requests[0].Extractors
	if len(exs) != 3 {
		t.Fatalf("want 3 extractors, got %d", len(exs))
	}
	if exs[0].Type != tmpl.ExtractorRegex {
		t.Errorf("ex0 type: %q", exs[0].Type)
	}
	if len(exs[0].Regexps) != 1 {
		t.Errorf("ex0 regex not compiled")
	}
	if exs[1].Type != tmpl.ExtractorKVal {
		t.Errorf("ex1 type: %q", exs[1].Type)
	}
	if exs[2].Type != tmpl.ExtractorJSON {
		t.Errorf("ex2 type: %q", exs[2].Type)
	}
}

// ─── filter tests ──────────────────────────────────────────────────────────

func TestFilterBySeverity(t *testing.T) {
	g := &tmpl.ExecutionGraph{
		ID:   "x",
		Info: tmpl.RawInfo{Severity: "high", Tags: []string{"rce"}},
	}

	tests := []struct {
		filter tmpl.Filter
		want   bool
	}{
		{tmpl.Filter{Severities: []string{"high"}}, true},
		{tmpl.Filter{Severities: []string{"critical"}}, false},
		{tmpl.Filter{Severities: []string{"high", "critical"}}, true},
		{tmpl.Filter{Tags: []string{"rce"}}, true},
		{tmpl.Filter{Tags: []string{"sqli"}}, false},
		{tmpl.Filter{ExcludeTags: []string{"rce"}}, false},
		{tmpl.Filter{ExcludeTags: []string{"sqli"}}, true},
		{tmpl.Filter{}, true}, // empty filter matches all
	}

	for _, tt := range tests {
		got := tt.filter.Matches(g)
		if got != tt.want {
			t.Errorf("filter %+v: got %v want %v", tt.filter, got, tt.want)
		}
	}
}

func TestValidate(t *testing.T) {
	good := &tmpl.ExecutionGraph{
		ID:   "test-001",
		Info: tmpl.RawInfo{Name: "Test", Severity: "info"},
	}
	if errs := tmpl.Validate(good); len(errs) != 0 {
		t.Errorf("good template: unexpected errors %v", errs)
	}

	bad := &tmpl.ExecutionGraph{}
	errs := tmpl.Validate(bad)
	if len(errs) == 0 {
		t.Error("empty template: expected errors")
	}
}
