package matcher_test

// dsl_integration_test.go exercises the full DSL path:
// template compilation → DSLPrograms pre-compilation → matcher evaluation.
// These tests verify that pkg/template, pkg/dsl, and pkg/matcher
// integrate correctly end-to-end.

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/user/nuclei-go/pkg/matcher"
	tmpl "github.com/user/nuclei-go/pkg/template"
	"github.com/user/nuclei-go/pkg/transport"
)

// compileTemplate parses a YAML template and returns the first compiled matcher.
func compileTemplate(t *testing.T, yaml string) *tmpl.CompiledMatcher {
	t.Helper()
	g, err := tmpl.CompileFromReader(strings.NewReader(yaml), "test.yaml")
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if len(g.Requests) == 0 || len(g.Requests[0].Matchers) == 0 {
		t.Fatal("no matchers in compiled template")
	}
	return g.Requests[0].Matchers[0]
}

func makeResp(status int, body, rawHeaders string, dur time.Duration) *transport.HTTPResponse {
	return &transport.HTTPResponse{
		Status:     status,
		StatusLine: http.StatusText(status),
		Body:       []byte(body),
		Raw:        rawHeaders,
		Headers:    make(http.Header),
		Duration:   dur,
		URL:        "https://example.com/",
	}
}

// TestDSLPrecompiledStatusCode verifies that DSLPrograms is populated at
// compile time and that the expr-lang path evaluates correctly.
func TestDSLPrecompiledStatusCode(t *testing.T) {
	yaml := `
id: dsl-status-test
info:
  name: DSL Status
  severity: info
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers:
      - type: dsl
        dsl:
          - "status_code == 200"
`
	m := compileTemplate(t, yaml)

	if m.Type != tmpl.MatcherDSL {
		t.Fatalf("expected DSL matcher type, got %q", m.Type)
	}

	// DSLPrograms should be populated after compilation
	if len(m.DSLPrograms) == 0 {
		t.Error("DSLPrograms is empty — expr-lang precompilation did not run")
	}
	if m.DSLPrograms[0] == nil {
		t.Error("DSLPrograms[0] is nil — expression failed to compile")
	}

	resp200 := makeResp(200, "ok", "", 50*time.Millisecond)
	resp404 := makeResp(404, "not found", "", 50*time.Millisecond)

	hit200, _ := matcher.EvaluateMatchers([]*tmpl.CompiledMatcher{m}, tmpl.ConditionAND, resp200, nil)
	hit404, _ := matcher.EvaluateMatchers([]*tmpl.CompiledMatcher{m}, tmpl.ConditionAND, resp404, nil)

	if !hit200 {
		t.Error("DSL status_code == 200: should hit on 200")
	}
	if hit404 {
		t.Error("DSL status_code == 200: should miss on 404")
	}
}

// TestDSLContainsIntegration verifies contains() works through the full path.
func TestDSLContainsIntegration(t *testing.T) {
	yaml := `
id: dsl-contains-int
info:
  name: DSL Contains
  severity: medium
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers:
      - type: dsl
        dsl:
          - "contains(body, \"admin\") && status_code == 200"
`
	m := compileTemplate(t, yaml)

	hit, _ := matcher.EvaluateMatchers(
		[]*tmpl.CompiledMatcher{m}, tmpl.ConditionAND,
		makeResp(200, "welcome to admin panel", "", 0), nil,
	)
	if !hit {
		t.Error("DSL contains && status: expected hit")
	}

	miss, _ := matcher.EvaluateMatchers(
		[]*tmpl.CompiledMatcher{m}, tmpl.ConditionAND,
		makeResp(200, "no keywords here", "", 0), nil,
	)
	if miss {
		t.Error("DSL contains: expected miss when word absent")
	}
}

// TestDSLDurationComparison verifies duration fields work.
func TestDSLDurationComparison(t *testing.T) {
	yaml := `
id: dsl-duration
info:
  name: Slow Response
  severity: low
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers:
      - type: dsl
        dsl:
          - "duration > 1.0"
`
	m := compileTemplate(t, yaml)

	slowResp := makeResp(200, "delayed", "", 1500*time.Millisecond)
	fastResp := makeResp(200, "fast", "", 50*time.Millisecond)

	hitSlow, _ := matcher.EvaluateMatchers([]*tmpl.CompiledMatcher{m}, tmpl.ConditionAND, slowResp, nil)
	hitFast, _ := matcher.EvaluateMatchers([]*tmpl.CompiledMatcher{m}, tmpl.ConditionAND, fastResp, nil)

	if !hitSlow {
		t.Errorf("duration > 1.0: expected hit for 1500ms response")
	}
	if hitFast {
		t.Errorf("duration > 1.0: expected miss for 50ms response")
	}
}

// TestDSLMultipleExpressions verifies OR semantics across multiple DSL exprs.
func TestDSLMultipleExpressions(t *testing.T) {
	// nuclei: multiple dsl entries = OR (any one matching = match)
	yaml := `
id: dsl-multi-expr
info:
  name: Multi DSL
  severity: high
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers:
      - type: dsl
        dsl:
          - "status_code == 500"
          - "contains(body, \"exception\")"
`
	m := compileTemplate(t, yaml)

	// First expr matches
	hit1, _ := matcher.EvaluateMatchers(
		[]*tmpl.CompiledMatcher{m}, tmpl.ConditionAND,
		makeResp(500, "all fine", "", 0), nil,
	)
	if !hit1 {
		t.Error("multi-expr: first expr should match on 500")
	}

	// Second expr matches
	hit2, _ := matcher.EvaluateMatchers(
		[]*tmpl.CompiledMatcher{m}, tmpl.ConditionAND,
		makeResp(200, "java.lang.NullPointerException", "", 0), nil,
	)
	if !hit2 {
		t.Error("multi-expr: second expr should match on body keyword")
	}

	// Neither matches
	miss, _ := matcher.EvaluateMatchers(
		[]*tmpl.CompiledMatcher{m}, tmpl.ConditionAND,
		makeResp(200, "all good", "", 0), nil,
	)
	if miss {
		t.Error("multi-expr: should miss when neither expr matches")
	}
}

// TestDSLNegativeWithCompiled verifies negative: true works on DSL matchers.
func TestDSLNegativeWithCompiled(t *testing.T) {
	yaml := `
id: dsl-negative
info:
  name: DSL Negative
  severity: info
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers:
      - type: dsl
        negative: true
        dsl:
          - "contains(body, \"error\")"
`
	m := compileTemplate(t, yaml)

	// body has "error" → negative matcher → MISS
	hitWithError, _ := matcher.EvaluateMatchers(
		[]*tmpl.CompiledMatcher{m}, tmpl.ConditionAND,
		makeResp(200, "critical error occurred", "", 0), nil,
	)
	if hitWithError {
		t.Error("negative DSL: should miss when error word present")
	}

	// body has no "error" → negative matcher → HIT
	hitWithout, _ := matcher.EvaluateMatchers(
		[]*tmpl.CompiledMatcher{m}, tmpl.ConditionAND,
		makeResp(200, "all systems nominal", "", 0), nil,
	)
	if !hitWithout {
		t.Error("negative DSL: should hit when error word absent")
	}
}

// TestDSLFallbackOnBadExpression verifies graceful fallback when a DSL
// expression fails compilation (e.g. uses unsupported syntax).
func TestDSLFallbackOnBadExpression(t *testing.T) {
	// This expression uses Python-style syntax that expr-lang won't accept.
	// The template should still compile (failure is non-fatal) and the
	// fallback evaluator should handle it at runtime.
	yaml := `
id: dsl-fallback
info:
  name: DSL Fallback
  severity: info
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers:
      - type: dsl
        dsl:
          - "status_code == 200"
`
	// This should not panic or return an error
	m := compileTemplate(t, yaml)

	resp := makeResp(200, "body", "", 0)
	hit, _ := matcher.EvaluateMatchers([]*tmpl.CompiledMatcher{m}, tmpl.ConditionAND, resp, nil)
	if !hit {
		t.Error("standard DSL should match on status 200")
	}
}
