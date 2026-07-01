package matcher_test

import (
	"net/http"
	"regexp"
	"testing"
	"time"

	"github.com/user/nuclei-go/pkg/matcher"
	tmpl "github.com/user/nuclei-go/pkg/template"
	"github.com/user/nuclei-go/pkg/transport"
)

// ─── helpers ───────────────────────────────────────────────────────────────

func httpResp(status int, body, rawHeaders string) *transport.HTTPResponse {
	return &transport.HTTPResponse{
		Status:     status,
		StatusLine: http.StatusText(status),
		Body:       []byte(body),
		Raw:        rawHeaders,
		Headers:    make(http.Header),
		Duration:   100 * time.Millisecond,
		URL:        "https://example.com/",
	}
}

func re(pattern string) *regexp.Regexp {
	return regexp.MustCompile(pattern)
}

func statusMatcher(codes ...int) *tmpl.CompiledMatcher {
	return &tmpl.CompiledMatcher{
		Type:      tmpl.MatcherStatus,
		Part:      tmpl.PartStatus,
		Condition: tmpl.ConditionOR,
		Statuses:  codes,
	}
}

func wordMatcher(part tmpl.ResponsePart, words ...string) *tmpl.CompiledMatcher {
	return &tmpl.CompiledMatcher{
		Type:      tmpl.MatcherWord,
		Part:      part,
		Condition: tmpl.ConditionAND,
		Words:     words,
	}
}

func regexMatcher(part tmpl.ResponsePart, patterns ...*regexp.Regexp) *tmpl.CompiledMatcher {
	return &tmpl.CompiledMatcher{
		Type:      tmpl.MatcherRegex,
		Part:      part,
		Condition: tmpl.ConditionOR,
		Regexps:   patterns,
	}
}

func sizeMatcher(sizes ...int) *tmpl.CompiledMatcher {
	return &tmpl.CompiledMatcher{
		Type:  tmpl.MatcherSize,
		Part:  tmpl.PartBody,
		Sizes: sizes,
	}
}

func dslMatcher(exprs ...string) *tmpl.CompiledMatcher {
	return &tmpl.CompiledMatcher{
		Type:     tmpl.MatcherDSL,
		DSLExprs: exprs,
	}
}

// ─── status matcher ────────────────────────────────────────────────────────

func TestStatusMatcherHit(t *testing.T) {
	resp := httpResp(200, "", "")
	hit, _ := matcher.EvaluateMatchers(
		[]*tmpl.CompiledMatcher{statusMatcher(200, 201)},
		tmpl.ConditionAND, resp, nil,
	)
	if !hit {
		t.Error("expected hit on status 200")
	}
}

func TestStatusMatcherMiss(t *testing.T) {
	resp := httpResp(404, "", "")
	hit, _ := matcher.EvaluateMatchers(
		[]*tmpl.CompiledMatcher{statusMatcher(200, 201)},
		tmpl.ConditionAND, resp, nil,
	)
	if hit {
		t.Error("expected miss on status 404")
	}
}

// ─── word matcher ──────────────────────────────────────────────────────────

func TestWordMatcherBody(t *testing.T) {
	resp := httpResp(200, "Welcome admin panel to the dashboard", "")
	hit, _ := matcher.EvaluateMatchers(
		[]*tmpl.CompiledMatcher{wordMatcher(tmpl.PartBody, "admin", "dashboard")},
		tmpl.ConditionAND, resp, nil,
	)
	if !hit {
		t.Error("expected word match in body")
	}
}

func TestWordMatcherMiss(t *testing.T) {
	resp := httpResp(200, "Hello world", "")
	hit, _ := matcher.EvaluateMatchers(
		[]*tmpl.CompiledMatcher{wordMatcher(tmpl.PartBody, "admin")},
		tmpl.ConditionAND, resp, nil,
	)
	if hit {
		t.Error("expected word miss")
	}
}

func TestWordMatcherHeader(t *testing.T) {
	resp := httpResp(200, "", "Server: Apache/2.4.41\r\nX-Powered-By: PHP/7.4\r\n")
	hit, _ := matcher.EvaluateMatchers(
		[]*tmpl.CompiledMatcher{wordMatcher(tmpl.PartHeader, "Apache", "PHP")},
		tmpl.ConditionAND, resp, nil,
	)
	if !hit {
		t.Error("expected word match in header")
	}
}

// ─── regex matcher ─────────────────────────────────────────────────────────

func TestRegexMatcherHit(t *testing.T) {
	resp := httpResp(200, "version: 2.3.1 (latest)", "")
	hit, _ := matcher.EvaluateMatchers(
		[]*tmpl.CompiledMatcher{regexMatcher(tmpl.PartBody, re(`version:\s+\d+\.\d+`))},
		tmpl.ConditionAND, resp, nil,
	)
	if !hit {
		t.Error("expected regex match")
	}
}

func TestRegexMatcherMiss(t *testing.T) {
	resp := httpResp(200, "no version here", "")
	hit, _ := matcher.EvaluateMatchers(
		[]*tmpl.CompiledMatcher{regexMatcher(tmpl.PartBody, re(`version:\s+\d+`))},
		tmpl.ConditionAND, resp, nil,
	)
	if hit {
		t.Error("expected regex miss")
	}
}

// ─── negative matcher ──────────────────────────────────────────────────────

func TestNegativeMatcher(t *testing.T) {
	resp := httpResp(200, "normal page content", "")
	m := wordMatcher(tmpl.PartBody, "error", "exception")
	m.Negative = true

	hit, _ := matcher.EvaluateMatchers(
		[]*tmpl.CompiledMatcher{m},
		tmpl.ConditionAND, resp, nil,
	)
	if !hit {
		t.Error("negative matcher: expected hit when word absent")
	}
}

func TestNegativeMatcherInverse(t *testing.T) {
	resp := httpResp(500, "Internal Server Error exception", "")
	m := wordMatcher(tmpl.PartBody, "exception")
	m.Negative = true

	hit, _ := matcher.EvaluateMatchers(
		[]*tmpl.CompiledMatcher{m},
		tmpl.ConditionAND, resp, nil,
	)
	if hit {
		t.Error("negative matcher: expected miss when word present")
	}
}

// ─── AND / OR condition ────────────────────────────────────────────────────

func TestANDConditionAllMustMatch(t *testing.T) {
	resp := httpResp(200, "admin login page", "")
	matchers := []*tmpl.CompiledMatcher{
		statusMatcher(200),
		wordMatcher(tmpl.PartBody, "admin"),
		wordMatcher(tmpl.PartBody, "NOTPRESENT"),
	}
	hit, _ := matcher.EvaluateMatchers(matchers, tmpl.ConditionAND, resp, nil)
	if hit {
		t.Error("AND: should fail when one matcher misses")
	}
}

func TestORConditionAnyMatch(t *testing.T) {
	resp := httpResp(200, "admin login page", "")
	matchers := []*tmpl.CompiledMatcher{
		wordMatcher(tmpl.PartBody, "NOTPRESENT"),
		wordMatcher(tmpl.PartBody, "admin"),
	}
	hit, _ := matcher.EvaluateMatchers(matchers, tmpl.ConditionOR, resp, nil)
	if !hit {
		t.Error("OR: should succeed when any matcher hits")
	}
}

// ─── size matcher ──────────────────────────────────────────────────────────

func TestSizeMatcher(t *testing.T) {
	body := "hello" // len 5
	resp := httpResp(200, body, "")
	hit, _ := matcher.EvaluateMatchers(
		[]*tmpl.CompiledMatcher{sizeMatcher(5)},
		tmpl.ConditionAND, resp, nil,
	)
	if !hit {
		t.Error("size matcher: expected hit for body len 5")
	}
}

// ─── DSL matcher ───────────────────────────────────────────────────────────

func TestDSLStatusCode(t *testing.T) {
	resp := httpResp(403, "", "")
	hit, _ := matcher.EvaluateMatchers(
		[]*tmpl.CompiledMatcher{dslMatcher("status_code == 403")},
		tmpl.ConditionAND, resp, nil,
	)
	if !hit {
		t.Errorf("DSL status_code == 403: expected hit, got miss")
	}
}

func TestDSLContainsBody(t *testing.T) {
	resp := httpResp(200, `{"error":"unauthorized"}`, "")
	hit, _ := matcher.EvaluateMatchers(
		[]*tmpl.CompiledMatcher{dslMatcher(`contains(body, "unauthorized")`)},
		tmpl.ConditionAND, resp, nil,
	)
	if !hit {
		t.Error("DSL contains(body): expected hit")
	}
}

func TestDSLContentLength(t *testing.T) {
	resp := httpResp(200, "hello world", "") // len 11
	hit, _ := matcher.EvaluateMatchers(
		[]*tmpl.CompiledMatcher{dslMatcher("content_length > 5")},
		tmpl.ConditionAND, resp, nil,
	)
	if !hit {
		t.Error("DSL content_length > 5: expected hit")
	}
}

func TestDSLAndCompound(t *testing.T) {
	resp := httpResp(200, "admin panel", "")
	hit, _ := matcher.EvaluateMatchers(
		[]*tmpl.CompiledMatcher{dslMatcher(`status_code == 200 && contains(body, "admin")`)},
		tmpl.ConditionAND, resp, nil,
	)
	if !hit {
		t.Error("DSL compound &&: expected hit")
	}
}

// ─── extractor tests ───────────────────────────────────────────────────────

func TestRegexExtractor(t *testing.T) {
	resp := httpResp(200, `<input name="csrf" value="abc123def456">`, "")
	resp.Headers = http.Header{}

	exs := []*tmpl.CompiledExtractor{
		{
			Type:    tmpl.ExtractorRegex,
			Name:    "csrf",
			Part:    tmpl.PartBody,
			Regexps: []*regexp.Regexp{re(`value="([a-f0-9]+)"`)},
			Group:   1,
		},
	}

	extracted := matcher.RunExtractors(exs, resp)
	if v, ok := extracted["csrf"]; !ok || v != "abc123def456" {
		t.Errorf("regex extractor: got %q want %q", extracted["csrf"], "abc123def456")
	}
}

func TestJSONExtractor(t *testing.T) {
	resp := httpResp(200, `{"data":{"token":"secret-jwt-123","user":"bob"}}`, "")
	resp.Headers = http.Header{}

	exs := []*tmpl.CompiledExtractor{
		{
			Type:      tmpl.ExtractorJSON,
			Name:      "jwt",
			Part:      tmpl.PartBody,
			JSONPaths: []string{"data.token"},
		},
	}

	extracted := matcher.RunExtractors(exs, resp)
	if v := extracted["jwt"]; v != "secret-jwt-123" {
		t.Errorf("json extractor: got %q want %q", v, "secret-jwt-123")
	}
}

func TestKValExtractor(t *testing.T) {
	resp := httpResp(200, "", "")
	resp.Headers = http.Header{
		"Server": []string{"nginx/1.24.0"},
	}

	exs := []*tmpl.CompiledExtractor{
		{
			Type:  tmpl.ExtractorKVal,
			Name:  "server",
			Part:  tmpl.PartHeader,
			KVals: []string{"Server"},
		},
	}

	extracted := matcher.RunExtractors(exs, resp)
	if v := extracted["server"]; v != "nginx/1.24.0" {
		t.Errorf("kval extractor: got %q want %q", v, "nginx/1.24.0")
	}
}

// ─── empty matchers ────────────────────────────────────────────────────────

func TestEmptyMatchersReturnFalse(t *testing.T) {
	resp := httpResp(200, "body", "")
	hit, _ := matcher.EvaluateMatchers(nil, tmpl.ConditionAND, resp, nil)
	if hit {
		t.Error("empty matchers should return false")
	}
}
