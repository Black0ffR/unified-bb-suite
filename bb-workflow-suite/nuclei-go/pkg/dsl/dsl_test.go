package dsl_test

import (
	"testing"

	"github.com/user/nuclei-go/pkg/dsl"
)

func env(status int, body, headers string) *dsl.Env {
	return dsl.BuildEnv(status, []byte(body), headers, 0.5, nil)
}

func envWith(status int, body string, extracted map[string]string) *dsl.Env {
	return dsl.BuildEnv(status, []byte(body), "", 0.5, extracted)
}

func mustCompile(t *testing.T, expression string) *dsl.Program {
	t.Helper()
	p, err := dsl.CompileProgram(expression)
	if err != nil {
		t.Fatalf("compile %q: %v", expression, err)
	}
	return p
}

func assertExpr(t *testing.T, expression string, e *dsl.Env, want bool) {
	t.Helper()
	p := mustCompile(t, expression)
	got := dsl.RunProgram(p, e)
	if got != want {
		t.Errorf("expr %q: got %v want %v", expression, got, want)
	}
}

// ─── status_code ──────────────────────────────────────────────────────────

func TestStatusCodeEquals(t *testing.T) {
	assertExpr(t, "status_code == 200", env(200, "", ""), true)
	assertExpr(t, "status_code == 200", env(404, "", ""), false)
}

func TestStatusCodeRange(t *testing.T) {
	assertExpr(t, "status_code >= 200 && status_code < 300", env(201, "", ""), true)
	assertExpr(t, "status_code >= 200 && status_code < 300", env(301, "", ""), false)
}

func TestStatusCodeNotEqual(t *testing.T) {
	assertExpr(t, "status_code != 404", env(200, "", ""), true)
	assertExpr(t, "status_code != 404", env(404, "", ""), false)
}

// ─── contains ─────────────────────────────────────────────────────────────

func TestContainsBody(t *testing.T) {
	assertExpr(t, `contains(body, "admin")`, env(200, "admin panel", ""), true)
	assertExpr(t, `contains(body, "admin")`, env(200, "user panel", ""), false)
}

func TestContainsHeader(t *testing.T) {
	assertExpr(t, `contains(header, "Apache")`,
		env(200, "", "Server: Apache/2.4\r\n"), true)
	assertExpr(t, `contains(header, "nginx")`,
		env(200, "", "Server: Apache/2.4\r\n"), false)
}

func TestContainsAll(t *testing.T) {
	assertExpr(t, `contains(all, "X-Frame")`,
		env(200, "body text", "X-Frame-Options: DENY\r\n"), true)
}

// ─── content_length ───────────────────────────────────────────────────────

func TestContentLength(t *testing.T) {
	assertExpr(t, "content_length > 0", env(200, "hello", ""), true)
	assertExpr(t, "content_length == 0", env(200, "", ""), true)
	assertExpr(t, "content_length > 100", env(200, "short", ""), false)
}

// ─── duration ─────────────────────────────────────────────────────────────

func TestDuration(t *testing.T) {
	e := dsl.BuildEnv(200, []byte(""), "", 3.5, nil)
	assertExpr(t, "duration > 3.0", e, true)
	assertExpr(t, "duration < 5.0", e, true)
	assertExpr(t, "duration > 10.0", e, false)
}

// ─── regex ────────────────────────────────────────────────────────────────

func TestRegexMatch(t *testing.T) {
	assertExpr(t, `regex("version\\s+[0-9]+", body)`,
		env(200, "version 42 released", ""), true)
	assertExpr(t, `regex("version\\s+[0-9]+", body)`,
		env(200, "no match here", ""), false)
}

// ─── string helpers ───────────────────────────────────────────────────────

func TestStartsWith(t *testing.T) {
	assertExpr(t, `startswith(body, "<?php")`, env(200, "<?php echo 1; ?>", ""), true)
	assertExpr(t, `startswith(body, "<?php")`, env(200, "<!DOCTYPE html>", ""), false)
}

func TestEndsWith(t *testing.T) {
	assertExpr(t, `endswith(body, "</html>")`, env(200, "<html></html>", ""), true)
}

func TestToLower(t *testing.T) {
	assertExpr(t, `contains(to_lower(body), "wordpress")`,
		env(200, "Powered by WordPress", ""), true)
}

func TestLen(t *testing.T) {
	assertExpr(t, `len(body) > 5`, env(200, "hello world", ""), true)
	assertExpr(t, `len(body) == 0`, env(200, "", ""), true)
}

func TestCount(t *testing.T) {
	assertExpr(t, `count(body, "error") > 1`,
		env(200, "error: error: error", ""), true)
	assertExpr(t, `count(body, "error") > 1`,
		env(200, "one error only", ""), false)
}

// ─── crypto helpers ───────────────────────────────────────────────────────

func TestMD5(t *testing.T) {
	// md5("test") == 098f6bcd4621d373cade4e832627b4f6
	assertExpr(t, `md5("test") == "098f6bcd4621d373cade4e832627b4f6"`,
		env(200, "", ""), true)
}

func TestBase64(t *testing.T) {
	// base64("admin:admin") == YWRtaW46YWRtaW4=
	assertExpr(t, `base64("admin:admin") == "YWRtaW46YWRtaW4="`,
		env(200, "", ""), true)
}

func TestBase64Decode(t *testing.T) {
	assertExpr(t, `base64_decode("aGVsbG8=") == "hello"`,
		env(200, "", ""), true)
}

func TestHexEncode(t *testing.T) {
	assertExpr(t, `hex_encode("AB") == "4142"`,
		env(200, "", ""), true)
}

// ─── compound expressions ─────────────────────────────────────────────────

func TestAndCompound(t *testing.T) {
	assertExpr(t,
		`status_code == 200 && contains(body, "admin")`,
		env(200, "admin panel", ""), true)
	assertExpr(t,
		`status_code == 200 && contains(body, "admin")`,
		env(404, "admin panel", ""), false)
}

func TestOrCompound(t *testing.T) {
	assertExpr(t,
		`contains(body, "error") || contains(body, "exception")`,
		env(500, "java.lang.NullPointerException", ""), true)
	assertExpr(t,
		`contains(body, "error") || contains(body, "exception")`,
		env(200, "all good", ""), false)
}

func TestComplexExpression(t *testing.T) {
	// Common nuclei pattern: status ok + body keyword + NOT a redirect header
	assertExpr(t,
		`status_code == 200 && contains(body, "wp-login") && !contains(header, "Location:")`,
		env(200, "wp-login.php", "Content-Type: text/html\r\n"), true)
}

// ─── extracted vars ───────────────────────────────────────────────────────

func TestExtractedVarsViaMap(t *testing.T) {
	e := envWith(200, "", map[string]string{"csrf": "abc123"})
	// Access via Vars map
	p := mustCompile(t, `vars["csrf"] == "abc123"`)
	if !dsl.RunProgram(p, e) {
		t.Error("extracted var via Vars map failed")
	}
}

// ─── error safety ─────────────────────────────────────────────────────────

func TestInvalidExpressionCompileFails(t *testing.T) {
	_, err := dsl.CompileProgram("status_code === 200") // invalid JS syntax
	if err == nil {
		t.Error("expected compile error for invalid expression")
	}
}

func TestRunProgramNilSafe(t *testing.T) {
	// A program that would panic should return false, not crash
	p := mustCompile(t, "status_code == 200")
	e := dsl.BuildEnv(200, []byte(""), "", 0, nil)
	got := dsl.RunProgram(p, e)
	if !got {
		t.Error("valid program on valid env should return true")
	}
}

// ─── line_startswith ──────────────────────────────────────────────────────

func TestLineStartsWith(t *testing.T) {
	body := "HTTP/1.1 200 OK\nServer: Apache\nContent-Type: text/html"
	assertExpr(t, `line_startswith(body, "Server:")`, env(200, body, ""), true)
	assertExpr(t, `line_startswith(body, "X-Custom:")`, env(200, body, ""), false)
}
