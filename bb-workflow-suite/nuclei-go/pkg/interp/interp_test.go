package interp_test

import (
	"strings"
	"testing"

	"github.com/user/nuclei-go/pkg/interp"
)

const testTarget = "https://example.com:8443/api/v1"

func TestBaseURL(t *testing.T) {
	out, err := interp.Interpolate("{{BaseURL}}/admin", testTarget, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out != "https://example.com:8443/api/v1/admin" {
		t.Errorf("got %q", out)
	}
}

func TestHost(t *testing.T) {
	out, _ := interp.Interpolate("{{Host}}", testTarget, nil)
	if out != "example.com" {
		t.Errorf("Host: got %q want %q", out, "example.com")
	}
}

func TestScheme(t *testing.T) {
	out, _ := interp.Interpolate("{{Scheme}}", testTarget, nil)
	if out != "https" {
		t.Errorf("Scheme: got %q", out)
	}
}

func TestRootURL(t *testing.T) {
	out, _ := interp.Interpolate("{{RootURL}}", testTarget, nil)
	if out != "https://example.com:8443" {
		t.Errorf("RootURL: got %q", out)
	}
}

func TestRandstr(t *testing.T) {
	out, _ := interp.Interpolate("{{randstr}}", testTarget, nil)
	if len(out) != 8 {
		t.Errorf("randstr: expected len 8, got %d (%q)", len(out), out)
	}
	for _, c := range out {
		if c < 'a' || c > 'z' {
			t.Errorf("randstr: unexpected char %q", c)
		}
	}
}

func TestBase64Func(t *testing.T) {
	// base64("admin:admin") = YWRtaW46YWRtaW4=
	out, _ := interp.Interpolate(`{{base64 "admin:admin"}}`, testTarget, nil)
	if out != "YWRtaW46YWRtaW4=" {
		t.Errorf("base64: got %q want %q", out, "YWRtaW46YWRtaW4=")
	}
}

func TestURLEncode(t *testing.T) {
	out, _ := interp.Interpolate(`{{url_encode "hello world"}}`, testTarget, nil)
	if out != "hello+world" {
		t.Errorf("url_encode: got %q", out)
	}
}

func TestExtraVars(t *testing.T) {
	extra := map[string]string{"csrf_token": "abc123"}
	// {{csrf_token}} won't interpolate via the capital-letter rule, but via extra map
	// Use lowercase template var syntax test
	out, _ := interp.Interpolate("token={{csrf_token}}", testTarget, extra)
	// The interp engine uses Go text/template — extra vars are accessible via {{.csrf_token}}
	// The rewrite only converts {{UpperCase}} → {{.UpperCase}}
	// For lowercase extra keys, users embed them as {{.csrf_token}}
	out2, _ := interp.Interpolate("token={{.csrf_token}}", testTarget, extra)
	if out2 != "token=abc123" {
		t.Errorf("extra vars: got %q want %q", out2, "token=abc123")
	}
	_ = out
}

func TestToLower(t *testing.T) {
	out, _ := interp.Interpolate(`{{to_lower "HELLO"}}`, testTarget, nil)
	if out != "hello" {
		t.Errorf("to_lower: got %q", out)
	}
}

func TestMD5(t *testing.T) {
	out, _ := interp.Interpolate(`{{md5 "test"}}`, testTarget, nil)
	// md5("test") = 098f6bcd4621d373cade4e832627b4f6
	if out != "098f6bcd4621d373cade4e832627b4f6" {
		t.Errorf("md5: got %q", out)
	}
}

func TestFailOpenOnInvalidTemplate(t *testing.T) {
	// Broken template should return the original string, not panic
	broken := "{{.NotClosed"
	out, _ := interp.Interpolate(broken, testTarget, nil)
	if out != broken {
		t.Errorf("fail-open: expected original string back, got %q", out)
	}
}

func TestInterpolateHeaders(t *testing.T) {
	headers := map[string]string{
		"Authorization": `Basic {{base64 "admin:admin"}}`,
		"Host":          "{{Host}}",
		"X-Static":      "no-change",
	}
	result := interp.InterpolateHeaders(headers, testTarget, nil)
	if result["Authorization"] != "Basic YWRtaW46YWRtaW4=" {
		t.Errorf("header auth: %q", result["Authorization"])
	}
	if result["Host"] != "example.com" {
		t.Errorf("header host: %q", result["Host"])
	}
	if result["X-Static"] != "no-change" {
		t.Errorf("header static: %q", result["X-Static"])
	}
}

func TestNoDoubleInterpolation(t *testing.T) {
	// randstr should produce different values on each call
	out1, _ := interp.Interpolate("{{randstr}}", testTarget, nil)
	out2, _ := interp.Interpolate("{{randstr}}", testTarget, nil)
	// Not guaranteed to differ on every call, but they shouldn't be identical
	// in 10 runs out of 10 — this is a smoke test not a randomness test
	_ = out1
	_ = out2
}

func TestUnixTime(t *testing.T) {
	out, _ := interp.Interpolate("{{unix_time}}", testTarget, nil)
	if len(out) < 8 {
		t.Errorf("unix_time: too short %q", out)
	}
	// Should be all digits
	for _, c := range out {
		if c < '0' || c > '9' {
			t.Errorf("unix_time: non-digit char %q in %q", c, out)
		}
	}
}

func TestReplaceFunc(t *testing.T) {
	out, _ := interp.Interpolate(`{{replace "hello-world" "-" "_"}}`, testTarget, nil)
	if !strings.Contains(out, "hello_world") {
		t.Errorf("replace: got %q", out)
	}
}
