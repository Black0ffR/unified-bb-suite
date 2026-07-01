package transport_test

import (
	"strings"
	"testing"

	"github.com/user/nuclei-go/pkg/transport"
)

// strContains is the test helper for raw_test.go — avoids naming collision.
func strContains(s, sub string) bool {
	return strings.Contains(s, sub)
}

func TestParseRawRequestBasic(t *testing.T) {
	raw := "GET /admin HTTP/1.1\nHost: example.com\n\n"
	r, err := transport.ParseRawRequest(raw, "example.com")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if r.Method != "GET" {
		t.Errorf("method: %q", r.Method)
	}
	if r.Path != "/admin" {
		t.Errorf("path: %q", r.Path)
	}
	if r.Headers["Host"] != "example.com" {
		t.Errorf("host header: %q", r.Headers["Host"])
	}
}

func TestParseRawRequestWithBody(t *testing.T) {
	raw := "POST /login HTTP/1.1\nHost: example.com\nContent-Type: application/x-www-form-urlencoded\n\nusername=admin&password=secret"
	r, err := transport.ParseRawRequest(raw, "example.com")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if r.Method != "POST" {
		t.Errorf("method: %q", r.Method)
	}
	if r.Body != "username=admin&password=secret" {
		t.Errorf("body: %q", r.Body)
	}
	if r.Headers["Content-Type"] != "application/x-www-form-urlencoded" {
		t.Errorf("content-type: %q", r.Headers["Content-Type"])
	}
}

func TestParseRawRequestInjectsHost(t *testing.T) {
	raw := "GET / HTTP/1.1\n\n"
	r, err := transport.ParseRawRequest(raw, "injected.com")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if r.Headers["Host"] != "injected.com" {
		t.Errorf("host injection: %q", r.Headers["Host"])
	}
}

func TestParseRawRequestCRLF(t *testing.T) {
	raw := "GET /path HTTP/1.1\r\nHost: example.com\r\n\r\nbody"
	r, err := transport.ParseRawRequest(raw, "example.com")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if r.Body != "body" {
		t.Errorf("body after CRLF norm: %q", r.Body)
	}
}

func TestParseRawRequestEmpty(t *testing.T) {
	_, err := transport.ParseRawRequest("", "example.com")
	if err == nil {
		t.Error("expected error on empty raw request")
	}
}

func TestToPreparedRequestAbsoluteURL(t *testing.T) {
	r := &transport.ParsedRawRequest{
		Method:  "GET",
		Path:    "https://other.com/path",
		Headers: map[string]string{},
	}
	pr, err := r.ToPreparedRequest("https://example.com")
	if err != nil {
		t.Fatalf("ToPreparedRequest: %v", err)
	}
	if pr.URL != "https://other.com/path" {
		t.Errorf("absolute URL: %q", pr.URL)
	}
}

func TestToPreparedRequestRelativePath(t *testing.T) {
	r := &transport.ParsedRawRequest{
		Method:  "GET",
		Path:    "/admin/panel",
		Headers: map[string]string{},
	}
	pr, err := r.ToPreparedRequest("https://example.com:8080/app")
	if err != nil {
		t.Fatalf("ToPreparedRequest: %v", err)
	}
	if pr.URL != "https://example.com:8080/admin/panel" {
		t.Errorf("relative path URL: %q", pr.URL)
	}
}

func TestNormaliseRawRequest(t *testing.T) {
	raw := "@timeout: 10\nGET / HTTP/1.1\n@retries: 3\nHost: example.com\n\n"
	cleaned := transport.NormaliseRawRequest(raw)
	if strContains(cleaned, "@timeout") || strContains(cleaned, "@retries") {
		t.Errorf("annotations not stripped: %q", cleaned)
	}
}
