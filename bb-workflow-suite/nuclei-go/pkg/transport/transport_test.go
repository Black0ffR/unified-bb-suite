package transport_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/user/nuclei-go/pkg/transport"
)

// testContains is a package-local helper to avoid collision with raw_test.go.
func testContains(s, sub string) bool {
	return strings.Contains(s, sub)
}

func TestHTTPClientExecuteBasic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Custom", "test-value")
		w.WriteHeader(200)
		fmt.Fprint(w, "hello world")
	}))
	defer srv.Close()

	cfg := transport.DefaultTransportConfig()
	cfg.Timeout = 5 * time.Second
	client := transport.NewHTTPClient(cfg, 4)

	req := &transport.PreparedRequest{Method: "GET", URL: srv.URL + "/"}
	resp, err := client.Execute(context.Background(), req)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if resp.Status != 200 {
		t.Errorf("status: %d", resp.Status)
	}
	if string(resp.Body) != "hello world" {
		t.Errorf("body: %q", resp.Body)
	}
	if resp.Headers.Get("X-Custom") != "test-value" {
		t.Errorf("header: %q", resp.Headers.Get("X-Custom"))
	}
	if resp.Duration == 0 {
		t.Error("duration should be non-zero")
	}
}

func TestHTTPClientConcurrent(t *testing.T) {
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	cfg := transport.DefaultTransportConfig()
	client := transport.NewHTTPClient(cfg, 10)

	done := make(chan error, 20)
	for i := 0; i < 20; i++ {
		go func() {
			req := &transport.PreparedRequest{Method: "GET", URL: srv.URL + "/"}
			_, err := client.Execute(context.Background(), req)
			done <- err
		}()
	}
	for i := 0; i < 20; i++ {
		if err := <-done; err != nil {
			t.Errorf("concurrent execute: %v", err)
		}
	}
	if requests.Load() != 20 {
		t.Errorf("expected 20 requests, server saw %d", requests.Load())
	}
}

func TestHTTPClientBodyCap(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write(make([]byte, 6*1024*1024))
	}))
	defer srv.Close()

	cfg := transport.DefaultTransportConfig()
	client := transport.NewHTTPClient(cfg, 2)
	req := &transport.PreparedRequest{Method: "GET", URL: srv.URL + "/"}
	resp, err := client.Execute(context.Background(), req)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if len(resp.Body) > 5*1024*1024 {
		t.Errorf("body cap exceeded: got %d bytes, want ≤5MB", len(resp.Body))
	}
}

func TestHTTPClientContextCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(500 * time.Millisecond)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	cfg := transport.DefaultTransportConfig()
	cfg.Timeout = 5 * time.Second
	client := transport.NewHTTPClient(cfg, 2)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	req := &transport.PreparedRequest{Method: "GET", URL: srv.URL + "/"}
	_, err := client.Execute(ctx, req)
	if err == nil {
		t.Error("expected error when context cancelled, got nil")
	}
}

func TestHTTPClientGetPart(t *testing.T) {
	resp := &transport.HTTPResponse{
		Status:     200,
		StatusLine: "200 OK",
		Body:       []byte("response body text"),
		Raw:        "Server: nginx\r\nContent-Type: text/html\r\n",
	}
	tests := []struct {
		part string
		want string
	}{
		{"body", "response body text"},
		{"header", "Server: nginx\r\nContent-Type: text/html\r\n"},
		{"status", "200 OK"},
	}
	for _, tt := range tests {
		got := resp.GetPart(tt.part)
		if got != tt.want {
			t.Errorf("GetPart(%q): got %q want %q", tt.part, got, tt.want)
		}
	}
	all := resp.GetPart("all")
	if !testContains(all, "Server: nginx") || !testContains(all, "response body text") {
		t.Errorf("GetPart(all): missing content: %q", all)
	}
}

func TestPreparedRequestBuild(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Header.Get("User-Agent"))
		fmt.Fprint(w, "|")
		fmt.Fprint(w, r.Header.Get("X-Custom-Header"))
	}))
	defer srv.Close()

	cfg := transport.DefaultTransportConfig()
	cfg.UserAgents = []string{"test-agent/1.0"}
	client := transport.NewHTTPClient(cfg, 2)

	req := &transport.PreparedRequest{
		Method:  "GET",
		URL:     srv.URL + "/",
		Headers: map[string]string{"X-Custom-Header": "custom-value"},
	}
	resp, err := client.Execute(context.Background(), req)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	body := string(resp.Body)
	if !testContains(body, "test-agent/1.0") {
		t.Errorf("user agent not sent: %q", body)
	}
	if !testContains(body, "custom-value") {
		t.Errorf("custom header not sent: %q", body)
	}
}

func TestHTTPClientExecuteWithRetry(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.WriteHeader(200)
		fmt.Fprintf(w, "attempt %d", attempts)
	}))
	defer srv.Close()

	cfg := transport.DefaultTransportConfig()
	cfg.Timeout = 2 * time.Second
	client := transport.NewHTTPClient(cfg, 2)

	req := &transport.PreparedRequest{Method: "GET", URL: srv.URL + "/"}
	resp, err := client.ExecuteWithRetry(context.Background(), req, 2)
	if err != nil {
		t.Fatalf("ExecuteWithRetry: %v", err)
	}
	if resp.Status != 200 {
		t.Errorf("status: %d", resp.Status)
	}
}
