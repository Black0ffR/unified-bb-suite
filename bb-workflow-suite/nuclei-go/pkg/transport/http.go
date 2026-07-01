// Package transport implements the HTTP and DNS protocol handlers.
// HTTPClient uses sync.Pool for client reuse — the critical mobile optimization
// that prevents GC pressure from per-request client allocation.
package transport

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// TransportConfig controls HTTP client behaviour.
type TransportConfig struct {
	Timeout        time.Duration
	MaxRedirects   int
	FollowRedirect bool
	VerifyTLS      bool
	Proxy          string
	UserAgents     []string
	KeepAlive      bool // default FALSE on mobile (saves battery + FDs)
	MaxIdleConns   int
}

// DefaultTransportConfig returns mobile-safe defaults.
func DefaultTransportConfig() TransportConfig {
	return TransportConfig{
		Timeout:        10 * time.Second,
		MaxRedirects:   10,
		FollowRedirect: true,
		VerifyTLS:      false,
		KeepAlive:      false, // explicitly off — saves battery and FDs on Android
		MaxIdleConns:   50,
		UserAgents:     defaultUserAgents,
	}
}

var defaultUserAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
	"Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0",
	"nuclei-go/1.0 (github.com/user/nuclei-go)",
}

// HTTPResponse captures the full response for matcher evaluation.
type HTTPResponse struct {
	Status     int
	StatusLine string
	Headers    http.Header
	Body       []byte  // capped at 5 MB via io.LimitReader
	Raw        string  // "Status: 200\r\nHeader: value\r\n..." for header matchers
	Duration   time.Duration
	URL        string
	Redirects  []string
}

// GetPart returns the string content of the requested response part.
func (r *HTTPResponse) GetPart(part string) string {
	switch strings.ToLower(part) {
	case "body", "":
		return string(r.Body)
	case "header", "headers":
		return r.Raw
	case "all", "raw":
		return r.Raw + "\r\n\r\n" + string(r.Body)
	case "status":
		return r.StatusLine
	}
	return string(r.Body)
}

// PreparedRequest holds the target URL, method, headers, and body for an
// HTTP request. Build() converts it into a *http.Request.
type PreparedRequest struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    string
}

// Build constructs an *http.Request from the PreparedRequest.
func (p *PreparedRequest) Build(ctx context.Context, ua string) (*http.Request, error) {
	var bodyReader io.Reader
	if p.Body != "" {
		bodyReader = strings.NewReader(p.Body)
	}

	req, err := http.NewRequestWithContext(ctx, p.Method, p.URL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}

	// Apply headers
	for k, v := range p.Headers {
		req.Header.Set(k, v)
	}

	// Ensure User-Agent
	if req.Header.Get("User-Agent") == "" && ua != "" {
		req.Header.Set("User-Agent", ua)
	}

	return req, nil
}

// HTTPClient is a pooled HTTP client. Pool.Get returns *http.Client instances
// that are reused across requests, preventing allocation storms under load.
// This is the critical mobile optimization: client creation triggers TLS
// handshakes and allocations; pooling amortises these across thousands of requests.
type HTTPClient struct {
	pool   chan *http.Client
	config TransportConfig
}

// NewHTTPClient creates an HTTPClient with the given config.
// poolSize should match the scheduler's worker count.
func NewHTTPClient(cfg TransportConfig, poolSize int) *HTTPClient {
	if poolSize < 1 {
		poolSize = 25
	}
	c := &HTTPClient{
		pool:   make(chan *http.Client, poolSize),
		config: cfg,
	}

	// Pre-warm the pool
	for i := 0; i < poolSize; i++ {
		c.pool <- c.newClient()
	}
	return c
}

func (c *HTTPClient) newClient() *http.Client {
	transport := &http.Transport{
		DisableKeepAlives:   !c.config.KeepAlive,
		MaxIdleConns:        c.config.MaxIdleConns,
		MaxIdleConnsPerHost: 5,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: !c.config.VerifyTLS, //nolint:gosec
		},
	}

	// Apply proxy if configured
	if c.config.Proxy != "" {
		if proxyURL, err := url.Parse(c.config.Proxy); err == nil {
			transport.Proxy = http.ProxyURL(proxyURL)
		}
	}

	client := &http.Client{
		Timeout: c.config.Timeout,
		Transport: transport,
	}

	if !c.config.FollowRedirect {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else {
		maxR := c.config.MaxRedirects
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxR {
				return http.ErrUseLastResponse
			}
			return nil
		}
	}

	return client
}

// acquire borrows a client from the pool (blocks if empty).
func (c *HTTPClient) acquire(ctx context.Context) (*http.Client, error) {
	select {
	case client := <-c.pool:
		return client, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// release returns a client to the pool.
func (c *HTTPClient) release(client *http.Client) {
	select {
	case c.pool <- client:
	default:
		// Pool full — discard (shouldn't happen if poolSize == workers)
	}
}

// Execute performs a single HTTP request and returns the full response.
// Body is capped at 5 MB to prevent OOM on large responses.
func (c *HTTPClient) Execute(ctx context.Context, req *PreparedRequest) (*HTTPResponse, error) {
	ua := c.randomUA()
	httpReq, err := req.Build(ctx, ua)
	if err != nil {
		return nil, err
	}

	client, err := c.acquire(ctx)
	if err != nil {
		return nil, err
	}

	start := time.Now()
	resp, err := client.Do(httpReq)
	c.release(client)
	if err != nil {
		return nil, fmt.Errorf("http do: %w", err)
	}
	defer resp.Body.Close()

	// Cap body at 5 MB — never buffer huge responses into mobile RAM
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 5*1024*1024))

	// Build raw header string for header matchers
	var rawBuf strings.Builder
	rawBuf.WriteString(resp.Status + "\r\n")
	for k, vs := range resp.Header {
		for _, v := range vs {
			rawBuf.WriteString(k + ": " + v + "\r\n")
		}
	}

	return &HTTPResponse{
		Status:     resp.StatusCode,
		StatusLine: resp.Status,
		Headers:    resp.Header,
		Body:       body,
		Raw:        rawBuf.String(),
		Duration:   time.Since(start),
		URL:        resp.Request.URL.String(),
	}, nil
}

// ExecuteWithRetry retries failed requests with exponential backoff.
// Tuned for mobile networks where connectivity is intermittent.
func (c *HTTPClient) ExecuteWithRetry(ctx context.Context, req *PreparedRequest, maxRetries int) (*HTTPResponse, error) {
	backoff := 1 * time.Second
	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		resp, err := c.Execute(ctx, req)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		if attempt < maxRetries {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoff):
				if backoff < 8*time.Second {
					backoff *= 2
				}
			}
		}
	}
	return nil, fmt.Errorf("max retries exceeded: %w", lastErr)
}

func (c *HTTPClient) randomUA() string {
	if len(c.config.UserAgents) == 0 {
		return "nuclei-go/1.0"
	}
	return c.config.UserAgents[rand.Intn(len(c.config.UserAgents))] //nolint:gosec
}
