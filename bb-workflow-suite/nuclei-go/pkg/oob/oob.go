// Package oob implements out-of-band (OOB) interaction detection via
// the interact.sh public polling API. This enables blind SSRF, XXE, and
// similar vulnerabilities to be detected without requiring an inbound connection
// — critical for CGNAT/mobile environments where inbound ports are unavailable.
//
// Architecture (Blueprint v2.1 §7):
//   "Implement via polling relay in v0.2.0. The interact.sh public API
//    supports token-based polling: register a token, embed the callback URL
//    in the scan, poll for hits."
//
// Flow:
//   1. Register() → get a unique correlation ID + callback URL
//   2. Caller embeds {{interactsh-url}} in the template (resolved to callback URL)
//   3. Poll() → check if any callbacks were received for our token
//   4. Correlate() → match callbacks to template IDs
package oob

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// DefaultServer is the public interact.sh API endpoint.
const DefaultServer = "https://interact.sh"

// Interaction represents a single OOB callback received by the server.
type Interaction struct {
	Protocol    string    `json:"protocol"` // http, dns, smtp
	UniqueID    string    `json:"unique-id"`
	FullID      string    `json:"full-id"`
	RawRequest  string    `json:"raw-request"`
	RawResponse string    `json:"raw-response"`
	RemoteAddr  string    `json:"remote-address"`
	Timestamp   time.Time `json:"timestamp"`
}

// Client manages a single interact.sh registration and polls for callbacks.
type Client struct {
	server      string
	token       string       // our correlation token
	callbackURL string       // URL to embed in templates
	mu          sync.Mutex
	interactions []Interaction
	httpClient  *http.Client
}

// New registers a new session with the interact.sh server and returns a Client.
// The returned Client's CallbackURL should be embedded in template requests.
func New(server string) (*Client, error) {
	if server == "" {
		server = DefaultServer
	}
	server = strings.TrimRight(server, "/")

	c := &Client{
		server: server,
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
		},
	}

	if err := c.register(); err != nil {
		return nil, fmt.Errorf("oob register: %w", err)
	}
	return c, nil
}

// CallbackURL returns the URL that should be embedded in template requests.
// For example: "http://abc123.interact.sh"
func (c *Client) CallbackURL() string {
	return c.callbackURL
}

// Token returns the session's unique correlation token.
func (c *Client) Token() string {
	return c.token
}

// StartPolling begins background polling for interactions.
// Interactions are buffered internally and retrievable via Interactions().
// Cancel ctx to stop polling.
func (c *Client) StartPolling(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if interactions, err := c.poll(); err == nil {
					c.mu.Lock()
					c.interactions = append(c.interactions, interactions...)
					c.mu.Unlock()
				}
			}
		}
	}()
}

// Interactions returns all interactions received so far, filtered by a
// correlation prefix. Pass "" to return all.
func (c *Client) Interactions(correlationID string) []Interaction {
	c.mu.Lock()
	defer c.mu.Unlock()

	if correlationID == "" {
		out := make([]Interaction, len(c.interactions))
		copy(out, c.interactions)
		return out
	}

	var out []Interaction
	for _, i := range c.interactions {
		if strings.HasPrefix(i.UniqueID, correlationID) {
			out = append(out, i)
		}
	}
	return out
}

// HasInteraction returns true if any callback was received for the given ID.
func (c *Client) HasInteraction(correlationID string) bool {
	return len(c.Interactions(correlationID)) > 0
}

// ─── API calls ─────────────────────────────────────────────────────────────

type registerResponse struct {
	Token       string `json:"token"`
	AESKEY      string `json:"aes_key"`
	Domain      string `json:"domain"`
	Message     string `json:"message"`
}

func (c *Client) register() error {
	req, err := http.NewRequest(http.MethodGet, c.server+"/register", nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return err
	}

	var reg registerResponse
	if err := json.Unmarshal(data, &reg); err != nil {
		return fmt.Errorf("parse register response: %w", err)
	}

	if reg.Token == "" {
		return fmt.Errorf("server returned empty token: %s", reg.Message)
	}

	c.token = reg.Token
	c.callbackURL = "http://" + reg.Domain
	return nil
}

type pollResponse struct {
	Data    []string `json:"data"`
	AESKey  string   `json:"aes_key"`
	Message string   `json:"message"`
}

func (c *Client) poll() ([]Interaction, error) {
	url := fmt.Sprintf("%s/poll?id=%s&secret=%s", c.server, c.token, c.token)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 1*1024*1024))
	if err != nil {
		return nil, err
	}

	var pr pollResponse
	if err := json.Unmarshal(data, &pr); err != nil {
		return nil, err
	}

	var interactions []Interaction
	for _, item := range pr.Data {
		var i Interaction
		if err := json.Unmarshal([]byte(item), &i); err == nil {
			interactions = append(interactions, i)
		}
	}
	return interactions, nil
}

// ─── Template variable helper ──────────────────────────────────────────────

// InjectVars returns the variable map to merge into template interpolation.
// This provides {{interactsh-url}} and {{interactsh-token}} in templates.
func (c *Client) InjectVars() map[string]string {
	return map[string]string{
		"interactsh-url":   c.callbackURL,
		"interactsh-token": c.token,
	}
}

// Deregister removes the session from the server (best-effort).
func (c *Client) Deregister() {
	url := fmt.Sprintf("%s/deregister?token=%s", c.server, c.token)
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	if req != nil {
		resp, err := c.httpClient.Do(req)
		if err == nil {
			resp.Body.Close()
		}
	}
}
