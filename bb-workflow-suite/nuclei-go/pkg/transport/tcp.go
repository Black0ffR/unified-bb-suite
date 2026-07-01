// Package transport — tcp.go implements the TCP/TLS protocol handler.
// This is the v1.0 transport module. TCP templates (nuclei's "tcp:" blocks)
// send raw bytes to a TCP endpoint and match against the response.
//
// Architecture note (Blueprint v2.1):
//   This module is a v2.0 Rust rewrite candidate. The TCPResponse struct
//   and PreparedTCPRequest interface are stable — they form the FFI boundary.
package transport

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// TCPConfig holds configuration for the TCP transport.
type TCPConfig struct {
	Timeout    time.Duration
	UseTLS     bool
	VerifyTLS  bool
	ReadSize   int // max bytes to read; default 4096
}

// DefaultTCPConfig returns sensible defaults for TCP scanning.
func DefaultTCPConfig() TCPConfig {
	return TCPConfig{
		Timeout:  10 * time.Second,
		UseTLS:   false,
		VerifyTLS: false,
		ReadSize: 4096,
	}
}

// PreparedTCPRequest holds the data to send to a TCP endpoint.
type PreparedTCPRequest struct {
	Host    string // "host:port"
	Data    string // raw bytes to send (after interpolation)
	UseTLS  bool
	ReadAll bool // drain entire response (vs fixed ReadSize bytes)
}

// TCPResponse captures the raw TCP response for matcher evaluation.
type TCPResponse struct {
	Data     []byte
	Duration time.Duration
	Host     string
}

// GetPart returns the string content of a named response part.
// TCP templates match against "data" (the full raw response).
func (r *TCPResponse) GetPart(part string) string {
	return string(r.Data)
}

// TCPClient sends raw data to TCP/TLS endpoints and returns the response.
type TCPClient struct {
	config TCPConfig
}

// NewTCPClient creates a TCPClient with the given config.
func NewTCPClient(cfg TCPConfig) *TCPClient {
	return &TCPClient{config: cfg}
}

// Execute sends a TCP request and returns the response.
func (c *TCPClient) Execute(ctx context.Context, req *PreparedTCPRequest) (*TCPResponse, error) {
	start := time.Now()

	var conn net.Conn
	var err error

	dialer := &net.Dialer{Timeout: c.config.Timeout}

	if req.UseTLS || c.config.UseTLS {
		tlsCfg := &tls.Config{
			InsecureSkipVerify: !c.config.VerifyTLS, //nolint:gosec
		}
		conn, err = tls.DialWithDialer(dialer, "tcp", req.Host, tlsCfg)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", req.Host)
	}
	if err != nil {
		return nil, fmt.Errorf("tcp dial %s: %w", req.Host, err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(c.config.Timeout))

	// Send the data
	if req.Data != "" {
		data := strings.ReplaceAll(req.Data, `\r\n`, "\r\n")
		data = strings.ReplaceAll(data, `\n`, "\n")
		if _, err := io.WriteString(conn, data); err != nil {
			return nil, fmt.Errorf("tcp write: %w", err)
		}
	}

	// Read response
	readSize := c.config.ReadSize
	if readSize == 0 {
		readSize = 4096
	}

	var buf []byte
	if req.ReadAll {
		buf, err = io.ReadAll(io.LimitReader(conn, int64(readSize)))
	} else {
		buf = make([]byte, readSize)
		n, readErr := conn.Read(buf)
		buf = buf[:n]
		if readErr != nil && readErr != io.EOF {
			err = readErr
		}
	}
	if err != nil && err != io.EOF {
		return nil, fmt.Errorf("tcp read: %w", err)
	}

	return &TCPResponse{
		Data:     buf,
		Duration: time.Since(start),
		Host:     req.Host,
	}, nil
}

// ExtractPort extracts the port from a URL or defaults based on scheme.
// Used when building TCP request hosts from HTTP-style target URLs.
func ExtractPort(target string) string {
	// Strip scheme
	for _, prefix := range []string{"https://", "http://", "tcp://", "tls://"} {
		target = strings.TrimPrefix(target, prefix)
	}
	// Strip path
	if idx := strings.Index(target, "/"); idx >= 0 {
		target = target[:idx]
	}

	// Check for explicit port
	if strings.Contains(target, ":") {
		return target // already has port
	}

	// Default ports
	return target + ":80"
}
