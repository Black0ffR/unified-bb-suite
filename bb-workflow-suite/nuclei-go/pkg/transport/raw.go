// Package transport — raw.go implements nuclei's "raw" HTTP request blocks.
// Templates can specify literal HTTP requests as strings:
//
//	raw:
//	  - |
//	    POST /login HTTP/1.1
//	    Host: {{Hostname}}
//	    Content-Type: application/x-www-form-urlencoded
//
//	    username=admin&password={{password}}
//
// ParseRawRequest converts these strings into PreparedRequests after
// variable interpolation.
package transport

import (
	"fmt"
	"net/http"
	"strings"
)

// ParsedRawRequest is the result of parsing a raw HTTP request string.
type ParsedRawRequest struct {
	Method  string
	Path    string
	Headers map[string]string
	Body    string
}

// ParseRawRequest parses a raw HTTP/1.1 request string into its components.
// The host parameter is used to set the Host header if not already present.
// Variable interpolation has already been applied to rawStr before calling here.
func ParseRawRequest(rawStr, host string) (*ParsedRawRequest, error) {
	rawStr = strings.TrimSpace(rawStr)
	if rawStr == "" {
		return nil, fmt.Errorf("empty raw request")
	}

	// Normalise line endings
	rawStr = strings.ReplaceAll(rawStr, "\r\n", "\n")

	// Split into header section and body (separated by blank line)
	parts := strings.SplitN(rawStr, "\n\n", 2)
	headerSection := parts[0]
	body := ""
	if len(parts) == 2 {
		body = parts[1]
	}

	lines := strings.Split(headerSection, "\n")
	if len(lines) == 0 {
		return nil, fmt.Errorf("raw request has no request line")
	}

	// Parse request line: METHOD /path HTTP/1.1
	requestLine := strings.TrimSpace(lines[0])
	requestParts := strings.Fields(requestLine)
	if len(requestParts) < 2 {
		return nil, fmt.Errorf("invalid request line: %q", requestLine)
	}

	method := requestParts[0]
	path := requestParts[1]

	// Parse headers
	headers := make(map[string]string)
	for _, line := range lines[1:] {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		k := strings.TrimSpace(line[:idx])
		v := strings.TrimSpace(line[idx+1:])
		headers[k] = v
	}

	// Ensure Host header
	if _, hasHost := headers["Host"]; !hasHost && host != "" {
		headers["Host"] = host
	}

	return &ParsedRawRequest{
		Method:  method,
		Path:    path,
		Headers: headers,
		Body:    body,
	}, nil
}

// ToPreparedRequest converts a ParsedRawRequest to a PreparedRequest for the
// HTTP client. baseURL is used to construct the full request URL.
func (r *ParsedRawRequest) ToPreparedRequest(baseURL string) (*PreparedRequest, error) {
	u, err := buildURL(baseURL, r.Path)
	if err != nil {
		return nil, fmt.Errorf("build url: %w", err)
	}
	return &PreparedRequest{
		Method:  r.Method,
		URL:     u,
		Headers: r.Headers,
		Body:    r.Body,
	}, nil
}

// buildURL combines a base URL with a path.
// If path is already absolute (starts with http/https) it is returned as-is.
// If path starts with / it replaces the base path.
// Otherwise it is appended to the base URL.
func buildURL(base, path string) (string, error) {
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		return path, nil
	}

	// Strip trailing slash from base
	base = strings.TrimRight(base, "/")

	// Extract scheme+host from base
	schemeHost := base
	if idx := strings.Index(base, "://"); idx >= 0 {
		after := base[idx+3:]
		if slash := strings.Index(after, "/"); slash >= 0 {
			schemeHost = base[:idx+3+slash]
		}
	}

	if strings.HasPrefix(path, "/") {
		return schemeHost + path, nil
	}
	return base + "/" + path, nil
}

// ExtractHostFromHeaders returns the Host value from a headers map,
// falling back to parsing it from the raw request string.
func ExtractHostFromHeaders(headers map[string]string) string {
	for k, v := range headers {
		if strings.EqualFold(k, "Host") {
			return v
		}
	}
	return ""
}

// NormaliseRawRequest handles the case where nuclei raw requests use
// @wordlist or other special annotations before returning the cleaned string.
func NormaliseRawRequest(raw string) string {
	// Remove @timeout and @retries annotations
	lines := strings.Split(raw, "\n")
	cleaned := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "@") {
			continue
		}
		cleaned = append(cleaned, line)
	}
	return strings.Join(cleaned, "\n")
}

// ParseHTTPResponse parses a raw HTTP/1.1 response string (used for
// testing and offline template validation).
func ParseHTTPResponse(raw string) (*HTTPResponse, error) {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	parts := strings.SplitN(raw, "\n\n", 2)
	if len(parts) == 0 {
		return nil, fmt.Errorf("empty response")
	}

	lines := strings.Split(parts[0], "\n")
	if len(lines) == 0 {
		return nil, fmt.Errorf("no status line")
	}

	statusLine := strings.TrimSpace(lines[0])
	// Parse status code from "HTTP/1.1 200 OK"
	statusFields := strings.Fields(statusLine)
	statusCode := 0
	if len(statusFields) >= 2 {
		fmt.Sscanf(statusFields[1], "%d", &statusCode)
	}

	headers := http.Header{}
	for _, line := range lines[1:] {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		k := strings.TrimSpace(line[:idx])
		v := strings.TrimSpace(line[idx+1:])
		headers.Add(k, v)
	}

	body := []byte{}
	if len(parts) == 2 {
		body = []byte(parts[1])
	}

	// Build raw header string
	var rawBuf strings.Builder
	rawBuf.WriteString(statusLine + "\r\n")
	for k, vs := range headers {
		for _, v := range vs {
			rawBuf.WriteString(k + ": " + v + "\r\n")
		}
	}

	return &HTTPResponse{
		Status:     statusCode,
		StatusLine: statusLine,
		Headers:    headers,
		Body:       body,
		Raw:        rawBuf.String(),
	}, nil
}

