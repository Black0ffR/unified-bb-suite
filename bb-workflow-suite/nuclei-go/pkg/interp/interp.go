// Package interp implements nuclei-compatible variable interpolation.
// Template strings like {{BaseURL}}/admin become https://target.com/admin.
// All built-in helper functions (randstr, base64, md5, unix_time, etc.) are
// implemented using stdlib only — no external dependencies.
package interp

import (
	"crypto/md5"  //nolint:gosec
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand"
	"net/url"
	"regexp"
	"strings"
	"text/template"
	"time"
)

const alpha = "abcdefghijklmnopqrstuvwxyz"
const alphaNum = "abcdefghijklmnopqrstuvwxyz0123456789"

// builtinFuncs is the FuncMap injected into every template.
var builtinFuncs = template.FuncMap{
	"randstr": func() string {
		return randString(8, alpha)
	},
	"randstr_upper": func() string {
		return strings.ToUpper(randString(8, alpha))
	},
	"randstr_num": func() string {
		return randString(8, alphaNum)
	},
	"randnum": func() string {
		return fmt.Sprintf("%d", rand.Intn(9000)+1000) //nolint:gosec
	},
	"unix_time": func() string {
		return fmt.Sprintf("%d", time.Now().Unix())
	},
	"base64": func(s string) string {
		return base64.StdEncoding.EncodeToString([]byte(s))
	},
	"base64_decode": func(s string) string {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return s
		}
		return string(b)
	},
	"url_encode": func(s string) string {
		return url.QueryEscape(s)
	},
	"url_decode": func(s string) string {
		d, err := url.QueryUnescape(s)
		if err != nil {
			return s
		}
		return d
	},
	"to_lower": strings.ToLower,
	"to_upper": strings.ToUpper,
	"trim":     strings.TrimSpace,
	"md5": func(s string) string {
		h := md5.Sum([]byte(s)) //nolint:gosec
		return hex.EncodeToString(h[:])
	},
	"sha256": func(s string) string {
		h := sha256.Sum256([]byte(s))
		return hex.EncodeToString(h[:])
	},
	"hex_encode": func(s string) string {
		return hex.EncodeToString([]byte(s))
	},
	"len": func(s string) int {
		return len(s)
	},
	"replace": strings.ReplaceAll,
	"contains": func(s, sub string) bool {
		return strings.Contains(s, sub)
	},
}

// Interpolate replaces {{Variable}} and {{funcname}} placeholders in templateStr.
// The target URL is parsed to populate BaseURL, Host, Path, Scheme, etc.
// extra holds extractor-populated variables from previous request nodes.
func Interpolate(templateStr, target string, extra map[string]string) (string, error) {
	u, _ := url.Parse(target)

	// Build the data map available inside {{ }} expressions
	ctx := map[string]interface{}{
		"BaseURL":  target,
		"Host":     safeHostname(u),
		"Hostname": safeHost(u),
		"Port":     safePort(u),
		"Scheme":   safeScheme(u),
		"Path":     safePath(u),
		"RootURL":  safeRoot(u),
		"File":     safeFile(u),
	}

	for k, v := range extra {
		ctx[k] = v
	}

	// Pre-resolve common variables as a safety net for templates with
	// complex expressions that cause Go's template parser to fail
	// (e.g. {{interactsh-url}} has hyphens, nested function calls, etc.)
	templateStr = strings.ReplaceAll(templateStr, "{{BaseURL}}", target)
	templateStr = strings.ReplaceAll(templateStr, "{{interactsh-url}}", "http://127.0.0.1:0/oob-placeholder")

	// Nuclei uses {{Variable}} syntax; Go text/template uses {{.Variable}}.
	// We rewrite {{Ident}} → {{.Ident}} before parsing. Function calls
	// like {{randstr}} stay as-is.
	processed := rewriteVarSyntax(templateStr)

	t, err := template.New("").Option("missingkey=zero").Funcs(builtinFuncs).Parse(processed)
	if err != nil {
		// Return original on parse failure — fail open
		return templateStr, nil
	}

	var buf strings.Builder
	if err := t.Execute(&buf, ctx); err != nil {
		// Return original on execution failure — fail open
		return templateStr, nil
	}
	return buf.String(), nil
}

// InterpolateHeaders applies Interpolate to all header values.
func InterpolateHeaders(headers map[string]string, target string, extra map[string]string) map[string]string {
	result := make(map[string]string, len(headers))
	for k, v := range headers {
		interpolated, _ := Interpolate(v, target, extra)
		result[k] = interpolated
	}
	return result
}

// rewriteVarSyntax converts {{Identifier}} → {{.Identifier}} for identifiers
// that are NOT function calls (functions don't start with uppercase or are
// explicitly in the funcmap).
var identRe = regexp.MustCompile(`\{\{([a-zA-Z_][a-zA-Z0-9_]*)\}\}`)

func rewriteVarSyntax(s string) string {
	return identRe.ReplaceAllStringFunc(s, func(match string) string {
		inner := match[2 : len(match)-2] // strip {{ and }}
		if _, ok := builtinFuncs[inner]; ok {
			return match
		}
		if _, ok := builtinFuncs[inner]; ok {
			return match
		}
		return "{{." + inner + "}}"
	})
}

func randString(n int, charset string) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = charset[rand.Intn(len(charset))] //nolint:gosec
	}
	return string(b)
}

// Safe URL component extractors — never panic on nil URL.
func safeHostname(u *url.URL) string {
	if u == nil {
		return ""
	}
	return u.Hostname()
}
func safeHost(u *url.URL) string {
	if u == nil {
		return ""
	}
	return u.Host
}
func safePort(u *url.URL) string {
	if u == nil {
		return ""
	}
	return u.Port()
}
func safeScheme(u *url.URL) string {
	if u == nil {
		return "https"
	}
	return u.Scheme
}
func safePath(u *url.URL) string {
	if u == nil {
		return "/"
	}
	return u.Path
}
func safeRoot(u *url.URL) string {
	if u == nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
func safeFile(u *url.URL) string {
	if u == nil {
		return ""
	}
	parts := strings.Split(u.Path, "/")
	if len(parts) > 0 {
		return parts[len(parts)-1]
	}
	return ""
}
