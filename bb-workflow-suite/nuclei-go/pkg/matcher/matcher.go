// Package matcher implements the NucleiGo matcher and extractor evaluation engine.
// All regex patterns are pre-compiled at template load time (see pkg/template).
// DSL expressions are evaluated via pkg/dsl (expr-lang/expr bytecode engine).
// The fallback string evaluator is retained for expressions that fail to compile.
package matcher

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/user/nuclei-go/pkg/dsl"
	tmpl "github.com/user/nuclei-go/pkg/template"
	"github.com/user/nuclei-go/pkg/transport"
)

// ────────────────────────────────────────────────────────────────────────────
// Matcher evaluation
// ────────────────────────────────────────────────────────────────────────────

// EvaluateMatchers applies all matchers to an HTTP response and returns true
// if the overall match condition (AND/OR) is satisfied.
func EvaluateMatchers(
	matchers []*tmpl.CompiledMatcher,
	cond tmpl.MatcherCondition,
	resp *transport.HTTPResponse,
	extracted map[string]string,
) (bool, string) {
	if len(matchers) == 0 {
		return false, ""
	}

	results := make([]bool, len(matchers))
	matchedNames := make([]string, 0, len(matchers))

	for i, m := range matchers {
		result := evaluateSingle(m, resp, extracted)
		results[i] = result
		if result && m.Name != "" {
			matchedNames = append(matchedNames, m.Name)
		}
	}

	var overall bool
	switch cond {
	case tmpl.ConditionOR:
		for _, r := range results {
			if r {
				overall = true
				break
			}
		}
	default: // AND
		overall = true
		for _, r := range results {
			if !r {
				overall = false
				break
			}
		}
	}

	evidence := ""
	if overall && len(matchedNames) > 0 {
		evidence = "matched: " + strings.Join(matchedNames, ", ")
	}
	return overall, evidence
}

// EvaluateDNSMatchers applies matchers to a DNS response.
func EvaluateDNSMatchers(
	matchers []*tmpl.CompiledMatcher,
	cond tmpl.MatcherCondition,
	resp *transport.DNSResponse,
	extracted map[string]string,
) (bool, string) {
	if len(matchers) == 0 {
		return false, ""
	}

	results := make([]bool, len(matchers))
	for i, m := range matchers {
		results[i] = evaluateDNSSingle(m, resp, extracted)
	}

	var overall bool
	switch cond {
	case tmpl.ConditionOR:
		for _, r := range results {
			if r {
				overall = true
				break
			}
		}
	default: // AND
		overall = true
		for _, r := range results {
			if !r {
				overall = false
				break
			}
		}
	}
	return overall, ""
}

// evaluateSingle evaluates a single matcher against an HTTP response.
func evaluateSingle(m *tmpl.CompiledMatcher, resp *transport.HTTPResponse, extracted map[string]string) bool {
	var result bool

	switch m.Type {
	case tmpl.MatcherStatus:
		result = evaluateStatus(m.Statuses, resp.Status)

	case tmpl.MatcherWord:
		part := getPart(m.Part, resp)
		result = evaluateWords(m.Words, part, tmpl.ConditionAND)

	case tmpl.MatcherRegex:
		part := getPart(m.Part, resp)
		result = evaluateRegex(m, part)

	case tmpl.MatcherSize:
		result = evaluateSize(m.Sizes, len(resp.Body))

	case tmpl.MatcherBinary:
		result = evaluateBinary(m.Words, resp.Body)

	case tmpl.MatcherHeader:
		result = evaluateWords(m.Words, resp.Raw, tmpl.ConditionAND)

	case tmpl.MatcherDSL:
		result = evaluateDSL(m.DSLExprs, m.DSLPrograms, resp, extracted)
	}

	if m.Negative {
		return !result
	}
	return result
}

func evaluateDNSSingle(m *tmpl.CompiledMatcher, resp *transport.DNSResponse, extracted map[string]string) bool {
	_ = extracted
	var result bool
	part := resp.Raw

	switch m.Type {
	case tmpl.MatcherWord:
		result = evaluateWords(m.Words, part, tmpl.ConditionAND)
	case tmpl.MatcherRegex:
		result = evaluateRegexStrings(m, part)
	}

	if m.Negative {
		return !result
	}
	return result
}

// getPart resolves the response part string from an HTTP response.
func getPart(part tmpl.ResponsePart, resp *transport.HTTPResponse) string {
	return resp.GetPart(string(part))
}

func evaluateStatus(want []int, got int) bool {
	for _, s := range want {
		if s == got {
			return true
		}
	}
	return false
}

func evaluateWords(words []string, haystack string, cond tmpl.MatcherCondition) bool {
	if len(words) == 0 {
		return false
	}
	for _, w := range words {
		found := strings.Contains(haystack, w)
		if cond == tmpl.ConditionOR && found {
			return true
		}
		if cond != tmpl.ConditionOR && !found {
			return false
		}
	}
	return cond != tmpl.ConditionOR
}

func evaluateRegex(m *tmpl.CompiledMatcher, haystack string) bool {
	if len(m.Regexps) == 0 {
		return false
	}
	// Inner condition: any regex matching = true for OR; all must match for AND
	for _, re := range m.Regexps {
		if !re.MatchString(haystack) {
			// Default condition for multiple patterns in a matcher is OR
			// (nuclei behaviour: any regex matching satisfies the matcher)
			continue
		}
		return true
	}
	return false
}

func evaluateRegexStrings(m *tmpl.CompiledMatcher, haystack string) bool {
	return evaluateRegex(m, haystack)
}

func evaluateSize(sizes []int, bodyLen int) bool {
	for _, s := range sizes {
		if s == bodyLen {
			return true
		}
	}
	return false
}

func evaluateBinary(patterns []string, body []byte) bool {
	bodyStr := string(body)
	for _, p := range patterns {
		if strings.Contains(bodyStr, p) {
			return true
		}
	}
	return false
}

// evaluateDSL evaluates DSL expressions using the expr-lang/expr engine.
// Pre-compiled programs from m.DSLPrograms are used when available (O(1)).
// Falls back to the legacy string evaluator for any expression that failed
// to compile at template-load time.
func evaluateDSL(exprs []string, programs []interface{}, resp *transport.HTTPResponse, extracted map[string]string) bool {
	if len(exprs) == 0 {
		return false
	}
	env := dsl.BuildEnv(resp.Status, resp.Body, resp.Raw, resp.Duration.Seconds(), extracted)

	for i, expr := range exprs {
		// Use pre-compiled bytecode if available
		if programs != nil && i < len(programs) && programs[i] != nil {
			if prog, ok := programs[i].(*dsl.Program); ok {
				if dsl.RunProgram(prog, env) {
					return true
				}
				continue
			}
		}
		// Fallback: legacy evaluator for expressions that failed to compile
		if evalDSLExprFallback(expr, resp, extracted) {
			return true
		}
	}
	return false
}

// evalDSLExprFallback is the legacy string-based evaluator used when an
// expression fails expr-lang compilation (e.g. non-standard syntax).
func evalDSLExprFallback(exprStr string, resp *transport.HTTPResponse, extracted map[string]string) bool {
	env := &legacyDSLEnv{
		StatusCode:    resp.Status,
		ContentLength: len(resp.Body),
		Body:          string(resp.Body),
		Header:        resp.Raw,
		Duration:      resp.Duration.Seconds(),
		Extracted:     extracted,
	}
	return evalLegacyDSLExpr(exprStr, env)
}

// legacyDSLEnv is the environment struct for the fallback evaluator.
type legacyDSLEnv struct {
	StatusCode    int
	ContentLength int
	Body          string
	Header        string
	Duration      float64
	Extracted     map[string]string
}

// evalLegacyDSLExpr is the original lightweight string-based DSL evaluator,
// retained as a fallback for unusual expression syntax.
func evalLegacyDSLExpr(expr string, env *legacyDSLEnv) bool {
	expr = strings.TrimSpace(expr)

	// Handle common status code checks: status_code == 200
	if strings.Contains(expr, "status_code") {
		return evalStatusExpr(expr, env.StatusCode)
	}

	// Handle contains(body, "needle")
	if strings.HasPrefix(expr, "contains(") {
		return evalContains(expr, env)
	}

	// Handle regex(pattern, body|header)
	if strings.HasPrefix(expr, "regex(") {
		return evalRegexDSL(expr, env)
	}

	// Handle startswith / endswith
	if strings.HasPrefix(expr, "startswith(") {
		return evalStartsWith(expr, env)
	}
	if strings.HasPrefix(expr, "endswith(") {
		return evalEndsWith(expr, env)
	}

	// Handle len comparisons: len(body) > 100
	if strings.HasPrefix(expr, "len(") {
		return evalLen(expr, env)
	}

	// Handle duration comparisons
	if strings.Contains(expr, "duration") {
		return evalDuration(expr, env.Duration)
	}

	// Handle content_length comparisons
	if strings.Contains(expr, "content_length") {
		return evalIntComparison(expr, "content_length", env.ContentLength)
	}

	// Handle && / || compound expressions (simple split)
	if strings.Contains(expr, " && ") {
		parts := strings.SplitN(expr, " && ", 2)
		return evalLegacyDSLExpr(parts[0], env) && evalLegacyDSLExpr(parts[1], env)
	}
	if strings.Contains(expr, " || ") {
		parts := strings.SplitN(expr, " || ", 2)
		return evalLegacyDSLExpr(parts[0], env) || evalLegacyDSLExpr(parts[1], env)
	}

	return false
}

func evalStatusExpr(expr string, status int) bool {
	expr = strings.ReplaceAll(expr, "status_code", strconv.Itoa(status))
	return evalSimpleComparison(expr)
}

func evalContains(expr string, env *legacyDSLEnv) bool {
	inner := extractFuncArgs(expr, "contains")
	if len(inner) < 2 {
		return false
	}
	haystack := resolveStringVar(inner[0], env)
	needle := strings.Trim(inner[1], `"'`)
	return strings.Contains(haystack, needle)
}

func evalStartsWith(expr string, env *legacyDSLEnv) bool {
	inner := extractFuncArgs(expr, "startswith")
	if len(inner) < 2 {
		return false
	}
	s := resolveStringVar(inner[0], env)
	prefix := strings.Trim(inner[1], `"'`)
	return strings.HasPrefix(s, prefix)
}

func evalEndsWith(expr string, env *legacyDSLEnv) bool {
	inner := extractFuncArgs(expr, "endswith")
	if len(inner) < 2 {
		return false
	}
	s := resolveStringVar(inner[0], env)
	suffix := strings.Trim(inner[1], `"'`)
	return strings.HasSuffix(s, suffix)
}

func evalRegexDSL(expr string, env *legacyDSLEnv) bool {
	inner := extractFuncArgs(expr, "regex")
	if len(inner) < 2 {
		return false
	}
	pattern := strings.Trim(inner[0], `"'`)
	haystack := resolveStringVar(inner[1], env)
	return strings.Contains(haystack, pattern)
}

func evalLen(expr string, env *legacyDSLEnv) bool {
	inner := extractFuncArgs(expr, "len")
	if len(inner) < 1 {
		return false
	}
	s := resolveStringVar(inner[0], env)
	lenVal := len(s)
	rest := expr[strings.Index(expr, ")")+1:]
	rest = strings.TrimSpace(rest)
	return evalSimpleIntComparison(lenVal, rest)
}

func evalDuration(expr string, dur float64) bool {
	return evalSimpleComparison(strings.ReplaceAll(expr, "duration", fmt.Sprintf("%.3f", dur)))
}

func evalIntComparison(expr, varName string, val int) bool {
	return evalSimpleComparison(strings.ReplaceAll(expr, varName, strconv.Itoa(val)))
}

func evalSimpleIntComparison(val int, opAndRHS string) bool {
	return evalSimpleComparison(strconv.Itoa(val) + " " + opAndRHS)
}

// evalSimpleComparison evaluates expressions like "200 == 200", "10 > 5".
func evalSimpleComparison(expr string) bool {
	for _, op := range []string{"==", "!=", ">=", "<=", ">", "<"} {
		if idx := strings.Index(expr, op); idx >= 0 {
			lhsStr := strings.TrimSpace(expr[:idx])
			rhsStr := strings.TrimSpace(expr[idx+len(op):])
			lhs, errL := strconv.ParseFloat(lhsStr, 64)
			rhs, errR := strconv.ParseFloat(rhsStr, 64)
			if errL != nil || errR != nil {
				switch op {
				case "==":
					return lhsStr == rhsStr
				case "!=":
					return lhsStr != rhsStr
				}
				return false
			}
			switch op {
			case "==":
				return lhs == rhs
			case "!=":
				return lhs != rhs
			case ">":
				return lhs > rhs
			case "<":
				return lhs < rhs
			case ">=":
				return lhs >= rhs
			case "<=":
				return lhs <= rhs
			}
		}
	}
	return false
}

// resolveStringVar resolves a DSL variable name to its string value.
func resolveStringVar(name string, env *legacyDSLEnv) string {
	name = strings.TrimSpace(name)
	switch name {
	case "body":
		return env.Body
	case "header", "headers":
		return env.Header
	case "all":
		return env.Header + "\r\n\r\n" + env.Body
	}
	if v, ok := env.Extracted[name]; ok {
		return v
	}
	return name
}

// extractFuncArgs parses "funcName(arg1, arg2)" → ["arg1", "arg2"].
func extractFuncArgs(expr, funcName string) []string {
	prefix := funcName + "("
	if !strings.HasPrefix(expr, prefix) {
		return nil
	}
	inner := expr[len(prefix):]
	// Find closing paren
	if idx := strings.LastIndex(inner, ")"); idx >= 0 {
		inner = inner[:idx]
	}
	parts := strings.SplitN(inner, ",", 2)
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

// ────────────────────────────────────────────────────────────────────────────
// DSL helper functions (also used in output formatting)
// ────────────────────────────────────────────────────────────────────────────

// Base64Encode returns the standard base64 encoding of s.
func Base64Encode(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

// ────────────────────────────────────────────────────────────────────────────
// Extractor evaluation
// ────────────────────────────────────────────────────────────────────────────

// RunExtractors applies all extractors to a response and returns the extracted
// key-value pairs.
func RunExtractors(extractors []*tmpl.CompiledExtractor, resp *transport.HTTPResponse) map[string]string {
	result := make(map[string]string)
	for _, ex := range extractors {
		vals := runExtractor(ex, resp)
		for k, v := range vals {
			result[k] = v
		}
	}
	return result
}

// RunDNSExtractors applies extractors to a DNS response.
func RunDNSExtractors(extractors []*tmpl.CompiledExtractor, resp *transport.DNSResponse) map[string]string {
	result := make(map[string]string)
	for _, ex := range extractors {
		vals := runDNSExtractor(ex, resp)
		for k, v := range vals {
			result[k] = v
		}
	}
	return result
}

func runExtractor(ex *tmpl.CompiledExtractor, resp *transport.HTTPResponse) map[string]string {
	part := resp.GetPart(string(ex.Part))
	result := make(map[string]string)
	name := ex.Name
	if name == "" {
		name = string(ex.Type)
	}

	switch ex.Type {
	case tmpl.ExtractorRegex:
		for i, re := range ex.Regexps {
			matches := re.FindStringSubmatch(part)
			if matches == nil {
				continue
			}
			group := ex.Group
			if group >= len(matches) {
				group = 0
			}
			key := name
			if i > 0 {
				key = fmt.Sprintf("%s_%d", name, i)
			}
			result[key] = matches[group]
		}

	case tmpl.ExtractorKVal:
		// Extract values of specific HTTP header keys
		for _, k := range ex.KVals {
			val := resp.Headers.Get(k)
			if val == "" {
				// Try case-insensitive scan through raw headers
				val = extractHeaderValue(resp.Headers, k)
			}
			if val != "" {
				result[name] = val
				break
			}
		}

	case tmpl.ExtractorJSON:
		// Dot-path extraction from JSON body
		for _, path := range ex.JSONPaths {
			val := extractJSONPath(string(resp.Body), path)
			if val != "" {
				result[name] = val
				break
			}
		}
	}
	return result
}

func runDNSExtractor(ex *tmpl.CompiledExtractor, resp *transport.DNSResponse) map[string]string {
	result := make(map[string]string)
	name := ex.Name
	if name == "" {
		name = string(ex.Type)
	}
	if ex.Type == tmpl.ExtractorRegex {
		for i, re := range ex.Regexps {
			matches := re.FindStringSubmatch(resp.Raw)
			if matches == nil {
				continue
			}
			group := ex.Group
			if group >= len(matches) {
				group = 0
			}
			key := name
			if i > 0 {
				key = fmt.Sprintf("%s_%d", name, i)
			}
			result[key] = matches[group]
		}
	}
	return result
}

// extractHeaderValue performs a case-insensitive header value lookup.
func extractHeaderValue(headers http.Header, key string) string {
	key = strings.ToLower(key)
	for k, vs := range headers {
		if strings.ToLower(k) == key && len(vs) > 0 {
			return vs[0]
		}
	}
	return ""
}

// extractJSONPath extracts a value from JSON using a simple dot-path
// (e.g. "user.name", "data.0.id"). Does not support complex JSONPath syntax.
func extractJSONPath(body, path string) string {
	var data interface{}
	if err := json.Unmarshal([]byte(body), &data); err != nil {
		return ""
	}

	parts := strings.Split(path, ".")
	current := data
	for _, p := range parts {
		switch v := current.(type) {
		case map[string]interface{}:
			current = v[p]
		case []interface{}:
			idx, err := strconv.Atoi(p)
			if err != nil || idx >= len(v) {
				return ""
			}
			current = v[idx]
		default:
			return ""
		}
	}

	switch v := current.(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	case nil:
		return ""
	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}
