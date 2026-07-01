// Package template implements the NucleiGo template engine.
// Templates are compiled once into ExecutionGraph structs; regex and DSL
// expressions are compiled at load time, never at evaluation time.
package template

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/user/nuclei-go/pkg/dsl"
	"gopkg.in/yaml.v3"
)

// compileDSLProgram is a thin wrapper so pkg/template can call pkg/dsl
// without the caller needing to import it directly.
func compileDSLProgram(expression string) (interface{}, error) {
	return dsl.CompileProgram(expression)
}

// Protocol identifies the transport protocol a template uses.
type Protocol string

const (
	ProtocolHTTP Protocol = "http"
	ProtocolDNS  Protocol = "dns"
	ProtocolTCP  Protocol = "tcp"
	ProtocolTLS  Protocol = "tls"
	ProtocolFile Protocol = "file"
)

// MatcherType enumerates the supported matcher types.
type MatcherType string

const (
	MatcherStatus MatcherType = "status"
	MatcherWord   MatcherType = "word"
	MatcherRegex  MatcherType = "regex"
	MatcherBinary MatcherType = "binary"
	MatcherSize   MatcherType = "size"
	MatcherDSL    MatcherType = "dsl"
	MatcherHeader MatcherType = "header"
)

// MatcherCondition controls how multiple matchers are combined.
type MatcherCondition string

const (
	ConditionAND MatcherCondition = "and"
	ConditionOR  MatcherCondition = "or"
)

// ResponsePart identifies which part of an HTTP response to match against.
type ResponsePart string

const (
	PartBody    ResponsePart = "body"
	PartHeader  ResponsePart = "header"
	PartAll     ResponsePart = "all"
	PartStatus  ResponsePart = "status"
	PartRaw     ResponsePart = "raw"
)

// ExtractorType enumerates supported extractor types.
type ExtractorType string

const (
	ExtractorRegex ExtractorType = "regex"
	ExtractorKVal  ExtractorType = "kval"
	ExtractorJSON  ExtractorType = "json"
	ExtractorXPath ExtractorType = "xpath"
)

// AttackMode controls payload iteration strategy.
type AttackMode string

const (
	AttackBatteringRam AttackMode = "batteringram"
	AttackPitchFork    AttackMode = "pitchfork"
	AttackClusterBomb  AttackMode = "clusterbomb"
)

// ────────────────────────────────────────────────────────────────────────────
// Raw YAML structs (parsed directly from nuclei template files)
// ────────────────────────────────────────────────────────────────────────────

// RawTemplate is the top-level YAML structure of a nuclei template.
type RawTemplate struct {
	ID   string      `yaml:"id"`
	Info RawInfo     `yaml:"info"`
	// Nuclei uses both "requests" and "http" keys — support both
	Requests  []RawRequest `yaml:"requests"`
	HTTP      []RawRequest `yaml:"http"`
	DNS       []RawDNS     `yaml:"dns"`
	Variables map[string]string `yaml:"variables"`
}

// RawInfo contains template metadata.
// It implements UnmarshalYAML to handle both formats of the "tags" field
// found in nuclei-templates:
//   - comma-separated string:  tags: cve,rce
//   - YAML sequence:           tags: [cve, rce]
type RawInfo struct {
	Name        string   `yaml:"name"`
	Author      string   `yaml:"author"`
	Severity    string   `yaml:"severity"`
	Description string   `yaml:"description"`
	Tags        []string `yaml:"-"` // decoded manually via UnmarshalYAML
	Reference   []string `yaml:"reference"`
	Metadata    map[string]interface{} `yaml:"metadata"`

	// internal: raw YAML node for tags (used for dual-format decoding)
	tagsNode yaml.Node `yaml:"tags"`
}

// UnmarshalYAML decodes RawInfo with special handling for the "tags" field,
// which can be either a comma-separated string or a YAML list.
// UnmarshalYAML decodes RawInfo with special handling for the "tags" field,
// which can be either a comma-separated string or a YAML list.
func (ri *RawInfo) UnmarshalYAML(value *yaml.Node) error {
    var tmp struct {
        Name        string                 `yaml:"name"`
        Author      string                 `yaml:"author"`
        Severity    string                 `yaml:"severity"`
        Description string                 `yaml:"description"`
        TagsRaw     yaml.Node              `yaml:"tags"`
        ReferenceRaw yaml.Node               `yaml:"reference"`
        Metadata    map[string]interface{} `yaml:"metadata"`
    }
    if err := value.Decode(&tmp); err != nil {
        return err
    }
    ri.Name = tmp.Name
    ri.Author = tmp.Author
    ri.Severity = tmp.Severity
    ri.Description = tmp.Description
    ri.Tags = decodeTagNode(&tmp.TagsRaw)
    ri.Reference = decodeRefNode(&tmp.ReferenceRaw)
    ri.Metadata = tmp.Metadata
    return nil
}

// decodeTagNode decodes a YAML node into a []string tag list.
// Handles both scalar ("cve,rce") and sequence (["cve", "rce"]) formats.
func decodeTagNode(node *yaml.Node) []string {
	switch node.Kind {
	case yaml.ScalarNode:
		var tags []string
		for _, t := range strings.Split(node.Value, ",") {
			t = strings.TrimSpace(t)
			if t != "" {
				tags = append(tags, t)
			}
		}
		return tags
	case yaml.SequenceNode:
		var tags []string
		for _, child := range node.Content {
			t := strings.TrimSpace(child.Value)
			if t != "" {
				tags = append(tags, t)
			}
		}
		return tags
	}
	return nil
}

func decodeRefNode(n *yaml.Node) []string {
    if n == nil || n.Kind == 0 {
        return nil
    }
    if n.Kind == yaml.ScalarNode {
        if n.Value == "" {
            return nil
        }
        return []string{n.Value}
    }
    var refs []string
    if err := n.Decode(&refs); err != nil {
        return nil
    }
    return refs
}


// RawRequest is the raw YAML for an HTTP request block.
type RawRequest struct {
	// HTTP method and targeting
	Method  string   `yaml:"method"`
	Path    []string `yaml:"path"`
	Raw     []string `yaml:"raw"`

	// Headers and body
	Headers map[string]string `yaml:"headers"`
	Body    string            `yaml:"body"`

	// Payloads
	Payloads map[string]interface{} `yaml:"payloads"`
	Attack   AttackMode             `yaml:"attack"`

	// Redirect / TLS
	Redirects      bool `yaml:"redirects"`
	MaxRedirects   int  `yaml:"max-redirects"`

	// Matchers
	MatchersCondition MatcherCondition `yaml:"matchers-condition"`
	Matchers          []RawMatcher     `yaml:"matchers"`

	// Extractors
	Extractors []RawExtractor `yaml:"extractors"`

	// Chaining
	StopAtFirstMatch bool `yaml:"stop-at-first-match"`

	// Per-request vars
	Variables map[string]string `yaml:"variables"`
}

// RawDNS is the raw YAML for a DNS protocol block.
type RawDNS struct {
	Name string `yaml:"name"`
	Type string `yaml:"type"` // A, AAAA, CNAME, MX, TXT, NS, SOA, PTR

	Matchers  []RawMatcher   `yaml:"matchers"`
	Extractors []RawExtractor `yaml:"extractors"`
	MatchersCondition MatcherCondition `yaml:"matchers-condition"`
}

// RawMatcher is the raw YAML for a single matcher block.
type RawMatcher struct {
	Type      MatcherType      `yaml:"type"`
	Part      ResponsePart     `yaml:"part"`
	Condition MatcherCondition `yaml:"condition"`
	Negative  bool             `yaml:"negative"`
	Name      string           `yaml:"name"` // for named matchers

	// Type-specific fields
	Words  []string `yaml:"words"`
	Regex  []string `yaml:"regex"`
	Status []int    `yaml:"status"`
	Binary []string `yaml:"binary"`
	Size   []int    `yaml:"size"`
	DSL    []string `yaml:"dsl"`
}

// RawExtractor is the raw YAML for a single extractor block.
type RawExtractor struct {
	Type     ExtractorType `yaml:"type"`
	Name     string        `yaml:"name"`
	Part     ResponsePart  `yaml:"part"`
	Internal bool          `yaml:"internal"` // internal vars, not in output

	// Type-specific
	Regex []string `yaml:"regex"`
	Group int      `yaml:"group"`
	KVal  []string `yaml:"kval"`
	JSON  []string `yaml:"json"`
}

// ────────────────────────────────────────────────────────────────────────────
// Compiled execution graph (what the scanner actually uses)
// ────────────────────────────────────────────────────────────────────────────

// ExecutionGraph is a fully compiled, ready-to-execute template representation.
// All regex patterns are pre-compiled; DSL programs are pre-bytecoded.
type ExecutionGraph struct {
	ID          string
	Info        RawInfo
	Protocol    Protocol
	Requests    []*RequestNode
	DNSBlocks   []*DNSNode
	Variables   map[string]string
	FilePath    string
}

// RequestNode is a compiled HTTP request within an execution graph.
type RequestNode struct {
	Index       int
	Method      string
	Paths       []string
	RawRequests []string
	Headers     map[string]string
	Body        string
	Matchers    []*CompiledMatcher
	Extractors  []*CompiledExtractor
	MatcherCond MatcherCondition
	StopAtFirst bool
	Variables   map[string]string
	// Payload expansion
	Payloads map[string][]string
	Attack   AttackMode
	// Chain link
	Next *RequestNode
}

// DNSNode is a compiled DNS block.
type DNSNode struct {
	Name        string
	QueryType   string
	Matchers    []*CompiledMatcher
	Extractors  []*CompiledExtractor
	MatcherCond MatcherCondition
}

// CompiledMatcher is a pre-compiled matcher ready for O(1) evaluation.
type CompiledMatcher struct {
	Type      MatcherType
	Part      ResponsePart
	Condition MatcherCondition
	Negative  bool
	Name      string

	// Compiled forms
	Words    []string
	Regexps  []*regexp.Regexp
	Statuses []int
	Sizes    []int
	DSLExprs []string // raw expressions (kept for diagnostics / fallback)
	// DSLPrograms holds expr-lang compiled bytecode programs (one per expression).
	// Populated by CompileDSLPrograms() after the template is loaded.
	// Nil entries mean the expression failed to compile and the raw DSLExpr
	// string is used as a fallback by the matcher.
	DSLPrograms []interface{} // []*dsl.Program — stored as interface{} to avoid import cycle
}

// CompiledExtractor is a pre-compiled extractor.
type CompiledExtractor struct {
	Type     ExtractorType
	Name     string
	Part     ResponsePart
	Internal bool

	// Regex extractor
	Regexps []*regexp.Regexp
	Group   int

	// KVal extractor
	KVals []string

	// JSON extractor (dot-path strings)
	JSONPaths []string
}

// ────────────────────────────────────────────────────────────────────────────
// Filter
// ────────────────────────────────────────────────────────────────────────────

// Filter controls which templates are emitted from StreamTemplates.
type Filter struct {
	Severities  []string
	Tags        []string
	ExcludeTags []string
	IDs         []string
}

// Matches returns true if the template passes all filter criteria.
func (f Filter) Matches(g *ExecutionGraph) bool {
	if len(f.IDs) > 0 && !containsIgnoreCase(f.IDs, g.ID) {
		return false
	}
	if len(f.Severities) > 0 && !containsIgnoreCase(f.Severities, g.Info.Severity) {
		return false
	}
	if len(f.Tags) > 0 && !tagsOverlap(f.Tags, g.Info.Tags) {
		return false
	}
	for _, ex := range f.ExcludeTags {
		if tagsOverlap([]string{ex}, g.Info.Tags) {
			return false
		}
	}
	return true
}

func containsIgnoreCase(slice []string, s string) bool {
	sl := strings.ToLower(s)
	for _, v := range slice {
		if strings.ToLower(v) == sl {
			return true
		}
	}
	return false
}

func tagsOverlap(want, have []string) bool {
	for _, w := range want {
		for _, h := range have {
			if strings.EqualFold(w, h) {
				return true
			}
		}
	}
	return false
}

// ────────────────────────────────────────────────────────────────────────────
// Streaming loader
// ────────────────────────────────────────────────────────────────────────────

// StreamTemplates walks the given root path and streams compiled ExecutionGraphs
// matching the filter. It never loads the entire template directory into memory.
func StreamTemplates(root string, filter Filter) <-chan *ExecutionGraph {
	ch := make(chan *ExecutionGraph, 32)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				fmt.Fprintf(os.Stderr, "[!] StreamTemplates panic: %v\n", r)
			}
		}()
		defer close(ch)
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // skip unreadable entries
			}
			if d.IsDir() {
				return nil
			}
			if !strings.HasSuffix(path, ".yaml") && !strings.HasSuffix(path, ".yml") {
				return nil
			}
			tpl, err := LoadAndCompile(path)
			if err != nil {
				return nil // skip invalid templates
			}
			if filter.Matches(tpl) {
				ch <- tpl
			}
			return nil
		})
	}()
	return ch
}

// LoadAndCompile loads a single template file and compiles it into an
// ExecutionGraph. Returns an error if the file is invalid or unsupported.
func LoadAndCompile(path string) (*ExecutionGraph, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	return CompileFromReader(f, path)
}

// CompileFromReader compiles a template from an io.Reader. The path argument
// is stored on the graph for diagnostic purposes.
func CompileFromReader(r io.Reader, path string) (*ExecutionGraph, error) {
	var raw RawTemplate
	dec := yaml.NewDecoder(r)
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("yaml decode: %w", err)
	}
	return compile(&raw, path)
}

// compile converts a RawTemplate into an ExecutionGraph.
func compile(raw *RawTemplate, path string) (*ExecutionGraph, error) {
	if raw.ID == "" {
		return nil, fmt.Errorf("template missing id field")
	}

	g := &ExecutionGraph{
		ID:        raw.ID,
		Info:      raw.Info,
		FilePath:  path,
		Variables: raw.Variables,
	}

	// Merge http: and requests: keys
	allRequests := append(raw.HTTP, raw.Requests...)

	if len(allRequests) > 0 {
		g.Protocol = ProtocolHTTP
		nodes, err := compileRequests(allRequests)
		if err != nil {
			return nil, fmt.Errorf("template %s: %w", raw.ID, err)
		}
		g.Requests = nodes

		// Chain nodes via Next pointer
		for i := 0; i < len(nodes)-1; i++ {
			nodes[i].Next = nodes[i+1]
		}
	} else if len(raw.DNS) > 0 {
		g.Protocol = ProtocolDNS
		nodes, err := compileDNS(raw.DNS)
		if err != nil {
			return nil, fmt.Errorf("template %s: %w", raw.ID, err)
		}
		g.DNSBlocks = nodes
	} else {
		return nil, fmt.Errorf("template %s: no supported protocol block", raw.ID)
	}

	return g, nil
}

func compileRequests(raws []RawRequest) ([]*RequestNode, error) {
	nodes := make([]*RequestNode, 0, len(raws))
	for i, r := range raws {
		n := &RequestNode{
			Index:       i,
			Method:      strings.ToUpper(r.Method),
			Paths:       r.Path,
			RawRequests: r.Raw,
			Headers:     r.Headers,
			Body:        r.Body,
			MatcherCond: r.MatchersCondition,
			StopAtFirst: r.StopAtFirstMatch,
			Variables:   r.Variables,
			Attack:      r.Attack,
		}
		if n.Method == "" {
			n.Method = "GET"
		}
		if n.MatcherCond == "" {
			n.MatcherCond = ConditionAND
		}

		// Compile payloads (string slices)
		if r.Payloads != nil {
			n.Payloads = make(map[string][]string)
			for k, v := range r.Payloads {
				switch vals := v.(type) {
				case []interface{}:
					for _, item := range vals {
						n.Payloads[k] = append(n.Payloads[k], fmt.Sprintf("%v", item))
					}
				case string:
					n.Payloads[k] = []string{vals}
				}
			}
		}

		// Compile matchers
		for _, rm := range r.Matchers {
			cm, err := compileMatcher(rm)
			if err != nil {
				return nil, err
			}
			n.Matchers = append(n.Matchers, cm)
		}

		// Compile extractors
		for _, re := range r.Extractors {
			ce, err := compileExtractor(re)
			if err != nil {
				return nil, err
			}
			n.Extractors = append(n.Extractors, ce)
		}

		nodes = append(nodes, n)
	}
	return nodes, nil
}

func compileDNS(raws []RawDNS) ([]*DNSNode, error) {
	nodes := make([]*DNSNode, 0, len(raws))
	for _, r := range raws {
		n := &DNSNode{
			Name:        r.Name,
			QueryType:   strings.ToUpper(r.Type),
			MatcherCond: r.MatchersCondition,
		}
		if n.MatcherCond == "" {
			n.MatcherCond = ConditionAND
		}
		if n.QueryType == "" {
			n.QueryType = "A"
		}
		for _, rm := range r.Matchers {
			cm, err := compileMatcher(rm)
			if err != nil {
				return nil, err
			}
			n.Matchers = append(n.Matchers, cm)
		}
		for _, re := range r.Extractors {
			ce, err := compileExtractor(re)
			if err != nil {
				return nil, err
			}
			n.Extractors = append(n.Extractors, ce)
		}
		nodes = append(nodes, n)
	}
	return nodes, nil
}

// compileMatcher pre-compiles all regex patterns and DSL expressions in a matcher.
// Regex and DSL compilation failures on individual patterns are non-fatal —
// the failed entry is stored as nil in DSLPrograms and the matcher falls back
// to the legacy string evaluator at runtime.
func compileMatcher(r RawMatcher) (*CompiledMatcher, error) {
	cm := &CompiledMatcher{
		Type:      r.Type,
		Part:      r.Part,
		Condition: r.Condition,
		Negative:  r.Negative,
		Name:      r.Name,
		Words:     r.Words,
		Statuses:  r.Status,
		Sizes:     r.Size,
		DSLExprs:  r.DSL,
	}

	// Default part
	if cm.Part == "" {
		switch cm.Type {
		case MatcherStatus:
			cm.Part = PartStatus
		default:
			cm.Part = PartBody
		}
	}

	// Compile regex patterns eagerly — fail fast on bad templates
	for _, pat := range r.Regex {
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("regex compile %q: %w", pat, err)
		}
		cm.Regexps = append(cm.Regexps, re)
	}

	// Pre-compile DSL expressions to expr-lang bytecode.
	// Failures are silently stored as nil — the matcher falls back to the
	// legacy string evaluator for those entries.
	if len(r.DSL) > 0 {
		cm.DSLPrograms = make([]interface{}, len(r.DSL))
		for i, expr := range r.DSL {
			prog, err := compileDSLProgram(expr)
			if err == nil {
				cm.DSLPrograms[i] = prog // *dsl.Program stored as interface{}
			}
			// nil entry = legacy fallback at eval time
		}
	}

	return cm, nil
}

// compileExtractor pre-compiles all regex patterns in an extractor.
func compileExtractor(r RawExtractor) (*CompiledExtractor, error) {
	ce := &CompiledExtractor{
		Type:      r.Type,
		Name:      r.Name,
		Part:      r.Part,
		Internal:  r.Internal,
		Group:     r.Group,
		KVals:     r.KVal,
		JSONPaths: r.JSON,
	}

	if ce.Part == "" {
		ce.Part = PartBody
	}

	for _, pat := range r.Regex {
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("extractor regex compile %q: %w", pat, err)
		}
		ce.Regexps = append(ce.Regexps, re)
	}

	return ce, nil
}

// Validate performs a lightweight semantic validation of an ExecutionGraph.
func Validate(g *ExecutionGraph) []string {
	var errs []string
	if g.ID == "" {
		errs = append(errs, "missing id")
	}
	if g.Info.Name == "" {
		errs = append(errs, "missing info.name")
	}
	if g.Info.Severity == "" {
		errs = append(errs, "missing info.severity")
	}
	validSev := map[string]bool{"info": true, "low": true, "medium": true, "high": true, "critical": true}
	if g.Info.Severity != "" && !validSev[strings.ToLower(g.Info.Severity)] {
		errs = append(errs, fmt.Sprintf("unknown severity %q", g.Info.Severity))
	}
	for i, n := range g.Requests {
		if len(n.Paths) == 0 && len(n.RawRequests) == 0 {
			errs = append(errs, fmt.Sprintf("request[%d]: no path or raw request", i))
		}
	}
	return errs
}
