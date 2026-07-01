// Package dsl implements the NucleiGo DSL evaluator using expr-lang/expr.
// Expressions are compiled to bytecode once at template load time (O(1) eval).
// This is the v0.2.0 upgrade replacing the basic string-parsing evaluator in
// pkg/matcher. It is wire-compatible: CompileProgram / RunProgram are the
// only new symbols matcher needs.
package dsl

import (
    "crypto/md5"
    "crypto/sha256"
    "encoding/base64"
    "encoding/hex"
    "fmt"
    "net/url"
    "regexp"
    "strings"

    "github.com/expr-lang/expr"
    "github.com/expr-lang/expr/vm"
)

type Env struct {
    StatusCode    int     `expr:"status_code"`
    ContentLength int     `expr:"content_length"`
    Body          string  `expr:"body"`
    Header        string  `expr:"header"`
    All           string  `expr:"all"`
    Duration      float64 `expr:"duration"`
    Vars          map[string]string `expr:"vars"`
}

func fn1[T, R any](fn func(T) R) func(params ...any) (any, error) {
    return func(params ...any) (any, error) {
        return fn(params[0].(T)), nil
    }
}

func fn2[T1, T2, R any](fn func(T1, T2) R) func(params ...any) (any, error) {
    return func(params ...any) (any, error) {
        return fn(params[0].(T1), params[1].(T2)), nil
    }
}

func fn3[T1, T2, T3, R any](fn func(T1, T2, T3) R) func(params ...any) (any, error) {
    return func(params ...any) (any, error) {
        return fn(params[0].(T1), params[1].(T2), params[2].(T3)), nil
    }
}

func fnVarStr(fn func(...string) string) func(params ...any) (any, error) {
    return func(params ...any) (any, error) {
        args := make([]string, len(params))
        for i, p := range params {
            args[i] = p.(string)
        }
        return fn(args...), nil
    }
}

var helpers = []expr.Option{
    expr.Function("contains", fn2(strings.Contains), new(func(string, string) bool)),
    expr.Function("startswith", fn2(strings.HasPrefix), new(func(string, string) bool)),
    expr.Function("endswith", fn2(strings.HasSuffix), new(func(string, string) bool)),
    expr.Function("regex", func(params ...any) (any, error) {
        r, err := regexp.Compile(params[0].(string))
        if err != nil {
            return false, nil
        }
        return r.MatchString(params[1].(string)), nil
    }, new(func(string, string) bool)),
    expr.Function("to_lower", fn1(strings.ToLower), new(func(string) string)),
    expr.Function("to_upper", fn1(strings.ToUpper), new(func(string) string)),
    expr.Function("trim", fn1(strings.TrimSpace), new(func(string) string)),
    expr.Function("replace", fn3(strings.ReplaceAll), new(func(string, string, string) string)),
    expr.Function("split", fn2(strings.Split), new(func(string, string) []string)),
    expr.Function("len", func(params ...any) (any, error) {
        return len(params[0].(string)), nil
    }, new(func(string) int)),
    expr.Function("count", fn2(strings.Count), new(func(string, string) int)),
    expr.Function("base64", func(params ...any) (any, error) {
        return base64.StdEncoding.EncodeToString([]byte(params[0].(string))), nil
    }, new(func(string) string)),
    expr.Function("base64_decode", func(params ...any) (any, error) {
        b, err := base64.StdEncoding.DecodeString(params[0].(string))
        if err != nil {
            return "", nil
        }
        return string(b), nil
    }, new(func(string) string)),
    expr.Function("url_encode", fn1(url.QueryEscape), new(func(string) string)),
    expr.Function("url_decode", func(params ...any) (any, error) {
        d, _ := url.QueryUnescape(params[0].(string))
        return d, nil
    }, new(func(string) string)),
    expr.Function("hex_encode", func(params ...any) (any, error) {
        return hex.EncodeToString([]byte(params[0].(string))), nil
    }, new(func(string) string)),
    expr.Function("hex_decode", func(params ...any) (any, error) {
        b, err := hex.DecodeString(params[0].(string))
        if err != nil {
            return "", nil
        }
        return string(b), nil
    }, new(func(string) string)),
    expr.Function("md5", func(params ...any) (any, error) {
        h := md5.Sum([]byte(params[0].(string)))
        return hex.EncodeToString(h[:]), nil
    }, new(func(string) string)),
    expr.Function("sha256", func(params ...any) (any, error) {
        h := sha256.Sum256([]byte(params[0].(string)))
        return hex.EncodeToString(h[:]), nil
    }, new(func(string) string)),
    expr.Function("line_startswith", func(params ...any) (any, error) {
        body := params[0].(string)
        prefix := params[1].(string)
        for _, line := range strings.Split(body, "\n") {
            if strings.HasPrefix(strings.TrimSpace(line), prefix) {
                return true, nil
            }
        }
        return false, nil
    }, new(func(string, string) bool)),
    expr.Function("concat", fnVarStr(func(parts ...string) string {
        return strings.Join(parts, "")
    }), new(func(...string) string)),
}

type Program = vm.Program

func CompileProgram(expression string) (*Program, error) {
    opts := append(
        helpers,
        expr.Env(Env{}),
        expr.AsBool(),
        expr.AllowUndefinedVariables(),
    )
    prog, err := expr.Compile(expression, opts...)
    if err != nil {
        return nil, fmt.Errorf("dsl compile %q: %w", expression, err)
    }
    return prog, nil
}

func RunProgram(prog *Program, env *Env) bool {
    result, err := expr.Run(prog, env)
    if err != nil {
        return false
    }
    b, ok := result.(bool)
    return ok && b
}

func BuildEnv(
    statusCode int,
    body []byte,
    rawHeaders string,
    durationSec float64,
    extracted map[string]string,
) *Env {
    bodyStr := string(body)
    return &Env{
        StatusCode:    statusCode,
        ContentLength: len(body),
        Body:          bodyStr,
        Header:        rawHeaders,
        All:           rawHeaders + "\r\n\r\n" + bodyStr,
        Duration:      durationSec,
        Vars:          extracted,
    }
}
