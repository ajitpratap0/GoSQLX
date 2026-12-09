// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package bridge

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"testing"
)

func assertResponseJSON(t *testing.T, got string, value any) {
	t.Helper()
	want, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if normalizeReplacementRune(got) != normalizeReplacementRune(string(want)) {
		t.Fatalf("JSON mismatch\ngot  %s\nwant %s", got, want)
	}
}

// Go 1.27 emits invalid UTF-8 replacements literally; older encoding/json
// versions use an equivalent Unicode escape. Normalize only that spelling,
// retaining byte-for-byte checks for ordering, omissions and all other escapes.
func normalizeReplacementRune(s string) string {
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			if len(s)-i >= 6 && s[i:i+6] == `\ufffd` {
				out = append(out, '\xef', '\xbf', '\xbd')
				i += 5
				continue
			}
			out = append(out, s[i], s[i+1])
			i++
			continue
		}
		out = append(out, s[i])
	}
	return string(out)
}

func TestResponseJSON(t *testing.T) {
	text := "\"\\\b\f\n\r\t\x00\x1f<>&é😀\u2028\u2029\xff"
	span := &ErrorSpan{Code: "E<1>", Message: text, Line: 1, Column: 2, EndLine: 3, EndColumn: 4}
	for i, v := range []TextResponse{{}, {Result: text}, {Error: text}, {Result: text, Error: "failure"}} {
		t.Run(fmt.Sprintf("text/%d", i), func(t *testing.T) { assertResponseJSON(t, TextJSON(v), v) })
	}
	for i, v := range []HighlightResponse{{}, {Spans: []HighlightSpan{}}, {Spans: []HighlightSpan{{Start: -1, End: 922, Category: text}, {}}}} {
		t.Run(fmt.Sprintf("highlight/%d", i), func(t *testing.T) { assertResponseJSON(t, HighlightJSON(v), v) })
	}
	for i, v := range []LintResponse{{}, {Violations: []LintViolation{}}, {ParseError: text, ParseErrorSpan: span, Error: text, Violations: []LintViolation{{Rule: "L001", RuleName: text, Severity: "warning", Message: text, Line: -1, Column: 2, Suggestion: text}, {}}}, {ParseErrorSpan: &ErrorSpan{}}} {
		t.Run(fmt.Sprintf("lint/%d", i), func(t *testing.T) { assertResponseJSON(t, LintJSON(v), v) })
	}
	for i, v := range []AnalyzeResponse{{}, {ParseError: text, ParseErrorSpan: span}, {Security: &SecurityReport{}, Optimization: &OptimizationReport{}}, {Security: &SecurityReport{Findings: []SecurityFinding{}}, Optimization: &OptimizationReport{Suggestions: []OptimizationSuggestion{}}}, {Security: &SecurityReport{Findings: []SecurityFinding{{Severity: "high", Pattern: text, Description: text, Risk: text, Line: 1, Column: 2, SQL: text, Suggestion: text}, {}}, TotalCount: 2, CriticalCount: 1, HighCount: 2, MediumCount: 3, LowCount: 4}, Optimization: &OptimizationReport{Score: 99, Complexity: text, Suggestions: []OptimizationSuggestion{{RuleID: "R1", Severity: text, Message: text, Detail: text, Line: 3, Column: 4, OriginalSQL: text, SuggestedSQL: text}, {}}}}} {
		t.Run(fmt.Sprintf("analyze/%d", i), func(t *testing.T) { assertResponseJSON(t, AnalyzeJSON(v), v) })
	}
	t.Run("error", func(t *testing.T) { assertResponseJSON(t, ErrorJSON(text), map[string]any{"error": text}) })
	t.Run("valid", func(t *testing.T) { assertResponseJSON(t, ValidateJSON(nil), map[string]any{"valid": true}) })
	t.Run("invalid", func(t *testing.T) {
		assertResponseJSON(t, ValidateJSON(errors.New(text)), map[string]any{"valid": false, "error": text})
	})
	t.Run("empty error", func(t *testing.T) {
		assertResponseJSON(t, ErrorJSON(""), map[string]string{"error": ""})
		assertResponseJSON(t, ValidateJSON(errors.New("")), map[string]any{"valid": false, "error": ""})
	})
	t.Run("integer limits", func(t *testing.T) {
		v := HighlightResponse{Spans: []HighlightSpan{{Start: math.MinInt, End: math.MaxInt}}}
		assertResponseJSON(t, HighlightJSON(v), v)
	})
}

func TestResponseJSONAllBytes(t *testing.T) {
	var data [256]byte
	for i := range data {
		data[i] = byte(i)
	}
	assertResponseJSON(t, ErrorJSON(string(data[:])), map[string]string{"error": string(data[:])})
}

func TestResponseJSONBridgeResults(t *testing.T) {
	for _, sql := range []string{"", "SELECT id FROM users", "select * from users where id = 1", "SELECT FROM", "SELECT '\"<>&😀'", "SELECT 'unterminated"} {
		t.Run(sql, func(t *testing.T) {
			a, l, h := Analyze(sql, ""), Lint(sql, ""), Highlight(sql, "")
			f, tr := Format(sql, ""), Transpile(sql, "", "postgresql")
			assertResponseJSON(t, AnalyzeJSON(a), a)
			assertResponseJSON(t, LintJSON(l), l)
			assertResponseJSON(t, HighlightJSON(h), h)
			assertResponseJSON(t, TextJSON(f), f)
			assertResponseJSON(t, TextJSON(tr), tr)
		})
	}
}

func FuzzResponseJSONString(f *testing.F) {
	for _, s := range []string{"", "<>&\u2028\u2029", "\xff\xfe", "😀\n\t\\\"", `\ufffd`, "�"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) { assertResponseJSON(t, ErrorJSON(s), map[string]string{"error": s}) })
}

// fillAll sets every field reachable from v to a non-zero value, so a field
// added to a response struct but not to its encoder fails the parity check.
func fillAll(t *testing.T, v reflect.Value) {
	t.Helper()
	switch v.Kind() {
	case reflect.String:
		v.SetString("x<" + v.Type().Name() + ">")
	case reflect.Int:
		v.SetInt(7)
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fillAll(t, v.Elem())
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fillAll(t, v.Index(0))
	case reflect.Struct:
		for _, field := range v.Fields() {
			fillAll(t, field)
		}
	default:
		t.Fatalf("fillAll: add a case for %s", v.Type())
	}
}

func TestResponseJSONCoversEveryField(t *testing.T) {
	var (
		text      TextResponse
		lint      LintResponse
		analyze   AnalyzeResponse
		highlight HighlightResponse
	)
	for _, v := range []any{&text, &lint, &analyze, &highlight} {
		fillAll(t, reflect.ValueOf(v).Elem())
	}
	assertResponseJSON(t, TextJSON(text), text)
	assertResponseJSON(t, LintJSON(lint), lint)
	assertResponseJSON(t, AnalyzeJSON(analyze), analyze)
	assertResponseJSON(t, HighlightJSON(highlight), highlight)
}
