// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package bridge

import (
	"strconv"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// Response encoders follow the declared schemas without a reflective marshaler.
// They preserve encoding/json field order, HTML escaping, omitted fields and
// nil-versus-empty arrays. All numeric response fields are integers.

// encodeResponse runs fill against a writer backed by a pooled buffer and
// returns the finished JSON as a string. Growing every response from nil made
// append reallocate and copy repeatedly, which is costly on the single-threaded
// wasm GC; the pooled buffer keeps its grown capacity between calls instead.
//
// The string is copied before the deferred put returns the buffer to the pool,
// so the result survives reuse of the buffer (the order ParseJSON documents).
func encodeResponse(fill func(w *responseJSONWriter)) string {
	// The pool's New always returns *[]byte, so the fallback only guards a
	// foreign value; unlike ParseJSON this string API has no error to return.
	buf, ok := parseJSONBuffers.Get().(*[]byte)
	if !ok {
		buf = new([]byte)
	}
	defer putParseJSONBuffer(buf)
	w := responseObject((*buf)[:0])
	fill(&w)
	out := w.finish()
	*buf = out // keep the grown capacity for the next call
	return string(out)
}

// TextJSON encodes a format or transpile response.
func TextJSON(v TextResponse) string {
	return encodeResponse(func(w *responseJSONWriter) {
		w.text("result", v.Result)
		w.optionalText("error", v.Error)
	})
}

// ErrorJSON encodes an export argument or parse error.
func ErrorJSON(message string) string {
	w := responseObject(nil)
	w.text("error", message)
	return string(w.finish())
}

// ValidateJSON encodes validation with the original sorted map-key order.
func ValidateJSON(err error) string {
	return encodeResponse(func(w *responseJSONWriter) {
		if err != nil {
			w.text("error", err.Error())
			w.key("valid")
			w.buf = append(w.buf, "false"...)
		} else {
			w.key("valid")
			w.buf = append(w.buf, "true"...)
		}
	})
}

// ValidateResultJSON is ValidateJSON plus the unchecked_statements object
// (count and positions) for valid SQL whose procedural code was kept as
// verbatim text. The keys stay in sorted order.
func ValidateResultJSON(err error, unchecked []ast.UncheckedStatement) string {
	if unchecked == nil {
		unchecked = []ast.UncheckedStatement{} // encode "[]", never "null"
	}
	return encodeResponse(func(w *responseJSONWriter) {
		if err != nil {
			w.text("error", err.Error())
		}
		w.key("unchecked_statements")
		u := responseObject(w.buf)
		u.number("count", len(unchecked))
		u.key("statements")
		u.buf = appendResponseArray(u.buf, unchecked, appendUnchecked)
		w.buf = u.finish()
		w.key("valid")
		if err != nil {
			w.buf = append(w.buf, "false"...)
		} else {
			w.buf = append(w.buf, "true"...)
		}
	})
}

func appendUnchecked(dst []byte, v ast.UncheckedStatement) []byte {
	w := responseObject(dst)
	w.number("line", v.Pos.Line)
	w.number("column", v.Pos.Column)
	w.text("kind", v.Kind)
	return w.finish()
}

// HighlightJSON encodes syntax spans in compact JSON.
func HighlightJSON(v HighlightResponse) string {
	return encodeResponse(func(w *responseJSONWriter) {
		w.key("spans")
		w.buf = appendResponseArray(w.buf, v.Spans, appendHighlightSpan)
	})
}

func appendHighlightSpan(dst []byte, v HighlightSpan) []byte {
	w := responseObject(dst)
	w.number("start", v.Start)
	w.number("end", v.End)
	w.text("category", v.Category)
	return w.finish()
}

// LintJSON encodes lint findings and optional parse errors.
func LintJSON(v LintResponse) string {
	return encodeResponse(func(w *responseJSONWriter) {
		encodeLint(w, v)
	})
}

func encodeLint(w *responseJSONWriter, v LintResponse) {
	w.optionalText("parse_error", v.ParseError)
	if v.ParseErrorSpan != nil {
		w.key("parse_error_span")
		w.buf = appendErrorSpan(w.buf, *v.ParseErrorSpan)
	}
	w.optionalText("error", v.Error)
	w.key("violations")
	w.buf = appendResponseArray(w.buf, v.Violations, appendLintViolation)
	w.number("error_count", v.ErrorCount)
	w.number("warning_count", v.WarningCount)
	w.number("info_count", v.InfoCount)
	w.key("passed")
	if v.Passed {
		w.buf = append(w.buf, "true"...)
	} else {
		w.buf = append(w.buf, "false"...)
	}
}

func appendErrorSpan(dst []byte, v ErrorSpan) []byte {
	w := responseObject(dst)
	w.optionalText("code", v.Code)
	w.text("message", v.Message)
	w.number("line", v.Line)
	w.number("column", v.Column)
	w.number("end_line", v.EndLine)
	w.number("end_column", v.EndColumn)
	return w.finish()
}

func appendLintViolation(dst []byte, v LintViolation) []byte {
	w := responseObject(dst)
	w.text("rule", v.Rule)
	w.text("rule_name", v.RuleName)
	w.text("severity", v.Severity)
	w.text("message", v.Message)
	w.number("line", v.Line)
	w.number("column", v.Column)
	w.optionalText("suggestion", v.Suggestion)
	return w.finish()
}

// AnalyzeJSON encodes reports or a parse error.
func AnalyzeJSON(v AnalyzeResponse) string {
	return encodeResponse(func(w *responseJSONWriter) {
		encodeAnalyze(w, v)
	})
}

func encodeAnalyze(w *responseJSONWriter, v AnalyzeResponse) {
	w.optionalText("parse_error", v.ParseError)
	if v.ParseErrorSpan != nil {
		w.key("parse_error_span")
		w.buf = appendErrorSpan(w.buf, *v.ParseErrorSpan)
	}
	if v.Security != nil {
		w.key("security")
		w.buf = appendSecurityReport(w.buf, *v.Security)
	}
	if v.Optimization != nil {
		w.key("optimization")
		w.buf = appendOptimizationReport(w.buf, *v.Optimization)
	}
}

func appendSecurityReport(dst []byte, v SecurityReport) []byte {
	w := responseObject(dst)
	w.key("findings")
	w.buf = appendResponseArray(w.buf, v.Findings, appendSecurityFinding)
	w.number("total_count", v.TotalCount)
	w.number("critical_count", v.CriticalCount)
	w.number("high_count", v.HighCount)
	w.number("medium_count", v.MediumCount)
	w.number("low_count", v.LowCount)
	return w.finish()
}

func appendSecurityFinding(dst []byte, v SecurityFinding) []byte {
	w := responseObject(dst)
	w.text("severity", v.Severity)
	w.text("pattern", v.Pattern)
	w.text("description", v.Description)
	w.optionalText("risk", v.Risk)
	w.optionalNumber("line", v.Line)
	w.optionalNumber("column", v.Column)
	w.optionalText("sql", v.SQL)
	w.optionalText("suggestion", v.Suggestion)
	return w.finish()
}

func appendOptimizationReport(dst []byte, v OptimizationReport) []byte {
	w := responseObject(dst)
	w.number("score", v.Score)
	w.text("complexity", v.Complexity)
	w.key("suggestions")
	w.buf = appendResponseArray(w.buf, v.Suggestions, appendOptimizationSuggestion)
	return w.finish()
}

func appendOptimizationSuggestion(dst []byte, v OptimizationSuggestion) []byte {
	w := responseObject(dst)
	w.text("rule_id", v.RuleID)
	w.text("severity", v.Severity)
	w.text("message", v.Message)
	w.optionalText("detail", v.Detail)
	w.optionalNumber("line", v.Line)
	w.optionalNumber("column", v.Column)
	w.optionalText("original_sql", v.OriginalSQL)
	w.optionalText("suggested_sql", v.SuggestedSQL)
	return w.finish()
}

func appendResponseArray[T any](dst []byte, values []T, encode func([]byte, T) []byte) []byte {
	if values == nil {
		return append(dst, "null"...)
	}
	dst = append(dst, '[')
	for i, value := range values {
		if i != 0 {
			dst = append(dst, ',')
		}
		dst = encode(dst, value)
	}
	return append(dst, ']')
}

type responseJSONWriter struct{ buf []byte }

func responseObject(dst []byte) responseJSONWriter {
	return responseJSONWriter{buf: append(dst, '{')}
}

// key receives only the constant ASCII field names declared above.
func (w *responseJSONWriter) key(name string) {
	if w.buf[len(w.buf)-1] != '{' {
		w.buf = append(w.buf, ',')
	}
	w.buf = append(w.buf, '"')
	w.buf = append(w.buf, name...)
	w.buf = append(w.buf, '"', ':')
}

func (w *responseJSONWriter) text(name, value string) {
	w.key(name)
	w.buf = appendResponseString(w.buf, value)
}

func (w *responseJSONWriter) optionalText(name, value string) {
	if value != "" {
		w.text(name, value)
	}
}

func (w *responseJSONWriter) number(name string, value int) {
	w.key(name)
	w.buf = strconv.AppendInt(w.buf, int64(value), 10)
}

func (w *responseJSONWriter) optionalNumber(name string, value int) {
	if value != 0 {
		w.number(name, value)
	}
}

func (w *responseJSONWriter) finish() []byte { return append(w.buf, '}') }

// appendResponseString matches encoding/json's default escaping, including
// invalid UTF-8 replacement and JavaScript line and paragraph separators.
func appendResponseString(dst []byte, value string) []byte {
	const hex = "0123456789abcdef"
	dst = append(dst, '"')
	start := 0
	for i := 0; i < len(value); {
		b := value[i]
		if b < utf8.RuneSelf {
			if b >= 0x20 && b != '"' && b != '\\' && b != '<' && b != '>' && b != '&' {
				i++
				continue
			}
			dst = append(dst, value[start:i]...)
			switch b {
			case '"', '\\':
				dst = append(dst, '\\', b)
			case '\b':
				dst = append(dst, `\b`...)
			case '\f':
				dst = append(dst, `\f`...)
			case '\n':
				dst = append(dst, `\n`...)
			case '\r':
				dst = append(dst, `\r`...)
			case '\t':
				dst = append(dst, `\t`...)
			default:
				dst = append(dst, '\\', 'u', '0', '0', hex[b>>4], hex[b&15])
			}
			i++
			start = i
			continue
		}
		r, size := utf8.DecodeRuneInString(value[i:])
		if r == utf8.RuneError && size == 1 {
			dst = append(dst, value[start:i]...)
			dst = append(dst, '\xef', '\xbf', '\xbd')
			i++
			start = i
		} else if r == '\u2028' || r == '\u2029' {
			dst = append(dst, value[start:i]...)
			dst = append(dst, '\\', 'u', '2', '0', '2', hex[r&15])
			i += size
			start = i
		} else {
			i += size
		}
	}
	dst = append(dst, value[start:]...)
	return append(dst, '"')
}
