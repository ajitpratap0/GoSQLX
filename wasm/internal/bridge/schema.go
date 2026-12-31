// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !js || gosqlx_npm

package bridge

import (
	"errors"

	"github.com/ajitpratap0/GoSQLX/internal/bindcore"
)

// The functions below are exported only in the npm build (tag gosqlx_npm), so
// the playground binary does not carry them. The build tag on this file keeps
// their dependencies out as well. They return the JSON of the
// matching bindcore result, or a failure: "error", then "source" ("sql",
// "schema" or "dialect", the argument at fault) and, when the position is
// known, "error_span" within that argument.

// OptimizeJSON returns the optimizer's advice for sql.
func OptimizeJSON(sql, dialect string) string {
	res, err := bindcore.Optimize(sql, dialect)
	if err != nil {
		return failureJSON(err, sql, "")
	}
	return encodeResponse(func(w *responseJSONWriter) {
		w.number("score", res.Score)
		w.text("complexity", res.Complexity)
		w.key("suggestions")
		w.buf = appendResponseArray(w.buf, res.Suggestions, appendAdvice)
	})
}

// CheckSchemaJSON checks the names in sql against the tables defined in ddl.
func CheckSchemaJSON(sql, ddl, dialect string) string {
	res, err := bindcore.CheckSchema(sql, ddl, dialect)
	if err != nil {
		return failureJSON(err, sql, ddl)
	}
	return encodeResponse(func(w *responseJSONWriter) {
		w.flag("valid", res.Valid)
		w.key("issues")
		w.buf = appendResponseArray(w.buf, res.Issues, appendIssue)
	})
}

// LineageJSON traces the result columns of sql to the tables defined in ddl.
func LineageJSON(sql, ddl, dialect string) string {
	res, err := bindcore.Lineage(sql, ddl, dialect)
	if err != nil {
		return failureJSON(err, sql, ddl)
	}
	return encodeResponse(func(w *responseJSONWriter) {
		w.flag("complete", res.Complete)
		w.key("outputs")
		w.buf = appendResponseArray(w.buf, res.Outputs, appendLineageOutput)
		w.key("issues")
		w.buf = appendResponseArray(w.buf, res.Issues, appendIssue)
	})
}

func failureJSON(err error, sql, ddl string) string {
	source, text := "sql", sql
	if _, ok := errors.AsType[*bindcore.DialectError](err); ok {
		source, text = "dialect", ""
	} else if _, ok := errors.AsType[*bindcore.DDLError](err); ok {
		source, text = "schema", ddl
	}
	return encodeResponse(func(w *responseJSONWriter) {
		w.text("error", err.Error())
		w.text("source", source)
		if span := errorSpan(text, err); span != nil {
			w.key("error_span")
			w.buf = appendErrorSpan(w.buf, *span)
		}
	})
}

func (w *responseJSONWriter) flag(name string, value bool) {
	w.key(name)
	if value {
		w.buf = append(w.buf, "true"...)
	} else {
		w.buf = append(w.buf, "false"...)
	}
}

func appendAdvice(dst []byte, v bindcore.Suggestion) []byte {
	w := responseObject(dst)
	w.text("rule_id", v.RuleID)
	w.text("severity", v.Severity)
	w.text("message", v.Message)
	w.text("detail", v.Detail)
	w.number("line", v.Line)
	w.number("column", v.Column)
	w.text("suggested_sql", v.SuggestedSQL)
	return w.finish()
}

func appendIssue(dst []byte, v bindcore.Issue) []byte {
	w := responseObject(dst)
	w.text("severity", v.Severity)
	w.text("message", v.Message)
	w.text("suggestion", v.Suggestion)
	w.number("line", v.Line)
	w.number("column", v.Column)
	return w.finish()
}

func appendLineageOutput(dst []byte, v bindcore.LineageOutput) []byte {
	w := responseObject(dst)
	w.number("ordinal", v.Ordinal)
	w.text("name", v.Name)
	w.flag("resolved", v.Resolved)
	w.key("inputs")
	w.buf = appendResponseArray(w.buf, v.Inputs, appendLineageColumn)
	return w.finish()
}

func appendLineageColumn(dst []byte, v bindcore.Column) []byte {
	w := responseObject(dst)
	w.text("schema", v.Schema)
	w.text("table", v.Table)
	w.text("column", v.Column)
	return w.finish()
}
