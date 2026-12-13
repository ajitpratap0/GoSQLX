// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build js && wasm

package main

import (
	"fmt"
	"math"
	"strconv"
	"syscall/js"

	"github.com/ajitpratap0/GoSQLX/internal/astjson"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/wasm/internal/bridge"
)

// dialectArg extracts the optional playground dialect string from the second
// JS argument. Returns "" when absent.
func dialectArg(args []js.Value) string {
	if len(args) > 1 && args[1].Type() == js.TypeString {
		return args[1].String()
	}
	return ""
}

// sqlArg returns the SQL text from the first JS argument. It reports ok=false
// with a JSON error result when the argument is missing or is not a JS string:
// js.Value.String() would otherwise coerce numbers, null and objects into text
// such as "<number: 5>" and parse that.
func sqlArg(args []js.Value) (sql, errResult string, ok bool) {
	if len(args) == 0 {
		return "", jsonError("no SQL provided"), false
	}
	if args[0].Type() != js.TypeString {
		return "", jsonError("SQL must be a string"), false
	}
	return args[0].String(), "", true
}

// versionArg reads an optional integral AST JSON version as a number or numeric
// string. Missing, null and undefined arguments use the current AST version.
func versionArg(args []js.Value) (int, error) {
	if len(args) < 3 || args[2].IsUndefined() || args[2].IsNull() {
		return astjson.Version, nil
	}
	switch args[2].Type() {
	case js.TypeNumber:
		v := args[2].Float()
		if !math.IsNaN(v) && !math.IsInf(v, 0) && math.Trunc(v) == v && v >= float64(math.MinInt) && v < -float64(math.MinInt) {
			return int(v), nil
		}
	case js.TypeString:
		v, err := strconv.Atoi(args[2].String())
		if err == nil {
			return v, nil
		}
	}
	return 0, fmt.Errorf("AST JSON version must be a number or numeric string")
}

// parse accepts SQL, an optional dialect and an optional AST JSON version.
// Omitted versions use the current AST JSON schema.
func parse(_ js.Value, args []js.Value) any {
	sql, errResult, ok := sqlArg(args)
	if !ok {
		return errResult
	}
	version, err := versionArg(args)
	if err != nil {
		return jsonError(err.Error())
	}
	out, err := bridge.ParseJSON(sql, dialectArg(args), version)
	if err != nil {
		return jsonError(err.Error())
	}
	return out
}

// format formats the SQL for the selected dialect, keeping comments and
// optimizer hints. Unknown or omitted dialects use generic rules, as do parse,
// lint, analyze and highlight. It returns {"result": "..."} on success or
// {"result": "", "error": "..."} on failure (bridge.TextResponse).
func format(_ js.Value, args []js.Value) any {
	sql, errResult, ok := sqlArg(args)
	if !ok {
		return errResult
	}
	return bridge.TextJSON(bridge.Format(sql, dialectArg(args)))
}

// transpile rewrites the SQL from the dialect in the second argument to the
// one in the third. It returns the same envelope as format. Unlike the other
// dialect-aware exports, an unknown source or target dialect returns an error
// containing unsupported source|target dialect "x". An empty string means generic.
func transpile(_ js.Value, args []js.Value) any {
	if len(args) < 3 {
		return jsonError("transpile needs SQL, a source dialect and a target dialect")
	}
	for _, a := range args[:3] {
		if a.Type() != js.TypeString {
			return jsonError("transpile arguments must be strings")
		}
	}
	return bridge.TextJSON(bridge.Transpile(args[0].String(), args[1].String(), args[2].String()))
}

// lint runs the full built-in rule set (L001-L030, the same rules as
// gosqlx.Lint) and reports a parse error when the SQL does not parse.
func lint(_ js.Value, args []js.Value) any {
	sql, errResult, ok := sqlArg(args)
	if !ok {
		return errResult
	}
	return bridge.LintJSON(bridge.Lint(sql, dialectArg(args)))
}

// validate checks SQL syntax using the optional dialect argument.
func validate(_ js.Value, args []js.Value) any {
	sql, errResult, ok := sqlArg(args)
	if !ok {
		return errResult
	}
	dialect := dialectArg(args)
	err := bridge.Validate(sql, dialect)
	var unchecked []ast.UncheckedStatement
	if err == nil {
		unchecked = bridge.UncheckedStatements(sql, dialect)
	}
	return bridge.ValidateResultJSON(err, unchecked)
}

// analyze runs the security scanner and the optimization advisor. SQL that
// fails to parse yields only a parse_error and is never scored.
func analyze(_ js.Value, args []js.Value) any {
	sql, errResult, ok := sqlArg(args)
	if !ok {
		return errResult
	}
	return bridge.AnalyzeJSON(bridge.Analyze(sql, dialectArg(args)))
}

// highlight classifies the SQL for syntax highlighting. It returns
// {"spans":[{"start":0,"end":6,"category":"keyword"}, ...]} where start and
// end are 0-based, end-exclusive offsets in UTF-16 code units (JavaScript
// string indices), not bytes. Invalid SQL is still highlighted; the text from
// the first lexical error on is one "error" span.
func highlight(_ js.Value, args []js.Value) any {
	sql, errResult, ok := sqlArg(args)
	if !ok {
		return errResult
	}
	return bridge.HighlightJSON(bridge.Highlight(sql, dialectArg(args)))
}

func jsonError(msg string) string {
	return bridge.ErrorJSON(msg)
}

func main() {
	js.Global().Set("gosqlxParse", js.FuncOf(parse))
	js.Global().Set("gosqlxFormat", js.FuncOf(format))
	js.Global().Set("gosqlxLint", js.FuncOf(lint))
	js.Global().Set("gosqlxValidate", js.FuncOf(validate))
	js.Global().Set("gosqlxAnalyze", js.FuncOf(analyze))
	js.Global().Set("gosqlxHighlight", js.FuncOf(highlight))
	js.Global().Set("gosqlxTranspile", js.FuncOf(transpile))

	// Keep the Go program running
	select {}
}
