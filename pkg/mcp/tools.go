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

package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"

	mcpmcp "github.com/mark3labs/mcp-go/mcp"

	"github.com/ajitpratap0/GoSQLX/internal/emptyinput"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	sqlkeywords "github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/security"
)

// ---------------------------------------------------------------------------
// Internal result functions
// These return map[string]any so that handleAnalyzeSQL can fan-out
// concurrently and collect results without JSON round-trips.
// ---------------------------------------------------------------------------

// validateSQLInternal validates a SQL string, optionally against a specific dialect.
// Parse/validate failures are represented as {valid: false, error: ...} with a nil
// error return (tool-semantic failure, not a protocol error).
// Empty input is valid with zero statements, as in gosqlx.Validate.
func validateSQLInternal(sql, dialect string) (map[string]any, error) {
	resolved, err := resolveDialect(dialect)
	if err != nil {
		return nil, err
	}

	// The input is parsed once. A successful parse is a successful
	// validation (gosqlx.Validate runs the same tokenize and parse pipeline),
	// so the tree also serves the statement count and the unchecked list. Only
	// on failure is gosqlx.Validate consulted, because its error text, not the
	// parser's, is the one reported for the default pipeline.
	var (
		tree  *ast.AST
		empty bool
	)
	if resolved != "" {
		tree, empty, err = parseOrEmpty(sql, resolved)
	} else {
		if tree, err = gosqlx.Parse(sql); err != nil {
			if verr := gosqlx.Validate(sql); verr != nil {
				err = verr
			}
			if !hasStatementTokens(sql, "") {
				tree, empty, err = nil, true, nil
			}
		}
	}
	if empty {
		return validEmptyResult(resolved), nil
	}
	if err != nil {
		out := map[string]any{}
		if resolved != "" {
			out["dialect"] = string(resolved)
		}
		out["valid"] = false
		out["error"] = err.Error()
		return out, nil
	}
	defer ast.ReleaseAST(tree)
	return validTreeResult(resolved, tree), nil
}

// validEmptyResult is the validate result for input with no statements.
func validEmptyResult(resolved sqlkeywords.SQLDialect) map[string]any {
	out := map[string]any{}
	if resolved != "" {
		out["dialect"] = string(resolved)
	}
	out["valid"] = true
	out["statement_count"] = 0
	out["unchecked_statements"] = map[string]any{"count": 0, "statements": []map[string]any{}}
	return out
}

// validTreeResult is the validate result for a successfully parsed tree.
func validTreeResult(resolved sqlkeywords.SQLDialect, tree *ast.AST) map[string]any {
	out := map[string]any{}
	if resolved != "" {
		out["dialect"] = string(resolved)
	}
	out["valid"] = true
	out["statement_count"] = countStatements(tree)
	out["unchecked_statements"] = uncheckedResult(tree)
	return out
}

// uncheckedResult reports the statements of a valid tree whose procedural
// code was kept as verbatim text, so its syntax was not fully checked: the
// count and each statement's position and kind.
func uncheckedResult(tree *ast.AST) map[string]any {
	found := tree.UncheckedStatements()
	entries := make([]map[string]any, 0, len(found))
	for _, u := range found {
		entries = append(entries, map[string]any{"line": u.Pos.Line, "column": u.Pos.Column, "kind": u.Kind})
	}
	return map[string]any{"count": len(found), "statements": entries}
}

// parseOrEmpty parses sql once. Empty, whitespace-only, comment-only and
// lone-';' input has no statements: it is valid with zero statements (the
// shared policy of the linter and CLI), not a positionless E2005, so a failed
// parse of such input returns empty=true. The tokenizer is consulted only on
// failure, so successful parses pay no extra pass.
func parseOrEmpty(sql string, dialect sqlkeywords.SQLDialect) (tree *ast.AST, empty bool, err error) {
	tree, err = parseForDialect(sql, dialect)
	if err != nil && !hasStatementTokens(sql, dialect) {
		return nil, true, nil
	}
	return tree, false, err
}

// hasStatementTokens reports whether sql tokenizes to anything besides
// comments, whitespace, empty-statement semicolons and the end-of-input marker. Tokenizer errors count as
// content so the parser reports them with a position.
func hasStatementTokens(sql string, dialect sqlkeywords.SQLDialect) bool {
	return !emptyinput.HoldsNoStatements(sql, dialect)
}

// countStatements counts the statements of tree, excluding GO batch
// separators, which are client directives.
func countStatements(tree *ast.AST) int {
	n := 0
	for _, stmt := range tree.Statements {
		if _, ok := stmt.(*ast.BatchSeparator); ok {
			continue
		}
		n++
	}
	return n
}

// resolveDialect normalizes the optional dialect argument with the shared
// resolver keywords.ResolveDialect (case-insensitive, aliases such as mssql,
// tsql, pg). An unknown name is an error listing the valid dialects. The empty
// string means the default pipeline.
func resolveDialect(name string) (sqlkeywords.SQLDialect, error) {
	d, err := sqlkeywords.ResolveDialect(name)
	if err != nil {
		return "", err
	}
	return d, nil
}

// parseForDialect parses sql with the default pipeline (dialect "") or the
// named dialect.
func parseForDialect(sql string, dialect sqlkeywords.SQLDialect) (*ast.AST, error) {
	if dialect == "" {
		return gosqlx.Parse(sql)
	}
	return gosqlx.ParseWithDialect(sql, dialect)
}

// formatSQLForDialect formats a SQL string using the provided options.
//
// gosqlx.Format always emits clause keywords (SELECT, FROM, WHERE, ...) in
// upper case and leaves the case of other keywords (like, case, ...) to the
// AST, so its UppercaseKeywords option alone changes nothing visible. When
// uppercaseKeywords is true the remaining keywords are therefore upper-cased
// here (data type names are left alone); when false the output is
// gosqlx.Format's, unchanged. indentSize 0 puts each statement on one line;
// positive values only indent nested blocks such as CREATE TABLE columns.
// The dialect is optional: the default pipeline for "", the dialect-aware
// parser and renderer otherwise (so T-SQL blocks format under "sqlserver").
// Input with no statements (comments, whitespace, ';' only) is returned as
// written.
func formatSQLForDialect(sql string, indentSize int, uppercaseKeywords, addSemicolon bool, dialect string) (map[string]any, error) {
	resolved, err := resolveDialect(dialect)
	if err != nil {
		return nil, err
	}

	opts := gosqlx.FormatOptions{
		IndentSize:        indentSize,
		UppercaseKeywords: uppercaseKeywords,
		AddSemicolon:      addSemicolon,
	}

	var formatted string
	if resolved == "" {
		formatted, err = gosqlx.Format(sql, opts)
	} else {
		formatted, err = gosqlx.FormatWithDialect(sql, opts, resolved)
	}
	if err != nil && !hasStatementTokens(sql, resolved) {
		// No statements (comments, whitespace, ';' only): nothing to
		// format; return the input as written rather than failing.
		formatted, err = emptyinput.FormatResult(sql), nil
	}
	if err != nil {
		return nil, fmt.Errorf("format failed: %w", err)
	}
	if uppercaseKeywords {
		formatted = uppercaseSQLKeywords(formatted)
	}

	return map[string]any{
		"formatted_sql": formatted,
		"options": map[string]any{
			"indent_size":        indentSize,
			"uppercase_keywords": uppercaseKeywords,
			"add_semicolon":      addSemicolon,
		},
	}, nil
}

// genericKeywords and L007's keyword list (keywords.IsKeywordWord) decide which
// words uppercaseSQLKeywords changes, so format_sql output with
// uppercase_keywords passes L007.
var genericKeywords = sqlkeywords.New(sqlkeywords.DialectGeneric, true)

// isUppercasableKeyword reports whether word is a SQL keyword that
// uppercaseSQLKeywords should upper-case.
func isUppercasableKeyword(word string) bool {
	if genericKeywords.IsReserved(word) {
		return true
	}
	// L007 upper-cases exactly the words in its keyword list.
	return keywords.IsKeywordWord(word)
}

// uppercaseSQLKeywords upper-cases the SQL keywords in formatted SQL. String
// literals, quoted identifiers ("x", `x`, [x]), dollar-quoted bodies,
// comments, numbers, parameters (:p, @v, $1) and qualified-name parts (t.key)
// are copied unchanged.
func uppercaseSQLKeywords(sql string) string {
	isWord := func(c byte) bool {
		return c == '_' || c == '$' || c >= 0x80 ||
			(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
	}
	// skipQuoted returns the index just past the closing quote of the
	// quoted text starting at i; a doubled closing quote is an escape.
	skipQuoted := func(i int, closing byte, backslash bool) int {
		for j := i + 1; j < len(sql); j++ {
			switch {
			case backslash && sql[j] == '\\':
				j++
			case sql[j] == closing:
				if j+1 < len(sql) && sql[j+1] == closing && closing != ']' {
					j++
					continue
				}
				return j + 1
			}
		}
		return len(sql)
	}

	var sb strings.Builder
	sb.Grow(len(sql))
	for i := 0; i < len(sql); {
		c := sql[i]
		end := i + 1
		switch {
		case c == '\'':
			end = skipQuoted(i, '\'', true)
		case c == '"' || c == '`':
			end = skipQuoted(i, c, false)
		case c == '[':
			end = skipQuoted(i, ']', false)
		case c == '-' && strings.HasPrefix(sql[i:], "--"):
			if nl := strings.IndexByte(sql[i:], '\n'); nl >= 0 {
				end = i + nl
			} else {
				end = len(sql)
			}
		case c == '/' && strings.HasPrefix(sql[i:], "/*"):
			if close := strings.Index(sql[i+2:], "*/"); close >= 0 {
				end = i + 2 + close + 2
			} else {
				end = len(sql)
			}
		case c == '$':
			// $tag$ ... $tag$ (tag may be empty); $1 and $name are copied as words.
			j := i + 1
			for j < len(sql) && sql[j] != '$' && isWord(sql[j]) {
				j++
			}
			if j < len(sql) && sql[j] == '$' && (j == i+1 || sql[i+1] < '0' || sql[i+1] > '9') {
				tag := sql[i : j+1]
				if close := strings.Index(sql[j+1:], tag); close >= 0 {
					end = j + 1 + close + len(tag)
				} else {
					end = len(sql)
				}
			} else {
				end = j
			}
		case isWord(c):
			for end < len(sql) && isWord(sql[end]) {
				end++
			}
			word := sql[i:end]
			prev, next := byte(0), byte(0)
			if i > 0 {
				prev = sql[i-1]
			}
			if end < len(sql) {
				next = sql[end]
			}
			qualified := prev == '.' || next == '.' || prev == ':' || prev == '@'
			if !qualified && (c < '0' || c > '9') && isUppercasableKeyword(word) {
				word = strings.ToUpper(word)
			}
			sb.WriteString(word)
			i = end
			continue
		}
		sb.WriteString(sql[i:end])
		i = end
	}
	return sb.String()
}

// parseSQLInternal parses a SQL string and returns statement count and types.
func parseSQLInternal(sql, dialect string) (map[string]any, error) {
	resolved, err := resolveDialect(dialect)
	if err != nil {
		return nil, err
	}
	tree, empty, err := parseOrEmpty(sql, resolved)
	if err != nil {
		return nil, fmt.Errorf("parse failed: %w", err)
	}
	if empty {
		return map[string]any{"statement_count": 0, "statement_types": []string{}}, nil
	}
	defer ast.ReleaseAST(tree) // the result holds copies, never tree nodes

	return parseTreeResult(tree), nil
}

// parseTreeResult is the parse_sql result for a successfully parsed tree.
func parseTreeResult(tree *ast.AST) map[string]any {
	stmtTypes := make([]string, 0, len(tree.Statements))
	for _, stmt := range tree.Statements {
		if _, ok := stmt.(*ast.BatchSeparator); ok {
			continue // a GO line is a client directive, not a statement
		}
		stmtTypes = append(stmtTypes, fmt.Sprintf("%T", stmt))
	}

	return map[string]any{
		"statement_count": len(stmtTypes),
		"statement_types": stmtTypes,
	}
}

// extractMetadataInternal parses a SQL string and extracts tables, columns, and functions.
func extractMetadataInternal(sql, dialect string) (map[string]any, error) {
	resolved, err := resolveDialect(dialect)
	if err != nil {
		return nil, err
	}
	tree, empty, err := parseOrEmpty(sql, resolved)
	if err != nil {
		return nil, fmt.Errorf("parse failed: %w", err)
	}
	if empty {
		return map[string]any{"tables": []string{}, "columns": []string{}, "functions": []string{}}, nil
	}
	defer ast.ReleaseAST(tree) // ExtractMetadata returns independent copies

	return metadataTreeResult(tree), nil
}

// metadataTreeResult is the extract_metadata result for a successfully
// parsed tree.
func metadataTreeResult(tree *ast.AST) map[string]any {
	meta := gosqlx.ExtractMetadata(tree)

	tables := meta.Tables
	if tables == nil {
		tables = []string{}
	}
	columns := meta.Columns
	if columns == nil {
		columns = []string{}
	}
	functions := meta.Functions
	if functions == nil {
		functions = []string{}
	}

	return map[string]any{
		"tables":    tables,
		"columns":   columns,
		"functions": functions,
	}
}

// securityScanInternal scans a SQL string for injection patterns and other threats.
func securityScanInternal(sql string) (map[string]any, error) {
	scanner := security.NewScanner()
	result := scanner.ScanSQL(sql)

	findings := make([]map[string]any, 0, len(result.Findings))
	for _, f := range result.Findings {
		findings = append(findings, map[string]any{
			"severity":    string(f.Severity),
			"pattern":     string(f.Pattern),
			"description": f.Description,
			"risk":        f.Risk,
			"suggestion":  f.Suggestion,
		})
	}

	return map[string]any{
		"is_clean":       result.IsClean(),
		"has_critical":   result.HasCritical(),
		"has_high":       result.HasHighOrAbove(),
		"total_count":    result.TotalCount,
		"critical_count": result.CriticalCount,
		"high_count":     result.HighCount,
		"medium_count":   result.MediumCount,
		"low_count":      result.LowCount,
		"findings":       findings,
	}, nil
}

// lintSQLInternal keeps analyze_sql and requests without a profile on core.
func lintSQLInternal(sql, dialect string) (map[string]any, error) {
	return lintSQLWithProfile(sql, dialect, "core")
}

func lintSQLWithProfile(sql, dialect, profile string) (map[string]any, error) {
	resolved, err := resolveDialect(dialect)
	if err != nil {
		return nil, err
	}
	l, err := newProfileLinter(profile)
	if err != nil {
		return nil, err
	}
	if resolved != "" {
		l.SetDialect(resolved)
	}
	result := l.LintString(sql, "<mcp>")

	violations := make([]map[string]any, 0, len(result.Violations))
	for _, v := range result.Violations {
		violations = append(violations, map[string]any{
			"rule":       v.Rule,
			"rule_name":  v.RuleName,
			"severity":   string(v.Severity),
			"message":    v.Message,
			"line":       v.Location.Line,
			"column":     v.Location.Column,
			"suggestion": v.Suggestion,
		})
	}

	counts := linter.CountSeverities(result.Violations)
	out := map[string]any{
		"violation_count": len(result.Violations),
		"violations":      violations,
		"error_count":     counts.Errors,
		"warning_count":   counts.Warnings,
		"info_count":      counts.Infos,
		// passed follows `gosqlx lint`: invalid SQL and error-severity
		// violations fail; warnings fail the CLI only with --fail-on-warn.
		"passed": !result.Fails(false),
	}
	if synErr := result.SyntaxError(); synErr != nil {
		out["parse_error"] = synErr.Error()
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

// Both profiles use the CLI defaults, including the 100-column limit for L005.
func newProfileLinter(profile string) (*linter.Linter, error) {
	cfg := rules.DefaultCoreConfig()
	switch profile {
	case "core":
		return linter.New(rules.CoreRules(cfg)...), nil
	case "full":
		return linter.New(rules.FullRules(cfg)...), nil
	default:
		return nil, fmt.Errorf("parameter 'profile' must be 'core' or 'full'")
	}
}

// toolResult marshals a map[string]any result into an MCP CallToolResult.
//
// The JSON is returned twice: as the text content (unchanged, for clients that
// only read content) and as structuredContent, which MCP Apps hosts and
// ChatGPT hand to both the model and the UI widget.
func toolResult(data map[string]any) (*mcpmcp.CallToolResult, error) {
	b, err := json.Marshal(data)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal result: %w", err)
	}
	return mcpmcp.NewToolResultStructured(data, string(b)), nil
}

// ---------------------------------------------------------------------------
// MCP handler functions
// ---------------------------------------------------------------------------

// maxIndentSize bounds format_sql's indent_size so a request cannot ask the
// formatter for multi-megabyte indentation strings.
const maxIndentSize = 16

// errSQLRequired is the tool error for a missing or null sql argument. An
// empty string is accepted.
const errSQLRequired = "parameter 'sql' is required"

// jsonTypeName names the JSON type of a decoded argument value for error messages.
func jsonTypeName(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case bool:
		return "boolean"
	case float64, float32, int, int64, int32, json.Number:
		return "number"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return fmt.Sprintf("%T", v)
	}
}

// sqlArg returns the required "sql" argument. When it is missing, null or
// not a string, it returns an isError tool result instead, so the
// model sees an actionable message rather than a JSON-RPC internal error.
func sqlArg(req mcpmcp.CallToolRequest) (string, *mcpmcp.CallToolResult) {
	v, ok := req.GetArguments()["sql"]
	if !ok || v == nil {
		return "", mcpmcp.NewToolResultError(errSQLRequired)
	}
	sql, ok := v.(string)
	if !ok {
		return "", mcpmcp.NewToolResultError(fmt.Sprintf("parameter 'sql' must be a string, got %s", jsonTypeName(v)))
	}
	// "" is input with no statements, as in the library: each tool returns
	// its empty result (#1051).
	return sql, nil
}

// optionalString returns the string argument name, or def when it is absent or null.
func optionalString(req mcpmcp.CallToolRequest, name, def string) (string, error) {
	v, ok := req.GetArguments()[name]
	if !ok || v == nil {
		return def, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("parameter '%s' must be a string, got %s", name, jsonTypeName(v))
	}
	return s, nil
}

// optionalBool returns the boolean argument name, or def when it is absent or
// null. The strings "true" and "false" are accepted because some clients
// stringify scalar arguments; anything else is an error.
func optionalBool(req mcpmcp.CallToolRequest, name string, def bool) (bool, error) {
	v, ok := req.GetArguments()[name]
	if !ok || v == nil {
		return def, nil
	}
	switch b := v.(type) {
	case bool:
		return b, nil
	case string:
		switch strings.ToLower(strings.TrimSpace(b)) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
	}
	return false, fmt.Errorf("parameter '%s' must be a boolean, got %s %s", name, jsonTypeName(v), shortJSON(v))
}

// optionalInt returns the integer argument name, or def when it is absent or
// null. Whole-number JSON numbers and decimal strings are accepted; the value
// must lie in [min, max].
func optionalInt(req mcpmcp.CallToolRequest, name string, def, min, max int) (int, error) {
	v, ok := req.GetArguments()[name]
	if !ok || v == nil {
		return def, nil
	}
	var f float64
	valid := true
	switch n := v.(type) {
	case float64:
		f = n
	case int:
		f = float64(n)
	case int64:
		f = float64(n)
	case json.Number:
		parsed, err := n.Float64()
		f, valid = parsed, err == nil
	case string:
		parsed, err := strconv.Atoi(strings.TrimSpace(n))
		f, valid = float64(parsed), err == nil
	default:
		valid = false
	}
	if !valid || f != math.Trunc(f) || f < float64(min) || f > float64(max) {
		return 0, fmt.Errorf("parameter '%s' must be an integer between %d and %d, got %s %s",
			name, min, max, jsonTypeName(v), shortJSON(v))
	}
	return int(f), nil
}

// shortJSON renders v for an error message, truncated to keep messages small.
func shortJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "?"
	}
	const maxLen = 40
	if len(b) > maxLen {
		return string(b[:maxLen]) + "…"
	}
	return string(b)
}

// toolOutcome converts an internal result into a tool result. Errors from
// the *Internal functions are input problems (unparseable or unformattable
// SQL), so they become isError results; only marshalling failures in
// toolResult remain Go errors (JSON-RPC internal errors).
func toolOutcome(result map[string]any, err error) (*mcpmcp.CallToolResult, error) {
	if err != nil {
		return mcpmcp.NewToolResultError(err.Error()), nil
	}
	return toolResult(result)
}

// handleValidateSQL is the MCP tool handler for "validate_sql".
func handleValidateSQL(ctx context.Context, req mcpmcp.CallToolRequest) (*mcpmcp.CallToolResult, error) {
	sql, errRes := sqlArg(req)
	if errRes != nil {
		return errRes, nil
	}
	dialect, err := optionalString(req, "dialect", "")
	if err != nil {
		return mcpmcp.NewToolResultError(err.Error()), nil
	}
	return toolOutcome(validateSQLInternal(sql, dialect))
}

// handleFormatSQL is the MCP tool handler for "format_sql".
func handleFormatSQL(ctx context.Context, req mcpmcp.CallToolRequest) (*mcpmcp.CallToolResult, error) {
	sql, errRes := sqlArg(req)
	if errRes != nil {
		return errRes, nil
	}
	indentSize, err := optionalInt(req, "indent_size", 2, 0, maxIndentSize)
	if err != nil {
		return mcpmcp.NewToolResultError(err.Error()), nil
	}
	uppercaseKeywords, err := optionalBool(req, "uppercase_keywords", false)
	if err != nil {
		return mcpmcp.NewToolResultError(err.Error()), nil
	}
	addSemicolon, err := optionalBool(req, "add_semicolon", false)
	if err != nil {
		return mcpmcp.NewToolResultError(err.Error()), nil
	}
	dialect, err := optionalString(req, "dialect", "")
	if err != nil {
		return mcpmcp.NewToolResultError(err.Error()), nil
	}
	return toolOutcome(formatSQLForDialect(sql, indentSize, uppercaseKeywords, addSemicolon, dialect))
}

// handleParseSQL is the MCP tool handler for "parse_sql".
func handleParseSQL(ctx context.Context, req mcpmcp.CallToolRequest) (*mcpmcp.CallToolResult, error) {
	sql, errRes := sqlArg(req)
	if errRes != nil {
		return errRes, nil
	}
	dialect, err := optionalString(req, "dialect", "")
	if err != nil {
		return mcpmcp.NewToolResultError(err.Error()), nil
	}
	return toolOutcome(parseSQLInternal(sql, dialect))
}

// handleExtractMetadata is the MCP tool handler for "extract_metadata".
func handleExtractMetadata(ctx context.Context, req mcpmcp.CallToolRequest) (*mcpmcp.CallToolResult, error) {
	sql, errRes := sqlArg(req)
	if errRes != nil {
		return errRes, nil
	}
	dialect, err := optionalString(req, "dialect", "")
	if err != nil {
		return mcpmcp.NewToolResultError(err.Error()), nil
	}
	return toolOutcome(extractMetadataInternal(sql, dialect))
}

// handleSecurityScan is the MCP tool handler for "security_scan".
func handleSecurityScan(ctx context.Context, req mcpmcp.CallToolRequest) (*mcpmcp.CallToolResult, error) {
	sql, errRes := sqlArg(req)
	if errRes != nil {
		return errRes, nil
	}
	return toolOutcome(securityScanInternal(sql))
}

// handleLintSQL is the MCP tool handler for "lint_sql".
func handleLintSQL(ctx context.Context, req mcpmcp.CallToolRequest) (*mcpmcp.CallToolResult, error) {
	sql, errRes := sqlArg(req)
	if errRes != nil {
		return errRes, nil
	}
	dialect, err := optionalString(req, "dialect", "")
	if err != nil {
		return mcpmcp.NewToolResultError(err.Error()), nil
	}
	// Only omission selects the default. An explicit null is invalid.
	raw, supplied := req.GetArguments()["profile"]
	if !supplied {
		return toolOutcome(lintSQLInternal(sql, dialect))
	}
	profile, ok := raw.(string)
	if !ok {
		return mcpmcp.NewToolResultError(fmt.Sprintf("parameter 'profile' must be a string, got %s", jsonTypeName(raw))), nil
	}
	return toolOutcome(lintSQLWithProfile(sql, dialect, profile))
}

// handleAnalyzeSQL is the MCP tool handler for "analyze_sql".
// It runs all six analysis tools and merges the results. The input is parsed
// once for validate, parse and metadata; lint, format and security work on the
// text through their own functions. The steps run in sequence: each is short
// and CPU-bound, so goroutines only added scheduling cost, and concurrent
// requests already keep the cores busy.
func handleAnalyzeSQL(ctx context.Context, req mcpmcp.CallToolRequest) (*mcpmcp.CallToolResult, error) {
	sql, errRes := sqlArg(req)
	if errRes != nil {
		return errRes, nil
	}
	dialect, err := optionalString(req, "dialect", "")
	if err != nil {
		return mcpmcp.NewToolResultError(err.Error()), nil
	}
	resolved, err := resolveDialect(dialect)
	if err != nil {
		return mcpmcp.NewToolResultError(err.Error()), nil
	}

	// A successful, non-empty parse feeds validate, parse and metadata. Input
	// with no statements or a parse error takes each tool's own path instead,
	// which owns the empty-input handling and the error text; both are rare
	// and cheap, so they do not need the shared tree.
	tree, empty, perr := parseOrEmpty(sql, resolved)
	shared := perr == nil && !empty
	if shared {
		defer ast.ReleaseAST(tree)
	}

	type step struct {
		name   string
		shared func() map[string]any
		own    func() (map[string]any, error)
	}
	steps := [...]step{
		{"validate", func() map[string]any { return validTreeResult(resolved, tree) },
			func() (map[string]any, error) { return validateSQLInternal(sql, dialect) }},
		{"parse", func() map[string]any { return parseTreeResult(tree) },
			func() (map[string]any, error) { return parseSQLInternal(sql, dialect) }},
		{"metadata", func() map[string]any { return metadataTreeResult(tree) },
			func() (map[string]any, error) { return extractMetadataInternal(sql, dialect) }},
		{"security", nil, func() (map[string]any, error) { return securityScanInternal(sql) }},
		{"lint", nil, func() (map[string]any, error) { return lintSQLInternal(sql, dialect) }},
		{"format", nil, func() (map[string]any, error) { return formatSQLForDialect(sql, 2, false, false, dialect) }},
	}

	combined := make(map[string]any, len(steps)+1)
	var errs map[string]string
	for _, st := range steps {
		if shared && st.shared != nil {
			combined[st.name] = st.shared()
			continue
		}
		data, err := st.own()
		if err != nil {
			if errs == nil {
				errs = make(map[string]string)
			}
			errs[st.name] = err.Error()
			continue
		}
		combined[st.name] = data
	}
	if len(errs) > 0 {
		combined["errors"] = errs
	}
	return toolResult(combined)
}
