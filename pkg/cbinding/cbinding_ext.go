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

// This file holds the dialect-aware variants of the original exports and the
// analysis exports (lint, security scan, transpile, dialect list). It also
// holds the shared helpers both the original and the new exports go through,
// so a dialect-less call of a *_dialect export and the original export always
// produce the same JSON.

package main

// #include <stdlib.h>
import "C"
import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/ajitpratap0/GoSQLX/internal/emptyinput"
	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	lintrules "github.com/ajitpratap0/GoSQLX/pkg/linter/rules"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/security"
)

// errCodeUnsupportedDialect is the "error_code" every export reports for a
// dialect name that keywords.ResolveDialect rejects.
var errCodeUnsupportedDialect = string(goerrors.ErrCodeUnsupportedDialect)

// errCodeInvalidOptions is the "error_code" gosqlx_lint reports for an
// options_json argument that is not a valid options object.
const errCodeInvalidOptions = "INVALID_OPTIONS"

// defaultLintMaxLineLength mirrors the default of `gosqlx lint --max-length`.
const defaultLintMaxLineLength = 100

// The values of the "profile" option, as in `gosqlx lint --profile`.
const (
	lintProfileCore = "core"
	lintProfileFull = "full"
)

// unsupportedDialectError is the error resolveDialect returns, so callers can
// tell an unknown dialect apart from a parse failure.
type unsupportedDialectError struct{ dialect string }

func (e *unsupportedDialectError) Error() string {
	return fmt.Sprintf("unknown SQL dialect %q; valid dialects: %s",
		e.dialect, strings.Join(keywords.DialectNames(), ", ")) +
		fmt.Sprintf(" (aliases: %s)", strings.Join(keywords.DialectAliases(), ", "))
}

// resolveDialect resolves dialect with keywords.ResolveDialect, so every name
// the CLI accepts (any casing, plus the aliases of keywords.DialectAliases)
// works here too. It returns the canonical dialect name, ""
// for an empty name, or an *unsupportedDialectError naming the valid dialects.
func resolveDialect(dialect string) (string, error) {
	d, err := keywords.ResolveDialect(dialect)
	if err != nil {
		return "", &unsupportedDialectError{dialect: dialect}
	}
	return string(d), nil
}

// dialectError returns nil when dialect is empty or a name the shared
// resolver accepts, and otherwise an error naming the valid dialects in the
// same words the CLI uses.
func dialectError(dialect string) error {
	_, err := resolveDialect(dialect)
	return err
}

// errorCodeFor returns the "error_code" value for err: E4002 for an unknown
// dialect, empty otherwise (parse errors keep reporting only the message and
// position, exactly as the original exports always have).
func errorCodeFor(err error) string {
	if _, ok := errors.AsType[*unsupportedDialectError](err); ok {
		return errCodeUnsupportedDialect
	}
	return ""
}

// parseFor parses sql with the given dialect. An empty dialect goes through
// gosqlx.Parse, the path the original exports have always used.
func parseFor(sql, dialect string) (*ast.AST, error) {
	name, err := resolveDialect(dialect)
	if err != nil {
		return nil, err
	}
	d := keywords.SQLDialect(name)
	var tree *ast.AST
	if d == "" {
		tree, err = gosqlx.Parse(sql)
	} else {
		tree, err = gosqlx.ParseWithDialect(sql, d)
	}
	if err != nil && holdsNoStatements(sql, d) {
		// Empty, whitespace-only, comment-only and lone-";" input is valid
		// with zero statements on every surface.
		return ast.NewAST(), nil
	}
	return tree, err
}

// parseResultFor builds the gosqlx_parse / gosqlx_parse_dialect result.
func parseResultFor(sql, dialect string) ParseResult {
	return parseResultInto(sql, dialect, nil)
}

func parseResultInto(sql, dialect string, dst []string) ParseResult {
	tree, err := parseFor(sql, dialect)
	if err != nil {
		line, col := extractErrorPosition(err.Error())
		return ParseResult{
			Success:     false,
			Error:       err.Error(),
			ErrorLine:   line,
			ErrorColumn: col,
			ErrorCode:   errorCodeFor(err),
		}
	}

	defer ast.ReleaseAST(tree)

	stmtTypes := dst
	if stmtTypes == nil {
		stmtTypes = make([]string, 0, len(tree.Statements))
	}
	for _, stmt := range tree.Statements {
		if _, ok := stmt.(*ast.BatchSeparator); ok {
			continue // a GO line is a client directive, not a statement
		}
		stmtTypes = append(stmtTypes, statementTypeName(stmt))
	}
	return ParseResult{
		Success:   true,
		StmtCount: len(stmtTypes),
		StmtTypes: stmtTypes,
	}
}

// parseJSON encodes a parse result using pooled result and statement storage.
func parseJSON(sql, dialect string) *C.char {
	sc := getScratch()
	defer putScratch(sc)
	sc.parse = parseResultInto(sql, dialect, sc.stmtTypes[:0])
	if sc.parse.Success {
		sc.stmtTypes = sc.parse.StmtTypes[:0]
	}
	return sc.encode(&sc.parse)
}

func validateJSON(sql, dialect string) *C.char {
	sc := getScratch()
	defer putScratch(sc)
	sc.valid = validationResultFor(sql, dialect)
	return sc.encode(&sc.valid)
}

func formatJSON(sql, dialect string) *C.char {
	sc := getScratch()
	defer putScratch(sc)
	sc.format = formatResultFor(sql, dialect)
	return sc.encode(&sc.format)
}

// validateFor validates sql with the given dialect. An empty dialect goes
// through gosqlx.Validate; otherwise dialect-aware parser validation is used.
func validateFor(sql, dialect string) error {
	name, derr := resolveDialect(dialect)
	if derr != nil {
		return derr
	}
	d := keywords.SQLDialect(name)
	var err error
	if d == "" {
		err = gosqlx.Validate(sql)
	} else if perr := parser.ValidateWithDialect(sql, d); perr != nil {
		err = fmt.Errorf("%w: %w", gosqlx.ErrSyntax, perr)
	}
	if err != nil && holdsNoStatements(sql, d) {
		// Empty, whitespace-only and comment-only input has no statements to
		// reject; `gosqlx validate` reports it as valid, so validation does too.
		return nil
	}
	return err
}

// holdsNoStatements reports whether sql tokenizes to nothing but the
// end-of-input marker and empty statements (empty, whitespace-only,
// comment-only or lone-";" input). It is
// only consulted after validation failed, so it adds no cost to valid input.
func holdsNoStatements(sql string, dialect keywords.SQLDialect) bool {
	return emptyinput.HoldsNoStatements(sql, dialect)
}

// validationResultFor builds the gosqlx_validate / gosqlx_validate_dialect result.
func validationResultFor(sql, dialect string) ValidationResult {
	if err := validateFor(sql, dialect); err != nil {
		line, col := extractErrorPosition(err.Error())
		return ValidationResult{
			Valid:       false,
			Error:       err.Error(),
			ErrorLine:   line,
			ErrorColumn: col,
			ErrorCode:   errorCodeFor(err),
		}
	}
	return ValidationResult{Valid: true}
}

// formatFor formats sql with gosqlx.DefaultFormatOptions. An empty dialect goes
// through gosqlx.Format; otherwise gosqlx.FormatWithDialect parses the SQL with
// the dialect and renders dialect-specific constructs for it. Either way
// comments and optimizer hints are preserved.
func formatFor(sql, dialect string) (string, error) {
	name, err := resolveDialect(dialect)
	if err != nil {
		return "", err
	}
	d := keywords.SQLDialect(name)
	opts := gosqlx.DefaultFormatOptions()
	// Input with no statements needs no special case here: gosqlx.Format
	// itself returns "" for blank input and comment-only input verbatim,
	// the rule MCP and WASM share (#1051).
	if d == "" {
		return gosqlx.Format(sql, opts)
	}
	return gosqlx.FormatWithDialect(sql, opts, d)
}

// formatResultFor builds the gosqlx_format / gosqlx_format_dialect result.
func formatResultFor(sql, dialect string) FormatResult {
	formatted, err := formatFor(sql, dialect)
	if err != nil {
		return FormatResult{
			Success:   false,
			Error:     err.Error(),
			ErrorCode: errorCodeFor(err),
		}
	}
	return FormatResult{Success: true, Formatted: formatted}
}

type extractTablesResult struct {
	Tables []string `json:"tables"`
}

type extractColumnsResult struct {
	Columns []string `json:"columns"`
}

type extractFunctionsResult struct {
	Functions []string `json:"functions"`
}

type extractErrorResult struct {
	Error     string `json:"error"`
	ErrorCode string `json:"error_code,omitempty"`
}

// extractListFor builds the JSON object of the gosqlx_extract_{tables,columns,
// functions}[_dialect] exports: {key: [...]} on success, {"error": ...} (plus
// "error_code" for an unknown dialect) on failure.
func extractListFor(sql, dialect, key string, extract func(*ast.AST) []string) any {
	tree, err := parseFor(sql, dialect)
	if err != nil {
		return extractErrorResult{Error: err.Error(), ErrorCode: errorCodeFor(err)}
	}
	defer ast.ReleaseAST(tree)

	items := extract(tree)
	if items == nil {
		items = []string{}
	}
	switch key {
	case "tables":
		return extractTablesResult{Tables: items}
	case "columns":
		return extractColumnsResult{Columns: items}
	case "functions":
		return extractFunctionsResult{Functions: items}
	default:
		// Unreachable: callers supply one of the three export keys above.
		panic("unknown extract result key: " + key)
	}
}

// metadataFor builds the gosqlx_extract_metadata[_dialect] result.
func metadataFor(sql, dialect string) MetadataResult {
	tree, err := parseFor(sql, dialect)
	if err != nil {
		return MetadataResult{Error: err.Error(), ErrorCode: errorCodeFor(err)}
	}
	defer ast.ReleaseAST(tree)

	metadata := gosqlx.ExtractMetadata(tree)

	tablesQualified := make([]QualifiedNameJSON, 0, len(metadata.TablesQualified))
	for _, tq := range metadata.TablesQualified {
		tablesQualified = append(tablesQualified, QualifiedNameJSON{
			Schema: tq.Schema,
			Table:  tq.Table,
			Name:   tq.Name,
		})
	}

	columnsQualified := make([]QualifiedNameJSON, 0, len(metadata.ColumnsQualified))
	for _, cq := range metadata.ColumnsQualified {
		columnsQualified = append(columnsQualified, QualifiedNameJSON{
			Schema: cq.Schema,
			Table:  cq.Table,
			Name:   cq.Name,
		})
	}

	// Ensure non-nil slices for consistent JSON output.
	tables := metadata.Tables
	if tables == nil {
		tables = []string{}
	}
	columns := metadata.Columns
	if columns == nil {
		columns = []string{}
	}
	functions := metadata.Functions
	if functions == nil {
		functions = []string{}
	}

	return MetadataResult{
		Tables:           tables,
		TablesQualified:  tablesQualified,
		Columns:          columns,
		ColumnsQualified: columnsQualified,
		Functions:        functions,
	}
}

// ---------------------------------------------------------------------------
// Dialect-aware variants of the original exports
// ---------------------------------------------------------------------------

// gosqlx_parse_dialect is gosqlx_parse with a SQL dialect (one of the names
// returned by gosqlx_dialects). A NULL or empty dialect behaves exactly like
// gosqlx_parse. An unknown dialect returns {"success": false, "error": ...,
// "error_code": "E4002"}.
//
// Returns a C string with the JSON result. The caller must free the returned
// pointer with gosqlx_free.
//
//export gosqlx_parse_dialect
func gosqlx_parse_dialect(sql, dialect *C.char) (result *C.char) {
	defer recoverExport(&result, panicSuccessJSON)
	checkExportPanic("gosqlx_parse_dialect")
	return parseJSON(C.GoString(sql), C.GoString(dialect))
}

// gosqlx_validate_dialect is gosqlx_validate with a SQL dialect. A NULL or
// empty dialect behaves exactly like gosqlx_validate. An unknown dialect
// returns {"valid": false, "error": ..., "error_code": "E4002"}.
//
// Returns a C string with the JSON result. The caller must free the returned
// pointer with gosqlx_free.
//
//export gosqlx_validate_dialect
func gosqlx_validate_dialect(sql, dialect *C.char) (result *C.char) {
	defer recoverExport(&result, panicValidationJSON)
	checkExportPanic("gosqlx_validate_dialect")
	return validateJSON(C.GoString(sql), C.GoString(dialect))
}

// gosqlx_format_dialect is gosqlx_format with a SQL dialect: the SQL is parsed
// with the dialect and rendered for it. A NULL or empty dialect behaves exactly
// like gosqlx_format. An unknown dialect returns {"success": false, "error":
// ..., "error_code": "E4002"}.
//
// Returns a C string with the JSON result. The caller must free the returned
// pointer with gosqlx_free.
//
//export gosqlx_format_dialect
func gosqlx_format_dialect(sql, dialect *C.char) (result *C.char) {
	defer recoverExport(&result, panicSuccessJSON)
	checkExportPanic("gosqlx_format_dialect")
	return formatJSON(C.GoString(sql), C.GoString(dialect))
}

// gosqlx_extract_tables_dialect is gosqlx_extract_tables with a SQL dialect.
// A NULL or empty dialect behaves exactly like gosqlx_extract_tables. An
// unknown dialect returns {"error": ..., "error_code": "E4002"}.
//
// Returns a C string with the JSON result. The caller must free the returned
// pointer with gosqlx_free.
//
//export gosqlx_extract_tables_dialect
func gosqlx_extract_tables_dialect(sql, dialect *C.char) (result *C.char) {
	defer recoverExport(&result, panicErrorJSON)
	checkExportPanic("gosqlx_extract_tables_dialect")
	return toJSON(extractListFor(C.GoString(sql), C.GoString(dialect), "tables", gosqlx.ExtractTables))
}

// gosqlx_extract_columns_dialect is gosqlx_extract_columns with a SQL dialect.
// A NULL or empty dialect behaves exactly like gosqlx_extract_columns. An
// unknown dialect returns {"error": ..., "error_code": "E4002"}.
//
// Returns a C string with the JSON result. The caller must free the returned
// pointer with gosqlx_free.
//
//export gosqlx_extract_columns_dialect
func gosqlx_extract_columns_dialect(sql, dialect *C.char) (result *C.char) {
	defer recoverExport(&result, panicErrorJSON)
	checkExportPanic("gosqlx_extract_columns_dialect")
	return toJSON(extractListFor(C.GoString(sql), C.GoString(dialect), "columns", gosqlx.ExtractColumns))
}

// gosqlx_extract_functions_dialect is gosqlx_extract_functions with a SQL
// dialect. A NULL or empty dialect behaves exactly like
// gosqlx_extract_functions. An unknown dialect returns {"error": ...,
// "error_code": "E4002"}.
//
// Returns a C string with the JSON result. The caller must free the returned
// pointer with gosqlx_free.
//
//export gosqlx_extract_functions_dialect
func gosqlx_extract_functions_dialect(sql, dialect *C.char) (result *C.char) {
	defer recoverExport(&result, panicErrorJSON)
	checkExportPanic("gosqlx_extract_functions_dialect")
	return toJSON(extractListFor(C.GoString(sql), C.GoString(dialect), "functions", gosqlx.ExtractFunctions))
}

// gosqlx_extract_metadata_dialect is gosqlx_extract_metadata with a SQL
// dialect. A NULL or empty dialect behaves exactly like
// gosqlx_extract_metadata. An unknown dialect returns {"error": ...,
// "error_code": "E4002"}.
//
// Returns a C string with the JSON result. The caller must free the returned
// pointer with gosqlx_free.
//
//export gosqlx_extract_metadata_dialect
func gosqlx_extract_metadata_dialect(sql, dialect *C.char) (result *C.char) {
	defer recoverExport(&result, panicErrorJSON)
	checkExportPanic("gosqlx_extract_metadata_dialect")
	return toJSON(metadataFor(C.GoString(sql), C.GoString(dialect)))
}

// ---------------------------------------------------------------------------
// gosqlx_lint
// ---------------------------------------------------------------------------

// LintOptions is the options_json object accepted by gosqlx_lint. Unknown
// fields are rejected so a misspelt option is an error, not a silent no-op.
type LintOptions struct {
	// Dialect selects the tokenizer/parser dialect (empty = default).
	Dialect string `json:"dialect"`
	// MaxLineLength is the L005 limit; omitted or null means 100, the
	// `gosqlx lint --max-length` default. It must be positive when set.
	MaxLineLength *int `json:"max_line_length"`
	// Profile is "core" (L001-L010, also when empty) or "full" (L001-L030),
	// as in `gosqlx lint --profile`.
	Profile string `json:"profile"`
}

// LintViolationJSON is one lint violation in the gosqlx_lint result.
type LintViolationJSON struct {
	Rule       string `json:"rule"`
	RuleName   string `json:"rule_name"`
	Severity   string `json:"severity"`
	Message    string `json:"message"`
	Line       int    `json:"line"`
	Column     int    `json:"column"`
	Suggestion string `json:"suggestion,omitempty"`
	CanAutoFix bool   `json:"can_auto_fix"`
}

// LintResult is the JSON result of gosqlx_lint.
//
// ErrorCount, WarningCount and InfoCount count Violations by severity.
// ParseError is set when the SQL does not tokenize or parse. Passed is the
// verdict of `gosqlx lint` (linter.FileResult.Fails): false for a parse error
// or an error-severity violation; warnings and info do not fail.
type LintResult struct {
	Success        bool                `json:"success"`
	ViolationCount int                 `json:"violation_count"`
	Violations     []LintViolationJSON `json:"violations"`
	ErrorCount     int                 `json:"error_count"`
	WarningCount   int                 `json:"warning_count"`
	InfoCount      int                 `json:"info_count"`
	Passed         bool                `json:"passed"`
	ParseError     string              `json:"parse_error,omitempty"`
	Error          string              `json:"error,omitempty"`
	ErrorCode      string              `json:"error_code,omitempty"`
}

// parseLintOptions decodes options_json. An empty string (or NULL) means all
// defaults.
func parseLintOptions(raw string) (LintOptions, error) {
	var opts LintOptions
	if strings.TrimSpace(raw) == "" {
		opts.Profile = lintProfileCore
		return opts, nil
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&opts); err != nil {
		return opts, fmt.Errorf("invalid options_json: %w", err)
	}
	// dec.More() reports false before a stray ']' or '}', so require EOF.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return opts, errors.New("invalid options_json: trailing data after the options object")
	}
	if opts.MaxLineLength != nil && *opts.MaxLineLength <= 0 {
		return opts, fmt.Errorf("invalid options_json: max_line_length must be positive, got %d", *opts.MaxLineLength)
	}
	switch opts.Profile {
	case "":
		opts.Profile = lintProfileCore
	case lintProfileCore, lintProfileFull:
	default:
		return opts, fmt.Errorf("invalid options_json: profile must be \"core\" or \"full\", got %q", opts.Profile)
	}
	return opts, nil
}

// newLinter builds the rule set of `gosqlx lint --profile`: rules.CoreRules
// (L001-L010) or, for the full profile, rules.FullRules (L001-L030), with the
// CLI's configuration and the given L005 limit.
func newLinter(maxLineLength int, dialect, profile string) *linter.Linter {
	cfg := lintrules.DefaultCoreConfig()
	cfg.MaxLineLength = maxLineLength
	ruleSet := lintrules.CoreRules
	if profile == lintProfileFull {
		ruleSet = lintrules.FullRules
	}
	l := linter.New(ruleSet(cfg)...)
	if d, err := resolveDialect(dialect); err == nil && d != "" {
		l.SetDialect(keywords.SQLDialect(d))
	}
	return l
}

type lintKey struct {
	maxLineLength int
	dialect       string
	profile       string
}

const maxCachedLinters = 64

var lintCache sync.Map
var lintCacheLen atomic.Int32

// cachedLinter shares immutable linters across goroutines under the invariant
// documented at pkg/gosqlx/lint.go: defaultLinter: built-in rules are stateless
// after construction and LintString keeps its Context, tokenizer, parser and AST
// local. W6-05a (#928) made Context.Nodes safe for concurrent Check. D16 requires
// that rules must not retain AST/token references after Check. Stored linters
// are never mutated. The cap bounds retention because max_line_length can be
// any positive int.
func cachedLinter(maxLen int, dialect, profile string) *linter.Linter {
	key := lintKey{maxLineLength: maxLen, dialect: dialect, profile: profile}
	if value, found := lintCache.Load(key); found {
		if cached, ok := value.(*linter.Linter); ok {
			return cached
		}
	}
	l := newLinter(maxLen, dialect, profile)
	if lintCacheLen.Add(1) > maxCachedLinters {
		lintCacheLen.Add(-1)
		return l
	}
	if value, loaded := lintCache.LoadOrStore(key, l); loaded {
		lintCacheLen.Add(-1)
		if cached, ok := value.(*linter.Linter); ok {
			return cached
		}
	}
	return l
}

// lintFor runs the CLI lint rule set over sql.
func lintFor(sql, optionsJSON string) LintResult {
	fail := func(err error, code string) LintResult {
		return LintResult{
			Success:    false,
			Violations: []LintViolationJSON{},
			Error:      err.Error(),
			ErrorCode:  code,
		}
	}

	opts, err := parseLintOptions(optionsJSON)
	if err != nil {
		return fail(err, errCodeInvalidOptions)
	}
	opts.Dialect, err = resolveDialect(opts.Dialect)
	if err != nil {
		return fail(err, errorCodeFor(err))
	}
	maxLen := defaultLintMaxLineLength
	if opts.MaxLineLength != nil {
		maxLen = *opts.MaxLineLength
	}

	return lintResultFrom(cachedLinter(maxLen, opts.Dialect, opts.Profile).LintString(sql, "<input>"))
}

func lintResultFrom(fileResult linter.FileResult) LintResult {
	if fileResult.Error != nil {
		return LintResult{
			Success:    false,
			Violations: []LintViolationJSON{},
			Error:      fileResult.Error.Error(),
		}
	}

	violations := make([]LintViolationJSON, 0, len(fileResult.Violations))
	for _, v := range fileResult.Violations {
		violations = append(violations, LintViolationJSON{
			Rule:       v.Rule,
			RuleName:   v.RuleName,
			Severity:   string(v.Severity),
			Message:    v.Message,
			Line:       v.Location.Line,
			Column:     v.Location.Column,
			Suggestion: v.Suggestion,
			CanAutoFix: v.CanAutoFix,
		})
	}
	counts := linter.CountSeverities(fileResult.Violations)
	res := LintResult{
		Success:        true,
		ViolationCount: len(violations),
		Violations:     violations,
		ErrorCount:     counts.Errors,
		WarningCount:   counts.Warnings,
		InfoCount:      counts.Infos,
		Passed:         !fileResult.Fails(false),
	}
	if synErr := fileResult.SyntaxError(); synErr != nil {
		res.ParseError = synErr.Error()
	}
	return res
}

// gosqlx_lint lints a SQL string with the rule set of the `gosqlx lint` CLI
// command (by default the core profile, L001-L010, with an L005 limit of 100).
//
// Parameters:
//   - sql: a C string containing the SQL to lint.
//   - options_json: NULL, "" or a JSON object with the optional fields
//     "dialect" (a name from gosqlx_dialects), "max_line_length" (positive
//     integer, default 100) and "profile" ("core", the default, or "full" for
//     all 30 rules L001-L030). Unknown fields are rejected.
//
// The result is {"success": true, "violation_count": N, "violations": [...],
// "error_count": E, "warning_count": W, "info_count": I, "passed": bool}
// where each violation has rule, rule_name, severity, message, line, column,
// suggestion and can_auto_fix. Invalid options return {"success": false,
// "error": ..., "error_code": "INVALID_OPTIONS"}; an unknown dialect uses
// error_code "E4002". SQL that does not parse is still linted: the text and
// token rules run, "parse_error" holds the tokenizer or parser error and
// "passed" is false. "passed" follows the `gosqlx lint` exit code: false for a
// parse error or an error-severity violation; warnings and info do not fail.
//
// Returns a C string with the JSON result. The caller must free the returned
// pointer with gosqlx_free.
//
//export gosqlx_lint
func gosqlx_lint(sql, options_json *C.char) (result *C.char) {
	defer recoverExport(&result, panicSuccessJSON)
	checkExportPanic("gosqlx_lint")
	return toJSON(lintFor(C.GoString(sql), C.GoString(options_json)))
}

// ---------------------------------------------------------------------------
// gosqlx_security_scan
// ---------------------------------------------------------------------------

// SecurityScanResult is the JSON result of gosqlx_security_scan.
type SecurityScanResult struct {
	Success       bool               `json:"success"`
	IsClean       bool               `json:"is_clean"`
	HasCritical   bool               `json:"has_critical"`
	HasHigh       bool               `json:"has_high"`
	TotalCount    int                `json:"total_count"`
	CriticalCount int                `json:"critical_count"`
	HighCount     int                `json:"high_count"`
	MediumCount   int                `json:"medium_count"`
	LowCount      int                `json:"low_count"`
	Findings      []security.Finding `json:"findings"`
}

// securityScanFor scans sql with security.Scanner.ScanSQL, the raw-text scan
// the MCP security_scan tool uses. It needs no parse, so injection payloads
// that are not valid SQL are still scanned.
func securityScanFor(sql string) SecurityScanResult {
	result := security.NewScanner().ScanSQL(sql)
	findings := result.Findings
	if findings == nil {
		findings = []security.Finding{}
	}
	return SecurityScanResult{
		Success:       true,
		IsClean:       result.IsClean(),
		HasCritical:   result.HasCritical(),
		HasHigh:       result.HasHighOrAbove(),
		TotalCount:    result.TotalCount,
		CriticalCount: result.CriticalCount,
		HighCount:     result.HighCount,
		MediumCount:   result.MediumCount,
		LowCount:      result.LowCount,
		Findings:      findings,
	}
}

// gosqlx_security_scan scans a SQL string for SQL injection patterns
// (tautologies, comment bypass, stacked queries, UNION injection, time-based
// and out-of-band techniques, dangerous functions) using pkg/sql/security.
//
// The result is {"success": true, "is_clean": ..., "has_critical": ...,
// "has_high": ..., "total_count": N, "critical_count": ..., "high_count": ...,
// "medium_count": ..., "low_count": ..., "findings": [...]} where each finding
// has severity, pattern, description, risk and optional line, column, sql and
// suggestion. Empty input is clean.
//
// Returns a C string with the JSON result. The caller must free the returned
// pointer with gosqlx_free.
//
//export gosqlx_security_scan
func gosqlx_security_scan(sql *C.char) (result *C.char) {
	defer recoverExport(&result, panicSuccessJSON)
	checkExportPanic("gosqlx_security_scan")
	return toJSON(securityScanFor(C.GoString(sql)))
}

// ---------------------------------------------------------------------------
// gosqlx_transpile
// ---------------------------------------------------------------------------

// TranspileResult is the JSON result of gosqlx_transpile.
type TranspileResult struct {
	Success   bool   `json:"success"`
	SQL       string `json:"sql"`
	Error     string `json:"error,omitempty"`
	ErrorCode string `json:"error_code,omitempty"`
}

// transpileFor converts sql between two dialects with gosqlx.Transpile. Both
// dialects are required and must be names from keywords.DialectNames.
func transpileFor(sql, from, to string) TranspileResult {
	var resolved [2]string
	for i, d := range [...]struct{ role, name string }{{"source", from}, {"target", to}} {
		if d.name == "" {
			return TranspileResult{
				Error: fmt.Sprintf("%s dialect is required; valid dialects: %s",
					d.role, strings.Join(keywords.DialectNames(), ", ")),
				ErrorCode: errCodeUnsupportedDialect,
			}
		}
		name, err := resolveDialect(d.name)
		if err != nil {
			return TranspileResult{Error: err.Error(), ErrorCode: errorCodeFor(err)}
		}
		resolved[i] = name
	}
	src, dst := resolved[0], resolved[1]
	out, err := gosqlx.Transpile(sql, keywords.SQLDialect(src), keywords.SQLDialect(dst))
	if err != nil {
		return TranspileResult{Error: err.Error()}
	}
	return TranspileResult{Success: true, SQL: out}
}

// gosqlx_transpile converts SQL from one dialect to another with
// gosqlx.Transpile. A construct with no safe equivalent in the target is an
// error.
//
// Parameters:
//   - sql: a C string containing the SQL to convert.
//   - from: the source dialect (a name from gosqlx_dialects; required).
//   - to: the target dialect (a name from gosqlx_dialects; required).
//
// The result is {"success": true, "sql": "..."} or {"success": false,
// "sql": "", "error": ...}; a missing or unknown dialect sets "error_code":
// "E4002". Input with no statements (empty, whitespace, comments or only ";")
// gives {"success": true, "sql": ""}, as gosqlx.Transpile does.
//
// Returns a C string with the JSON result. The caller must free the returned
// pointer with gosqlx_free.
//
//export gosqlx_transpile
func gosqlx_transpile(sql, from, to *C.char) (result *C.char) {
	defer recoverExport(&result, panicSuccessJSON)
	checkExportPanic("gosqlx_transpile")
	return toJSON(transpileFor(C.GoString(sql), C.GoString(from), C.GoString(to)))
}

// ---------------------------------------------------------------------------
// gosqlx_dialects
// ---------------------------------------------------------------------------

// DialectsResult is the JSON result of gosqlx_dialects.
type DialectsResult struct {
	Dialects []string `json:"dialects"`
}

// gosqlx_dialects returns {"dialects": [...]}, the dialect names accepted by
// every *_dialect export, gosqlx_lint and gosqlx_transpile, in the stable order
// of keywords.DialectNames.
//
// Returns a C string with the JSON result. The caller must free the returned
// pointer with gosqlx_free.
//
//export gosqlx_dialects
func gosqlx_dialects() (result *C.char) {
	defer recoverExport(&result, panicErrorJSON)
	checkExportPanic("gosqlx_dialects")
	return toJSON(DialectsResult{Dialects: keywords.DialectNames()})
}
