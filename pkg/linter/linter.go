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

package linter

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ajitpratap0/GoSQLX/internal/credmask"
	"github.com/ajitpratap0/GoSQLX/internal/emptyinput"
	"github.com/ajitpratap0/GoSQLX/internal/stackgrow"
	"github.com/ajitpratap0/GoSQLX/internal/tokscratch"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// Result represents the linting result for one or more files.
// It aggregates individual file results and provides summary statistics
// for batch linting operations.
//
// Fields:
//   - Files: Results for each file that was linted
//   - TotalFiles: Total number of files processed
//   - TotalViolations: Sum of violations across all files
//
// Use FormatResult to generate human-readable output.
type Result struct {
	Files           []FileResult
	TotalFiles      int
	TotalViolations int
}

// FileResult represents linting results for a single file.
//
// Fields:
//   - Filename: Path to the file that was linted
//   - Violations: All rule violations found in this file
//   - Error: Any error encountered during linting (file read, rule execution)
//   - TokenizeError: The tokenizer error, when the content could not be tokenized
//   - ParseError: The parser error, when the content tokenized but did not parse
//
// A FileResult with non-nil Error may still contain partial violations
// from rules that executed successfully before the error occurred.
//
// TokenizeError and ParseError describe invalid SQL, not a failed lint run:
// the text and token rules still run and their violations are reported, so
// callers that must not accept invalid SQL (CI gates, the CLI) check
// SyntaxError.
type FileResult struct {
	Filename      string
	Violations    []Violation
	Error         error
	TokenizeError error
	ParseError    error

	// Suppressed counts the findings that comments in the SQL silenced
	// ("-- gosqlx:ignore L016"). They are not in Violations.
	Suppressed int

	// sql is the linted text, for FormatViolations. It is empty when there are
	// no violations.
	sql string
}

// SyntaxError returns the tokenizer or parser error for content that is not
// valid SQL, or nil when the content tokenized and parsed.
func (r FileResult) SyntaxError() error {
	if r.TokenizeError != nil {
		return r.TokenizeError
	}
	return r.ParseError
}

// Linter performs SQL linting with configurable rules.
// A Linter instance is thread-safe and can be reused across goroutines.
//
// The linter executes all configured rules independently, collecting violations
// from each. Rules have access to SQL text, tokens (if tokenization succeeds),
// and AST (if parsing succeeds), allowing multi-level analysis.
//
// Example:
//
//	linter := linter.New(
//	    whitespace.NewTrailingWhitespaceRule(),
//	    keywords.NewKeywordCaseRule(keywords.CaseUpper),
//	)
//	result := linter.LintFile("query.sql")
type Linter struct {
	rules  []Rule
	ignore IgnoreMatcher

	// dialect selects the SQL dialect used when tokenizing and parsing SQL for
	// AST- and token-based rules. The zero value (empty string / DialectUnknown)
	// uses the default dialect (PostgreSQL). Set via SetDialect.
	dialect keywords.SQLDialect

	// host is the notation read besides dialect. Set via SetHostSyntax.
	host models.HostSyntax
}

// IgnoreMatcher reports whether a given filename should be skipped during
// linting. It is implemented by *config.Config (which honors .gosqlx.yml
// ignore globs) and may be implemented by callers that want custom policies.
//
// A nil IgnoreMatcher is treated as "match nothing" (no files ignored).
type IgnoreMatcher interface {
	ShouldIgnore(filename string) bool
}

// New creates a new linter with the given rules.
//
// Rules are executed in the order provided, though results are order-independent.
// The same linter instance can be safely reused for multiple files.
//
// Example:
//
//	linter := linter.New(
//	    whitespace.NewTrailingWhitespaceRule(),
//	    whitespace.NewMixedIndentationRule(),
//	    keywords.NewKeywordCaseRule(keywords.CaseUpper),
//	)
func New(rules ...Rule) *Linter {
	return &Linter{
		rules: rules,
	}
}

// NewWithIgnore creates a new linter with the given rules and an ignore
// matcher. Files that match the matcher are skipped by LintFile/LintDirectory
// (LintString always runs — it's for explicit content).
//
// This is the low-level constructor. For the common case of wiring up a
// .gosqlx.yml config, use pkg/linter/config.Config.Apply plus this
// constructor:
//
//	cfg, _ := config.LoadDefault()
//	rules := cfg.Apply(allRules)
//	l := linter.NewWithIgnore(cfg, rules...)
func NewWithIgnore(ignore IgnoreMatcher, rules ...Rule) *Linter {
	return &Linter{
		rules:  rules,
		ignore: ignore,
	}
}

// Rules returns the list of rules configured for this linter.
// The returned slice should not be modified.
func (l *Linter) Rules() []Rule {
	return l.rules
}

// SetDialect selects the SQL dialect used when tokenizing and parsing SQL for
// rules that inspect tokens or the AST. An empty string or DialectUnknown
// restores the default dialect (PostgreSQL).
//
// This affects dialect-specific syntax such as the MySQL/SQLite `?` positional
// parameter placeholder or MySQL `LIMIT offset, count`.
//
// Rules that implement DialectAware (such as L007) are replaced by copies bound
// to the dialect, so their Fix methods, which Rules() exposes, apply the same
// dialect. The rules slice passed to New is not modified.
func (l *Linter) SetDialect(dialect keywords.SQLDialect) {
	// Aliases and other casings (pg, MSSQL) resolve to the canonical name;
	// an unknown name is kept as given.
	if d, err := keywords.ResolveDialect(string(dialect)); err == nil {
		dialect = d
	}
	l.dialect = dialect
	bound := make([]Rule, len(l.rules))
	for i, r := range l.rules {
		if da, ok := r.(DialectAware); ok {
			r = da.WithDialect(dialect)
		}
		bound[i] = r
	}
	l.rules = bound
}

// SetHostSyntax selects the notations of the surrounding program that are read
// besides the dialect, such as the parameters :id and %s (see
// models.HostSyntax). Rules that implement HostSyntaxAware are replaced by
// copies bound to it, as SetDialect does.
func (l *Linter) SetHostSyntax(host models.HostSyntax) {
	l.host = host
	bound := make([]Rule, len(l.rules))
	for i, r := range l.rules {
		if ha, ok := r.(HostSyntaxAware); ok {
			r = ha.WithHostSyntax(host)
		}
		bound[i] = r
	}
	l.rules = bound
}

// LintFile lints a single SQL file.
//
// The file is read from disk and processed through all configured rules.
// If the file cannot be read, a FileResult with a non-nil Error is returned.
//
// Returns a FileResult containing any violations found and potential errors.
//
// Example:
//
//	result := linter.LintFile("queries/user_search.sql")
//	if result.Error != nil {
//	    log.Printf("Error linting file: %v", result.Error)
//	}
//	for _, v := range result.Violations {
//	    fmt.Println(linter.FormatViolation(v))
//	}
func (l *Linter) LintFile(filename string) FileResult {
	// Respect configured ignore patterns (if any) before touching disk.
	if l.ignore != nil && l.ignore.ShouldIgnore(filename) {
		return FileResult{
			Filename:   filename,
			Violations: []Violation{},
		}
	}

	// Read file
	content, err := os.ReadFile(filepath.Clean(filename)) // #nosec G304 // #nosec G304
	if err != nil {
		return FileResult{
			Filename: filename,
			Error:    fmt.Errorf("failed to read file: %w", err),
		}
	}

	return l.LintString(string(content), filename)
}

// LintString lints SQL content provided as a string.
//
// This method is useful for linting SQL from sources other than files (e.g.,
// in-memory queries, database dumps, or editor buffers). The filename parameter
// is used only for violation reporting and can be a logical name.
//
// The method performs best-effort tokenization and parsing. If tokenization fails,
// only text-based rules execute. If parsing fails, token-based rules still run.
// This allows partial linting of syntactically invalid SQL.
//
// For every rule set, AST, node and token resources are borrowed only during
// each Rule.Check call. Rules must materialize independent values or deep
// copies and join asynchronous work before returning (see Rule.Check).
// Resources remain alive through all checks, then are released even if a rule
// returns an error or panics. Returned violations and syntax errors remain valid.
//
// Findings silenced by a comment ("-- gosqlx:ignore L016" on or above the
// line, "-- gosqlx:ignore-file L016" anywhere) are left out and counted in
// Suppressed.
//
// Returns a FileResult containing violations. The Error field is only set if
// a rule execution fails. Tokenization and parsing failures are recorded in
// TokenizeError and ParseError (see FileResult.SyntaxError).
//
// Example:
//
//	sql := "SELECT * FROM users WHERE status = 'active'"
//	result := linter.LintString(sql, "<stdin>")
//	fmt.Printf("Found %d violations\n", len(result.Violations))
func (l *Linter) LintString(sql string, filename string) FileResult {
	result, _ := l.lint(sql, filename)
	return result
}

// lint is LintString that also returns the ignore comments of sql.
func (l *Linter) lint(sql, filename string) (FileResult, ignores) {
	stackgrow.Reserve()
	result, silenced := l.check(sql, filename)
	if len(result.Violations) > 0 {
		result.sql = sql // their lines keep it alive anyway
	}
	return result, silenced
}

func (l *Linter) check(sql, filename string) (FileResult, ignores) {
	// Both pools reset dialect state when objects are returned. Keep them until
	// every rule has finished using the tokens and AST.
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	// Executable comments (/*! .. */) stay comments: this code reproduces or
	// classifies the source text and must not unwrap them.
	tkz.KeepExecutableComments(true)
	p := parser.GetParser()
	defer parser.PutParser(p)
	// No rule reports statements kept as written; validate does.
	p.ApplyOptions(parser.WithoutStatementChecks())
	if l.dialect != "" && l.dialect != keywords.DialectUnknown {
		tkz.SetDialect(l.dialect)
		p.ApplyOptions(parser.WithDialect(string(l.dialect)))
	}
	tkz.SetHostSyntax(l.host)

	result := FileResult{
		Filename:   filename,
		Violations: []Violation{},
	}

	// Create linting context
	ctx := NewContext(sql, filename)
	// Deferred before ReleaseAST below, so it runs after it: the node list is
	// recycled once every rule has returned and the tree is gone.
	defer ctx.releaseNodes()

	// Attempt tokenization (best effort - some rules don't need it).
	tokens, tokenErr := tokscratch.String(tkz, sql)
	if tokenErr == nil {
		ctx.WithTokens(tokens)

		// Empty, whitespace-only and comment-only content has no statements:
		// nothing to parse, and not a syntax error.
		if hasStatementTokens(tokens, tkz.Comments) {
			// Attempt parsing with position tracking (best effort - some rules are token-only)
			astObj, parseErr := p.ParseFromModelTokens(tokens)
			if astObj != nil {
				defer ast.ReleaseAST(astObj)
			}
			ctx.WithAST(astObj, parseErr)
			result.ParseError = parseErr
		}
	} else {
		result.TokenizeError = tokenErr
	}

	silenced := findIgnores(sql, ctx.Lines, tkz.Comments)

	// Run all rules
	for _, rule := range l.rules {
		violations, err := rule.Check(ctx)
		if err != nil {
			result.Error = fmt.Errorf("rule %s failed: %w", rule.ID(), err)
			return result, silenced
		}
		if silenced == nil {
			result.Violations = append(result.Violations, violations...)
			continue
		}
		for _, v := range violations {
			if silenced.covers(v.Rule, v.Location.Line) {
				result.Suppressed++
			} else {
				result.Violations = append(result.Violations, v)
			}
		}
	}

	return result, silenced
}

// hasStatementTokens reports whether the input holds anything to parse besides
// the end-of-input marker and statement terminators (lone ';' has no
// statements). A MySQL/MariaDB executable comment (/*! ... */) next to bare
// terminators counts as content, because the tokenizer skips the comment but
// the server runs it.
func hasStatementTokens(tokens []models.TokenWithSpan, comments []models.Comment) bool {
	return emptyinput.HasStatementTokens(tokens, comments)
}

// LintFiles lints multiple files in batch.
//
// Each file is linted independently. Errors reading or linting one file don't
// prevent processing of other files. Individual file errors are captured in
// each FileResult.Error field.
//
// Returns a Result with aggregated statistics and individual FileResults.
//
// Example:
//
//	files := []string{
//	    "queries/search.sql",
//	    "queries/reports.sql",
//	    "schema/tables.sql",
//	}
//	result := linter.LintFiles(files)
//	fmt.Printf("Processed %d files, found %d violations\n",
//	    result.TotalFiles, result.TotalViolations)
func (l *Linter) LintFiles(filenames []string) Result {
	result := Result{
		Files:      make([]FileResult, 0, len(filenames)),
		TotalFiles: len(filenames),
	}

	for _, filename := range filenames {
		fileResult := l.LintFile(filename)
		result.Files = append(result.Files, fileResult)
		result.TotalViolations += len(fileResult.Violations)
	}

	return result
}

// LintDirectory recursively lints all SQL files in a directory.
//
// The directory is walked recursively, and all files matching the pattern
// are linted. The pattern uses filepath.Match syntax (e.g., "*.sql", "test_*.sql").
//
// Directory walk errors are returned in a single FileResult with Error set.
// Individual file linting errors are handled per-file.
//
// Returns a Result with all matching files processed.
//
// Example:
//
//	// Lint all .sql files in directory tree
//	result := linter.LintDirectory("./database", "*.sql")
//
//	// Lint only test files
//	result := linter.LintDirectory("./database", "test_*.sql")
//
//	// Process results
//	for _, fileResult := range result.Files {
//	    if fileResult.Error != nil {
//	        log.Printf("Error: %s: %v", fileResult.Filename, fileResult.Error)
//	    }
//	    for _, violation := range fileResult.Violations {
//	        fmt.Println(linter.FormatViolation(violation))
//	    }
//	}
func (l *Linter) LintDirectory(dir string, pattern string) Result {
	var files []string

	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		if !info.IsDir() {
			matched, matchErr := filepath.Match(pattern, filepath.Base(path))
			if matchErr != nil {
				return matchErr
			}
			if matched {
				files = append(files, path)
			}
		}

		return nil
	})

	if err != nil {
		return Result{
			Files: []FileResult{{
				Filename: dir,
				Error:    fmt.Errorf("failed to walk directory: %w", err),
			}},
		}
	}

	return l.LintFiles(files)
}

// FormatViolation returns a formatted string representation of a violation.
//
// The output includes:
//   - Rule ID and name
//   - Location (line and column)
//   - Severity level
//   - Message describing the violation
//   - The actual line content with column indicator, credentials masked
//   - Suggestion for fixing (if available)
//
// Example output:
//
//	[L001] Trailing Whitespace at line 42, column 80
//	  Severity: warning
//	  Line has trailing whitespace
//
//	    42 | SELECT * FROM users
//	       |                    ^
//
//	  Suggestion: Remove trailing spaces or tabs from the end of the line
//
// Credentials in the line appear as asterisks. FormatViolation sees that line
// only, so it hides every string that starts a line further down: it can be the
// password of an IDENTIFIED BY above. FileResult.FormatViolations knows the text
// and hides exactly the credentials.
func FormatViolation(v Violation) string {
	return formatViolation(v, maskAlone(v))
}

func formatViolation(v Violation, line string) string {
	var sb strings.Builder

	sb.WriteString(fmt.Sprintf("[%s] %s at line %d, column %d\n",
		v.Rule, v.RuleName, v.Location.Line, v.Location.Column))
	sb.WriteString(fmt.Sprintf("  Severity: %s\n", v.Severity))
	sb.WriteString(fmt.Sprintf("  %s\n", v.Message))

	if v.Line != "" {
		sb.WriteString(fmt.Sprintf("\n  %4d | %s\n", v.Location.Line, line))
		// Add indicator for column position
		if v.Location.Column > 0 {
			sb.WriteString("       | ")
			sb.WriteString(strings.Repeat(" ", v.Location.Column-1))
			sb.WriteString("^\n")
		}
	}

	if v.Suggestion != "" {
		sb.WriteString(fmt.Sprintf("\n  Suggestion: %s\n", v.Suggestion))
	}

	return sb.String()
}

// FormatViolations returns the report of each violation of r, as FormatViolation
// does, with the credentials in the shown lines as asterisks.
func (r FileResult) FormatViolations() []string {
	var masked []string
	if m := credmask.Mask(r.sql, 0, len(r.sql)); m != r.sql {
		masked = strings.Split(m, "\n")
	}
	reports := make([]string, len(r.Violations))
	for i, v := range r.Violations {
		line := v.Line
		n := v.Location.Line - 1
		switch {
		case r.sql == "" || n < 0: // not made by a Linter, or without a place
			line = maskAlone(v)
		case n < len(masked) && len(masked[n]) >= len(line):
			line = overlay(line, masked[n])
		default:
			line = credmask.Mask(line, 0, len(line))
		}
		reports[i] = formatViolation(v, line)
	}
	return reports
}

// overlay returns line with the asterisks of masked. The two can differ
// elsewhere: a dbt template is linted with its tags replaced, but reported with
// the line of the template.
func overlay(line, masked string) string {
	shown := []byte(credmask.Mask(line, 0, len(line)))
	for i := range shown {
		if masked[i] == '*' && shown[i] != ' ' && shown[i] != '\t' && shown[i] != '\r' {
			shown[i] = '*'
		}
	}
	return string(shown)
}

// maskAlone hides the credentials in the line of v without the lines above.
func maskAlone(v Violation) string {
	line := credmask.Mask(v.Line, 0, len(v.Line))
	start := len(line) - len(strings.TrimLeft(line, " \t"))
	if v.Location.Line <= 1 || start == len(line) || line[start] != '\'' && line[start] != '"' {
		return line
	}
	end := len(line)
	if n := strings.IndexByte(line[start+1:], line[start]); n >= 0 {
		end = start + 1 + n
	}
	return line[:start+1] + strings.Repeat("*", end-start-1) + line[end:]
}

// FormatResult returns a formatted string representation of linting results.
//
// Produces a comprehensive report including:
//   - Per-file violation details with formatted violations
//   - File-level error messages for files that couldn't be linted
//   - Summary statistics (total files, total violations)
//
// Files with no violations are omitted from the output for clarity.
//
// Example output:
//
//	queries/search.sql: 3 violation(s)
//	================================================================================
//	[L001] Trailing Whitespace at line 5, column 42
//	  Severity: warning
//	  ...
//
//	================================================================================
//	Total files: 10
//	Total violations: 15
func FormatResult(result Result) string {
	var sb strings.Builder

	suppressed := 0
	for _, fileResult := range result.Files {
		suppressed += fileResult.Suppressed
		if fileResult.Error != nil {
			sb.WriteString(fmt.Sprintf("\n%s: ERROR: %v\n", fileResult.Filename, fileResult.Error))
			continue
		}

		if synErr := fileResult.SyntaxError(); synErr != nil {
			sb.WriteString(fmt.Sprintf("\n%s: SYNTAX ERROR: %v\n", fileResult.Filename, synErr))
		}

		if len(fileResult.Violations) == 0 {
			continue
		}

		sb.WriteString(fmt.Sprintf("\n%s: %d violation(s)\n", fileResult.Filename, len(fileResult.Violations)))
		sb.WriteString(strings.Repeat("=", 80) + "\n")

		for _, report := range fileResult.FormatViolations() {
			sb.WriteString(report)
			sb.WriteString("\n")
		}
	}

	// Summary
	sb.WriteString(fmt.Sprintf("\n%s\n", strings.Repeat("=", 80)))
	sb.WriteString(fmt.Sprintf("Total files: %d\n", result.TotalFiles))
	sb.WriteString(fmt.Sprintf("Total violations: %d\n", result.TotalViolations))
	if suppressed > 0 {
		sb.WriteString(fmt.Sprintf("Silenced by comments: %d\n", suppressed))
	}

	return sb.String()
}
