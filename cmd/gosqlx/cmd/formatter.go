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

package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/cmdutil"
	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/config"
	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/validate"
	"github.com/ajitpratap0/GoSQLX/internal/batch"
	"github.com/ajitpratap0/GoSQLX/internal/emptyinput"
	"github.com/ajitpratap0/GoSQLX/internal/jinja"
	"github.com/ajitpratap0/GoSQLX/internal/parsehook"
	pkgformatter "github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// CLIFormatterOptions contains configuration for the SQL formatter CLI
type CLIFormatterOptions struct {
	InPlace    bool
	IndentSize int
	Uppercase  bool
	Compact    bool
	Check      bool
	MaxLine    int
	Verbose    bool
	Output     string // Output file path
	Dialect    string
	Jinja      bool
	// HostSyntax is read besides Dialect (--params).
	HostSyntax models.HostSyntax
	// MaxFileSize is the largest file to read, in bytes; 0 means 10MB.
	MaxFileSize int64
}

// Formatter provides SQL formatting functionality with injectable output
type Formatter struct {
	Out  io.Writer
	Err  io.Writer
	Opts CLIFormatterOptions
}

// FormatterResult contains the results of a formatting run
type FormatterResult struct {
	TotalFiles       int
	FormattedFiles   int
	AlreadyFormatted int
	FailedFiles      int
	NeedsFormatting  []string
	Duration         time.Duration
}

// FileFormatterResult contains the result for a single file
type FileFormatterResult struct {
	Path      string
	Formatted string
	Changed   bool
	// Differs is true when Formatted is not byte-identical to the file,
	// including a file that only lacks its final newline (which --check
	// tolerates, so Changed stays false for it).
	Differs bool
	Error   error
}

// NewFormatter creates a new Formatter with the given options
func NewFormatter(out, err io.Writer, opts CLIFormatterOptions) *Formatter {
	return &Formatter{
		Out:  out,
		Err:  err,
		Opts: opts,
	}
}

// Format formats the given SQL files or patterns
func (f *Formatter) Format(args []string) (*FormatterResult, error) {
	startTime := time.Now()

	// Expand file arguments: globs and directories (*.sql only)
	files, err := cmdutil.ExpandSQLArgs(args)
	if err != nil {
		return nil, fmt.Errorf("failed to expand file arguments: %w", err)
	}

	if len(files) == 0 {
		return nil, fmt.Errorf("no SQL files found matching the specified patterns")
	}

	result := &FormatterResult{
		NeedsFormatting: make([]string, 0),
	}

	// Format each file
	for _, file := range files {
		fileResult := f.formatFile(file)
		result.TotalFiles++

		if fileResult.Error != nil {
			fmt.Fprintf(f.Err, "❌ %s: %v\n", file, fileResult.Error)
			result.FailedFiles++
			continue
		}

		if f.Opts.Check {
			if fileResult.Changed {
				result.NeedsFormatting = append(result.NeedsFormatting, file)
			}
			continue
		}

		if f.Opts.InPlace {
			// A file that only lacks its final newline passes --check but is
			// still rewritten by -i, so the result always ends in a newline.
			if fileResult.Changed || fileResult.Differs {
				// G306: Use 0600 for better security (owner read/write only)
				err = os.WriteFile(file, []byte(fileResult.Formatted), 0600)
				if err != nil {
					fmt.Fprintf(f.Err, "❌ Failed to write %s: %v\n", file, err)
					result.FailedFiles++
					continue
				}
				if f.Opts.Verbose {
					fmt.Fprintf(f.Out, "✅ Formatted: %s\n", file)
				}
				result.FormattedFiles++
			} else {
				if f.Opts.Verbose {
					fmt.Fprintf(f.Out, "✓ Already formatted: %s\n", file)
				}
				result.AlreadyFormatted++
			}
		} else if f.Opts.Output != "" {
			// G306: Use 0600 for better security (owner read/write only)
			err = os.WriteFile(f.Opts.Output, []byte(fileResult.Formatted), 0600)
			if err != nil {
				fmt.Fprintf(f.Err, "❌ Failed to write output file: %v\n", err)
				result.FailedFiles++
				continue
			}
			result.FormattedFiles++
		} else {
			fmt.Fprint(f.Out, fileResult.Formatted)
			result.FormattedFiles++
		}
	}

	result.Duration = time.Since(startTime)

	// Handle check mode results
	if f.Opts.Check {
		if len(result.NeedsFormatting) > 0 {
			fmt.Fprintf(f.Err, "The following files need formatting:\n")
			for _, file := range result.NeedsFormatting {
				fmt.Fprintf(f.Err, "  %s\n", file)
			}
			return result, fmt.Errorf("%d files need formatting", len(result.NeedsFormatting))
		}
		// Failed files were already reported on stderr and fail the run; do
		// not also claim they are properly formatted.
		if result.FailedFiles == 0 {
			fmt.Fprintf(f.Out, "All %d files are properly formatted (%v)\n", result.TotalFiles, result.Duration)
		}
	}

	return result, nil
}

// formatFile formats a single SQL file
func (f *Formatter) formatFile(filename string) FileFormatterResult {
	result := FileFormatterResult{
		Path: filename,
	}

	data, err := validate.ReadInputFile(filename, f.Opts.MaxFileSize)
	if err != nil {
		result.Error = err
		return result
	}

	original := string(data)
	if len(data) == 0 {
		result.Formatted = original
		result.Changed = false
		return result
	}

	formatted, err := f.formatSQL(original)
	if err != nil {
		result.Error = err
		return result
	}

	// Formatted text ends with a newline, so -i and -o write a complete last
	// line like the stdout path does.
	result.Changed = needsFormatting(original, formatted)
	formatted = f.finishOutput(original, formatted)
	result.Formatted = formatted
	result.Differs = original != formatted
	return result
}

// Keep a template-only file verbatim, including the absence of a final
// newline. Otherwise finish the last line for every CLI output destination.
func (f *Formatter) finishOutput(original, formatted string) string {
	if formatted == "" || strings.HasSuffix(formatted, "\n") {
		return formatted
	}
	if f.Opts.Jinja && formatted == original && strings.HasPrefix(strings.TrimSpace(strings.TrimPrefix(original, utf8BOM)), "{") {
		return formatted
	}
	return formatted + "\n"
}

// needsFormatting is the --check verdict for files, stdin and inline SQL:
// input that differs from its formatted text only in the final newline is
// already formatted.
func needsFormatting(original, formatted string) bool {
	if formatted != "" && !strings.HasSuffix(formatted, "\n") {
		formatted += "\n"
	}
	return original != formatted && original+"\n" != formatted
}

// utf8BOM is the byte order mark some editors put at the start of a file.
const utf8BOM = "\uFEFF"

// formatSQL formats a SQL string. A leading UTF-8 byte order mark is not SQL:
// it is set aside and written back in front of the result, so formatting a
// file in place does not strip it.
func (f *Formatter) formatSQL(sql string) (string, error) {
	if after, ok := strings.CutPrefix(sql, utf8BOM); ok {
		out, err := f.formatSQLText(after)
		if err != nil {
			return "", err
		}
		return utf8BOM + out, nil
	}
	return f.formatSQLText(sql)
}

// formatSQLText formats SQL text without a byte order mark.
func (f *Formatter) formatSQLText(sql string) (string, error) {
	if f.Opts.Jinja {
		plain := *f
		plain.Opts.Jinja = false
		return jinja.Format(sql, plain.formatSQLText)
	}
	if isDelimiterDialect(f.Opts.Dialect) {
		if out, ok, err := f.formatDelimiterScript(sql); ok || err != nil {
			return out, err
		}
	}
	return f.formatSQLUnit(sql)
}

// isDelimiterDialect reports whether the dialect's client tool has the
// DELIMITER directive (MySQL, MariaDB).
func isDelimiterDialect(d string) bool {
	switch strings.ToLower(strings.TrimSpace(d)) {
	case "mysql", "mariadb":
		return true
	}
	return false
}

// formatDelimiterScript formats a MySQL/MariaDB script that holds DELIMITER
// directives. The directives are client commands, not SQL, so the script is
// split with the same splitter validate uses; each statement is formatted on
// its own and written with the terminator in force, and the directive lines
// are copied through unchanged. ok is false when the script holds no
// directive, so the caller formats it as one unit.
func (f *Formatter) formatDelimiterScript(sql string) (out string, ok bool, err error) {
	parts := gosqlx.SplitScript(sql, f.Opts.Dialect)
	hasDirective := false
	for _, part := range parts {
		if part.Directive {
			hasDirective = true
			break
		}
	}
	if !hasDirective {
		return "", false, nil
	}
	var sb strings.Builder
	for _, part := range parts {
		if part.Directive {
			sb.WriteString(strings.TrimRight(part.Text, "\r\n"))
			sb.WriteString("\n")
			continue
		}
		stmt := strings.TrimSpace(part.Text)
		formatted, hasStatementText, ferr := f.formatSQLUnitInfo(stmt)
		if ferr != nil {
			return "", true, ferr
		}
		formatted = strings.TrimRight(formatted, " \t\r\n")
		if formatted == "" {
			continue
		}
		if !hasStatementText {
			// Comments only: nothing to terminate.
			sb.WriteString(formatted)
			sb.WriteString("\n")
			continue
		}
		if part.Terminator != ";" {
			formatted = strings.TrimSuffix(formatted, ";")
		}
		sb.WriteString(formatted)
		if endsInLineComment(formatted, f.Opts.Dialect, f.Opts.HostSyntax) {
			// A terminator on the same line would be swallowed by the comment.
			sb.WriteString("\n")
		}
		if part.Terminator != ";" || !strings.HasSuffix(formatted, ";") {
			if strings.HasSuffix(formatted, "*/") && strings.Index("*/"+part.Terminator, part.Terminator) < 2 {
				// The mysql client looks for the delimiter inside an
				// executable comment, so with DELIMITER // the text
				// "*///" ends the comment at the "//" that starts inside
				// its "*/"; a space keeps them apart (#1049).
				sb.WriteString(" ")
			}
			sb.WriteString(part.Terminator)
		}
		sb.WriteString("\n")
	}
	return sb.String(), true, nil
}

// formatSQLUnitInfo formats one self-contained piece of SQL. The bool reports
// whether the text holds anything besides whitespace and comments.
func (f *Formatter) formatSQLUnitInfo(sql string) (string, bool, error) {
	return f.formatSQLUnitMasked(sql, true)
}

// formatSQLUnitMasked is formatSQLUnitInfo; masked allows the retry of a
// MySQL/MariaDB script whose statements parse only with their executable
// comments run (see execmask).
func (f *Formatter) formatSQLUnitMasked(sql string, masked bool) (string, bool, error) {
	// Acquire a tokenizer for the configured dialect (pooled for the default)
	tkz, releaseTkz, err := tokenizerForDialect(f.Opts.Dialect)
	if err != nil {
		return "", true, fmt.Errorf("tokenizer setup failed: %w", err)
	}
	defer releaseTkz()
	tkz.SetHostSyntax(f.Opts.HostSyntax)
	// Executable comments (/*! .. */) stay comments: format reproduces the source
	// text and must not unwrap them.
	tkz.KeepExecutableComments(true)

	// Tokenize the SQL
	tokens, err := tkz.TokenizeString(sql)
	if err != nil {
		return "", true, fmt.Errorf("tokenization failed: %w", err)
	}

	if len(tokens) == 0 {
		return "", false, nil
	}
	if !hasStatementTokens(tokens, tkz.Comments) {
		// Whitespace or comments only: there is nothing to format, and the
		// text is returned untouched (blank input as "") rather than
		// reported as a syntax error, as in gosqlx.Format. An executable
		// comment is a statement to the server, though: a DELIMITER script
		// unit holding only one (/*!40101 SET NAMES utf8 */ before its ';')
		// keeps its terminator (#1049).
		return emptyinput.FormatResult(sql), hasExecutableComment(tkz.Comments), nil
	}
	if emptyinput.OnlyTerminators(tokens) {
		// Executable comments (/*! SET x=1 */;) with only ";" around them:
		// there is no statement to render, so they are kept as written. The
		// server runs them, so they count as statement text.
		return emptyinput.FormatResult(sql), true, nil
	}
	comments := tkz.Comments

	// Parse to AST with proper error handling for memory management
	p := parserForDialect(f.Opts.Dialect)
	var parsedAST *ast.AST
	if strings.EqualFold(f.Opts.Dialect, "oracle") {
		parsedAST, err = parsehook.ParseTokensWithSource(tokens, sql, keywords.DialectOracle)
	} else {
		parsedAST, err = p.ParseFromModelTokens(tokens)
	}
	if err != nil {
		// Parser failed, no AST to release
		if masked {
			if out, ok := f.formatMaskedUnit(sql); ok {
				return out, true, nil
			}
		}
		return "", true, fmt.Errorf("parsing failed: %w", err)
	}

	// CRITICAL: Always release AST, even on formatting errors
	defer func() {
		ast.ReleaseAST(parsedAST)
	}()

	if err := checkFormattable(parsedAST, tokens, f.Opts.Dialect); err != nil {
		return "", true, err
	}

	// Configure formatter options
	if err := checkIndentSize(f.Opts.IndentSize); err != nil {
		return "", true, err
	}
	if err := config.ValidateMaxLineLength(f.Opts.MaxLine); err != nil {
		return "", true, err
	}
	indentStr := strings.Repeat(" ", f.Opts.IndentSize)
	formatterOpts := FormatterOptions{
		Indent:      indentStr,
		Compact:     f.Opts.Compact,
		UppercaseKw: f.Opts.Uppercase,
		LineWidth:   f.Opts.MaxLine,
		Dialect:     f.Opts.Dialect,
		// The SQL was parsed in the dialect it is rendered for, so it is
		// formatted as written rather than rewritten for the dialect.
		SourceDialect: f.Opts.Dialect,
		HostSyntax:    f.Opts.HostSyntax,
	}

	// Create formatter and format the AST. Comments are put back around the
	// statements they belonged to; one that cannot be put back (an optimizer
	// hint away from its statement's first keyword) refuses the whole file.
	formatter := NewSQLFormatter(formatterOpts)
	var formatted string
	if len(parsedAST.ExecuteSlash) > 0 || len(parsedAST.UnicodeIdentifiers) > 0 {
		formatted, err = formatMetadataAST(formatter, parsedAST, sql, tokens, comments)
	} else {
		// The tokens and source also matter without comments: readable
		// output keeps the line layout of bodies kept as written.
		formatted, err = formatter.FormatSource(parsedAST, sql, tokens, comments)
	}
	if err != nil {
		return "", true, fmt.Errorf("render: %w (input left unchanged)", err)
	}
	// Keyword case applies to keywords; names keep their source spelling.
	formatted = pkgformatter.RestoreSourceCaseWithSyntax(formatted, tokens, f.Opts.Dialect, f.Opts.HostSyntax)

	// Refuse output that fails verifyFormattedSQL, so format, format -i and
	// format -o do not emit or write SQL the renderer got wrong (#599). The
	// check cannot see what the parser itself drops; see verifyFormattedSQL.
	// Keyword case is semantically irrelevant, and the parser does not accept
	// every lowercase keyword sequence, so lowercase output is verified via an
	// uppercase-keyword rendering of the same tree.
	verifyText := formatted
	if !formatterOpts.UppercaseKw {
		upperOpts := formatterOpts
		upperOpts.UppercaseKw = true
		if len(parsedAST.ExecuteSlash) > 0 || len(parsedAST.UnicodeIdentifiers) > 0 {
			verifyText, err = formatMetadataAST(NewSQLFormatter(upperOpts), parsedAST, sql, tokens, comments)
		} else {
			verifyText, err = NewSQLFormatter(upperOpts).Format(parsedAST)
		}
		if err != nil {
			return "", true, fmt.Errorf("render for verification: %w", err)
		}
	}
	// verifyFormattedSQL errors are self-describing; callers add the
	// "formatting failed" prefix.
	if err := verifyFormattedSQL(parsedAST, tokens, verifyText, f.Opts.Dialect, f.Opts.HostSyntax); err != nil {
		return "", true, err
	}
	// Comments are not part of the AST, so verify them on the real output.
	if err := verifyComments(comments, formatted, f.Opts.Dialect, f.Opts.HostSyntax); err != nil {
		return "", true, err
	}

	return formatted, true, nil
}

// hasExecutableComment reports whether comments hold a MySQL/MariaDB
// executable comment (/*! ... */, /*M! ... */), whose content the server runs.
func hasExecutableComment(comments []models.Comment) bool {
	for _, c := range comments {
		if strings.HasPrefix(c.Text, "/*!") || strings.HasPrefix(c.Text, "/*M!") {
			return true
		}
	}
	return false
}

// formatSQLUnit formats one self-contained piece of SQL.
func (f *Formatter) formatSQLUnit(sql string) (string, error) {
	out, _, err := f.formatSQLUnitInfo(sql)
	return out, err
}

// endsInLineComment reports whether the last line of s ends in a -- or #
// comment, which would swallow anything written after it on that line.
func endsInLineComment(s, dialect string, host models.HostSyntax) bool {
	tkz, release, err := tokenizerForDialect(dialect)
	if err != nil {
		return false
	}
	defer release()
	tkz.SetHostSyntax(host)
	if _, err := tkz.TokenizeString(s); err != nil || len(tkz.Comments) == 0 {
		return false
	}
	last := tkz.Comments[len(tkz.Comments)-1]
	return last.Style == models.LineComment &&
		strings.HasSuffix(strings.TrimRight(s, " \t\r\n"), strings.TrimRight(last.Text, " \t\r\n"))
}

// formatMetadataAST retains source spelling and client execute lines that the
// legacy per-statement CLI renderer cannot represent on its own.
func formatMetadataAST(f *SQLFormatter, tree *ast.AST, source string, tokens []models.TokenWithSpan, comments []models.Comment) (string, error) {
	parts := make([]string, len(tree.Statements))
	for i, stmt := range tree.Statements {
		part, err := pkgformatter.FormatStatementChecked(stmt, f.style)
		if err != nil {
			return "", fmt.Errorf("format statement: %w", err)
		}
		parts[i] = pkgformatter.RestoreUnicodeIdentifiers(tree, i, part, f.style.Dialect)
	}
	layout := f.layout()
	layout.Source = source
	if len(tree.ExecuteSlash) > 0 {
		layout.Gap = "\n"
	}
	return pkgformatter.JoinASTWithComments(tree, parts, tokens, comments, layout)
}

func normalizedComment(text string) string {
	if strings.HasPrefix(text, "--") {
		text = strings.TrimSuffix(text, "\r")
	}
	return strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
}

// verifyComments requires the formatted output to contain exactly the
// comments of the input, so format -i can never delete or invent one.
func verifyComments(input []models.Comment, formatted, dialect string, host models.HostSyntax) error {
	tkz, release, err := tokenizerForDialect(dialect)
	if err != nil {
		return fmt.Errorf("tokenizer setup failed: %w", err)
	}
	defer release()
	// Executable comments (/*! .. */) stay comments: format reproduces the source
	// text and must not unwrap them.
	tkz.KeepExecutableComments(true)
	tkz.SetHostSyntax(host)
	if _, err := tkz.TokenizeString(formatted); err != nil {
		return fmt.Errorf("formatted output does not re-tokenize (formatter bug; input left unchanged): %w", err)
	}
	pool := make(map[string]int, len(input))
	for _, c := range tkz.Comments {
		pool[normalizedComment(c.Text)]++
	}
	for _, c := range input {
		if pool[normalizedComment(c.Text)] == 0 {
			return fmt.Errorf("formatted output loses the comment at line %d, column %d (formatter bug; input left unchanged)", c.Start.Line, c.Start.Column)
		}
		pool[normalizedComment(c.Text)]--
	}
	for _, n := range pool {
		if n > 0 {
			return errors.New("formatted output adds a comment (formatter bug; input left unchanged)")
		}
	}
	return nil
}

// verifyFormattedSQL re-parses formatted with the same dialect and checks
// that it yields the same number of statements, the same AST.SQL(), the same
// canonical pkg/formatter rendering of each statement, and the same string
// literal values and quoted identifiers as the input tokens.
//
// SQL() is compared case-insensitively because some nodes (e.g. set operation
// operators) keep the source keyword case. The per-statement rendering covers
// statements without a SQL() method (e.g. ALTER), which AST.SQL() skips. The
// token comparison covers what neither can see: identifiers carry no quoting
// in the AST, and string literals are re-escaped by the renderer.
//
// This is a consistency check between the input's parse and the output's
// parse. Anything the parser itself drops (comments, clauses it skips) is
// absent from both and is not detected.
func verifyFormattedSQL(original *ast.AST, inputTokens []models.TokenWithSpan, formatted, dialect string, host models.HostSyntax) error {
	tkz, release, err := tokenizerForDialect(dialect)
	if err != nil {
		return fmt.Errorf("tokenizer setup failed: %w", err)
	}
	defer release()
	// Executable comments (/*! .. */) stay comments: format reproduces the source
	// text and must not unwrap them.
	tkz.KeepExecutableComments(true)
	tkz.SetHostSyntax(host)

	tokens, err := tkz.TokenizeString(formatted)
	if err != nil {
		return fmt.Errorf("formatted output does not re-tokenize (formatter bug; input left unchanged): %w", err)
	}
	if err := checkQuotedTokens(inputTokens, tokens, dialect); err != nil {
		return err
	}
	if err := checkMySQLDoubleQuotes(inputTokens, tokens, dialect); err != nil {
		return err
	}
	reparsed, err := parserForDialect(dialect).ParseFromModelTokens(tokens)
	if err != nil {
		return fmt.Errorf("formatted output does not re-parse (formatter bug; input left unchanged): %w", err)
	}
	defer ast.ReleaseAST(reparsed)

	if got, want := len(reparsed.Statements), len(original.Statements); got != want {
		return fmt.Errorf("formatted output has %d statements, input has %d (formatter bug; input left unchanged)", got, want)
	}
	if !strings.EqualFold(original.SQL(), reparsed.SQL()) {
		return errors.New("formatted output changes the query (formatter bug; input left unchanged)")
	}
	canonical := NewSQLFormatter(FormatterOptions{Compact: true, UppercaseKw: true, Dialect: dialect, SourceDialect: dialect, HostSyntax: host}).style
	for i, stmt := range original.Statements {
		want, err := pkgformatter.FormatStatementChecked(stmt, canonical)
		if err != nil {
			return fmt.Errorf("cannot format original statement %d: %w", i+1, err)
		}
		got, err := pkgformatter.FormatStatementChecked(reparsed.Statements[i], canonical)
		if err != nil {
			return fmt.Errorf("cannot format reparsed statement %d: %w", i+1, err)
		}
		if !strings.EqualFold(want, got) {
			return fmt.Errorf("formatted output changes statement %d (formatter bug; input left unchanged)", i+1)
		}
	}
	return nil
}

// checkQuotedTokens compares the quoted tokens of the input and of the
// formatted output. Every string literal value of the input must appear in
// the output, so a literal the renderer re-escapes for another dialect (e.g.
// doubled backslashes where a backslash is not an escape) is refused. Every
// quoted identifier of the input must either appear quoted in the output or
// mean the same identifier bare (see bareWords.safe); the AST does not record
// quoting, so the renderer writes most identifiers bare.
func checkQuotedTokens(input, output []models.TokenWithSpan, dialect string) error {
	bw, release, err := newBareWords(dialect)
	if err != nil {
		return fmt.Errorf("tokenizer setup failed: %w", err)
	}
	defer release()

	input = mergeAdjacentStrings(input, dialect)
	output = mergeAdjacentStrings(output, dialect)

	pool := make(map[string]int)
	for _, t := range output {
		if isStringLiteralToken(t.Token) || bw.isQuotedIdent(t.Token) {
			pool[t.Token.Value]++
		}
	}
	for i, t := range input {
		if !isStringLiteralToken(t.Token) || isStringAlias(input, i, dialect) {
			continue
		}
		if pool[t.Token.Value] == 0 {
			return fmt.Errorf("formatted output changes the string literal at line %d, column %d (formatter bug; input left unchanged)", t.Start.Line, t.Start.Column)
		}
		pool[t.Token.Value]--
	}
	for i, t := range input {
		if !bw.isQuotedIdent(t.Token) && !isStringAlias(input, i, dialect) {
			continue
		}
		v := t.Token.Value
		if pool[v] > 0 {
			pool[v]--
			continue
		}
		if !bw.safe(v) {
			return fmt.Errorf("formatted output drops the quotes of identifier %q (formatter bug; input left unchanged)", v)
		}
	}
	return nil
}

// isStringAlias reports whether toks[i] is a string literal that names a
// column, as in "SELECT a AS 'x'" or "SELECT a 'x'" (MySQL, MariaDB, SQLite,
// SQL Server). The parser reads
// it as the alias x, the same as the delimited name, so the formatter writes
// it as a name rather than as a string.
func isStringAlias(toks []models.TokenWithSpan, i int, dialect string) bool {
	switch strings.ToLower(dialect) {
	case "mysql", "mariadb", "sqlite", "sqlserver":
	default:
		return false
	}
	t := toks[i].Token
	if i == 0 || (t.Type != models.TokenTypeString && t.Type != models.TokenTypeSingleQuotedString) {
		return false
	}
	prev := toks[i-1].Token
	if prev.Type == models.TokenTypeAs {
		return true
	}
	// Implicit form, SELECT id 'name': the string follows a token that can
	// end a select item (a name, a closing parenthesis or a number). A
	// character set introducer such as _utf8 'x' is a literal prefix.
	switch prev.Type {
	case models.TokenTypeRParen, models.TokenTypeNumber:
		return true
	case models.TokenTypeIdentifier:
		return !strings.HasPrefix(prev.Value, "_")
	}
	return false
}

// mergeAdjacentStrings returns toks with each run of adjacent single-quoted
// string tokens merged into one token, for the dialects whose parser reads
// 'a' 'b' as the literal 'ab' (MySQL, MariaDB, PostgreSQL). The formatter
// writes the merged literal, which means the same. Other dialects, and toks
// without such a run, are returned as they are.
func mergeAdjacentStrings(toks []models.TokenWithSpan, dialect string) []models.TokenWithSpan {
	switch strings.ToLower(dialect) {
	case "mysql", "mariadb", "postgresql", "postgres":
	default:
		return toks
	}
	plain := func(t models.Token) bool {
		return t.Type == models.TokenTypeString || t.Type == models.TokenTypeSingleQuotedString
	}
	var out []models.TokenWithSpan
	for i := 0; i < len(toks); i++ {
		if !plain(toks[i].Token) || i+1 >= len(toks) || !plain(toks[i+1].Token) {
			if out != nil {
				out = append(out, toks[i])
			}
			continue
		}
		if out == nil {
			out = append(make([]models.TokenWithSpan, 0, len(toks)), toks[:i]...)
		}
		merged := toks[i]
		var sb strings.Builder
		sb.WriteString(merged.Token.Value)
		for i+1 < len(toks) && plain(toks[i+1].Token) {
			i++
			sb.WriteString(toks[i].Token.Value)
		}
		merged.Token.Value = sb.String()
		out = append(out, merged)
	}
	if out == nil {
		return toks
	}
	return out
}

// checkMySQLDoubleQuotes requires MySQL/MariaDB output to keep exactly the
// input's double-quoted tokens. MySQL reads "..." as a string literal unless
// ANSI_QUOTES is set, while the parser treats it as an identifier, so the
// round-trip check alone misses two meaning changes: a string written bare
// (WHERE name = "bob" -> WHERE name = bob, a column reference) and an
// identifier newly written in ANSI quotes (`select` -> "select", a string).
// Input that uses a double-quoted name where a string cannot appear (a
// qualifier such as "users"."id", or a table after FROM/JOIN/INTO/UPDATE/
// TABLE) is ANSI_QUOTES-style SQL, where "..." is an identifier, so it is
// not checked.
func checkMySQLDoubleQuotes(input, output []models.TokenWithSpan, dialect string) error {
	if d := strings.ToLower(dialect); d != "mysql" && d != "mariadb" {
		return nil
	}
	if usesANSIQuotes(input) {
		return nil
	}
	pool := make(map[string]int)
	for _, t := range output {
		if t.Token.Quote == '"' {
			pool[t.Token.Value]++
		}
	}
	for _, t := range input {
		if t.Token.Quote != '"' {
			continue
		}
		if pool[t.Token.Value] == 0 {
			return fmt.Errorf("formatted output drops the double quotes at line %d, column %d, which %s reads as a string (formatter limitation; input left unchanged)", t.Start.Line, t.Start.Column, dialect)
		}
		pool[t.Token.Value]--
	}
	// Report the first offending name by its position in the output, so the
	// message does not depend on map iteration order.
	for _, t := range output {
		if t.Token.Quote != '"' {
			continue
		}
		if v := t.Token.Value; pool[v] > 0 {
			return fmt.Errorf("formatted output writes %q in ANSI double quotes, which %s reads as a string unless ANSI_QUOTES is set (formatter limitation; input left unchanged)", v, dialect)
		}
	}
	return nil
}

// usesANSIQuotes reports whether toks use a double-quoted token as a name in
// a position where MySQL cannot accept a string: next to a '.', or right
// after FROM, JOIN, INTO, UPDATE or TABLE.
func usesANSIQuotes(toks []models.TokenWithSpan) bool {
	for i, t := range toks {
		if t.Token.Quote != '"' {
			continue
		}
		if i+1 < len(toks) && toks[i+1].Token.Value == "." {
			return true
		}
		if i > 0 {
			prev := toks[i-1].Token
			if prev.Value == "." {
				return true
			}
			switch strings.ToUpper(prev.Value) {
			case "FROM", "JOIN", "INTO", "UPDATE", "TABLE":
				return true
			}
		}
	}
	return false
}

// isStringLiteralToken reports whether tok is a string literal of any form.
// Double-quoted strings are treated as identifiers (see bareWords.isQuotedIdent).
func isStringLiteralToken(tok models.Token) bool {
	switch tok.Type {
	case models.TokenTypeString, models.TokenTypeSingleQuotedString,
		models.TokenTypeTripleSingleQuotedString, models.TokenTypeTripleDoubleQuotedString,
		models.TokenTypeDollarQuotedString, models.TokenTypeByteStringLiteral,
		models.TokenTypeNationalStringLiteral, models.TokenTypeEscapedStringLiteral,
		models.TokenTypeUnicodeStringLiteral, models.TokenTypeHexStringLiteral:
		return true
	}
	return tok.Quote == '\'' || tok.Quote == 'N'
}

// bareWords classifies identifiers for one dialect, memoizing the tokenizer
// round trip that tells keywords from plain identifiers.
type bareWords struct {
	dialect string
	tkz     *tokenizer.Tokenizer
	memo    map[string]bool
}

func newBareWords(dialect string) (*bareWords, func(), error) {
	tkz, release, err := tokenizerForDialect(dialect)
	if err != nil {
		return nil, nil, err
	}
	// Executable comments (/*! .. */) stay comments: format reproduces the source
	// text and must not unwrap them.
	tkz.KeepExecutableComments(true)
	return &bareWords{dialect: dialect, tkz: tkz, memo: make(map[string]bool)}, release, nil
}

// isQuotedIdent reports whether tok is a quoted identifier: a double-quoted
// or bracketed token, or an identifier whose value cannot be a bare word. The
// tokenizer does not record backtick quoting, so a backtick identifier is
// recognized by the latter (e.g. `select`, `a b`); one that is a plain bare
// word (`users`) is indistinguishable and harmless to unquote.
func (b *bareWords) isQuotedIdent(tok models.Token) bool {
	if tok.Type == models.TokenTypeSingleQuotedString || tok.Type == models.TokenTypeTripleDoubleQuotedString {
		// BigQuery "..." is a string literal whose Quote is '"'.
		return false
	}
	if tok.Type == models.TokenTypeDoubleQuotedString {
		return true
	}
	switch tok.Quote {
	case '"', '`', '[':
		return true
	}
	if tok.Word != nil && tok.Word.QuoteStyle != 0 {
		return true
	}
	return tok.Type == models.TokenTypeIdentifier && !b.isBareWord(tok.Value)
}

// safe reports whether the quoted identifier v names the same identifier when
// written bare: it must be a bare word (see isBareWord) and survive the
// dialect's case folding (PostgreSQL and the default dialect fold bare
// identifiers to lowercase, Oracle and Snowflake to uppercase).
func (b *bareWords) safe(v string) bool {
	if !b.isBareWord(v) {
		return false
	}
	switch b.dialect {
	case "", "postgresql":
		return v == strings.ToLower(v)
	case "oracle", "snowflake":
		return v == strings.ToUpper(v)
	}
	return true
}

// isBareWord reports whether v is an ASCII word ([A-Za-z_][A-Za-z0-9_]*) that
// the dialect's tokenizer reads back as a plain identifier, i.e. not a
// keyword.
func (b *bareWords) isBareWord(v string) bool {
	if ok, seen := b.memo[v]; seen {
		return ok
	}
	ok := asciiWord(v) && b.tokenizesAsIdentifier(v)
	b.memo[v] = ok
	return ok
}

func asciiWord(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c == '_', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

func (b *bareWords) tokenizesAsIdentifier(v string) bool {
	toks, err := b.tkz.TokenizeString(v)
	if err != nil {
		return false
	}
	n := 0
	for _, t := range toks {
		if t.Token.Type == models.TokenTypeEOF {
			continue
		}
		n++
		if n > 1 || t.Token.Type != models.TokenTypeIdentifier || t.Token.Value != v {
			return false
		}
	}
	return n == 1
}

// FormatterFlags represents CLI flags for formatter command
type FormatterFlags struct {
	InPlace    bool
	IndentSize int
	Uppercase  bool
	Compact    bool
	Check      bool
	MaxLine    int
	Verbose    bool
	Output     string
	Dialect    string
}

// FormatterOptionsFromConfig creates CLIFormatterOptions from config and CLI flags
func FormatterOptionsFromConfig(cfg *config.Config, flagsChanged map[string]bool, flags FormatterFlags) CLIFormatterOptions {
	opts := CLIFormatterOptions{
		IndentSize:  cfg.Format.Indent,
		Uppercase:   cfg.Format.UppercaseKeywords,
		Compact:     cfg.Format.Compact,
		MaxLine:     cfg.Format.MaxLineLength,
		MaxFileSize: cfg.Validation.Security.MaxFileSize,
		Verbose:     cfg.Output.Verbose,
	}

	// Override with CLI flags if explicitly set
	if flagsChanged["in-place"] {
		opts.InPlace = flags.InPlace
	}
	if flagsChanged["indent"] {
		opts.IndentSize = flags.IndentSize
	}
	if flagsChanged["uppercase"] || flagsChanged["no-uppercase"] {
		opts.Uppercase = flags.Uppercase
	}
	if flagsChanged["compact"] {
		opts.Compact = flags.Compact
	}
	if flagsChanged["check"] {
		opts.Check = flags.Check
	}
	if flagsChanged["max-line"] {
		opts.MaxLine = flags.MaxLine
	}
	if flagsChanged["verbose"] {
		opts.Verbose = flags.Verbose
	}
	if flagsChanged["output"] {
		opts.Output = flags.Output
	}
	if flagsChanged["dialect"] {
		opts.Dialect = flags.Dialect
	}

	return opts
}

// checkFormattable refuses parse results the CLI cannot rewrite faithfully, so
// format, format -i and format -o leave such input unchanged.
//
// UnsupportedStatement is rendered as a comment, so it is refused by type.
// DescribeStatement keeps its keyword and object kind (DESC TABLE, DESCRIBE
// STAGE, ...) and renders faithfully. As a general guard, a parse
// with more statements than the input can hold means the parser split a
// statement, which re-parsing the output cannot detect. The input holds at
// most one statement per semicolon-separated segment; T-SQL statements may
// also end without ';', so for SQL Server the bound also counts GO lines and
// the words a statement can start with (see tsqlStatementBound).
func checkFormattable(tree *ast.AST, tokens []models.TokenWithSpan, dialect ...string) error {
	if err := pkgformatter.CheckNameDelimiters(tree); err != nil {
		return err
	}
	for _, stmt := range tree.Statements {
		if _, ok := stmt.(*ast.UnsupportedStatement); ok {
			return fmt.Errorf("unsupported statement type: %T (input left unchanged)", stmt)
		}
	}
	bound, unit := 0, "semicolon-separated"
	if len(dialect) > 0 && isSQLServerName(dialect[0]) {
		bound, unit = tsqlStatementBound(tokens), "possible T-SQL"
	} else {
		bound = statementSegments(tokens)
		if len(dialect) > 0 && strings.EqualFold(dialect[0], "oracle") && len(tree.ExecuteSlash) > 0 {
			bound = oracleStatementSegments(tokens)
		}
	}
	if got := len(tree.Statements); got > bound {
		return fmt.Errorf("input parses as %d statements but has %d %s statements (input left unchanged)", got, bound, unit)
	}
	return nil
}

func isSQLServerName(d string) bool {
	switch strings.ToLower(d) {
	case "sqlserver", "mssql", "tsql":
		return true
	}
	return false
}

// statementSegments counts the non-empty runs of tokens between semicolons,
// ignoring EOF, i.e. the most statements the input can legitimately hold
// outside SQL Server.
func statementSegments(tokens []models.TokenWithSpan) int {
	segs := 0
	inSeg := false
	for i := range tokens {
		switch tokens[i].Token.Type {
		case models.TokenTypeSemicolon:
			inSeg = false
		case models.TokenTypeEOF:
		default:
			if !inSeg {
				segs++
				inSeg = true
			}
		}
	}
	return segs
}

// oracleStatementSegments also counts SQL*Plus execute lines as boundaries.
// It is used only after the source-aware parser identified execute commands.
func oracleStatementSegments(tokens []models.TokenWithSpan) int {
	segs, inSeg := 0, false
	for i, tok := range tokens {
		slash := tok.Token.Type == models.TokenTypeDiv && tok.Start.Line > 0 &&
			(i == 0 || tokens[i-1].End.Line < tok.Start.Line) &&
			(i+1 == len(tokens) || tokens[i+1].Token.Type == models.TokenTypeEOF || tokens[i+1].Start.Line > tok.End.Line)
		if tok.Token.Type == models.TokenTypeSemicolon || slash {
			inSeg = false
		} else if tok.Token.Type != models.TokenTypeEOF && !inSeg {
			segs++
			inSeg = true
		}
	}
	return segs
}

// tsqlStartWords are the words a T-SQL statement can start with when it
// follows another one without ';'. It must cover every word the SQL Server
// parser starts a statement at (its implicit statement starts and the
// statement keywords); a missing word makes the guard refuse valid input,
// never accept a split statement.
var tsqlStartWords = map[string]bool{
	"SELECT": true, "INSERT": true, "UPDATE": true, "DELETE": true, "MERGE": true,
	"WITH": true, "CREATE": true, "ALTER": true, "DROP": true, "TRUNCATE": true,
	"DECLARE": true, "SET": true, "EXEC": true, "EXECUTE": true, "IF": true,
	"ELSE": true, "WHILE": true, "BEGIN": true, "END": true, "PRINT": true,
	"THROW": true, "RAISERROR": true, "WAITFOR": true, "RETURN": true, "USE": true,
	"DBCC": true, "COMMIT": true, "ROLLBACK": true, "SAVE": true, "GRANT": true,
	"REVOKE": true, "DENY": true, "GOTO": true, "BREAK": true, "CONTINUE": true,
	"OPEN": true, "CLOSE": true, "FETCH": true, "DEALLOCATE": true, "BULK": true,
	"BACKUP": true, "RESTORE": true, "CHECKPOINT": true, "KILL": true,
	"RECONFIGURE": true, "SHUTDOWN": true, "REVERT": true,
	"ENABLE": true, "DISABLE": true, "VALUES": true, "EXPLAIN": true, "SHOW": true,
	"DESCRIBE": true, "CALL": true, "REPLACE": true,
}

// tsqlStatementBound returns the most statements a SQL Server script can
// hold: one per run of tokens between semicolons and GO lines, one per GO
// line (a retained BatchSeparator is itself an AST statement), and one more
// per word inside a run that can start a statement (tsqlStartWords), since
// T-SQL statements need no ';' between them.
func tsqlStatementBound(tokens []models.TokenWithSpan) int {
	bound := 0
	inSeg := false
	for i := 0; i < len(tokens); i++ {
		if next, ok := batch.End(tokens, i); ok {
			bound++
			inSeg = false
			i = next - 1
			continue
		}
		tok := &tokens[i]
		switch tok.Token.Type {
		case models.TokenTypeSemicolon:
			inSeg = false
		case models.TokenTypeEOF:
		default:
			if !inSeg {
				bound++
				inSeg = true
			} else if tsqlMayStartStatement(tokens, i) {
				bound++
			}
		}
	}
	return bound
}

// tsqlMayStartStatement reports whether tokens[i] is an unquoted word in
// tsqlStartWords that is not part of a qualified name.
func tsqlMayStartStatement(tokens []models.TokenWithSpan, i int) bool {
	tok := &tokens[i].Token
	if tok.Quote != 0 || tok.Value == "" || len(tok.Value) > len("RECONFIGURE") {
		return false
	}
	switch tok.Type {
	case models.TokenTypeString, models.TokenTypeSingleQuotedString, models.TokenTypeDoubleQuotedString,
		models.TokenTypeNumber, models.TokenTypePlaceholder:
		return false
	}
	if i > 0 && tokens[i-1].Token.Type == models.TokenTypePeriod {
		return false
	}
	return tsqlStartWords[strings.ToUpper(tok.Value)]
}
