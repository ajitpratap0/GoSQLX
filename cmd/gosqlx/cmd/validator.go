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
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/cmdutil"
	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/config"
	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/output"
	"github.com/ajitpratap0/GoSQLX/internal/jinja"
	pkgerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// ValidatorOptions contains configuration for the SQL validator.
//
// Controls validation behavior including recursion, output modes, and dialect.
//
// Fields:
//   - Recursive: Process directories recursively
//   - Pattern: File pattern for recursive processing (default: "*.sql")
//   - Quiet: Suppress output (exit code only)
//   - ShowStats: Display performance statistics
//   - Dialect: SQL dialect for validation (postgresql, mysql, etc.)
//   - StrictMode: Fail when a statement was accepted but not fully checked
//   - Verbose: Enable verbose output with debugging information
//   - MaxFileSize: Largest file to read, in bytes (0 means 10MB)
type ValidatorOptions struct {
	Recursive bool
	Pattern   string
	Quiet     bool
	ShowStats bool
	Dialect   string
	Jinja     bool
	// HostSyntax is read besides Dialect (--params).
	HostSyntax  models.HostSyntax
	StrictMode  bool
	Verbose     bool
	MaxFileSize int64
}

// Validator provides SQL validation functionality with injectable output.
//
// The Validator is designed for testability with injectable I/O writers
// and separated validation logic from command-line concerns.
//
// Fields:
//   - Out: Output writer for success messages (default: os.Stdout)
//   - Err: Error writer for error messages (default: os.Stderr)
//   - Opts: Validation options and configuration
//
// Thread Safety:
//
//	Validator instances are not thread-safe. Create separate instances
//	for concurrent validation or use appropriate synchronization.
//
// Example:
//
//	validator := NewValidator(os.Stdout, os.Stderr, ValidatorOptions{
//	    Recursive: true,
//	    Pattern:   "*.sql",
//	    ShowStats: true,
//	})
//	result, err := validator.Validate([]string{"./queries"})
//	if err != nil {
//	    log.Fatal(err)
//	}
//	if result.InvalidFiles > 0 {
//	    os.Exit(1)
//	}
type Validator struct {
	Out  io.Writer
	Err  io.Writer
	Opts ValidatorOptions
}

// NewValidator creates a new Validator with the given options.
//
// Constructs a Validator instance with specified I/O writers and options.
// This is the primary way to create a Validator for both CLI and programmatic use.
//
// Parameters:
//   - out: Output writer for success messages and results
//   - err: Error writer for error messages and diagnostics
//   - opts: Validation options controlling behavior
//
// Returns:
//   - *Validator ready for validation operations
//
// Example:
//
//	// CLI usage
//	validator := NewValidator(os.Stdout, os.Stderr, opts)
//
//	// Testing usage with buffers
//	var outBuf, errBuf bytes.Buffer
//	validator := NewValidator(&outBuf, &errBuf, ValidatorOptions{Quiet: true})
//	result, _ := validator.Validate([]string{"test.sql"})
//	assert.Equal(t, 1, result.ValidFiles)
//
// NewValidator creates a new Validator with the given options
func NewValidator(out, err io.Writer, opts ValidatorOptions) *Validator {
	return &Validator{
		Out:  out,
		Err:  err,
		Opts: opts,
	}
}

// Validate validates the given SQL files or patterns.
//
// This is the main validation entry point that processes file arguments,
// expands patterns, and validates each file using the GoSQLX parser.
//
// The method:
//  1. Expands file arguments (globs, directories, individual files)
//  2. Validates each file using tokenizer and parser
//  3. Collects results and statistics
//  4. Outputs progress and errors (unless quiet mode)
//  5. Returns comprehensive validation results
//
// Parameters:
//   - args: Array of file paths, glob patterns, or directory paths
//
// Returns:
//   - *ValidationResult: Comprehensive validation results
//   - error: If argument expansion fails or no files found
//
// The returned ValidationResult contains:
//   - TotalFiles, ValidFiles, InvalidFiles counts
//   - Individual file results with errors
//   - Performance statistics (duration, throughput)
//
// Exit code handling (caller responsibility):
//   - 0 if all files valid (InvalidFiles == 0)
//   - 1 if any files invalid (InvalidFiles > 0)
//
// Example:
//
//	validator := NewValidator(os.Stdout, os.Stderr, ValidatorOptions{
//	    ShowStats: true,
//	})
//	result, err := validator.Validate([]string{"queries/*.sql", "migrations/"})
//	if err != nil {
//	    log.Fatalf("Validation failed: %v", err)
//	}
//	if result.InvalidFiles > 0 {
//	    fmt.Fprintf(os.Stderr, "Found %d invalid files\n", result.InvalidFiles)
//	    os.Exit(1)
//	}
//
// Validate validates the given SQL files or patterns
func (v *Validator) Validate(args []string) (*output.ValidationResult, error) {
	startTime := time.Now()

	// Expand file arguments (glob patterns, directories, etc.)
	files, err := v.expandFileArgs(args)
	if err != nil {
		return nil, fmt.Errorf("failed to expand file arguments: %w", err)
	}

	if len(files) == 0 {
		return nil, fmt.Errorf("no SQL files found matching the specified patterns")
	}

	result := &output.ValidationResult{
		Files: make([]output.FileValidationResult, 0, len(files)),
	}

	// Validate each file
	for _, file := range files {
		fileResult := v.validateFile(file)
		result.Files = append(result.Files, fileResult)
		result.TotalFiles++
		result.TotalBytes += fileResult.Size

		if fileResult.Error != nil {
			if !v.Opts.Quiet {
				fmt.Fprintf(v.Err, "❌ %s: %v\n", file, fileResult.Error) // #nosec G705
			}
			result.InvalidFiles++
			continue
		}

		if fileResult.Valid {
			if !v.Opts.Quiet {
				fmt.Fprintf(v.Out, "✅ %s: %s\n", file, validMessage(fileResult.Unchecked)) // #nosec G705
			}
			result.ValidFiles++
		} else {
			if !v.Opts.Quiet {
				fmt.Fprintf(v.Out, "❌ %s: Invalid SQL\n", file) // #nosec G705
			}
			result.InvalidFiles++
		}
	}

	result.Duration = time.Since(startTime)

	// Display statistics if requested
	if v.Opts.ShowStats {
		v.displayStats(result)
	}

	return result, nil
}

// validateFile validates a single SQL file or direct SQL input
func (v *Validator) validateFile(filename string) output.FileValidationResult {
	result := output.FileValidationResult{
		Path: filename,
	}

	// Use robust input detection with security checks
	inputResult, err := DetectAndReadInputLimit(filename, v.Opts.MaxFileSize)
	if err != nil {
		// Special handling for empty files - they're considered valid
		if errors.Is(err, ErrEmptyFile) {
			result.Valid = true
			result.Size = 0
			return result
		}
		// Map file path errors to "file access validation failed" for consistency
		if strings.Contains(err.Error(), "file not found") || strings.Contains(err.Error(), "security validation failed") {
			result.Error = fmt.Errorf("file access validation failed: %w", err)
		} else {
			result.Error = fmt.Errorf("input processing failed: %w", err)
		}
		return result
	}

	return v.validateData(filename, inputResult.Content)
}

// ValidateInput validates in-memory content (for example stdin) and reports
// it under the display name name instead of a file path.
func (v *Validator) ValidateInput(name string, data []byte) *output.ValidationResult {
	start := time.Now()
	fileResult := v.validateData(name, data)
	result := &output.ValidationResult{
		Files:      []output.FileValidationResult{fileResult},
		TotalFiles: 1,
		TotalBytes: fileResult.Size,
	}
	switch {
	case fileResult.Error != nil:
		if !v.Opts.Quiet {
			fmt.Fprintf(v.Err, "❌ %s: %v\n", name, fileResult.Error) // #nosec G705
		}
		result.InvalidFiles++
	case fileResult.Valid:
		if !v.Opts.Quiet {
			fmt.Fprintf(v.Out, "✅ %s: %s\n", name, validMessage(fileResult.Unchecked)) // #nosec G705
		}
		result.ValidFiles++
	default:
		if !v.Opts.Quiet {
			fmt.Fprintf(v.Out, "❌ %s: Invalid SQL\n", name) // #nosec G705
		}
		result.InvalidFiles++
	}
	result.Duration = time.Since(start)
	if v.Opts.ShowStats {
		v.displayStats(result)
	}
	return result
}

// validateData validates the content of one input. Content with no
// statements (empty, whitespace or only comments) is valid.
//
// The whole content is parsed first, so errors carry exact positions. Only
// when that fails is the content split into statements (SplitStatements: GO
// batches, DELIMITER scripts, procedural bodies) and each statement checked
// on its own: a script the parser accepts statement by statement is valid, and
// a file past the tokenizer's token limit is validated without it.
func (v *Validator) validateData(name string, data []byte) (result output.FileValidationResult) {
	defer func() { result.SetUTF16Columns(data) }()
	result = output.FileValidationResult{Path: name, Size: int64(len(data))}
	if len(data) == 0 {
		result.Valid = true
		return result
	}

	if v.Opts.Jinja {
		t, err := jinja.Parse(string(data))
		if err != nil {
			result.Error = err
			return result
		}
		base := result
		err = t.Resolve(func(s string) error {
			result = v.validateSQL(base, s)
			return result.Error
		})
		if err != nil {
			result = base
			result.Error = err
		}
		return result
	}
	return v.validateSQL(result, string(data))
}

func (v *Validator) validateSQL(result output.FileValidationResult, sql string) output.FileValidationResult {
	empty, unchecked, wholeErr := v.checkSQL(sql, 0, 0)
	if empty || wholeErr == nil {
		return v.accept(result, unchecked)
	}

	if ok, unchecked, stmtErr := v.checkStatements(sql); ok {
		return v.accept(result, unchecked)
	} else if stmtErr != nil && isTokenLimitError(wholeErr) {
		// The whole-file error only says the file is too big to read at once.
		result.Error = stmtErr
		return result
	}
	result.Error = wholeErr
	return result
}

// accept marks result valid, recording the statements that were accepted
// without being fully checked. In strict mode such statements fail the file.
func (v *Validator) accept(result output.FileValidationResult, unchecked []output.UncheckedStatement) output.FileValidationResult {
	result.Unchecked = unchecked
	if v.Opts.StrictMode && len(unchecked) > 0 {
		result.Error = fmt.Errorf("strict mode: %s: %w", output.UncheckedNote(unchecked), output.ErrUncheckedStrict)
		return result
	}
	result.Valid = true
	return result
}

// validMessage is the text for a valid input: "Valid SQL", with a note when
// some statement was accepted without being fully checked.
func validMessage(unchecked []output.UncheckedStatement) string {
	if len(unchecked) == 0 {
		return "Valid SQL"
	}
	return "Valid SQL (" + output.UncheckedNote(unchecked) + ")"
}

// uncheckedOf lists the statements of tree that were kept as verbatim text,
// with lines shifted by lineOffset (the line before src starts in its file).
// colOffset is the number of columns src starts after the beginning of its
// first line; it shifts only positions on that first line.
func uncheckedOf(tree *ast.AST, lineOffset, colOffset int) []output.UncheckedStatement {
	found := tree.UncheckedStatements()
	if len(found) == 0 {
		return nil
	}
	out := make([]output.UncheckedStatement, 0, len(found))
	for _, u := range found {
		col := u.Pos.Column
		if u.Pos.Line == 1 {
			col += colOffset
		}
		out = append(out, output.UncheckedStatement{Line: u.Pos.Line + lineOffset, Column: col, Kind: u.Kind, Procedural: u.Procedural})
	}
	return out
}

// checkSQL tokenizes and parses src as one unit. empty reports that src holds
// no statements. unchecked lists the statements accepted as verbatim text,
// with lines shifted by lineOffset.
func (v *Validator) checkSQL(src string, lineOffset, colOffset int) (empty bool, unchecked []output.UncheckedStatement, err error) {
	// Use pooled tokenizer for performance with dialect support
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)

	// Configure dialect if specified
	if v.Opts.Dialect != "" {
		tkz.SetDialect(keywords.SQLDialect(v.Opts.Dialect))
	}
	tkz.SetHostSyntax(v.Opts.HostSyntax)

	tokens, err := tkz.TokenizeString(src)
	if err != nil {
		return false, nil, earliestTokenizeError(src, v.Opts.Dialect, v.Opts.HostSyntax, err)
	}
	if !hasStatementTokens(tokens, tkz.Comments) {
		return true, nil, nil
	}

	// Parse to validate syntax with proper error handling for memory management
	p := parser.NewParser(parser.WithDialect(v.Opts.Dialect))
	astObj, err := p.ParseFromModelTokens(tokens)
	if err != nil {
		return false, nil, fmt.Errorf("parsing failed: %w", err)
	}

	unchecked = uncheckedOf(astObj, lineOffset, colOffset)
	// CRITICAL: Always release AST
	ast.ReleaseAST(astObj)
	return false, unchecked, nil
}

// earliestTokenizeError reports a lexical error found in a whole script. A
// syntax error in a complete statement before the bad token comes first in
// the file, so it is reported instead (the same rule as parser.Validate).
func earliestTokenizeError(src, dialect string, host models.HostSyntax, tokErr error) error {
	var verr error
	if dialect != "" || host != 0 {
		verr = parser.ValidateWithSyntax(src, keywords.SQLDialect(dialect), host)
	} else {
		verr = parser.Validate(src)
	}
	if verr != nil && !causedByTokenizer(verr) {
		return fmt.Errorf("parsing failed: %w", verr)
	}
	return fmt.Errorf("tokenization failed: %w", tokErr)
}

// causedByTokenizer reports whether err wraps a tokenizer (E1xxx) error.
func causedByTokenizer(err error) bool {
	for ; err != nil; err = errors.Unwrap(err) {
		var e *pkgerrors.Error
		if errors.As(err, &e) && strings.HasPrefix(string(e.Code), "E1") {
			return true
		}
	}
	return false
}

// statementError prefixes err, found by checkSQL in seg, with the number and
// start line of the statement. seg starts at line and col (0-based) of src; the
// statement starts after the whitespace that seg begins with. The position in
// err counts from the start of seg, so it is moved to the position in src that
// an error found in the whole script has.
func statementError(src, seg string, number, line, col int, err error) error {
	blank := seg[:len(seg)-len(strings.TrimLeftFunc(seg, unicode.IsSpace))]
	start := line + strings.Count(blank, "\n")

	var e *pkgerrors.Error
	if errors.As(err, &e) && e.Location.Line > 0 {
		// checkSQL puts only a prefix such as "parsing failed: " before e.
		if prefix, ok := strings.CutSuffix(err.Error(), e.Error()); ok {
			moved := *e
			if e.Location.Line == 1 {
				if line == 1 && col > 0 && strings.HasPrefix(src, "\ufeff") {
					col -= len("\ufeff") // the tokenizer gives a byte order mark no columns
				}
				moved.Location.Column += col
			}
			moved.Location.Line += line - 1
			if e.Context != nil && e.Context.SQL != "" {
				// The excerpt in the message is cut out of this text at Location.
				moved = *moved.WithContext(src, e.Context.HighlightLen)
			}
			err = fmt.Errorf("%s%w", prefix, &moved)
		}
	}
	return fmt.Errorf("statement %d (starting at line %d): %w", number, start, err)
}

// checkStatements validates src statement by statement. ok is true when src
// holds at least one statement and every statement is valid. Otherwise err is
// the first failing statement's error, prefixed with its number and start
// line.
func (v *Validator) checkStatements(src string) (ok bool, unchecked []output.UncheckedStatement, err error) {
	segments := gosqlx.SplitStatements(src, v.Opts.Dialect)
	checked := 0
	cursor := 0
	pos := scriptPos{src: src, line: 1}
	for _, seg := range segments {
		trimmed := strings.TrimSpace(seg)
		if trimmed == "" {
			continue
		}
		at := strings.Index(src[cursor:], seg)
		line, col := 1, 0
		if at >= 0 {
			line, col = pos.advance(cursor + at)
			cursor += at + len(seg)
		}
		empty, segUnchecked, segErr := v.checkSQL(seg, line-1, col)
		if segErr != nil {
			return false, nil, statementError(src, seg, checked+1, line, col, segErr)
		}
		if !empty {
			checked++
		}
		unchecked = append(unchecked, segUnchecked...)
	}
	return checked > 0, unchecked, nil
}

// scriptPos tracks the line and column of an offset that only moves forward
// through src. Each advance scans just the bytes since the previous offset, so
// locating every statement of a script takes linear time in total.
type scriptPos struct {
	src       string
	off       int // offset reached so far
	line      int // 1-based line of off
	lineStart int // offset at which that line starts
}

// advance moves to offset off, which must not be before the current one, and
// returns its 1-based line and its 0-based byte column.
func (p *scriptPos) advance(off int) (line, col int) {
	skipped := p.src[p.off:off]
	if nl := strings.LastIndexByte(skipped, '\n'); nl >= 0 {
		p.line += strings.Count(skipped, "\n")
		p.lineStart = p.off + nl + 1
	}
	p.off = off
	return p.line, off - p.lineStart
}

// isTokenLimitError reports whether err is the tokenizer's token-limit error.
func isTokenLimitError(err error) bool {
	var e *pkgerrors.Error
	return errors.As(err, &e) && e.Code == pkgerrors.ErrCodeTokenLimitReached
}

// expandFileArgs expands file arguments (glob patterns, directories) into a list of files
func (v *Validator) expandFileArgs(args []string) ([]string, error) {
	var files []string

	for _, arg := range args {
		// Check if it's a directory first
		if v.Opts.Recursive && v.isDirectory(arg) {
			// Recursive directory processing
			pattern := v.Opts.Pattern
			if pattern == "" {
				pattern = "*.sql"
			}

			err := filepath.Walk(arg, func(path string, info os.FileInfo, err error) error {
				if err != nil {
					return err
				}

				if !info.IsDir() {
					matched, err := filepath.Match(pattern, filepath.Base(path))
					if err != nil {
						return err
					}
					if matched {
						files = append(files, path)
					}
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
		} else {
			// Directories, quoted globs, files and inline SQL expand by
			// the same rules as in format and lint.
			expanded, err := cmdutil.ExpandSQLArgs([]string{arg})
			if err != nil {
				return nil, err
			}
			files = append(files, expanded...)
		}
	}

	return files, nil
}

// isDirectory checks if the given path is a directory
func (v *Validator) isDirectory(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// displayStats displays validation statistics
func (v *Validator) displayStats(result *output.ValidationResult) {
	fmt.Fprintf(v.Out, "\n📊 Validation Statistics:\n")
	fmt.Fprintf(v.Out, "   Files processed: %d\n", result.TotalFiles)
	fmt.Fprintf(v.Out, "   Valid files: %d\n", result.ValidFiles)
	fmt.Fprintf(v.Out, "   Invalid files: %d\n", result.InvalidFiles)
	fmt.Fprintf(v.Out, "   Total size: %s\n", formatBytes(result.TotalBytes))
	fmt.Fprintf(v.Out, "   Duration: %v\n", result.Duration)

	if result.TotalFiles > 0 && result.Duration.Seconds() > 0 {
		fmt.Fprintf(v.Out, "   Throughput: %.1f files/sec\n", float64(result.TotalFiles)/result.Duration.Seconds())
	}

	if result.TotalBytes > 0 && result.Duration.Seconds() > 0 {
		fmt.Fprintf(v.Out, "   Speed: %s/sec\n", formatBytes(int64(float64(result.TotalBytes)/result.Duration.Seconds())))
	}
}

// formatBytes formats bytes into human-readable format
func formatBytes(bytes int64) string {
	const unit = 1024
	if bytes < unit {
		return fmt.Sprintf("%d B", bytes)
	}

	div, exp := int64(unit), 0
	for n := bytes / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}

	return fmt.Sprintf("%.1f %cB", float64(bytes)/float64(div), "KMGTPE"[exp])
}

// CLI flags structure
type ValidatorFlags struct {
	Recursive  bool
	Pattern    string
	Quiet      bool
	ShowStats  bool
	Dialect    string
	StrictMode bool
	Verbose    bool
}

// ValidatorOptionsFromConfig creates ValidatorOptions from config and CLI flags
func ValidatorOptionsFromConfig(cfg *config.Config, flagsChanged map[string]bool, flags ValidatorFlags) ValidatorOptions {
	opts := ValidatorOptions{
		Recursive:   cfg.Validation.Recursive,
		Pattern:     cfg.Validation.Pattern,
		Dialect:     cfg.Validation.Dialect,
		StrictMode:  cfg.Validation.StrictMode,
		MaxFileSize: cfg.Validation.Security.MaxFileSize,
		Verbose:     cfg.Output.Verbose,
	}

	// Override with CLI flags if explicitly set
	if flagsChanged["recursive"] {
		opts.Recursive = flags.Recursive
	}
	if flagsChanged["pattern"] {
		opts.Pattern = flags.Pattern
	}
	// Always use quiet flag value (may be set programmatically for SARIF output)
	if flagsChanged["quiet"] || flags.Quiet {
		opts.Quiet = flags.Quiet
	}
	if flagsChanged["stats"] {
		opts.ShowStats = flags.ShowStats
	}
	if flagsChanged["dialect"] {
		opts.Dialect = flags.Dialect
	}
	if flagsChanged["strict"] {
		opts.StrictMode = flags.StrictMode
	}
	if flagsChanged["verbose"] {
		opts.Verbose = flags.Verbose
	}

	return opts
}
