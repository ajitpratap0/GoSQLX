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
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/cmdutil"
	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/validate"
	"github.com/ajitpratap0/GoSQLX/internal/jinja"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	sqlkeywords "github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	sqlsecurity "github.com/ajitpratap0/GoSQLX/pkg/sql/security"
)

var (
	lintRecursive  bool
	lintPattern    string
	lintAutoFix    bool
	lintProfile    string
	lintMaxLength  int
	lintFailOnWarn bool
	lintSecurity   bool
	lintDialect    string
	lintJinja      bool
	lintHost       models.HostSyntax // set by lintRun from --params and the configuration
)

// lintCmd represents the lint command
var lintCmd = &cobra.Command{
	Use:   "lint [file...]",
	Short: "Check SQL code for style and quality issues",
	Long: `Lint SQL files to detect style and quality issues.

The default core profile checks ten style rules (L001-L010):
  • L001: Trailing whitespace at end of lines
  • L002: Mixed tabs and spaces for indentation
  • L003: Consecutive blank lines
  • L004: Indentation depth (excessive nesting)
  • L005: Lines exceeding maximum length
  • L006: SELECT column alignment
  • L007: Keyword case consistency (uppercase/lowercase)
  • L008: Comma placement (trailing vs leading)
  • L009: Aliasing consistency (table aliases)
  • L010: Redundant whitespace (multiple spaces)

Use --profile full for all 30 rules (L001-L030), including safety,
performance and naming. Both profiles use --max-length for L005.
The separate --security scanner is opt-in for either profile.

Examples:
  gosqlx lint query.sql                # Lint single file
  gosqlx lint --profile full query.sql # Run all 30 rules
  gosqlx lint query1.sql query2.sql    # Lint multiple files
  gosqlx lint "*.sql"                  # Lint all SQL files (with quotes)
  gosqlx lint -r ./queries/            # Recursively lint directory
  gosqlx lint --auto-fix query.sql     # Auto-fix violations where possible
  gosqlx lint --max-length 120 query.sql  # Set maximum line length

Pipeline/Stdin Examples:
  echo "SELECT * FROM users" | gosqlx lint    # Lint from stdin
  cat query.sql | gosqlx lint                 # Pipe file contents
  gosqlx lint -                               # Explicit stdin marker
  gosqlx lint < query.sql                     # Input redirection

Exit Codes (the same for files, inline SQL and stdin):
  0 - No error-severity violations. Warnings and info are reported but do
      not fail the run.
  1 - An error-severity violation, a warning with --fail-on-warn, a syntax
      error, a file that cannot be read, or a --security finding. Info never
      fails the run. With --auto-fix the result is judged after the fixes
      are applied.

Input with no statements (empty, whitespace, only comments or only ";") is not a
syntax error. The dialect defaults to validate.dialect from .gosqlx.yml.`,
	Args: cobra.MinimumNArgs(0),
	RunE: lintRun,
}

func lintRun(cmd *cobra.Command, args []string) error {
	cmd.SilenceUsage = true

	if lintProfile != "core" && lintProfile != "full" {
		return fmt.Errorf("invalid --profile %q: expected core or full", lintProfile)
	}
	// Reject unknown dialect names early before any parsing.
	if err := normalizeDialectFlag(&lintDialect); err != nil {
		return err
	}
	if err := rejectGlobalFormat(cmd); err != nil {
		return err
	}

	// Load .gosqlx.yml like the other commands: a broken file is an error and
	// validate.dialect is the default dialect unless --dialect is given.
	cfg, err := loadConfig(cmd)
	if err != nil {
		return err
	}
	if !cmd.Flags().Changed("dialect") && cfg.Validation.Dialect != "" {
		d, err := sqlkeywords.ResolveDialect(cfg.Validation.Dialect)
		if err != nil {
			return fmt.Errorf("validate.dialect: %w", err)
		}
		saved := lintDialect
		lintDialect = string(d)
		defer func() { lintDialect = saved }()
	}

	lintJinja = jinjaEnabled(cmd, cfg)
	if lintHost, err = hostSyntax(cmd, cfg); err != nil {
		return err
	}

	// Handle stdin input
	if ShouldReadFromStdin(args) {
		return lintFromStdin(cmd)
	}

	// Validate that we have file arguments if not using stdin
	if len(args) == 0 {
		return fmt.Errorf("no input provided: specify file paths or pipe SQL via stdin")
	}

	// If single argument that looks like inline SQL (not a file), lint it directly
	if len(args) == 1 {
		if _, statErr := os.Stat(args[0]); statErr != nil && looksLikeSQL(args[0]) {
			return lintInlineSQL(cmd, args[0])
		}
	}

	l := createLinter()

	// Expand quoted globs and directories, then process each file. Files go
	// through the same access checks (extension, size, regular file) as in
	// every other command.
	targets, err := lintTargets(args)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return fmt.Errorf("no SQL files found matching the specified patterns")
	}
	maxFileSize := cfg.Validation.Security.MaxFileSize
	var result linter.Result
	addResult := func(fr linter.FileResult) {
		result.Files = append(result.Files, fr)
		result.TotalFiles++
		result.TotalViolations += len(fr.Violations)
	}
	for _, path := range targets {
		if lintRecursive {
			if st, statErr := os.Stat(path); statErr == nil && st.IsDir() {
				files, err := findLintFiles(path, lintPattern)
				if err != nil {
					result.Files = append(result.Files, linter.FileResult{
						Filename: path, Error: fmt.Errorf("failed to walk directory: %w", err),
					})
					continue
				}
				for _, file := range files {
					content, err := validate.ReadFileLimit(file, maxFileSize)
					addResult(lintContent(l, file, content, err))
				}
				continue
			}
		}
		content, err := validate.ReadInputFile(path, maxFileSize)
		addResult(lintContent(l, path, content, err))
	}

	// Use a buffer to capture output when writing to file
	var outputBuf bytes.Buffer
	outWriter := io.Writer(cmd.OutOrStdout())
	if outputFile != "" {
		outWriter = &outputBuf
	}

	// Display results
	output := linter.FormatResult(result)
	fmt.Fprint(outWriter, output)

	// Apply auto-fix if requested
	if lintAutoFix && result.TotalViolations > 0 {
		fmt.Fprintln(outWriter, "\nApplying auto-fixes...")
		fixCount := 0

		fixedFiles := make(map[int]linter.FileResult)
		for idx, fileResult := range result.Files {
			if len(fileResult.Violations) == 0 {
				continue
			}

			// Read file content
			content, err := validate.ReadFileLimit(fileResult.Filename, maxFileSize)
			if err != nil {
				fmt.Fprintf(cmd.ErrOrStderr(), "Error reading %s: %v\n", fileResult.Filename, err)
				continue
			}

			fixed, err := fixSQL(l, string(content), fileResult.Violations)
			if err != nil {
				result.Files[idx].Error = err
				fmt.Fprintf(cmd.ErrOrStderr(), "Cannot fix %s: %v\n", fileResult.Filename, err)
				continue
			}
			if fixed != string(content) {
				// Get original file permissions
				fileInfo, statErr := os.Stat(fileResult.Filename)
				perm := os.FileMode(0644) // Default fallback permission
				if statErr == nil {
					perm = fileInfo.Mode()
				}

				if err := os.WriteFile(fileResult.Filename, []byte(fixed), perm); err != nil { // #nosec G703 -- path is a file the user asked to lint --fix; original permissions are preserved
					fmt.Fprintf(cmd.ErrOrStderr(), "Error writing %s: %v\n", fileResult.Filename, err)
					continue
				}
				fixCount++
				fixedFiles[idx] = lintSQL(l, fixed, fileResult.Filename)
				fmt.Fprintf(outWriter, "Fixed: %s\n", fileResult.Filename)
			}
		}

		// Judge the run by what is left after the fixes, not by the report
		// printed before them.
		if len(fixedFiles) > 0 {
			for idx, after := range fixedFiles {
				result.TotalViolations += len(after.Violations) - len(result.Files[idx].Violations)
				result.Files[idx] = after
			}
			fmt.Fprintf(outWriter, "\n%d violation(s) remain after auto-fix\n", result.TotalViolations)
		}

		fmt.Fprintf(outWriter, "\nAuto-fixed %d file(s)\n", fixCount)
	}

	// Write to file if specified
	if outputFile != "" {
		if err := WriteOutput(outputBuf.Bytes(), outputFile, cmd.OutOrStdout()); err != nil {
			return err
		}
	}

	// Run security scanner if --security flag is set
	securityFindingCount := 0
	if lintSecurity {
		for idx, fileResult := range result.Files {
			if fileResult.Error != nil {
				continue
			}
			content, readErr := validate.ReadFileLimit(fileResult.Filename, maxFileSize)
			if readErr != nil {
				// A file that could not be scanned must not pass the scan.
				fmt.Fprintf(cmd.ErrOrStderr(), "Error reading %s: %v\n", fileResult.Filename, readErr)
				result.Files[idx].Error = readErr
				continue
			}
			securityFindingCount += runSecurityScan(string(content), fileResult.Filename, outWriter)
		}
	}

	// The verdict uses the same rule as inline SQL and stdin (lintVerdict).
	var counts linter.SeverityCounts
	fileErrorCount := 0
	syntaxErrorCount := 0
	for _, fileResult := range result.Files {
		if fileResult.Error != nil {
			fileErrorCount++
		} else if fileResult.SyntaxError() != nil {
			syntaxErrorCount++
		}
		c := linter.CountSeverities(fileResult.Violations)
		counts.Errors += c.Errors
		counts.Warnings += c.Warnings
		counts.Infos += c.Infos
	}

	if fileErrorCount > 0 {
		return fmt.Errorf("linting failed: %d file(s) had errors", fileErrorCount)
	}
	var synErr error
	if syntaxErrorCount > 0 {
		synErr = fmt.Errorf("%d file(s) contain SQL syntax errors (and %d violation(s))",
			syntaxErrorCount, counts.Errors+counts.Warnings+counts.Infos)
	}
	return lintVerdict(counts, synErr, securityFindingCount)
}

// lintTargets expands lint's arguments: quoted glob patterns and, without -r,
// directories (their *.sql files). With -r a directory is kept as it is and
// walked by the linter.
func lintTargets(args []string) ([]string, error) {
	if !lintRecursive {
		return cmdutil.ExpandSQLArgs(args)
	}
	var targets []string
	for _, arg := range args {
		if _, err := os.Stat(arg); err != nil && cmdutil.HasGlobMeta(arg) && !looksLikeSQL(arg) {
			matches, globErr := filepath.Glob(arg)
			if globErr != nil {
				return nil, fmt.Errorf("invalid pattern %q: %w", arg, globErr)
			}
			targets = append(targets, matches...)
			continue
		}
		targets = append(targets, arg)
	}
	return targets, nil
}

// findLintFiles returns the files under dir whose names match pattern.
func findLintFiles(dir, pattern string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		matched, err := filepath.Match(pattern, d.Name())
		if matched {
			files = append(files, path)
		}
		return err
	})
	return files, err
}

func lintSQL(l *linter.Linter, sql, path string) linter.FileResult {
	if lintJinja {
		return jinja.Lint(l, sql, path)
	}
	return l.LintString(sql, path)
}

// lintContent lints the content read from path, or reports why reading failed.
func lintContent(l *linter.Linter, path string, content []byte, readErr error) linter.FileResult {
	if readErr != nil {
		return linter.FileResult{Filename: path, Error: readErr}
	}
	return lintSQL(l, string(content), path)
}

// lintFromStdin handles linting from stdin input
func lintFromStdin(cmd *cobra.Command) error {
	// Read from stdin
	content, err := ReadFromStdin()
	if err != nil {
		return fmt.Errorf("failed to read from stdin: %w", err)
	}

	// Validate stdin content
	if err := ValidateStdinInput(content); err != nil {
		return fmt.Errorf("stdin validation failed: %w", err)
	}

	// Create linter
	l := createLinter()

	// Lint the content
	result := lintSQL(l, string(content), "stdin")

	// Use a buffer to capture output when writing to file
	var outputBuf bytes.Buffer
	outWriter := io.Writer(cmd.OutOrStdout())
	if outputFile != "" {
		outWriter = &outputBuf
	}

	// Display results
	fmt.Fprintf(outWriter, "Linting stdin input:\n\n")

	synErr := result.SyntaxError()
	if synErr != nil {
		fmt.Fprintf(outWriter, "Syntax error: %v\n\n", synErr)
	}

	if len(result.Violations) == 0 {
		if synErr == nil {
			fmt.Fprintln(outWriter, "No violations found.")
		}
		return finishLintText(cmd, l, &outputBuf, outWriter, string(content), "stdin", result.Violations, synErr)
	}

	fmt.Fprintf(outWriter, "Found %d violation(s):\n\n", len(result.Violations))
	for i, violation := range result.Violations {
		fmt.Fprintf(outWriter, "%d. %s\n", i+1, linter.FormatViolation(violation))
	}

	return finishLintText(cmd, l, &outputBuf, outWriter, string(content), "stdin", result.Violations, synErr)
}

func fixSQL(l *linter.Linter, sql string, violations []linter.Violation) (string, error) {
	if lintJinja {
		return jinja.Fix(l, sql, applyLintFixes)
	}
	return applyLintFixes(l, sql, violations), nil
}

// Some fixers scan the entire input. Only run them for their own fixable findings.
func applyLintFixes(l *linter.Linter, sql string, violations []linter.Violation) string {
	byRule := make(map[string][]linter.Violation)
	for _, v := range violations {
		if v.CanAutoFix {
			byRule[v.Rule] = append(byRule[v.Rule], v)
		}
	}
	for _, rule := range l.Rules() {
		if findings := byRule[rule.ID()]; len(findings) > 0 && rule.CanAutoFix() {
			if fixed, err := rule.Fix(sql, findings); err == nil {
				sql = fixed
			}
		}
	}
	return sql
}

// finishLintText completes a lint of SQL given as text (stdin or inline):
// the security scan when --security is set, writing the report to -o, and the
// command's result. sql is the text that was linted.
func finishLintText(cmd *cobra.Command, l *linter.Linter, buf *bytes.Buffer, w io.Writer, sql, name string, violations []linter.Violation, synErr error) error {
	// Keep the existing inline behavior unless templates were requested.
	if lintAutoFix && len(violations) > 0 && (name == "stdin" || lintJinja) {
		fixed, err := fixSQL(l, sql, violations)
		if err != nil {
			return err
		}
		fmt.Fprintln(w, "\nAuto-fixed output:")
		fmt.Fprintln(w, fixed)
		if fixed != sql {
			result := lintSQL(l, fixed, name)
			violations, synErr = result.Violations, result.SyntaxError()
			fmt.Fprintf(w, "\n%d violation(s) remain after auto-fix\n", len(violations))
		}
	}
	securityFindings := 0
	if lintSecurity {
		securityFindings = runSecurityScan(sql, name, w)
	}
	if outputFile != "" {
		if err := WriteOutput(buf.Bytes(), outputFile, cmd.OutOrStdout()); err != nil {
			return err
		}
	}
	if synErr != nil {
		synErr = fmt.Errorf("invalid SQL: %w", synErr)
	}
	return lintVerdict(linter.CountSeverities(violations), synErr, securityFindings)
}

// lintInlineSQL lints inline SQL passed as a command argument
func lintInlineSQL(cmd *cobra.Command, sql string) error {
	l := createLinter()
	result := lintSQL(l, sql, "inline")

	var outputBuf bytes.Buffer
	outWriter := io.Writer(cmd.OutOrStdout())
	if outputFile != "" {
		outWriter = &outputBuf
	}

	synErr := result.SyntaxError()
	if synErr != nil {
		fmt.Fprintf(outWriter, "Syntax error: %v\n\n", synErr)
	}

	switch {
	case len(result.Violations) > 0:
		fmt.Fprintf(outWriter, "Found %d violation(s):\n\n", len(result.Violations))
		for i, violation := range result.Violations {
			fmt.Fprintf(outWriter, "%d. %s\n", i+1, linter.FormatViolation(violation))
		}
	case synErr == nil:
		fmt.Fprintln(outWriter, "No violations found.")
	}

	return finishLintText(cmd, l, &outputBuf, outWriter, sql, "inline", result.Violations, synErr)
}

// lintVerdict is the result of a lint run, decided the same way for files,
// inline SQL and stdin: SQL that does not parse (synErr) and error-severity
// violations fail the run, warnings fail it only with --fail-on-warn, and info
// violations never do (linter.SeverityCounts.Fails). Security findings from
// --security fail it as well.
func lintVerdict(counts linter.SeverityCounts, synErr error, securityFindings int) error {
	if synErr != nil {
		// The report already includes the syntax error; main only needs the failure status.
		return silentError{synErr}
	}
	if counts.Fails(lintFailOnWarn) {
		return fmt.Errorf("found %d violation(s): %d error(s), %d warning(s), %d info(s)",
			counts.Errors+counts.Warnings+counts.Infos, counts.Errors, counts.Warnings, counts.Infos)
	}
	if securityFindings > 0 {
		return fmt.Errorf("%d security finding(s) detected", securityFindings)
	}
	return nil
}

// runSecurityScan runs the security scanner on the given SQL and prints findings.
// Returns the number of security findings.
func runSecurityScan(sql string, filename string, outWriter io.Writer) int {
	var (
		tree *ast.AST
		err  error
	)
	if lintHost != 0 || lintJinja {
		opts := []gosqlx.Option{gosqlx.WithDialect(lintDialect)}
		if lintJinja {
			opts = append(opts, gosqlx.WithJinja())
		}
		if lintHost.Has(models.HostParameters) {
			opts = append(opts, gosqlx.WithParameters())
		}
		var t *gosqlx.Tree
		if t, err = gosqlx.ParseTree(context.Background(), sql, opts...); err == nil {
			tree = t.Raw()
		}
	} else if lintDialect != "" {
		tree, err = gosqlx.ParseWithDialect(sql, sqlkeywords.SQLDialect(lintDialect))
	} else {
		tree, err = gosqlx.Parse(sql)
	}
	if err != nil {
		fmt.Fprintf(outWriter, "  [WARN] %s: could not parse for security scan: %v\n", filename, err)
		return 0
	}
	defer ast.ReleaseAST(tree)
	scanner := sqlsecurity.NewScanner()
	result := mergeSecurityFindings(scanner.ScanSQL(sql), scanner.Scan(tree))
	for _, f := range result.Findings {
		fmt.Fprintf(outWriter, "  [%s] %s:%d:%d - %s (%s)\n",
			f.Severity, filename, f.Line, f.Column, f.Description, f.Pattern)
	}
	return result.TotalCount
}

// createLinter applies the same line limit and dialect to either profile.
func createLinter() *linter.Linter {
	cfg := rules.DefaultCoreConfig()
	cfg.MaxLineLength = lintMaxLength
	build := rules.CoreRules
	if lintProfile == "full" {
		build = rules.FullRules
	}
	l := linter.New(build(cfg)...)
	if lintDialect != "" {
		l.SetDialect(sqlkeywords.SQLDialect(lintDialect))
	}
	if lintHost != 0 {
		l.SetHostSyntax(lintHost)
	}
	return l
}

func init() {
	rootCmd.AddCommand(lintCmd)

	lintCmd.Flags().BoolVarP(&lintRecursive, "recursive", "r", false, "recursively process directories")
	lintCmd.Flags().StringVarP(&lintPattern, "pattern", "p", "*.sql", "file pattern for recursive processing")
	lintCmd.Flags().BoolVar(&lintAutoFix, "auto-fix", false, "automatically fix violations where possible")
	lintCmd.Flags().StringVar(&lintProfile, "profile", "core", "lint rules: core (L001-L010) or full (L001-L030)")
	lintCmd.Flags().IntVar(&lintMaxLength, "max-length", 100, "maximum line length (L005 rule)")
	lintCmd.Flags().BoolVar(&lintFailOnWarn, "fail-on-warn", false, "also exit 1 on warning-severity violations")
	lintCmd.Flags().BoolVar(&lintSecurity, "security", false, "run security scanner (LIKE injection, tautology, UNION injection)")
	lintCmd.Flags().StringVar(&lintDialect, "dialect", "", dialectFlagUsage(noDialectDefault))
	addHostSyntaxFlags(lintCmd)
	addJinjaFlag(lintCmd)
}
