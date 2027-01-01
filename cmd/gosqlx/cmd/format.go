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
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

// maxIndentSize is the widest indentation format accepts; it matches the
// range of format.indent in the configuration file.
const maxIndentSize = 8

var (
	formatInPlace    bool
	formatIndentSize int
	formatUppercase  bool
	formatCompact    bool
	formatCheck      bool
	formatMaxLine    int
	formatDialect    string

	formatNoUppercase bool
)

// formatCmd represents the format command
var formatCmd = &cobra.Command{
	Use:   "format [file...]",
	Short: "High-performance SQL formatting",
	Long: `Format SQL queries with high-performance processing.

Examples:
  gosqlx format query.sql                    # Format to stdout
  gosqlx format -i query.sql                 # Format in-place
  gosqlx format --indent 4 query.sql         # Use 4-space indentation
  gosqlx format --no-uppercase query.sql     # Write keywords in lower case
  gosqlx format --compact query.sql          # Compact format (minimal whitespace)
  gosqlx format --check query.sql            # Check if formatting is needed (CI mode)
  gosqlx format "*.sql"                      # Format all SQL files
  gosqlx format -o formatted.sql query.sql   # Save to specific file

Pipeline/Stdin Examples:
  echo "SELECT * FROM users" | gosqlx format    # Format from stdin (auto-detect)
  cat query.sql | gosqlx format                 # Pipe file contents
  gosqlx format -                               # Explicit stdin marker
  gosqlx format < query.sql                     # Input redirection
  cat query.sql | gosqlx format > formatted.sql # Full pipeline

Formatting changes layout and keyword case only: the query keeps its
fingerprint. Names, function names and other words that are not keywords
keep their source case, source spellings such as x::int, LIMIT 5, 10 or a
string alias are written back as written, and a statement the source left
without ";" gets none.

Performance: 100x faster than SQLFluff for equivalent operations`,
	Args: cobra.MinimumNArgs(0), // Changed to allow stdin with no args
	RunE: formatRun,
}

func formatRun(cmd *cobra.Command, args []string) error {
	// Reject unknown dialect names early before any parsing.
	if err := normalizeDialectFlag(&formatDialect); err != nil {
		return err
	}

	if err := rejectGlobalFormat(cmd); err != nil {
		return err
	}
	if err := resolveUppercaseFlags(cmd); err != nil {
		return err
	}
	if formatInPlace && outputFile != "" {
		return fmt.Errorf("-i/--in-place and -o/--output cannot be used together: -i rewrites each input file, -o writes one new file")
	}
	if flagSet(cmd, "indent") {
		if err := checkIndentSize(formatIndentSize); err != nil {
			return err
		}
	}
	if outputFile != "" && len(args) > 1 {
		return fmt.Errorf("-o/--output writes one file but %d inputs were given; format them one at a time or use -i", len(args))
	}

	// Handle stdin input
	if ShouldReadFromStdin(args) {
		return formatFromStdin(cmd)
	}

	// Validate that we have file arguments if not using stdin
	if len(args) == 0 {
		return fmt.Errorf("no input provided: specify file paths or pipe SQL via stdin")
	}

	// If single argument that looks like inline SQL (not a file), format it directly
	if len(args) == 1 {
		if _, err := os.Stat(args[0]); err != nil && looksLikeSQL(args[0]) {
			return formatInlineSQL(cmd, args[0])
		}
	}

	// Load configuration with CLI flag overrides
	cfg, err := loadConfig(cmd)
	if err != nil {
		return err
	}

	// Track which flags were explicitly set
	flagsChanged := trackChangedFlags(cmd)

	// Create formatter options from config and flags
	opts := FormatterOptionsFromConfig(cfg, flagsChanged, FormatterFlags{
		InPlace:    formatInPlace,
		IndentSize: formatIndentSize,
		Uppercase:  formatUppercase,
		Compact:    formatCompact,
		Check:      formatCheck,
		MaxLine:    formatMaxLine,
		Verbose:    verbose,
		Output:     outputFile,
		Dialect:    formatDialect,
	})
	opts.Jinja = jinjaEnabled(cmd, cfg)
	if opts.HostSyntax, err = hostSyntax(cmd, cfg); err != nil {
		return err
	}

	// Create formatter with injectable output writers
	formatter := NewFormatter(cmd.OutOrStdout(), cmd.ErrOrStderr(), opts)

	// Run formatting
	result, err := formatter.Format(args)
	if err != nil {
		return err
	}

	// Exit with error code if files need formatting in check mode
	if len(result.NeedsFormatting) > 0 {
		os.Exit(1)
	}

	// Exit with error code if any files failed to format
	if result.FailedFiles > 0 {
		return fmt.Errorf("%d file(s) failed to format", result.FailedFiles)
	}

	return nil
}

// checkIndentSize rejects indentation widths outside the range the
// configuration file accepts (format.indent: 0 to 8).
func checkIndentSize(n int) error {
	if n < 0 || n > maxIndentSize {
		return fmt.Errorf("indent must be between 0 and %d, got %d", maxIndentSize, n)
	}
	return nil
}

// formatFromStdin handles formatting from stdin input
func formatFromStdin(cmd *cobra.Command) error {
	// Read from stdin
	content, err := ReadFromStdin()
	if err != nil {
		return fmt.Errorf("failed to read from stdin: %w", err)
	}

	// Validate stdin content
	if err := ValidateStdinInput(content); err != nil {
		return fmt.Errorf("stdin validation failed: %w", err)
	}

	// Note: in-place mode is not supported for stdin (would be no-op)
	if formatInPlace {
		return fmt.Errorf("in-place mode (-i) is not supported with stdin input")
	}

	// Load configuration
	cfg, err := loadConfig(cmd)
	if err != nil {
		return err
	}

	// Track which flags were explicitly set
	flagsChanged := trackChangedFlags(cmd)

	// Create formatter options
	opts := FormatterOptionsFromConfig(cfg, flagsChanged, FormatterFlags{
		InPlace:    false, // always false for stdin
		IndentSize: formatIndentSize,
		Uppercase:  formatUppercase,
		Compact:    formatCompact,
		Check:      formatCheck,
		MaxLine:    formatMaxLine,
		Verbose:    verbose,
		Output:     outputFile,
		Dialect:    formatDialect,
	})
	opts.Jinja = jinjaEnabled(cmd, cfg)
	if opts.HostSyntax, err = hostSyntax(cmd, cfg); err != nil {
		return err
	}

	// Create formatter
	formatter := NewFormatter(cmd.OutOrStdout(), cmd.ErrOrStderr(), opts)

	// Format the SQL content using the internal formatSQL method
	formattedSQL, err := formatter.formatSQL(string(content))
	if err != nil {
		return fmt.Errorf("formatting failed: %w", err)
	}

	if formatCheck {
		return checkFormatted(cmd, "stdin", string(content), formattedSQL)
	}

	// Write formatted output with a trailing newline; blank input formats to
	// nothing, as in gosqlx.Format, MCP, WASM and the bindings.
	formattedSQL = formatter.finishOutput(string(content), formattedSQL)
	if err := WriteOutput([]byte(formattedSQL), outputFile, cmd.OutOrStdout()); err != nil {
		return err
	}

	return nil
}

// checkFormatted reports the --check verdict for SQL that is not in a file.
func checkFormatted(cmd *cobra.Command, name, original, formatted string) error {
	if needsFormatting(original, formatted) {
		fmt.Fprintf(cmd.ErrOrStderr(), "%s needs formatting\n", name)
		// The message is printed; only the exit status is left to report.
		return silentError{fmt.Errorf("%s needs formatting", name)}
	}
	if verbose {
		fmt.Fprintf(cmd.OutOrStdout(), "%s is properly formatted\n", name)
	}
	return nil
}

// formatInlineSQL formats inline SQL passed as a command argument
func formatInlineSQL(cmd *cobra.Command, sql string) error {
	if formatInPlace {
		return fmt.Errorf("in-place mode (-i) is not supported with inline SQL")
	}

	// Load configuration
	cfg, err := loadConfig(cmd)
	if err != nil {
		return err
	}

	// Track which flags were explicitly set
	flagsChanged := trackChangedFlags(cmd)

	opts := FormatterOptionsFromConfig(cfg, flagsChanged, FormatterFlags{
		InPlace:    false,
		IndentSize: formatIndentSize,
		Uppercase:  formatUppercase,
		Compact:    formatCompact,
		Check:      formatCheck,
		MaxLine:    formatMaxLine,
		Verbose:    verbose,
		Output:     outputFile,
		Dialect:    formatDialect,
	})
	opts.Jinja = jinjaEnabled(cmd, cfg)
	if opts.HostSyntax, err = hostSyntax(cmd, cfg); err != nil {
		return err
	}

	formatter := NewFormatter(cmd.OutOrStdout(), cmd.ErrOrStderr(), opts)
	formattedSQL, err := formatter.formatSQL(sql)
	if err != nil {
		return fmt.Errorf("formatting failed: %w", err)
	}

	if formatCheck {
		return checkFormatted(cmd, "inline SQL", sql, formattedSQL)
	}

	// Ensure trailing newline
	formattedSQL = formatter.finishOutput(sql, formattedSQL)

	return WriteOutput([]byte(formattedSQL), outputFile, cmd.OutOrStdout())
}

func init() {
	rootCmd.AddCommand(formatCmd)

	formatCmd.Flags().BoolVarP(&formatInPlace, "in-place", "i", false, "edit files in place")
	formatCmd.Flags().IntVar(&formatIndentSize, "indent", 2, "indentation size in spaces (config: format.indent)")
	formatCmd.Flags().BoolVar(&formatUppercase, "uppercase", true, "uppercase SQL keywords; names and other words keep their source case (config: format.uppercase_keywords)")
	formatCmd.Flags().BoolVar(&formatCompact, "compact", false, "compact format (config: format.compact)")
	formatCmd.Flags().BoolVar(&formatCheck, "check", false, "check if files need formatting (CI mode)")
	formatCmd.Flags().IntVar(&formatMaxLine, "max-line", 0, "break longer lines after a comma or before AND/OR (0-500, 0 = no limit; config: format.max_line_length)")
	formatCmd.Flags().StringVar(&formatDialect, "dialect", "", dialectFlagUsage(noDialectDefault))
	addHostSyntaxFlags(formatCmd)
	addJinjaFlag(formatCmd)

	// Negation flag. It has its own variable: sharing formatUppercase made
	// --no-uppercase set uppercase to true.
	formatCmd.Flags().BoolVar(&formatNoUppercase, "no-uppercase", false, "write keywords in lower case, including keyword operators and built-in function keywords; names, other words and raw JSON_TABLE/XMLTABLE clauses retain source case (opposite of --uppercase)")
}

// resolveUppercaseFlags folds --no-uppercase into formatUppercase.
func resolveUppercaseFlags(cmd *cobra.Command) error {
	if !formatNoUppercase {
		return nil
	}
	if flagSet(cmd, "uppercase") && formatUppercase {
		return fmt.Errorf("--uppercase and --no-uppercase cannot be used together")
	}
	formatUppercase = false
	return nil
}
