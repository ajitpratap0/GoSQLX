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
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/output"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

var (
	validateRecursive    bool
	validatePattern      string
	validateQuiet        bool
	validateStats        bool
	validateDialect      string
	validateStrict       bool
	validateOutputFormat string
	validateOutputFile   string
	validateListDialects bool
)

// validateCmd represents the validate command
var validateCmd = &cobra.Command{
	Use:   "validate [file...]",
	Short: "Ultra-fast SQL validation (<10ms typical)",
	Long: `Validate SQL queries with ultra-fast performance.

Examples:
  gosqlx validate query.sql              # Validate single file
  gosqlx validate query1.sql query2.sql  # Validate multiple files
  gosqlx validate "*.sql"                # Validate all SQL files (with quotes)
  gosqlx validate -r ./queries/          # Recursively validate directory
  gosqlx validate --quiet query.sql      # Quiet mode (exit code only)
  gosqlx validate --stats ./queries/     # Show performance statistics
  gosqlx validate --output-format sarif --output-file results.sarif queries/  # SARIF output for GitHub Code Scanning

Pipeline/Stdin Examples:
  echo "SELECT * FROM users" | gosqlx validate    # Validate from stdin (auto-detect)
  cat query.sql | gosqlx validate                 # Pipe file contents
  gosqlx validate -                               # Explicit stdin marker
  gosqlx validate < query.sql                     # Input redirection

Procedural code:
  BEGIN...END blocks, stored routines, triggers, PL/SQL bodies and Oracle WITH
  FUNCTION / WITH PROCEDURE declarations that GoSQLX keeps as verbatim text are
  accepted, but their syntax is not checked. validate
  still exits 0 and says so, for example:
    Valid SQL (1 statement(s) contain procedural code that was not fully checked: line 1)
  JSON output adds unchecked_statements and SARIF adds a note-level result.
  --strict makes such input fail with exit 1.

Other statements that are not checked:
  Statements such as LOAD DATA, SET, SHOW, COPY INTO, CREATE ROLE or ALTER TABLE
  ... SET are kept as written and compared with the forms GoSQLX knows. One that
  matches no form is accepted and reported in the same way:
    Valid SQL (1 statement(s) were not fully checked: line 1)
  It may still be right: a newer or rarer option can be missing from the list.

Output Formats:
  text  - Human-readable output (default)
  json  - JSON format for programmatic consumption
  sarif - SARIF 2.1.0 format for GitHub Code Scanning integration

Performance Target: <10ms for typical queries (50-500 characters)
Throughput: 100+ files/second in batch mode`,
	Args: cobra.MinimumNArgs(0), // Changed to allow stdin with no args
	RunE: validateRun,
}

func validateRun(cmd *cobra.Command, args []string) error {
	cmd.SilenceUsage = true

	// --list-dialects: print all valid dialects and exit.
	if validateListDialects {
		for _, d := range keywords.AllDialects() {
			fmt.Fprintln(cmd.OutOrStdout(), string(d))
		}
		// Aliases follow as comment lines so scripts reading one dialect
		// per line can skip them.
		for _, alias := range keywords.DialectAliases() {
			target, _ := keywords.DialectAliasTarget(alias)
			fmt.Fprintf(cmd.OutOrStdout(), "# alias %s = %s\n", alias, target)
		}
		return nil
	}

	// In quiet/check mode only the exit code matters: failures are returned
	// as silent errors, which main turns into exit status 1 without printing.

	// Reject unknown dialect names early before any parsing.
	if err := normalizeDialectFlag(&validateDialect); err != nil {
		return err
	}

	if err := applyGlobalValidateFlags(cmd); err != nil {
		return err
	}

	// Handle stdin input
	if ShouldReadFromStdin(args) {
		return validateFromStdin(cmd)
	}

	// Validate that we have file arguments if not using stdin
	if len(args) == 0 {
		return fmt.Errorf("no input provided: specify file paths or pipe SQL via stdin")
	}

	// If single argument that looks like inline SQL (not a file), validate it directly
	if len(args) == 1 {
		if _, err := os.Stat(args[0]); err != nil && looksLikeSQL(args[0]) {
			return validateInlineSQL(cmd, args[0])
		}
	}

	// Load configuration with CLI flag overrides
	cfg, err := loadConfig(cmd)
	if err != nil {
		return err
	}

	// Validate output format
	if validateOutputFormat != "" && validateOutputFormat != OutputFormatText && validateOutputFormat != OutputFormatJSON && validateOutputFormat != OutputFormatSARIF {
		return fmt.Errorf("invalid output format: %s (valid options: %s, %s, %s)", validateOutputFormat, OutputFormatText, OutputFormatJSON, OutputFormatSARIF)
	}

	// Track which flags were explicitly set
	flagsChanged := trackChangedFlags(cmd)

	// Create validator options from config and flags
	// When outputting SARIF or JSON, automatically enable quiet mode to avoid mixing output
	quietMode := validateQuiet || validateOutputFormat == OutputFormatSARIF || validateOutputFormat == OutputFormatJSON

	opts := ValidatorOptionsFromConfig(cfg, flagsChanged, ValidatorFlags{
		Recursive:  validateRecursive,
		Pattern:    validatePattern,
		Quiet:      quietMode,
		ShowStats:  validateStats && validateOutputFormat == OutputFormatText, // Only show text stats for text output
		Dialect:    validateDialect,
		StrictMode: validateStrict,
		Verbose:    verbose,
	})
	opts.Jinja = jinjaEnabled(cmd, cfg)
	if opts.HostSyntax, err = hostSyntax(cmd, cfg); err != nil {
		return err
	}

	// Create validator with injectable output writers
	validator := NewValidator(cmd.OutOrStdout(), cmd.ErrOrStderr(), opts)

	// Run validation
	result, err := validator.Validate(args)
	if err != nil {
		return err
	}

	// Handle different output formats
	switch validateOutputFormat {
	case OutputFormatSARIF:
		// Generate SARIF output
		sarifData, err := output.FormatSARIF(result, Version)
		if err != nil {
			return fmt.Errorf("failed to generate SARIF output: %w", err)
		}

		// Write SARIF output to file or stdout
		if validateOutputFile != "" {
			if err := os.WriteFile(validateOutputFile, sarifData, 0600); err != nil {
				return fmt.Errorf("failed to write SARIF output: %w", err)
			}
			if !opts.Quiet {
				fmt.Fprintf(cmd.OutOrStdout(), "SARIF output written to %s\n", validateOutputFile)
			}
		} else {
			fmt.Fprint(cmd.OutOrStdout(), string(sarifData))
		}
	case OutputFormatJSON:
		// Generate JSON output
		jsonData, err := output.FormatValidationJSON(result, args, validateStats)
		if err != nil {
			return fmt.Errorf("failed to generate JSON output: %w", err)
		}

		// Write JSON output to file or stdout
		if validateOutputFile != "" {
			if err := os.WriteFile(validateOutputFile, jsonData, 0600); err != nil {
				return fmt.Errorf("failed to write JSON output: %w", err)
			}
			if !opts.Quiet {
				fmt.Fprintf(cmd.OutOrStdout(), "JSON output written to %s\n", validateOutputFile)
			}
		} else {
			fmt.Fprint(cmd.OutOrStdout(), string(jsonData))
		}
	}
	// Default text output is already handled by the validator (no case needed)

	// Return error if there were invalid files
	if result.InvalidFiles > 0 {
		return validationFailed(fmt.Errorf("validation failed: %d invalid file(s)", result.InvalidFiles))
	}

	return nil
}

// validateFromStdin handles validation from stdin input
func validateFromStdin(cmd *cobra.Command) error {
	// Read from stdin
	content, err := ReadFromStdin()
	if err != nil {
		return fmt.Errorf("failed to read from stdin: %w", err)
	}

	// Validate stdin content
	if err := ValidateStdinInput(content); err != nil {
		return fmt.Errorf("stdin validation failed: %w", err)
	}

	return validateContent(cmd, stdinDisplayName, content)
}

// validateContent validates one in-memory input (stdin, inline SQL) and
// reports it under name in the selected output format.
func validateContent(cmd *cobra.Command, name string, content []byte) error {
	// Load configuration
	cfg, err := loadConfig(cmd)
	if err != nil {
		return err
	}

	// Track which flags were explicitly set
	flagsChanged := trackChangedFlags(cmd)

	// Create validator options
	quietMode := validateQuiet || validateOutputFormat == OutputFormatSARIF || validateOutputFormat == OutputFormatJSON
	opts := ValidatorOptionsFromConfig(cfg, flagsChanged, ValidatorFlags{
		Recursive:  false, // a single input
		Pattern:    "",
		Quiet:      quietMode,
		ShowStats:  validateStats && validateOutputFormat == OutputFormatText, // Only show text stats for text output
		Dialect:    validateDialect,
		StrictMode: validateStrict,
		Verbose:    verbose,
	})
	opts.Jinja = jinjaEnabled(cmd, cfg)
	if opts.HostSyntax, err = hostSyntax(cmd, cfg); err != nil {
		return err
	}

	// Create validator
	validator := NewValidator(cmd.OutOrStdout(), cmd.ErrOrStderr(), opts)

	// Validate the content in memory; results are reported under name
	result := validator.ValidateInput(name, content)

	// Handle different output formats
	switch validateOutputFormat {
	case OutputFormatSARIF:
		sarifData, err := output.FormatSARIF(result, Version)
		if err != nil {
			return fmt.Errorf("failed to generate SARIF output: %w", err)
		}

		if err := WriteOutput(sarifData, validateOutputFile, cmd.OutOrStdout()); err != nil {
			return err
		}

		if validateOutputFile != "" && !opts.Quiet {
			fmt.Fprintf(cmd.OutOrStdout(), "SARIF output written to %s\n", validateOutputFile)
		}
	case OutputFormatJSON:
		jsonData, err := output.FormatValidationJSON(result, []string{name}, validateStats)
		if err != nil {
			return fmt.Errorf("failed to generate JSON output: %w", err)
		}

		if err := WriteOutput(jsonData, validateOutputFile, cmd.OutOrStdout()); err != nil {
			return err
		}

		if validateOutputFile != "" && !opts.Quiet {
			fmt.Fprintf(cmd.OutOrStdout(), "JSON output written to %s\n", validateOutputFile)
		}
	}

	// Return error if validation failed
	if result.InvalidFiles > 0 {
		return validationFailed(fmt.Errorf("validation failed: %d invalid file(s)", result.InvalidFiles))
	}

	return nil
}

// applyGlobalValidateFlags maps the global -o/--output and -f/--format flags
// onto validate's own --output-file and --output-format. Both only make sense
// for the machine-readable formats; text output always goes to stdout.
func applyGlobalValidateFlags(cmd *cobra.Command) error {
	if formatSet() {
		if flagSet(cmd, "output-format") && validateOutputFormat != strings.ToLower(format) {
			return fmt.Errorf("-f/--format %q conflicts with --output-format %q", format, validateOutputFormat)
		}
		// Case-insensitive like the other commands (-f JSON == -f json).
		switch f := strings.ToLower(format); f {
		case OutputFormatJSON, OutputFormatText:
			validateOutputFormat = f
		default:
			return fmt.Errorf("validate does not support -f/--format %q (valid: auto, json, text; sarif via --output-format)", format)
		}
	}
	if outputFile != "" {
		if validateOutputFile != "" && validateOutputFile != outputFile {
			return fmt.Errorf("-o/--output %q conflicts with --output-file %q", outputFile, validateOutputFile)
		}
		validateOutputFile = outputFile
		if validateOutputFormat == "" || validateOutputFormat == OutputFormatText {
			return fmt.Errorf("-o/--output needs a machine-readable format: add -f json or --output-format sarif")
		}
	}
	return nil
}

// inlineDisplayName is how results name SQL given as a command argument.
const inlineDisplayName = "<inline>"

// stdinDisplayName is how results name input read from standard input.
const stdinDisplayName = "<stdin>"

// validationFailed wraps a validation failure. With --quiet only the exit
// status matters, so the error is returned silent: main exits 1 and prints
// nothing.
func validationFailed(err error) error {
	if validateQuiet {
		return silentError{err}
	}
	return err
}

// validateInlineSQL validates inline SQL passed as a command argument. It
// runs the same checks as a file or stdin (Validator.ValidateInput), so the
// same text gets the same verdict from every source: input with no statements
// (";", comments) is valid, and a statement that was accepted without being
// fully checked is reported. Text output keeps its inline form ("✅ Valid SQL" or
// "❌ Invalid SQL: <error>").
func validateInlineSQL(cmd *cobra.Command, sql string) error {
	if validateOutputFormat == OutputFormatJSON || validateOutputFormat == OutputFormatSARIF {
		// A machine-readable report needs the full result, not only syntax validity.
		return validateContent(cmd, inlineDisplayName, []byte(sql))
	}
	// A broken configuration file is reported, as for every other input, and
	// the configured dialect applies unless --dialect is given.
	cfg, err := loadConfig(cmd)
	if err != nil {
		return err
	}
	opts := ValidatorOptionsFromConfig(cfg, trackChangedFlags(cmd), ValidatorFlags{
		Quiet:      true, // the inline form is printed below
		Dialect:    validateDialect,
		StrictMode: validateStrict,
		Verbose:    verbose,
	})
	opts.Jinja = jinjaEnabled(cmd, cfg)
	if opts.HostSyntax, err = hostSyntax(cmd, cfg); err != nil {
		return err
	}
	d, err := keywords.ResolveDialect(opts.Dialect)
	if err != nil {
		return fmt.Errorf("validate.dialect: %w", err)
	}
	opts.Dialect = string(d)
	result := NewValidator(cmd.OutOrStdout(), cmd.ErrOrStderr(), opts).ValidateInput(inlineDisplayName, []byte(sql))
	file := result.Files[0]
	if !file.Valid {
		err := file.Error
		if err == nil {
			err = fmt.Errorf("invalid SQL")
		}
		if !validateQuiet {
			fmt.Fprintf(cmd.ErrOrStderr(), "❌ Invalid SQL: %v\n", inlineError(err))
		}
		return validationFailed(fmt.Errorf("validation failed: %w", inlineError(err)))
	}
	if !validateQuiet {
		fmt.Fprintf(cmd.OutOrStdout(), "✅ %s\n", validMessage(file.Unchecked))
	}
	return nil
}

// inlineError drops the validator's "parsing failed: " or "tokenization
// failed: " prefix, which inline output never had: the parser's or
// tokenizer's message (with its position) is the error.
func inlineError(err error) error {
	inner := errors.Unwrap(err)
	if inner == nil {
		return err
	}
	if msg := err.Error(); strings.HasPrefix(msg, "parsing failed: ") || strings.HasPrefix(msg, "tokenization failed: ") {
		return inner
	}
	return err
}

func init() {
	rootCmd.AddCommand(validateCmd)

	validateCmd.Flags().BoolVarP(&validateRecursive, "recursive", "r", false, "recursively process directories (config: validate.recursive)")
	validateCmd.Flags().StringVarP(&validatePattern, "pattern", "p", "*.sql", "file pattern for recursive processing (config: validate.pattern)")
	validateCmd.Flags().BoolVarP(&validateQuiet, "quiet", "q", false, "quiet mode (exit code only)")
	validateCmd.Flags().BoolVar(&validateQuiet, "check", false, "check mode (alias for --quiet): exit code only, no output")
	validateCmd.Flags().BoolVarP(&validateStats, "stats", "s", false, "show performance statistics")
	validateCmd.Flags().StringVar(&validateDialect, "dialect", "", dialectFlagUsage("config: validate.dialect"))
	addHostSyntaxFlags(validateCmd)
	addJinjaFlag(validateCmd)
	validateCmd.Flags().BoolVar(&validateStrict, "strict", false, "fail (exit 1) when a statement or procedural code was accepted but not fully checked (config: validate.strict_mode)")
	validateCmd.Flags().StringVar(&validateOutputFormat, "output-format", "text", "output format: text, json, sarif")
	validateCmd.Flags().StringVar(&validateOutputFile, "output-file", "", "output file path (default: stdout)")
	validateCmd.Flags().BoolVar(&validateListDialects, "list-dialects", false, "print all valid SQL dialects and exit")
}
