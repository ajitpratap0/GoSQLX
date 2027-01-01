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

	"github.com/spf13/cobra"

	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/actioncmd"
	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/cmdutil"
	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/lspcmd"
	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/optimizecmd"
	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/output"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

// Version is the current version of gosqlx CLI.
//
// This version tracks feature releases and compatibility.
// Format: MAJOR.MINOR.PATCH (Semantic Versioning 2.0.0)
//
// Version 1.21.0 includes:
//   - transpile rewrites or refuses statements the target rejects or reads differently, lists every problem and keeps comments
//   - transpile --schema reads the source's CREATE TABLE statements
//   - duckdb dialect (not for transpile); --jinja for dbt models, --params for application parameters
//   - format --max-line breaks long lines
//   - lint --profile full runs all 30 rules and obeys .gosqlx.yml; review compares query changes offline (experimental)
//   - Security scan reports always-true conditions after AND
//   - max_file_size and GOSQLX_CONFIG take effect
//   - Error messages, lint reports and logs mask passwords and keys written in the SQL
//
// Version 1.20.0 includes:
//   - SQL Server IF, WHILE, DECLARE, SET @v, PRINT, RETURN, THROW, RAISERROR, WAITFOR and EXEC parse to typed nodes
//   - Quoted names that contain a dot (s."a.b") keep their quotes in every statement
//   - Faster tokenizing, parsing, linting, formatting, security scans and LSP completion; PGO builds of the CLI and MCP server
//   - Go 1.27.5 minimum
//
// Version 1.19.0 includes:
//   - Go 1.27 minimum; release binaries, MCP image, wheels and WASM playground built with Go 1.27.5
//   - SQL Server BEGIN...END and BEGIN TRY...END CATCH parse to typed BlockStatement and TryCatchStatement
//   - T-SQL procedural AST types, ast.StatementKind and AST.HasOpaqueTSQL
//   - Playground AST JSON v1 as the default; MCP HTTP header-value limit (64)
//   - Typed COPY INTO, CREATE TASK, CREATE TRIGGER, materialized view log and ALTER ... COMPILE nodes
//   - One lint verdict on every surface; lint exits alike for files, inline SQL and stdin
//   - Opt-in fingerprint folding of bind parameters and signed numbers (v3)
//
// Version 1.18.2 includes:
//   - SQL Server cursor OPEN/FETCH/CLOSE/DEALLOCATE, BREAK/CONTINUE, GOTO and labels parse
//   - MCP container image and pygosqlx wheels built with Go 1.26.12 security fixes
//
// Version 1.18.1 includes:
//   - Tokenizer, parser and AST pools aligned to their own cache lines
//   - MCP server published as a multi-arch image on ghcr.io/ajitpratap0/gosqlx-mcp
//   - New project mark across the website, README, VS Code extension and Claude plugin
//
// Version 1.18.0 includes:
//   - Performance overhaul: allocation-light tokenizer, parser, AST, linter and scanner; single-pass dialect detection
//   - Query fingerprint v2 (token-stream normal form, "v2:" prefix); ModeLegacy reproduces v1.17 fingerprints
//   - Parser fixes: INSERT target aliases, FOR UPDATE before LIMIT, CREATE OR REPLACE FUNCTION without a dialect
//   - Table functions in FROM and the <-> operator in the dialect-free parser
//   - Pool statistics are counted only while metrics are enabled
//
// Version 1.17.0 includes:
//   - Real-world dialect corpus: 2,813 statements across 8 dialects checked for parse, format and round trip
//   - Dialect-faithful formatting: Oracle / lines, U& identifiers, T-SQL GO comments, lower-case keywords
//   - Transpiler fixes: SQL Server set-operation LIMIT to OFFSET/FETCH, nested operator rewrites
//   - ScanSQL hardening against comment, quoting and dollar-quote bypasses; analyze and lint report its findings
//   - LSP hardening: spec textDocumentSync key, malformed-message and didChange safety, -32601 for unknown methods
//   - A GO line inside a SQL Server statement is now a parse error
//
// Version 1.16.0 includes:
//   - SQL syntax highlighting (pkg/highlight) for API, CLI (gosqlx highlight), LSP, WASM and playground
//   - Dialect-aware LSP (diagnostics, formatting, completion, didChangeConfiguration)
//   - --dialect on parse, format, analyze and lint; one list of 11 dialect names everywhere
//   - Hardened gosqlx-mcp HTTP server, ChatGPT app support and a Claude Code plugin
//   - Editor-accurate positions (a tab is one column) and MySQL/MariaDB || as logical OR
//   - October 2026 performance audit (zero-copy tokens, fewer allocations) and correctness sweep
//
// Version 1.15.0 includes:
//   - ParseTree opaque Tree API with typed walkers
//   - ClickHouse dialect: 83/83 QA pass
//   - Oracle gaps and architect-review correctness sweeps
//
// Version 1.14.0 includes:
//   - Dialect-aware SQL formatting (TOP/FETCH FIRST/LIMIT per dialect)
//   - Snowflake dialect: 87/87 QA pass (MATCH_RECOGNIZE, @stage, SAMPLE, QUALIFY, VARIANT, time-travel, MINUS, LATERAL FLATTEN, TRY_CAST)
//   - ClickHouse dialect: 69/83 QA pass, up from 53% (nested types, parametric aggregates, WITH FILL, CODEC, SETTINGS/TTL, INSERT FORMAT)
//   - MariaDB dialect (SEQUENCE DDL, temporal tables, CONNECT BY)
//   - SQL transpilation (MySQL↔PostgreSQL, PostgreSQL→SQLite) + CLI subcommand
//   - Live schema introspection (Postgres/MySQL/SQLite loaders)
//   - DML transform API (SET clause, RETURNING clause)
//   - Linter expanded from 10 to 30 rules
//   - Integrations: OpenTelemetry + GORM sub-modules
//
// Version 1.13.0 includes:
//   - ClickHouse SQL dialect support (PREWHERE, FINAL, GLOBAL IN)
//   - LSP semantic tokens + diagnostic debouncing
//   - Parser API consolidation (ParseFromModelTokens canonical)
var Version = gosqlx.Version

var (
	// verbose enables detailed output for debugging and troubleshooting.
	// When enabled, commands display additional information about processing,
	// including file paths, intermediate steps, and performance metrics.
	//
	// Usage:
	//   gosqlx validate -v query.sql
	//   gosqlx format --verbose -i query.sql
	verbose bool

	// outputFile specifies the destination for command output.
	// When not specified (empty string), output is written to stdout.
	// File output uses 0600 permissions (owner read/write only) for security.
	//
	// Usage:
	//   gosqlx validate -o results.txt query.sql
	//   gosqlx analyze --output analysis.json query.sql
	outputFile string

	// format specifies the output format for commands that support multiple formats.
	// Supported formats:
	//   - auto: Automatic format selection based on context (default)
	//   - json: JSON format for programmatic consumption
	//   - yaml: YAML format for configuration-style output
	//   - table: Tabular format for structured data display
	//   - tree: Tree visualization for hierarchical data
	//   - text: Human-readable text format
	//
	// Usage:
	//   gosqlx parse -f json query.sql
	//   gosqlx analyze --format yaml query.sql
	format string
)

// rootCmd represents the base command when called without any subcommands.
//
// The root command provides the entry point to all gosqlx functionality.
// When called without subcommands, it displays help information.
//
// Subcommands:
//   - validate: Ultra-fast SQL validation (<10ms for typical queries)
//   - format: Intelligent SQL formatting with AST-based transformations
//   - parse: AST structure inspection with multiple output formats
//   - analyze: Security and complexity analysis with grading
//   - lint: Style and quality checking with L001-L030 rules
//   - lsp: Language Server Protocol server for IDE integration
//   - config: Configuration file management
//   - completion: Shell autocompletion setup
//
// Global flags apply to all subcommands:
//
//	-v, --verbose        Enable verbose output
//	-o, --output string  Output file path (default: stdout)
//	-f, --format string  Output format: json, yaml, table, tree, auto
//
// Examples:
//
//	# Display help
//	gosqlx --help
//
//	# Display version
//	gosqlx --version
//
//	# Run command with verbose output
//	gosqlx validate -v query.sql
//
//	# Run command with JSON output to file
//	gosqlx analyze -f json -o report.json query.sql
var rootCmd = &cobra.Command{
	Use:   "gosqlx",
	Short: "High-performance SQL parsing and analysis tool",
	Long: `GoSQLX CLI - The fastest SQL parser and analyzer

GoSQLX provides ultra-fast SQL parsing, validation, formatting, and analysis
with 100x better performance than existing tools like SQLFluff.

Key features:
• Ultra-fast validation (<10ms for typical queries)
• High-performance formatting with intelligent indentation
• AST structure inspection and analysis
• Security vulnerability detection
• Multi-dialect SQL support (generic, PostgreSQL, MySQL, MariaDB, SQL Server, Oracle, SQLite, Snowflake, BigQuery, Redshift, ClickHouse, DuckDB)
• Batch processing with directory/glob patterns
• CI/CD integration with proper exit codes

Performance: 1.5M+ operations/second sustained, 1.97M peak. 100-1000x faster than competitors.`,
}

// Execute adds all child commands to the root command and sets flags appropriately.
//
// This function is called by main.main() and only needs to be called once.
// It executes the root command, which will dispatch to the appropriate subcommand
// based on the provided arguments.
//
// The function handles:
//   - Command-line argument parsing
//   - Flag validation and processing
//   - Command dispatch and execution
//   - Error propagation to main
//
// Returns:
//   - nil on successful command execution
//   - error if command execution fails or arguments are invalid
//
// Example:
//
//	func main() {
//	    if err := cmd.Execute(); err != nil {
//	        fmt.Fprintf(os.Stderr, "Error: %v\n", err)
//	        os.Exit(1)
//	    }
//	}
func Execute() error {
	return rootCmd.Execute()
}

// silentError is a failure whose exit status matters but whose message the
// user asked not to see (validate --quiet).
type silentError struct{ error }

func (e silentError) Unwrap() error { return e.error }

// IsSilentError reports whether err must be turned into an exit status
// without printing anything (the caller prints every other error once).
func IsSilentError(err error) bool {
	var s silentError
	return errors.As(err, &s)
}

// init initializes the root command and registers global flags.
//
// This function is called automatically during package initialization.
// It sets up persistent flags that are inherited by all subcommands.
//
// Global flags:
//   - verbose (-v, --verbose): Enable detailed output for debugging
//   - outputFile (-o, --output): Specify output file path
//   - format (-f, --format): Set output format (json, yaml, table, tree, auto)
//
// Persistent flags are available to the command and all its children,
// enabling consistent behavior across all subcommands.
func init() {
	// Report the Version variable from --version so release builds can set it
	// with -ldflags "-X github.com/ajitpratap0/GoSQLX/cmd/gosqlx/cmd.Version=<tag>".
	// A plain `go build` reports the library's gosqlx.Version, so the CLI and
	// the library (and the LSP, which reports gosqlx.Version) cannot drift.
	rootCmd.Version = Version
	output.ParserVersion = Version

	// Errors are returned to main, which prints each one exactly once, so
	// cobra must not print them as well. Usage is printed for flag and
	// argument errors (cobra validates those before this hook runs) but not
	// for failures of the work itself, e.g. a syntax error in the input.
	rootCmd.SilenceErrors = true
	rootCmd.PersistentPreRun = func(cmd *cobra.Command, _ []string) {
		cmd.SilenceUsage = true
		// Warnings about .gosqlx.yml (unknown keys) go to this command's
		// stderr, once per file per invocation.
		startConfigWarnings(cmd)
	}

	// Global flags available to all subcommands
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "enable verbose output")
	rootCmd.PersistentFlags().StringVarP(&outputFile, "output", "o", "", "output file (default: stdout)")
	rootCmd.PersistentFlags().StringVarP(&format, "format", "f", "auto", "output format: json, yaml, table, tree, auto")

	// Register subcommands from internal packages
	rootCmd.AddCommand(lspcmd.NewCmd())
	rootCmd.AddCommand(actioncmd.NewCmd())
	rootCmd.AddCommand(optimizecmd.NewCmd(&cmdutil.RootFlags{
		Verbose:    &verbose,
		OutputFile: &outputFile,
		Format:     &format,
	}))
}
