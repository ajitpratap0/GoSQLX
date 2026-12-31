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
	"fmt"

	"github.com/spf13/cobra"

	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/cmdutil"
)

var (
	analyzeSecurity    bool
	analyzePerformance bool
	analyzeComplexity  bool
	analyzeAll         bool
	analyzeDialect     string
)

// analyzeCmd represents the analyze command
var analyzeCmd = &cobra.Command{
	Use:   "analyze [file|query]",
	Short: "Advanced SQL analysis capabilities",
	Long: `Analyze SQL queries for security vulnerabilities, performance issues, and complexity metrics.

Examples:
  gosqlx analyze query.sql                        # Whole report
  gosqlx analyze --security query.sql             # Only the security part
  gosqlx analyze --performance query.sql          # Only the performance part
  gosqlx analyze --complexity query.sql           # Only the complexity metrics
  gosqlx analyze --security --complexity query.sql  # Two of the three parts
  gosqlx analyze --all query.sql                  # Whole report, whatever the config file says
  gosqlx analyze "SELECT * FROM users"            # Analyze query directly

Pipeline/Stdin Examples:
  echo "SELECT * FROM users" | gosqlx analyze     # Analyze from stdin (auto-detect)
  cat query.sql | gosqlx analyze                  # Pipe file contents
  gosqlx analyze -                                # Explicit stdin marker
  gosqlx analyze < query.sql                      # Input redirection

Analysis capabilities:
• SQL injection pattern detection
• Performance optimization suggestions
• Query complexity scoring
• Best practices validation

The scores, issues and recommendations cover only the parts shown.`,
	Args: cobra.MaximumNArgs(1), // Changed to allow stdin with no args
	RunE: analyzeRun,
}

func analyzeRun(cmd *cobra.Command, args []string) error {
	// Reject unknown dialect names early before any parsing.
	if err := normalizeDialectFlag(&analyzeDialect); err != nil {
		return err
	}
	if err := cmdutil.CheckOutputFormat("analyze", format, "json", "yaml", "text", "table"); err != nil {
		return err
	}

	// Handle stdin input
	if len(args) == 0 || (len(args) == 1 && args[0] == "-") {
		if ShouldReadFromStdin(args) {
			return analyzeFromStdin(cmd)
		}
		return fmt.Errorf("no input provided: specify file path, SQL query, or pipe via stdin")
	}

	// Load configuration with CLI flag overrides
	cfg, err := loadConfig(cmd)
	if err != nil {
		return err
	}

	// Track which flags were explicitly set
	flagsChanged := trackChangedFlags(cmd)

	// Create analyzer options from config and flags
	opts := AnalyzerOptionsFromConfig(cfg, flagsChanged, AnalyzerFlags{
		Security:    analyzeSecurity,
		Performance: analyzePerformance,
		Complexity:  analyzeComplexity,
		All:         analyzeAll,
		Format:      format,
		Verbose:     verbose,
		Dialect:     analyzeDialect,
	})
	if opts.HostSyntax, err = hostSyntax(cmd, cfg); err != nil {
		return err
	}

	// Use a buffer to capture output when writing to file
	var outputBuf bytes.Buffer
	var outWriter = cmd.OutOrStdout()
	if outputFile != "" {
		outWriter = &outputBuf
	}

	// Create analyzer with injectable output writers
	analyzer := NewAnalyzer(outWriter, cmd.ErrOrStderr(), opts)

	// Run analysis
	result, err := analyzer.Analyze(args[0])
	if err != nil {
		return err
	}

	// Display the report (writes to outWriter)
	if err := analyzer.DisplayReport(result.Report); err != nil {
		return err
	}

	// Write to file if specified
	if outputFile != "" {
		return WriteOutput(outputBuf.Bytes(), outputFile, cmd.OutOrStdout())
	}
	return nil
}

// analyzeFromStdin handles analysis from stdin input
func analyzeFromStdin(cmd *cobra.Command) error {
	// Read from stdin
	content, err := ReadFromStdin()
	if err != nil {
		return fmt.Errorf("failed to read from stdin: %w", err)
	}

	// Validate stdin content
	if err := ValidateStdinInput(content); err != nil {
		return fmt.Errorf("stdin validation failed: %w", err)
	}

	// Load configuration
	cfg, err := loadConfig(cmd)
	if err != nil {
		return err
	}

	// Track which flags were explicitly set
	flagsChanged := trackChangedFlags(cmd)

	// Create analyzer options
	opts := AnalyzerOptionsFromConfig(cfg, flagsChanged, AnalyzerFlags{
		Security:    analyzeSecurity,
		Performance: analyzePerformance,
		Complexity:  analyzeComplexity,
		All:         analyzeAll,
		Format:      format,
		Verbose:     verbose,
		Dialect:     analyzeDialect,
	})
	if opts.HostSyntax, err = hostSyntax(cmd, cfg); err != nil {
		return err
	}

	// Use a buffer to capture output when writing to file
	var outputBuf bytes.Buffer
	var outWriter = cmd.OutOrStdout()
	if outputFile != "" {
		outWriter = &outputBuf
	}

	// Create analyzer
	analyzer := NewAnalyzer(outWriter, cmd.ErrOrStderr(), opts)

	// Analyze the stdin content as written (always SQL, never a file path),
	// so error positions are those of the input, as in parse and validate.
	result, err := analyzer.AnalyzeContent(content)
	if err != nil {
		return err
	}

	// Display the report (writes to outWriter)
	if err := analyzer.DisplayReport(result.Report); err != nil {
		return err
	}

	// Write to file if specified
	if outputFile != "" {
		return WriteOutput(outputBuf.Bytes(), outputFile, cmd.OutOrStdout())
	}
	return nil
}

func init() {
	rootCmd.AddCommand(analyzeCmd)

	analyzeCmd.Flags().BoolVar(&analyzeSecurity, "security", false, "show only the security part (config: analyze.security)")
	analyzeCmd.Flags().BoolVar(&analyzePerformance, "performance", false, "show only the performance part (config: analyze.performance)")
	analyzeCmd.Flags().BoolVar(&analyzeComplexity, "complexity", false, "show only the complexity metrics (config: analyze.complexity)")
	analyzeCmd.Flags().BoolVar(&analyzeAll, "all", false, "show every part (config: analyze.all)")
	analyzeCmd.Flags().StringVar(&analyzeDialect, "dialect", "", dialectFlagUsage(noDialectDefault))
	addHostSyntaxFlags(analyzeCmd)
}
