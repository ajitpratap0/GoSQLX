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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/config"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// CLIAnalyzerOptions contains configuration for the SQL analyzer CLI
//
// Security, Performance and Complexity choose the parts of the report. All,
// or none of the three, gives the whole report.
type CLIAnalyzerOptions struct {
	Security    bool
	Performance bool
	Complexity  bool
	All         bool
	Format      string // Output format: json, yaml, table
	Verbose     bool
	Dialect     string
	// HostSyntax is read besides Dialect (--params).
	HostSyntax models.HostSyntax
	// MaxFileSize is the largest file to read, in bytes; 0 means 10MB.
	MaxFileSize int64
}

// Analyzer provides SQL analysis functionality with injectable output
type Analyzer struct {
	Out  io.Writer
	Err  io.Writer
	Opts CLIAnalyzerOptions
}

// AnalyzerResult contains the result of analysis
type AnalyzerResult struct {
	Report *AnalysisReport
	Error  error
}

// NewAnalyzer creates a new Analyzer with the given options
func NewAnalyzer(out, err io.Writer, opts CLIAnalyzerOptions) *Analyzer {
	return &Analyzer{
		Out:  out,
		Err:  err,
		Opts: opts,
	}
}

// Analyze analyzes the given SQL input (file or direct SQL)
func (a *Analyzer) Analyze(input string) (*AnalyzerResult, error) {
	result := &AnalyzerResult{}

	// Use robust input detection with security checks
	inputResult, err := DetectAndReadInputLimit(input, a.Opts.MaxFileSize)
	if err != nil {
		if errors.Is(err, ErrEmptyFile) {
			// An empty file holds no statements: an empty report, as for
			// every other input without statements.
			return a.AnalyzeContent(nil)
		}
		result.Error = fmt.Errorf("input processing failed: %w", err)
		return result, result.Error
	}
	return a.AnalyzeContent(inputResult.Content)
}

// AnalyzeContent analyzes SQL text that is already in memory (stdin): it is
// SQL by definition, so no file-or-SQL detection is applied to it.
func (a *Analyzer) AnalyzeContent(content []byte) (*AnalyzerResult, error) {
	result := &AnalyzerResult{}

	// Acquire a tokenizer for the configured dialect (pooled for the default)
	tkz, releaseTkz, err := tokenizerForDialect(a.Opts.Dialect)
	if err != nil {
		result.Error = fmt.Errorf("tokenizer setup failed: %w", err)
		return result, result.Error
	}
	defer releaseTkz()
	tkz.SetHostSyntax(a.Opts.HostSyntax)

	// Tokenize
	tokens, err := tkz.Tokenize(content)
	if err != nil {
		result.Error = fmt.Errorf("tokenization failed: %w", err)
		return result, result.Error
	}

	// Input with no statements gets an empty report (gosqlx.Analyze's rule).
	var astObj *ast.AST
	if !hasStatementTokens(tokens, tkz.Comments) {
		astObj = ast.NewAST()
	} else {
		// Parse with proper error handling for memory management
		p := parserForDialect(a.Opts.Dialect)
		astObj, err = p.ParseFromModelTokens(tokens)
		if err != nil {
			// Parser failed, no AST to release
			result.Error = fmt.Errorf("parsing failed: %w", err)
			return result, result.Error
		}
	}

	// CRITICAL: Always release AST, even on analysis errors
	defer func() {
		ast.ReleaseAST(astObj)
	}()

	// Use AST-based analyzer for deep analysis
	analyzer := NewSQLAnalyzer()
	analyzer.focus = a.Opts.focus()
	report, err := analyzer.Analyze(astObj, string(content))
	if err != nil {
		// AST will be released by defer above
		result.Error = fmt.Errorf("analysis failed: %w", err)
		return result, result.Error
	}

	result.Report = report
	return result, nil
}

// DisplayReport displays the analysis report in the configured format
func (a *Analyzer) DisplayReport(report *AnalysisReport) error {
	focus := a.Opts.focus()
	switch strings.ToLower(a.Opts.Format) {
	case "json":
		encoder := json.NewEncoder(a.Out)
		encoder.SetIndent("", "  ")
		return encoder.Encode(focus.jsonReport(report))
	case "yaml":
		encoder := yaml.NewEncoder(a.Out)
		defer func() {
			if err := encoder.Close(); err != nil {
				fmt.Fprintf(a.Err, "Warning: failed to close YAML encoder: %v\n", err)
			}
		}()
		node, err := focus.yamlReport(report)
		if err != nil {
			return err
		}
		return encoder.Encode(node)
	default:
		// Table format
		return a.displayTableFormat(report, focus)
	}
}

// displayTableFormat displays the analysis report in table format
func (a *Analyzer) displayTableFormat(analysis *AnalysisReport, focus analysisFocus) error {
	fmt.Fprintf(a.Out, "🔍 SQL Analysis Report\n")
	fmt.Fprintf(a.Out, "═══════════════════════\n\n")

	// Summary
	fmt.Fprintf(a.Out, "📊 Summary:\n")
	fmt.Fprintf(a.Out, "   Overall Score: %d/100 (Grade: %s)\n", analysis.OverallScore, analysis.Grade)
	fmt.Fprintf(a.Out, "   Issues: %d (Critical: %d, High: %d, Medium: %d, Low: %d)\n",
		analysis.TotalIssues, analysis.CriticalIssues, analysis.HighIssues, analysis.MediumIssues, analysis.LowIssues)
	fmt.Fprintf(a.Out, "   Query Size: %d characters, %d statements, %d lines\n",
		analysis.Query.Size, analysis.Query.StatementCount, analysis.Query.Lines)
	if len(analysis.Query.Features) > 0 {
		fmt.Fprintf(a.Out, "   Features: %s\n", strings.Join(analysis.Query.Features, ", "))
	}
	fmt.Fprintf(a.Out, "\n")

	if focus.security {
		a.displaySecurity(analysis)
	}
	if focus.performance {
		a.displayPerformance(analysis)
	}
	if focus.complexity {
		a.displayComplexity(analysis)
	}

	// Recommendations
	if len(analysis.Recommendations) > 0 {
		fmt.Fprintf(a.Out, "💡 Recommendations:\n")
		for _, rec := range analysis.Recommendations {
			fmt.Fprintf(a.Out, "   • %s\n", rec)
		}
		fmt.Fprintf(a.Out, "\n")
	}

	fmt.Fprintf(a.Out, "Generated at: %s\n", analysis.Timestamp.Format("2006-01-02 15:04:05"))

	return nil
}

// displayIssueHead writes the severity, title and description of an issue. An
// issue without a title is headed by its description.
func (a *Analyzer) displayIssueHead(issue AnalysisIssue) {
	title, description := issue.Title, issue.Description
	if title == "" {
		title, description = description, ""
	}
	fmt.Fprintf(a.Out, "   • [%s] %s\n", strings.ToUpper(string(issue.Severity)), title)
	if description != "" {
		fmt.Fprintf(a.Out, "     %s\n", description)
	}
}

// displaySecurity writes the security part of the table.
func (a *Analyzer) displaySecurity(analysis *AnalysisReport) {
	securityIssues := filterIssuesByCategory(analysis.Issues, IssueCategorySecurity)
	fmt.Fprintf(a.Out, "🔒 Security Analysis:\n")
	fmt.Fprintf(a.Out, "   Score: %d/100\n", analysis.SecurityScore)
	if len(securityIssues) > 0 {
		fmt.Fprintf(a.Out, "   Issues found:\n")
		for _, issue := range securityIssues {
			a.displayIssueHead(issue)
			if issue.Suggestion != "" {
				fmt.Fprintf(a.Out, "     → %s\n", issue.Suggestion)
			}
		}
	} else {
		fmt.Fprintf(a.Out, "   ✅ No security issues detected\n")
	}
	fmt.Fprintf(a.Out, "\n")
}

// displayPerformance writes the performance part of the table.
func (a *Analyzer) displayPerformance(analysis *AnalysisReport) {
	performanceIssues := filterIssuesByCategory(analysis.Issues, IssueCategoryPerformance)
	fmt.Fprintf(a.Out, "⚡ Performance Analysis:\n")
	fmt.Fprintf(a.Out, "   Score: %d/100\n", analysis.PerformanceScore)
	if len(performanceIssues) > 0 {
		fmt.Fprintf(a.Out, "   Issues found:\n")
		for _, issue := range performanceIssues {
			a.displayIssueHead(issue)
			if issue.Impact != "" {
				fmt.Fprintf(a.Out, "     Impact: %s\n", issue.Impact)
			}
			if issue.Suggestion != "" {
				fmt.Fprintf(a.Out, "     → %s\n", issue.Suggestion)
			}
		}
	} else {
		fmt.Fprintf(a.Out, "   ✅ No performance issues detected\n")
	}
	fmt.Fprintf(a.Out, "\n")
}

// displayComplexity writes the complexity part of the table.
func (a *Analyzer) displayComplexity(analysis *AnalysisReport) {
	fmt.Fprintf(a.Out, "📈 Complexity Metrics:\n")
	fmt.Fprintf(a.Out, "   Overall: %s (Score: %.1f)\n", analysis.ComplexityMetrics.OverallComplexity, analysis.ComplexityMetrics.ComplexityScore)
	fmt.Fprintf(a.Out, "   JOINs: %d, Nesting: %d, Functions: %d\n",
		analysis.ComplexityMetrics.JoinComplexity, analysis.ComplexityMetrics.NestingDepth, analysis.ComplexityMetrics.FunctionCount)
	fmt.Fprintf(a.Out, "\n")
}

// filterIssuesByCategory filters issues by category for display
func filterIssuesByCategory(issues []AnalysisIssue, category IssueCategory) []AnalysisIssue {
	var filtered []AnalysisIssue
	for _, issue := range issues {
		if issue.Category == category {
			filtered = append(filtered, issue)
		}
	}
	return filtered
}

// AnalyzerFlags represents CLI flags for analyzer command
type AnalyzerFlags struct {
	Security    bool
	Performance bool
	Complexity  bool
	All         bool
	Format      string
	Verbose     bool
	Dialect     string
}

// AnalyzerOptionsFromConfig creates CLIAnalyzerOptions from config and CLI flags
func AnalyzerOptionsFromConfig(cfg *config.Config, flagsChanged map[string]bool, flags AnalyzerFlags) CLIAnalyzerOptions {
	opts := CLIAnalyzerOptions{
		Security:    cfg.Analyze.Security,
		Performance: cfg.Analyze.Performance,
		Complexity:  cfg.Analyze.Complexity,
		All:         cfg.Analyze.All,
		Format:      cfg.Output.Format,
		MaxFileSize: cfg.Validation.Security.MaxFileSize,
		Verbose:     cfg.Output.Verbose,
	}

	// Override with CLI flags if explicitly set
	// A focus flag replaces the configured parts: --security shows only the
	// security part, while --security=false only removes it.
	if (flagsChanged["security"] && flags.Security) ||
		(flagsChanged["performance"] && flags.Performance) ||
		(flagsChanged["complexity"] && flags.Complexity) {
		opts.Security, opts.Performance, opts.Complexity, opts.All = false, false, false, false
	}
	if flagsChanged["security"] {
		opts.Security = flags.Security
	}
	if flagsChanged["performance"] {
		opts.Performance = flags.Performance
	}
	if flagsChanged["complexity"] {
		opts.Complexity = flags.Complexity
	}
	if flagsChanged["all"] {
		opts.All = flags.All
	}
	if flagsChanged["format"] {
		opts.Format = flags.Format
	}
	if flagsChanged["verbose"] {
		opts.Verbose = flags.Verbose
	}
	if flagsChanged["dialect"] {
		opts.Dialect = flags.Dialect
	}

	return opts
}
