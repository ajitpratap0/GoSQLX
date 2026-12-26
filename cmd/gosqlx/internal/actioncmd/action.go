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

// Package actioncmd implements the gosqlx action subcommand for GitHub Actions CI.
package actioncmd

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/config"
	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/validate"
	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// actionCoreConfig is the action command's own configuration of the core
// rules, more lenient than `gosqlx lint`: L003 allows 2 blank lines, L004
// depth 10, L005 120 columns.
var actionCoreConfig = rules.CoreConfig{
	MaxConsecutiveBlankLines: 2,
	MaxIndentDepth:           10,
	IndentSize:               4,
	MaxLineLength:            120,
}

// builtinRules returns all built-in lint rules (the core rules L001-L010 from
// rules.CoreRules), sorted by rule ID so violations keep the action's
// established L001..L010 output order. This is the single source of truth -
// both defaultLinter() and allRules() derive from it.
func builtinRules() []linter.Rule {
	rs := rules.CoreRules(actionCoreConfig)
	slices.SortFunc(rs, func(a, b linter.Rule) int { return strings.Compare(a.ID(), b.ID()) })
	return rs
}

// actionFlags holds the flag values for the action subcommand,
// avoiding package-level mutable state.
type actionFlags struct {
	files    string
	rules    string
	severity string
	config   string
	timeout  int
}

// NewCmd returns the action cobra.Command.
func NewCmd() *cobra.Command {
	f := &actionFlags{}

	cmd := &cobra.Command{
		Use:   "action",
		Short: "Run GoSQLX checks for GitHub Actions CI",
		Long: `Run SQL validation and linting with GitHub Actions annotation output.

This command replaces the shell-based entrypoint for the GoSQLX GitHub Action.
It finds SQL files matching a glob pattern, runs validation and linting on each,
and outputs results as GitHub Actions annotations (::error::, ::warning::, ::notice::).

Environment variables (also settable via flags):
  SQL_FILES  - glob pattern for SQL files (default: **/*.sql)
  RULES      - comma-separated lint rules
  SEVERITY   - threshold: error, warning, info (default: warning)
  CONFIG     - path to .gosqlx.yml config file
  TIMEOUT    - per-file timeout in seconds (default: 600)`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAction(cmd, args, f)
		},
	}

	cmd.Flags().StringVar(&f.files, "files", "", "glob pattern for SQL files (env: SQL_FILES)")
	cmd.Flags().StringVar(&f.rules, "rules", "", "comma-separated lint rules (env: RULES)")
	cmd.Flags().StringVar(&f.severity, "severity", "", "severity threshold: error, warning, info (env: SEVERITY)")
	cmd.Flags().StringVar(&f.config, "config", "", "path to config file (env: CONFIG)")
	cmd.Flags().IntVar(&f.timeout, "timeout", 0, "per-file timeout in seconds (env: TIMEOUT)")

	return cmd
}

func envDefault(flagVal, envKey, fallback string) string {
	if flagVal != "" {
		return flagVal
	}
	if v := os.Getenv(envKey); v != "" {
		return v
	}
	return fallback
}

func runAction(cmd *cobra.Command, _ []string, f *actionFlags) error {
	pattern := envDefault(f.files, "SQL_FILES", "**/*.sql")
	rules := envDefault(f.rules, "RULES", "")
	severity := envDefault(f.severity, "SEVERITY", "warning")
	cfgPath := envDefault(f.config, "CONFIG", "")

	timeoutSec := f.timeout
	if timeoutSec == 0 {
		if v := os.Getenv("TIMEOUT"); v != "" {
			if parsed, err := strconv.Atoi(v); err == nil {
				timeoutSec = parsed
			}
		}
		if timeoutSec == 0 {
			timeoutSec = 600
		}
	}

	fmt.Printf("SQL file pattern: %s\n", pattern)
	fmt.Printf("Severity threshold: %s\n", severity)

	if cfgPath != "" {
		if _, err := os.Stat(cfgPath); err == nil {
			fmt.Printf("Using config: %s\n", cfgPath)
			if err := os.Setenv("GOSQLX_CONFIG", cfgPath); err != nil {
				return fmt.Errorf("setting GOSQLX_CONFIG: %w", err)
			}
		} else {
			ghAnnotation("warning", "", 0, fmt.Sprintf("Config file not found: %s", cfgPath))
			cfgPath = ""
		}
	}
	maxFileSize, err := configuredMaxFileSize(cfgPath, config.NewWarnings(cmd.ErrOrStderr()))
	if err != nil {
		return err
	}

	files, err := findSQLFiles(pattern)
	if err != nil {
		return fmt.Errorf("finding SQL files: %w", err)
	}
	if len(files) == 0 {
		ghAnnotation("warning", "", 0, fmt.Sprintf("No SQL files found matching pattern: %s", pattern))
		return nil
	}
	fmt.Printf("Found %d SQL file(s)\n", len(files))

	var ruleList []string
	if rules != "" {
		for r := range strings.SplitSeq(rules, ",") {
			r = strings.TrimSpace(r)
			if r != "" {
				ruleList = append(ruleList, r)
			}
		}
	}

	var (
		lintErrors     int
		lintWarnings   int
		validateErrors int
		totalValid     int
	)

	timeout := time.Duration(timeoutSec) * time.Second
	lineRe := regexp.MustCompile(`(?i)line\s*(\d+)`)

	for _, file := range files {
		displayFile := strings.TrimPrefix(file, "./")

		vErr := validateFileWithTimeout(file, timeout, maxFileSize)
		if vErr != nil {
			validateErrors++
			if strings.Contains(vErr.Error(), "timeout") {
				ghAnnotation("error", displayFile, 0, fmt.Sprintf("Validation timed out after %ds", timeoutSec))
			} else {
				for line := range strings.SplitSeq(vErr.Error(), "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					lineno := extractLineNumber(lineRe, line)
					ghAnnotation("error", displayFile, lineno, line)
				}
			}
		} else {
			totalValid++
		}

		violations := lintFile(file, ruleList, maxFileSize)
		for _, v := range violations {
			level := "notice"
			if strings.EqualFold(v.Severity, "error") {
				level = "error"
				lintErrors++
			} else if strings.EqualFold(v.Severity, "warning") {
				level = "warning"
				lintWarnings++
			}
			ghAnnotation(level, displayFile, v.Line, v.Message)
		}
	}

	fmt.Println()
	fmt.Println("==============================")
	fmt.Println("  GoSQLX Results Summary")
	fmt.Println("==============================")
	fmt.Printf("  Files scanned:      %d\n", len(files))
	fmt.Printf("  Validation passed:  %d\n", totalValid)
	fmt.Printf("  Validation errors:  %d\n", validateErrors)
	fmt.Printf("  Lint errors:        %d\n", lintErrors)
	fmt.Printf("  Lint warnings:      %d\n", lintWarnings)
	fmt.Println("==============================")

	if summaryPath := os.Getenv("GITHUB_STEP_SUMMARY"); summaryPath != "" {
		writeStepSummary(summaryPath, len(files), totalValid, validateErrors, lintErrors, lintWarnings)
	}

	fail := false
	switch severity {
	case "error":
		fail = validateErrors > 0 || lintErrors > 0
	case "warning", "info":
		fail = validateErrors > 0 || lintErrors > 0 || lintWarnings > 0
	}
	if fail {
		return fmt.Errorf("checks failed: %d validation errors, %d lint errors, %d lint warnings",
			validateErrors, lintErrors, lintWarnings)
	}
	return nil
}

// configuredMaxFileSize returns validate.security.max_file_size from the given
// configuration file, or from the default one (.gosqlx.yml) when path is empty.
func configuredMaxFileSize(path string, warn *config.Warnings) (int64, error) {
	var cfg *config.Config
	var err error
	if path != "" {
		cfg, err = config.LoadWith(path, warn)
	} else {
		cfg, _, err = config.LoadDefaultWith(warn)
	}
	if err != nil {
		return 0, err
	}
	return cfg.Validation.Security.MaxFileSize, nil
}

func ghAnnotation(level, file string, line int, msg string) {
	params := ""
	if file != "" {
		params = "file=" + file
		if line > 0 {
			params += fmt.Sprintf(",line=%d", line)
		}
	}
	if params != "" {
		fmt.Printf("::%s %s::%s\n", level, params, msg)
	} else {
		fmt.Printf("::%s::%s\n", level, msg)
	}
}

func extractLineNumber(re *regexp.Regexp, text string) int {
	m := re.FindStringSubmatch(text)
	if len(m) >= 2 {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}

func findSQLFiles(pattern string) ([]string, error) {
	var files []string

	switch {
	case pattern == "**/*.sql":
		err := filepath.Walk(".", func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return nil
			}
			if !info.IsDir() && strings.HasSuffix(strings.ToLower(path), ".sql") {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	case pattern == "*.sql":
		entries, err := os.ReadDir(".")
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".sql") {
				files = append(files, e.Name())
			}
		}
	default:
		matched, err := filepath.Glob(pattern)
		if err == nil && len(matched) > 0 {
			for _, m := range matched {
				info, statErr := os.Stat(m)
				if statErr == nil && !info.IsDir() {
					files = append(files, m)
				}
			}
		} else {
			err = filepath.Walk(".", func(path string, info os.FileInfo, walkErr error) error {
				if walkErr != nil {
					return nil
				}
				if !info.IsDir() {
					if ok, _ := filepath.Match(pattern, path); ok {
						files = append(files, path)
					}
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
		}
	}
	return files, nil
}

type lintViolation struct {
	Line     int
	Severity string
	Message  string
}

// defaultLinter creates a linter with all built-in rules.
func defaultLinter() *linter.Linter {
	return linter.New(builtinRules()...)
}

// allRules returns every built-in rule keyed by its ID.
func allRules() map[string]linter.Rule {
	all := builtinRules()
	m := make(map[string]linter.Rule, len(all))
	for _, r := range all {
		m[r.ID()] = r
	}
	return m
}

// lintFile runs the linter on a file and returns violations.
// When ruleList is non-empty only the rules whose IDs match are executed.
func lintFile(filePath string, ruleList []string, maxFileSize int64) []lintViolation {
	var l *linter.Linter
	if len(ruleList) == 0 {
		l = defaultLinter()
	} else {
		available := allRules()
		var selected []linter.Rule
		for _, id := range ruleList {
			if r, ok := available[id]; ok {
				selected = append(selected, r)
			}
		}
		if len(selected) == 0 {
			return nil
		}
		l = linter.New(selected...)
	}
	content, err := validate.ReadFileLimit(filePath, maxFileSize)
	if err != nil {
		return []lintViolation{{Line: 0, Severity: "error", Message: fmt.Sprintf("lint error: failed to read file: %v", err)}}
	}
	result := l.LintString(string(content), filePath)

	if result.Error != nil {
		return []lintViolation{{Line: 0, Severity: "error", Message: fmt.Sprintf("lint error: %v", result.Error)}}
	}

	var violations []lintViolation
	for _, v := range result.Violations {
		sev := "warning"
		if v.Severity == linter.SeverityError {
			sev = "error"
		}
		violations = append(violations, lintViolation{
			Line:     v.Location.Line,
			Severity: sev,
			Message:  fmt.Sprintf("[%s] %s", v.Rule, v.Message),
		})
	}
	return violations
}

func validateFileWithTimeout(filePath string, timeout time.Duration, maxFileSize int64) error {
	type result struct {
		err error
	}
	ch := make(chan result, 1)

	go func() {
		data, err := validate.ReadFileLimit(filePath, maxFileSize)
		if err != nil {
			ch <- result{err: fmt.Errorf("cannot read file: %w", err)}
			return
		}
		ch <- result{err: parser.ValidateBytes(data)}
	}()

	select {
	case r := <-ch:
		return r.err
	case <-time.After(timeout):
		return fmt.Errorf("timeout after %v", timeout)
	}
}

func writeStepSummary(path string, total, valid, valErrors, lintErrors, lintWarnings int) {
	f, err := os.OpenFile(filepath.Clean(path), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G703 -- path is the runner-provided GITHUB_STEP_SUMMARY file
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()

	summary := fmt.Sprintf(`
## GoSQLX Lint + Validation Results

| Metric | Count |
|--------|-------|
| Files Scanned | %d |
| Validation Passed | %d |
| Validation Errors | %d |
| Lint Errors | %d |
| Lint Warnings | %d |
`, total, valid, valErrors, lintErrors, lintWarnings)

	fmt.Fprint(f, summary)
}
