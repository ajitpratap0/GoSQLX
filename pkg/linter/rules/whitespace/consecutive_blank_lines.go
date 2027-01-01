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

package whitespace

import (
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	sqlkeywords "github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// ConsecutiveBlankLinesRule (L003) detects and fixes excessive consecutive blank lines.
//
// Excessive blank lines reduce code density and make it harder to view complete queries
// on screen. This rule enforces a configurable maximum number of consecutive blank
// lines, improving readability without eliminating vertical spacing entirely.
//
// Rule ID: L003
// Severity: Warning
// Auto-fix: Supported
//
// Example violation (maxConsecutive=1):
//
//	SELECT * FROM users
//
//
//	WHERE active = true  <- Two blank lines above (violation)
//
// Fixed output:
//
//	SELECT * FROM users
//
//	WHERE active = true  <- Single blank line
//
// The rule also removes excessive blank lines at the end of files.
type ConsecutiveBlankLinesRule struct {
	linter.BaseRule
	dialect        sqlkeywords.SQLDialect
	host           models.HostSyntax
	maxConsecutive int
}

// NewConsecutiveBlankLinesRule creates a new L003 rule instance.
//
// Parameters:
//   - maxConsecutive: Maximum number of consecutive blank lines allowed (minimum 1)
//
// If maxConsecutive is less than 1, defaults to 1.
//
// Returns a configured ConsecutiveBlankLinesRule ready for use with the linter.
func NewConsecutiveBlankLinesRule(maxConsecutive int) *ConsecutiveBlankLinesRule {
	if maxConsecutive < 1 {
		maxConsecutive = 1 // Default to max 1 consecutive blank line
	}
	return &ConsecutiveBlankLinesRule{
		BaseRule: linter.NewBaseRule(
			"L003",
			"Consecutive Blank Lines",
			"Too many consecutive blank lines",
			linter.SeverityWarning,
			true, // Supports auto-fix
		),
		maxConsecutive: maxConsecutive,
	}
}

// Check performs the consecutive blank lines check on SQL content.
//
// Scans through lines tracking consecutive blank lines. Reports violations when
// consecutive blank count exceeds maxConsecutive. Also checks for excessive blank
// lines at file end.
//
// Returns a slice of violations (one per sequence of excessive blank lines) and nil error.
func (r *ConsecutiveBlankLinesRule) Check(ctx *linter.Context) ([]linter.Violation, error) {
	violations := []linter.Violation{}

	consecutiveCount := 0
	startLine := 0

	if !r.hasLongRun(ctx.Lines) {
		return violations, nil
	}
	kept, _ := findLiterals(ctx.SQL, ctx.Tokens, r.dialect, r.host)
	lineStart, next := 0, 0
	for lineNum, line := range ctx.Lines {
		lineStart, next = next, next+len(line)+1
		// A blank line of a string is content.
		if strings.TrimSpace(line) == "" && !kept.inside(lineStart) {
			if consecutiveCount == 0 {
				startLine = lineNum + 1 // 1-indexed
			}
			consecutiveCount++
		} else {
			if consecutiveCount > r.maxConsecutive {
				violations = append(violations, linter.Violation{
					Rule:     r.ID(),
					RuleName: r.Name(),
					Severity: r.Severity(),
					Message: func() string {
						if r.maxConsecutive == 1 {
							return "Multiple consecutive blank lines found"
						}
						return "Too many consecutive blank lines"
					}(),
					Location: models.Location{Line: startLine, Column: 1},
					Line:     "",
					Suggestion: "Reduce consecutive blank lines to " + func() string {
						if r.maxConsecutive == 1 {
							return "at most 1"
						} else {
							return "the configured maximum"
						}
					}(),
					CanAutoFix: true,
				})
			}
			consecutiveCount = 0
		}
	}

	// Check if file ends with too many blank lines
	if consecutiveCount > r.maxConsecutive {
		violations = append(violations, linter.Violation{
			Rule:       r.ID(),
			RuleName:   r.Name(),
			Severity:   r.Severity(),
			Message:    "File ends with multiple consecutive blank lines",
			Location:   models.Location{Line: startLine, Column: 1},
			Line:       "",
			Suggestion: "Remove excess trailing blank lines",
			CanAutoFix: true,
		})
	}

	return violations, nil
}

// Fix removes excess consecutive blank lines from SQL content.
//
// Processes content line by line, preserving up to maxConsecutive blank lines in
// any sequence. Additional blank lines beyond the limit are removed. Also trims
// excess trailing blank lines at file end.
//
// Violations limit the fix to the runs that start on their lines. Without any,
// every run is shortened.
//
// Returns the fixed content with consecutive blank lines reduced to maximum, and nil error.
func (r *ConsecutiveBlankLinesRule) Fix(content string, violations []linter.Violation) (string, error) {
	kept, ok := findLiterals(content, nil, r.dialect, r.host)
	if !ok {
		return content, nil
	}
	lines := strings.Split(content, "\n")
	result := make([]string, 0, len(lines))

	// Blank lines past the limit are dropped, also at the end of the file.
	// A blank line inside a string is part of its value and stays.
	consecutiveCount := 0
	next := 0
	shorten := false
	for i, line := range lines {
		lineStart := next
		next += len(line) + 1
		if strings.TrimSpace(line) == "" && !kept.inside(lineStart) {
			if consecutiveCount == 0 {
				shorten = len(violations) == 0 || slices.ContainsFunc(violations, func(v linter.Violation) bool {
					return v.Location.Line == i+1
				})
			}
			consecutiveCount++
			if shorten && consecutiveCount > r.maxConsecutive {
				continue
			}
		} else {
			consecutiveCount = 0
		}
		result = append(result, line)
	}

	return strings.Join(result, "\n"), nil
}

// hasLongRun reports whether more than the allowed number of blank lines follow
// each other, inside a string or not. Few texts have such a run, and only
// those need their strings found.
func (r *ConsecutiveBlankLinesRule) hasLongRun(lines []string) bool {
	run := 0
	for _, line := range lines {
		if strings.TrimSpace(line) != "" {
			run = 0
			continue
		}
		if run++; run > r.maxConsecutive {
			return true
		}
	}
	return false
}

// WithDialect implements linter.DialectAware: the dialect decides where
// string literals and quoted identifiers start and end.
func (r *ConsecutiveBlankLinesRule) WithDialect(dialect sqlkeywords.SQLDialect) linter.Rule {
	c := *r
	c.dialect = dialect
	return &c
}

// ParamNames implements linter.Configurable.
func (r *ConsecutiveBlankLinesRule) ParamNames() []string { return []string{"max_consecutive"} }

// WithParams implements linter.Configurable.
func (r *ConsecutiveBlankLinesRule) WithParams(params map[string]any) (linter.Rule, error) {
	c := *r
	if err := linter.IntParam(params, "max_consecutive", &c.maxConsecutive); err != nil {
		return nil, err
	}
	return &c, nil
}

// WithHostSyntax implements linter.HostSyntaxAware: text that does not
// tokenize is not fixed.
func (r *ConsecutiveBlankLinesRule) WithHostSyntax(host models.HostSyntax) linter.Rule {
	c := *r
	c.host = host
	return &c
}
