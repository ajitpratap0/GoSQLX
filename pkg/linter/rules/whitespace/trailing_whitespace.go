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
	"unicode"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	sqlkeywords "github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TrailingWhitespaceRule (L001) detects and removes unnecessary trailing whitespace
// at the end of lines.
//
// This rule identifies spaces and tabs at line endings that serve no purpose and
// can cause issues with version control diffs and some text editors. Trailing
// whitespace is commonly introduced by text editors, copy-paste operations, or
// inconsistent formatting practices.
//
// Rule ID: L001
// Severity: Warning
// Auto-fix: Supported
//
// Example violations:
//
//	SELECT * FROM users   <- Trailing spaces
//	WHERE active = true	  <- Trailing tab
//
// Fixed output:
//
//	SELECT * FROM users
//	WHERE active = true
//
// The rule preserves newline characters but removes all trailing spaces and tabs.
type TrailingWhitespaceRule struct {
	linter.BaseRule
	dialect sqlkeywords.SQLDialect
	host    models.HostSyntax
}

// NewTrailingWhitespaceRule creates a new L001 rule instance.
//
// The rule detects trailing spaces and tabs on any line and supports automatic
// fixing by stripping all trailing whitespace.
//
// Returns a configured TrailingWhitespaceRule ready for use with the linter.
func NewTrailingWhitespaceRule() *TrailingWhitespaceRule {
	return &TrailingWhitespaceRule{
		BaseRule: linter.NewBaseRule(
			"L001",
			"Trailing Whitespace",
			"Unnecessary trailing whitespace at end of lines",
			linter.SeverityWarning,
			true, // Supports auto-fix
		),
	}
}

// Check performs the trailing whitespace check on SQL content.
//
// Scans each line for spaces or tabs at the end (excluding newline characters).
// For each line with trailing whitespace, a violation is reported at the position
// where the trailing whitespace begins.
//
// Empty lines are skipped as they cannot have meaningful trailing whitespace.
//
// Returns a slice of violations (one per line with trailing whitespace) and nil error.
func (r *TrailingWhitespaceRule) Check(ctx *linter.Context) ([]linter.Violation, error) {
	violations := []linter.Violation{}

	if !slices.ContainsFunc(ctx.Lines, endsInBlank) {
		return violations, nil
	}
	kept, _ := findLiterals(ctx.SQL, ctx.Tokens, r.dialect, r.host)
	lineStart, next := 0, 0
	for lineNum, line := range ctx.Lines {
		lineStart, next = next, next+len(line)+1
		// Check if line has trailing whitespace
		if len(line) == 0 {
			continue
		}

		lastChar := rune(line[len(line)-1])
		if unicode.IsSpace(lastChar) && lastChar != '\n' && lastChar != '\r' {
			// Find the column where trailing whitespace starts
			trimmed := strings.TrimRight(line, " \t")
			column := len(trimmed) + 1

			if kept.inside(lineStart + len(trimmed)) {
				continue // the line ends inside a string
			}

			violations = append(violations, linter.Violation{
				Rule:       r.ID(),
				RuleName:   r.Name(),
				Severity:   r.Severity(),
				Message:    "Line has trailing whitespace",
				Location:   models.Location{Line: lineNum + 1, Column: column},
				Line:       line,
				Suggestion: "Remove trailing spaces or tabs from the end of the line",
				CanAutoFix: true,
			})
		}
	}

	return violations, nil
}

// Fix removes trailing whitespace from all lines in the SQL content.
//
// Processes the content line by line, trimming spaces and tabs from the right side
// of each line. Newlines are preserved. The violations parameter is ignored since
// the fix is applied uniformly to all lines.
//
// Whitespace inside string literals and quoted identifiers is kept, and
// content that does not tokenize is returned unchanged, so the fix does not
// change SQL semantics.
//
// Returns the fixed content with all trailing whitespace removed, and nil error.
func (r *TrailingWhitespaceRule) Fix(content string, violations []linter.Violation) (string, error) {
	return r.FixLines(content, func(int) bool { return true })
}

// FixLines implements linter.LineFixer.
func (r *TrailingWhitespaceRule) FixLines(content string, include func(line int) bool) (string, error) {
	kept, ok := findLiterals(content, nil, r.dialect, r.host)
	if !ok {
		return content, nil
	}
	lines := strings.Split(content, "\n")

	next := 0
	for i, line := range lines {
		lineStart := next
		next += len(line) + 1
		if trimmed := strings.TrimRight(line, " \t"); include(i+1) && !kept.inside(lineStart+len(trimmed)) {
			lines[i] = trimmed
		}
	}

	return strings.Join(lines, "\n"), nil
}

// endsInBlank reports whether line ends in a space or a tab.
func endsInBlank(line string) bool {
	return line != "" && (line[len(line)-1] == ' ' || line[len(line)-1] == '\t')
}

// WithDialect implements linter.DialectAware: the dialect decides where
// string literals and quoted identifiers start and end.
func (r *TrailingWhitespaceRule) WithDialect(dialect sqlkeywords.SQLDialect) linter.Rule {
	c := *r
	c.dialect = dialect
	return &c
}

// WithHostSyntax implements linter.HostSyntaxAware: text that does not
// tokenize is not fixed.
func (r *TrailingWhitespaceRule) WithHostSyntax(host models.HostSyntax) linter.Rule {
	c := *r
	c.host = host
	return &c
}
