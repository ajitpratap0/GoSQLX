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

// RedundantWhitespaceRule (L010) detects and removes multiple consecutive spaces
// outside of string literals and indentation.
//
// Inconsistent spacing between SQL keywords and identifiers reduces readability and
// can indicate careless formatting. This rule enforces single-space separation while
// preserving intentional spacing in string literals and line indentation.
//
// Rule ID: L010
// Severity: Info
// Auto-fix: Supported
//
// Example violations:
//
//	SELECT  *  FROM  users   <- Multiple spaces between keywords (violation)
//	WHERE  status  =  'active'
//
// Fixed output:
//
//	SELECT * FROM users      <- Single spaces
//	WHERE status = 'active'
//
// The rule preserves:
//   - Leading indentation (not considered redundant)
//   - Spaces inside string literals ('multiple  spaces')
//   - Tabs (not replaced, only consecutive spaces are affected)
type RedundantWhitespaceRule struct {
	linter.BaseRule
	dialect sqlkeywords.SQLDialect
	host    models.HostSyntax
}

// NewRedundantWhitespaceRule creates a new L010 rule instance.
//
// The rule detects sequences of 2 or more consecutive spaces outside of string
// literals and indentation, supporting automatic fixing by reducing them to single
// spaces.
//
// Returns a configured RedundantWhitespaceRule ready for use with the linter.
func NewRedundantWhitespaceRule() *RedundantWhitespaceRule {
	return &RedundantWhitespaceRule{
		BaseRule: linter.NewBaseRule(
			"L010",
			"Redundant Whitespace",
			"Multiple consecutive spaces should be reduced to single space",
			linter.SeverityInfo,
			true, // Supports auto-fix
		),
	}
}

// Check performs the redundant whitespace check on SQL content.
//
// Scans each line for runs of 2+ ASCII spaces outside single and double quotes.
// Runs starting at byte zero are indentation and are skipped. Columns are byte
// positions, including when the input contains invalid UTF-8.
//
// Returns a slice of violations (one per redundant whitespace sequence) and nil error.
func (r *RedundantWhitespaceRule) Check(ctx *linter.Context) ([]linter.Violation, error) {
	violations := []linter.Violation{}

	if !slices.ContainsFunc(ctx.Lines, hasInnerRun) {
		return violations, nil
	}
	kept, _ := findLiterals(ctx.SQL, ctx.Tokens, r.dialect, r.host)
	lineStart, next := 0, 0
	for lineNum, line := range ctx.Lines {
		lineStart, next = next, next+len(line)+1
		// Single pass over the non-string parts of the line: a run of two or
		// more spaces outside quotes is a violation unless it starts the line
		// (indentation). Runs never span a quoted string.
		inString := false
		var quote byte
		runStart := -1
		report := func(end int) {
			if runStart >= 0 && end-runStart >= 2 && runStart != 0 && !kept.inside(lineStart+runStart) {
				violations = append(violations, linter.Violation{
					Rule:       r.ID(),
					RuleName:   r.Name(),
					Severity:   r.Severity(),
					Message:    "Multiple consecutive spaces found",
					Location:   models.Location{Line: lineNum + 1, Column: runStart + 1}, // 1-indexed
					Line:       line,
					Suggestion: "Reduce to single space",
					CanAutoFix: true,
				})
			}
			runStart = -1
		}
		// A literal opened on an earlier line is skipped first.
		for i := kept.openAt(lineStart); i < len(line); i++ {
			c := line[i]
			if inString {
				if c == quote {
					inString = false
				}
				continue
			}
			switch c {
			case '\'', '"':
				report(i)
				inString = true
				quote = c
			case ' ':
				if runStart < 0 {
					runStart = i
				}
			default:
				report(i)
			}
		}
		// runStart is always -1 inside a string (the opening quote flushed it
		// and spaces in strings never start a run), so this is a no-op then.
		report(len(line))
	}

	return violations, nil
}

// Fix removes redundant whitespace from SQL content.
//
// Processes content line by line, reducing multiple consecutive spaces to single
// spaces while preserving leading indentation and spaces inside string literals
// and quoted identifiers. Content that does not tokenize is returned unchanged.
//
// Returns the fixed content with redundant whitespace removed, and nil error.
func (r *RedundantWhitespaceRule) Fix(content string, violations []linter.Violation) (string, error) {
	return r.FixLines(content, func(int) bool { return true })
}

// FixLines implements linter.LineFixer.
func (r *RedundantWhitespaceRule) FixLines(content string, include func(line int) bool) (string, error) {
	kept, ok := findLiterals(content, nil, r.dialect, r.host)
	if !ok {
		return content, nil
	}
	lines := strings.Split(content, "\n")

	next := 0
	for i, line := range lines {
		if include(i + 1) {
			lines[i] = r.fixLine(line, next, &kept)
		}
		next += len(line) + 1
	}

	return strings.Join(lines, "\n"), nil
}

// fixLine reduces multiple spaces to single space in a line that starts at
// byte lineStart of the content.
//
// Preserves leading whitespace (indentation) and spaces inside literals,
// including one opened on an earlier line.
//
// Returns the fixed line with redundant whitespace removed.
func (r *RedundantWhitespaceRule) fixLine(line string, lineStart int, kept *literals) string {
	result := strings.Builder{}
	result.Grow(len(line))

	// The rest of a literal from an earlier line, then the indentation.
	i := min(kept.openAt(lineStart), len(line))
	if i == 0 {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
	}
	result.WriteString(line[:i])

	var quote byte
	prevSpace := false
	for ; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote, prevSpace = c, false
		case c == ' ':
			// Reduce multiple spaces to single space
			if prevSpace && !kept.inside(lineStart+i) {
				continue
			}
			prevSpace = true
		default:
			prevSpace = false
		}
		result.WriteByte(c)
	}

	return result.String()
}

// hasInnerRun reports whether line has two spaces in a row after its leading
// spaces, inside a string or not. Only such a line can have a violation.
func hasInnerRun(line string) bool {
	return strings.Contains(strings.TrimLeft(line, " "), "  ")
}

// WithDialect implements linter.DialectAware: the dialect decides where
// string literals and quoted identifiers start and end.
func (r *RedundantWhitespaceRule) WithDialect(dialect sqlkeywords.SQLDialect) linter.Rule {
	c := *r
	c.dialect = dialect
	return &c
}

// WithHostSyntax implements linter.HostSyntaxAware: text that does not
// tokenize is not fixed.
func (r *RedundantWhitespaceRule) WithHostSyntax(host models.HostSyntax) linter.Rule {
	c := *r
	c.host = host
	return &c
}
