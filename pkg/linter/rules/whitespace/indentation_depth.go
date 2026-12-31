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
	"fmt"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// IndentationDepthRule (L004) detects excessive indentation depth indicating overly
// complex query structure.
//
// Deep nesting in SQL queries often indicates complex subqueries that may benefit
// from refactoring into CTEs, views, or application-level logic. This rule helps
// identify queries that may be hard to understand and maintain.
//
// Rule ID: L004
// Severity: Warning
// Auto-fix: Not supported (requires query restructuring)
//
// Example violation (maxDepth=4, indentSize=4):
//
//	SELECT *
//	FROM (
//	    SELECT *
//	    FROM (
//	        SELECT *
//	        FROM (
//	            SELECT *
//	            FROM (
//	                SELECT * FROM deep_table  <- 5 levels deep (violation)
//
// This rule calculates indentation depth by dividing total leading whitespace by
// indentSize, treating tabs as indentSize spaces.
type IndentationDepthRule struct {
	linter.BaseRule
	maxDepth   int
	indentSize int // Size of one indentation level (default 4)
}

// NewIndentationDepthRule creates a new L004 rule instance.
//
// Parameters:
//   - maxDepth: Maximum indentation depth allowed (minimum 1, default 4)
//   - indentSize: Number of spaces per indentation level (minimum 1, default 4)
//
// Tabs are counted as indentSize spaces. If parameters are less than 1, defaults
// are applied.
//
// Returns a configured IndentationDepthRule ready for use with the linter.
func NewIndentationDepthRule(maxDepth int, indentSize int) *IndentationDepthRule {
	if maxDepth < 1 {
		maxDepth = 4 // Default max depth
	}
	if indentSize < 1 {
		indentSize = 4 // Default indent size
	}
	return &IndentationDepthRule{
		BaseRule: linter.NewBaseRule(
			"L004",
			"Indentation Depth",
			"Excessive indentation depth may indicate overly complex queries",
			linter.SeverityWarning,
			false, // No auto-fix - requires query restructuring
		),
		maxDepth:   maxDepth,
		indentSize: indentSize,
	}
}

// Check performs the indentation depth check on SQL content.
//
// Calculates the indentation depth of each non-empty line by counting leading
// whitespace (tabs converted to indentSize spaces) and dividing by indentSize.
// Reports violations for lines exceeding maxDepth.
//
// Empty lines are skipped as they don't contribute to query complexity.
//
// Returns a slice of violations (one per line exceeding maximum depth) and nil error.
func (r *IndentationDepthRule) Check(ctx *linter.Context) ([]linter.Violation, error) {
	violations := []linter.Violation{}

	for lineNum, line := range ctx.Lines {
		// Skip empty lines
		if strings.TrimSpace(line) == "" {
			continue
		}

		// Calculate indentation depth
		depth := r.calculateIndentDepth(line)

		if depth > r.maxDepth {
			violations = append(violations, linter.Violation{
				Rule:       r.ID(),
				RuleName:   r.Name(),
				Severity:   r.Severity(),
				Message:    fmt.Sprintf("Indentation depth exceeds maximum: %d levels (max %d)", depth, r.maxDepth),
				Location:   models.Location{Line: lineNum + 1, Column: 1},
				Line:       line,
				Suggestion: "Consider simplifying the query or breaking it into smaller parts",
				CanAutoFix: false,
			})
		}
	}

	return violations, nil
}

// calculateIndentDepth calculates the indentation depth of a line.
//
// Counts leading spaces and tabs, converting tabs to indentSize spaces, then
// divides total by indentSize to get the depth level.
//
// Returns the indentation depth as an integer level count.
func (r *IndentationDepthRule) calculateIndentDepth(line string) int {
	spaces := 0
	tabs := 0

	for _, ch := range line {
		switch ch {
		case ' ':
			spaces++
		case '\t':
			tabs++
		default:
			goto done
		}
	}
done:

	// Calculate total depth: tabs count as full indents, spaces as partial
	totalSpaces := tabs*r.indentSize + spaces
	return totalSpaces / r.indentSize
}

// Fix is not supported for this rule as it requires semantic query restructuring.
//
// Reducing indentation depth requires understanding query logic and potentially:
//   - Converting nested subqueries to CTEs
//   - Breaking complex queries into views
//   - Simplifying join conditions
//
// These transformations require human judgment and cannot be automated safely.
//
// Returns the content unchanged with nil error.
func (r *IndentationDepthRule) Fix(content string, violations []linter.Violation) (string, error) {
	// No auto-fix available for indentation depth
	return content, nil
}

// ParamNames implements linter.Configurable.
func (r *IndentationDepthRule) ParamNames() []string { return []string{"max_depth", "indent_size"} }

// WithParams implements linter.Configurable.
func (r *IndentationDepthRule) WithParams(params map[string]any) (linter.Rule, error) {
	c := *r
	if err := linter.IntParam(params, "max_depth", &c.maxDepth); err != nil {
		return nil, err
	}
	if err := linter.IntParam(params, "indent_size", &c.indentSize); err != nil {
		return nil, err
	}
	return &c, nil
}
