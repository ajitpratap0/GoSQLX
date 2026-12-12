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

package linter_test

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// AliasStyle represents the preferred alias style for table and column aliases.
type AliasStyle string

const (
	// AliasExplicit requires explicit AS keyword for clarity.
	// Example: FROM users AS u, orders AS o
	AliasExplicit AliasStyle = "explicit"

	// AliasImplicit allows implicit aliases for brevity.
	// Example: FROM users u, orders o
	AliasImplicit AliasStyle = "implicit"
)

// AliasingConsistencyRule (L009) checks for consistent use of table and column aliases.
//
// Inconsistent aliasing reduces query readability and can indicate mixing of full
// table names with aliases throughout a query. This rule detects:
//  1. Queries where some tables have aliases while others don't
//  2. Queries that reference full table names when aliases are defined
//
// Rule ID: L009
// Severity: Warning
// Auto-fix: Not supported (requires semantic analysis and renaming)
//
// Example violation:
//
//	SELECT u.name, orders.total    <- Mixed: alias 'u' and full name 'orders'
//	FROM users AS u
//	JOIN orders ON users.id = orders.user_id
//	                ^^^^^^                      <- Using full name when alias exists
//
// Expected output:
//
//	SELECT u.name, o.total         <- Consistent: all aliases
//	FROM users AS u
//	JOIN orders AS o ON u.id = o.user_id
//
// The rule uses AST analysis when available for accurate detection, falling back
// to text-based analysis for syntactically invalid SQL.
type AliasingConsistencyRule struct {
	linter.BaseRule
	preferExplicitAS bool
}

// NewAliasingConsistencyRule creates a new L009 rule instance.
//
// Parameters:
//   - preferExplicitAS: If true, prefers explicit AS keyword in aliases (recommended)
//
// Note: The preferExplicitAS parameter is currently informational. The rule focuses
// on consistency of alias usage rather than AS keyword presence.
//
// Returns a configured AliasingConsistencyRule ready for use with the linter.
func NewAliasingConsistencyRule(preferExplicitAS bool) *AliasingConsistencyRule {
	return &AliasingConsistencyRule{
		BaseRule: linter.NewBaseRule(
			"L009",
			"Aliasing Consistency",
			"Table and column aliases should be used consistently",
			linter.SeverityWarning,
			false, // No auto-fix - requires careful analysis
		),
		preferExplicitAS: preferExplicitAS,
	}
}

// Check performs the aliasing consistency check on SQL content.
//
// If AST is available, uses AST-based analysis to accurately detect aliasing issues
// by examining FROM and JOIN clauses. If AST is unavailable or parsing failed, falls
// back to text-based pattern matching.
//
// Returns a slice of violations for inconsistent alias usage, and nil error.
func (r *AliasingConsistencyRule) Check(ctx *linter.Context) ([]linter.Violation, error) {
	// Check if we have AST available
	if ctx.AST == nil || ctx.ParseErr != nil {
		// Fall back to text-based analysis
		return r.checkTextBased(ctx)
	}

	// AST-based analysis
	return r.checkASTBased(ctx)
}

// checkTextBased performs text-based alias checking using pattern matching.
//
// Scans SQL text for FROM/JOIN clauses to identify alias definitions, then looks
// for qualified references (table.column) to check if full table names are used
// when aliases exist.
//
// This is less accurate than AST analysis but works on syntactically invalid SQL.
//
// Returns violations for detected inconsistencies.
func (r *AliasingConsistencyRule) checkTextBased(ctx *linter.Context) ([]linter.Violation, error) {
	violations := []linter.Violation{}

	// Track aliases defined vs aliases used
	definedAliases := make(map[string]int)     // alias -> line defined
	fullTableNames := make(map[string]int)     // table name -> line defined
	usedQualifiedRefs := make(map[string]bool) // table.column references
	tableOrder := make([]string, 0, 4)         // table names in first-seen source order

	// First pass: find alias definitions
	for lineNum, line := range ctx.Lines {
		upper := strings.ToUpper(line)

		// Look for FROM/JOIN table alias patterns
		// Pattern: FROM tablename [AS] alias or JOIN tablename [AS] alias
		if strings.Contains(upper, "FROM") || strings.Contains(upper, "JOIN") {
			parts := tokenizeForAliases(line)
			for i, part := range parts {
				upperPart := strings.ToUpper(part)
				if upperPart == "FROM" || strings.HasSuffix(upperPart, "JOIN") {
					// Next word is table name, word after might be alias
					if i+1 < len(parts) {
						tableName := parts[i+1]
						if _, seen := fullTableNames[tableName]; !seen {
							tableOrder = append(tableOrder, tableName)
						}
						fullTableNames[tableName] = lineNum + 1

						// Check if there's an AS keyword or implicit alias
						if i+2 < len(parts) {
							nextPart := strings.ToUpper(parts[i+2])
							if nextPart == "AS" {
								if i+3 < len(parts) {
									alias := parts[i+3]
									definedAliases[alias] = lineNum + 1
								}
							} else if nextPart != "ON" && nextPart != "WHERE" && nextPart != "JOIN" &&
								nextPart != "LEFT" && nextPart != "RIGHT" && nextPart != "INNER" &&
								nextPart != "OUTER" && nextPart != "CROSS" && nextPart != "," {
								// Implicit alias
								alias := parts[i+2]
								definedAliases[alias] = lineNum + 1
							}
						}
					}
				}
			}
		}
	}

	// Second pass: find qualified references (table.column)
	for _, line := range ctx.Lines {
		// Find patterns like table.column or alias.column
		parts := tokenizeForAliases(line)
		for _, part := range parts {
			if strings.Contains(part, ".") {
				dotParts := strings.Split(part, ".")
				if len(dotParts) == 2 {
					qualifier := dotParts[0]
					usedQualifiedRefs[qualifier] = true
				}
			}
		}
	}

	// Check for inconsistency: using full table names and aliases mixed
	// Iterate in first-seen source order so violations are deterministic.
	for _, tableName := range tableOrder {
		definedLine := fullTableNames[tableName]
		// Check if this table has an alias
		hasAlias := false
		for alias := range definedAliases {
			// Simple heuristic: alias is short, table name is long
			if len(alias) < len(tableName) {
				hasAlias = true
				break
			}
		}

		// Check if table name is used in qualified references
		if usedQualifiedRefs[tableName] && hasAlias {
			violations = append(violations, linter.Violation{
				Rule:       r.ID(),
				RuleName:   r.Name(),
				Severity:   r.Severity(),
				Message:    "Mixed use of table name '" + tableName + "' and aliases",
				Location:   models.Location{Line: definedLine, Column: 1},
				Line:       ctx.GetLine(definedLine),
				Suggestion: "Use the alias consistently throughout the query",
				CanAutoFix: false,
			})
		}
	}

	return violations, nil
}

// checkASTBased performs AST-based alias checking using parsed query structure.
//
// Walks the AST to extract table references from every SELECT statement
// (including nested ones in subqueries, derived tables, and CTE bodies),
// identifying which tables have aliases and which don't. Reports violations
// when aliasing is inconsistent within a query.
//
// Returns violations for queries with mixed aliased/non-aliased tables.
func (r *AliasingConsistencyRule) checkASTBased(ctx *linter.Context) ([]linter.Violation, error) {
	astViolations := []linter.Violation{}

	// Walk the AST to find aliasing patterns at every nesting level
	for _, stmt := range ctx.AST.Statements {
		ast.Inspect(stmt, func(n ast.Node) bool {
			if selectStmt, ok := n.(*ast.SelectStatement); ok {
				stmtViolations := r.checkSelectStatement(selectStmt, ctx)
				astViolations = append(astViolations, stmtViolations...)
			}
			return true
		})
	}

	return astViolations, nil
}

// checkSelectStatement checks a SELECT statement for aliasing consistency.
//
// Examines FROM clause and JOIN clauses to collect aliased and non-aliased tables.
// Reports a violation if both types exist in the same query, as this indicates
// inconsistent aliasing style.
//
// Returns violations for the statement.
func (r *AliasingConsistencyRule) checkSelectStatement(stmt *ast.SelectStatement, ctx *linter.Context) []linter.Violation {
	stmtViolations := []linter.Violation{}

	// Collect all table aliases and names
	tableAliases := make(map[string]string) // alias -> table name
	tableNames := make(map[string]bool)     // table names without aliases

	// Check FROM clause - From is []TableReference (not []Expression)
	for i := range stmt.From {
		tableRef := &stmt.From[i]
		if tableRef.TableFunc != nil && tableRef.Alias == "" {
			continue // an unaliased table function is no table (L009 change)
		}
		if tableRef.Alias != "" {
			tableAliases[tableRef.Alias] = tableRef.Name
		} else if tableRef.Name != "" {
			tableNames[tableRef.Name] = true
		}
	}

	// Check JOINs - JoinClause has Left and Right TableReference fields
	for i := range stmt.Joins {
		join := &stmt.Joins[i]
		if join.Right.TableFunc != nil && join.Right.Alias == "" {
			continue
		}
		// Check the Right side of the join (the table being joined)
		if join.Right.Alias != "" {
			tableAliases[join.Right.Alias] = join.Right.Name
		} else if join.Right.Name != "" {
			tableNames[join.Right.Name] = true
		}
	}

	// Check if there are both aliased and non-aliased tables
	if len(tableAliases) > 0 && len(tableNames) > 0 {
		// Use the statement's source position if available, otherwise default to line 1
		stmtLoc := models.Location{Line: 1, Column: 1}
		if stmt.Pos.Line > 0 {
			stmtLoc = stmt.Pos
		}
		stmtViolations = append(stmtViolations, linter.Violation{
			Rule:       r.ID(),
			RuleName:   r.Name(),
			Severity:   r.Severity(),
			Message:    "Some tables have aliases while others don't",
			Location:   stmtLoc,
			Line:       ctx.GetLine(stmtLoc.Line),
			Suggestion: "Use aliases consistently for all tables in the query",
			CanAutoFix: false,
		})
	}

	return stmtViolations
}

// tokenizeForAliases extracts words from a line for alias analysis.
//
// Splits the line into words while skipping content inside string literals. This
// allows the text-based checker to identify keywords like FROM, JOIN, AS without
// being confused by these words appearing in SQL string values.
//
// Returns a slice of words extracted from non-string portions of the line.
func tokenizeForAliases(line string) []string {
	words := []string{}
	inString := false
	stringChar := rune(0)
	currentWord := strings.Builder{}

	for _, ch := range line {
		// Handle string literals
		if !inString && (ch == '\'' || ch == '"') {
			if currentWord.Len() > 0 {
				words = append(words, currentWord.String())
				currentWord.Reset()
			}
			inString = true
			stringChar = ch
			continue
		}

		if inString {
			if ch == stringChar {
				inString = false
				stringChar = 0
			}
			continue
		}

		// Word boundaries
		if ch == ' ' || ch == '\t' || ch == ',' || ch == '(' || ch == ')' || ch == ';' {
			if currentWord.Len() > 0 {
				words = append(words, currentWord.String())
				currentWord.Reset()
			}
			// Keep comma as a token
			if ch == ',' {
				words = append(words, ",")
			}
		} else {
			currentWord.WriteRune(ch)
		}
	}

	if currentWord.Len() > 0 {
		words = append(words, currentWord.String())
	}

	return words
}

// Fix is not supported for this rule as it requires semantic analysis and renaming.
//
// Auto-fixing aliasing consistency would require:
//   - Adding aliases to all tables (choosing appropriate short names)
//   - Renaming all table references throughout the query
//   - Handling qualified column references (table.column -> alias.column)
//   - Preserving query semantics and avoiding name conflicts
//
// These transformations risk breaking queries and are best done manually by
// developers who understand the query logic.
//
// Returns the content unchanged with nil error.
func (r *AliasingConsistencyRule) Fix(content string, violations []linter.Violation) (string, error) {
	return content, nil
}
