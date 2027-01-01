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

package style

import (
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules/internal/fix"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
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
	dialect keywords.SQLDialect
	host    models.HostSyntax
	as      AliasStyle
}

// NewAliasingConsistencyRule creates a new L009 rule instance.
//
// preferExplicitAS has no effect and is kept for compatibility.
// Use WithParams with as set to explicit to require AS.
func NewAliasingConsistencyRule(preferExplicitAS bool) *AliasingConsistencyRule {
	return &AliasingConsistencyRule{
		BaseRule: linter.NewBaseRule(
			"L009",
			"Aliasing Consistency",
			"Table and column aliases should be used consistently",
			linter.SeverityWarning,
			true,
		),
		as: "any",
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
	vs, err := r.checkASTBased(ctx)
	if r.as == AliasExplicit {
		vs = append(vs, r.implicitAliases(ctx, nil)...)
	}
	return vs, err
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
	for _, n := range ctx.Nodes() {
		if selectStmt, ok := n.(*ast.SelectStatement); ok {
			stmtViolations := r.checkSelectStatement(selectStmt, ctx)
			astViolations = append(astViolations, stmtViolations...)
		}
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
			// A table function (UNNEST(arr), generate_series(...)) names no
			// table to alias; it never makes the aliasing inconsistent.
			continue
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
			continue // table function, see above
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
		stmtLoc := linter.FirstLocation(stmt.Pos)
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

// ParamNames implements linter.Configurable.
func (r *AliasingConsistencyRule) ParamNames() []string { return []string{"as"} }

// WithParams implements linter.Configurable.
func (r *AliasingConsistencyRule) WithParams(params map[string]any) (linter.Rule, error) {
	c := *r
	if err := linter.EnumParam(params, "as", &c.as, AliasExplicit, "any"); err != nil {
		return nil, err
	}
	return &c, nil
}

// WithDialect excludes Oracle table aliases from the AS check.
func (r *AliasingConsistencyRule) WithDialect(d keywords.SQLDialect) linter.Rule {
	c := *r
	c.dialect = d
	return &c
}

// WithHostSyntax implements linter.HostSyntaxAware, so Fix reads what Check does.
func (r *AliasingConsistencyRule) WithHostSyntax(host models.HostSyntax) linter.Rule {
	c := *r
	c.host = host
	return &c
}

// The AST identifies aliases but does not store their positions.
func (r *AliasingConsistencyRule) implicitAliases(ctx *linter.Context, edits *fix.Edits) []linter.Violation {
	if r.as != AliasExplicit || ctx.ParseErr != nil || ctx.Tokens == nil {
		return nil
	}
	var vs []linter.Violation
	// A joined derived table can be visited through both FROM and JOIN.
	var seen map[int]bool
	ts := ctx.Tokens
	report := func(i int, alias string) {
		if alias == "" || i < 1 || i >= len(ts) || ts[i].Token.Value != alias ||
			ts[i].Token.Type == models.TokenTypeAs || ts[i-1].Token.Type == models.TokenTypeAs {
			return
		}
		if seen[i] {
			return
		}
		if seen == nil {
			seen = make(map[int]bool)
		}
		seen[i] = true
		pos := ts[i].Start
		if edits.Wants(pos) {
			at := edits.Offset(pos)
			insert := "AS "
			if ts[i-1].End == pos {
				insert = " AS "
			}
			edits.Replace(at, at, insert)
		}
		vs = append(vs, linter.Violation{
			Rule: r.ID(), RuleName: r.Name(), Severity: r.Severity(),
			Message: "Alias written without AS", Location: pos, Line: ctx.GetLine(pos.Line),
			Suggestion: "Insert AS before the alias", CanAutoFix: true,
		})
	}
	tables := func(i int, refs []ast.TableReference) {
		for n := range refs {
			if n > 0 {
				i = aliasBoundary(ts, i+1, models.TokenTypeComma) + 1
			}
			if i >= len(ts) {
				return
			}
			report(tableAliasIndex(ts, i), refs[n].Alias)
		}
	}
	merge := 0
	for _, node := range ctx.Nodes() {
		if s, ok := node.(*ast.SelectStatement); ok {
			i := fix.TokenIndex(ts, s.Pos)
			if i < 0 {
				continue
			}
			for i < len(ts) && ts[i].Token.Type == models.TokenTypeLParen {
				i++
			}
			i = aliasBoundary(ts, i, models.TokenTypeSelect)
			if i >= len(ts) || ts[i].Token.Type != models.TokenTypeSelect {
				continue
			}
			// Each alias ends its select item.
			for _, col := range s.Columns {
				i = aliasBoundary(ts, i+1, models.TokenTypeComma, models.TokenTypeFrom, models.TokenTypeInto, models.TokenTypeWhere,
					models.TokenTypeGroupBy, models.TokenTypeOrderBy, models.TokenTypeHaving, models.TokenTypeLimit,
					models.TokenTypeOffset, models.TokenTypeFetch, models.TokenTypeFor, models.TokenTypeUnion,
					models.TokenTypeExcept, models.TokenTypeIntersect, models.TokenTypeRParen, models.TokenTypeSemicolon, models.TokenTypeEOF)
				if a, ok := col.(*ast.AliasedExpression); ok {
					report(i-1, a.Alias)
				}
				if i >= len(ts) || ts[i].Token.Type != models.TokenTypeComma {
					break
				}
			}
			if r.dialect != keywords.DialectOracle && len(s.From) > 0 {
				from := aliasBoundary(ts, i, models.TokenTypeFrom)
				tables(from+1+ast.JoinOpenParens(s.Joins), s.From)
			}
			continue
		}
		if r.dialect == keywords.DialectOracle {
			continue
		}
		switch s := node.(type) {
		case *ast.JoinClause:
			i := fix.TokenIndex(ts, s.Pos)
			if i < 0 || s.Right.Alias == "" {
				continue
			}
			if strings.HasSuffix(s.Type, " APPLY") {
				i++
			} else if !s.Comma && s.Hint != "STRAIGHT_JOIN" {
				i = aliasBoundary(ts, i, models.TokenTypeJoin, models.TokenTypeLeftJoin, models.TokenTypeRightJoin,
					models.TokenTypeInnerJoin, models.TokenTypeOuterJoin, models.TokenTypeFullJoin, models.TokenTypeCrossJoin)
			}
			report(tableAliasIndex(ts, i+1), s.Right.Alias)
		case *ast.UpdateStatement:
			i := fix.TokenIndex(ts, s.Pos)
			if i < 0 {
				continue
			}
			if s.Extras != nil {
				i += len(s.Extras.Modifiers)
			}
			report(tableAliasIndex(ts, i+1), s.Alias)
			if s.Extras != nil && len(s.Extras.Tables) > 0 {
				tables(aliasBoundary(ts, i+1, models.TokenTypeComma)+1, s.Extras.Tables)
			}
			if len(s.From) > 0 {
				tables(aliasBoundary(ts, i+1, models.TokenTypeFrom)+1, s.From)
			}
		case *ast.DeleteStatement:
			i := fix.TokenIndex(ts, s.Pos)
			if i < 0 {
				continue
			}
			if !s.NoFrom {
				i = aliasBoundary(ts, i+1, models.TokenTypeFrom)
			}
			report(tableAliasIndex(ts, i+1), s.Alias)
			if len(s.From) > 0 {
				tables(aliasBoundary(ts, i+1, models.TokenTypeFrom)+1, s.From)
			}
			if len(s.Using) > 0 {
				tables(aliasBoundary(ts, i+1, models.TokenTypeUsing)+1, s.Using)
			}
		case *ast.MergeStatement:
			// MERGE has no Pos. Visit its tokens in statement order.
			for merge < len(ts) && ts[merge].Token.Type != models.TokenTypeMerge {
				merge++
			}
			merge++
			if merge < len(ts) && ts[merge].Token.Type == models.TokenTypeInto {
				merge++
			}
			report(tableAliasIndex(ts, merge), s.TargetAlias)
			using := aliasBoundary(ts, merge, models.TokenTypeUsing)
			report(tableAliasIndex(ts, using+1), s.SourceAlias)
		}
	}
	return vs
}

// Find a separator or clause outside nested expressions and queries.
func aliasBoundary(ts []models.TokenWithSpan, start int, kinds ...models.TokenType) int {
	depth := 0
	for i := start; i < len(ts); i++ {
		typ := ts[i].Token.Type
		if depth == 0 && slices.Contains(kinds, typ) {
			// IS [NOT] DISTINCT FROM belongs to the expression.
			if typ == models.TokenTypeFrom && i > 0 && ts[i-1].Token.Type == models.TokenTypeDistinct {
				continue
			}
			return i
		}
		switch typ {
		case models.TokenTypeLParen, models.TokenTypeLBracket, models.TokenTypeLBrace:
			depth++
		case models.TokenTypeRParen, models.TokenTypeRBracket, models.TokenTypeRBrace:
			if depth == 0 {
				return len(ts)
			}
			depth--
		case models.TokenTypeSemicolon, models.TokenTypeEOF:
			return len(ts)
		}
	}
	return len(ts)
}

// Skip the qualified name, derived query or table function before the alias.
func tableAliasIndex(ts []models.TokenWithSpan, i int) int {
	if i < len(ts) && (ts[i].Token.Type == models.TokenTypeOnly || ts[i].Token.Type == models.TokenTypeLateral) {
		i++
	}
	if i < len(ts) && ts[i].Token.Type != models.TokenTypeLParen {
		i++
		for i < len(ts) && ts[i].Token.Type == models.TokenTypePeriod {
			i += 2
		}
	}
	if i < len(ts) && ts[i].Token.Type == models.TokenTypeLParen {
		i = aliasBoundary(ts, i+1, models.TokenTypeRParen) + 1
		if i+1 < len(ts) && ts[i].Token.Type == models.TokenTypeWith && strings.EqualFold(ts[i+1].Token.Value, "ordinality") {
			i += 2
		}
	}
	return i
}

// Fix inserts AS only for the selected implicit aliases.
func (r *AliasingConsistencyRule) Fix(content string, violations []linter.Violation) (string, error) {
	return fix.Apply(r, r.dialect, r.host, content, violations, r.implicitAliases)
}
