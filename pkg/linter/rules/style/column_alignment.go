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
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules/internal/fix"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// ColumnAlignmentRule (L006) checks for proper column alignment in multi-line
// SELECT statements.
//
// Misaligned columns in SELECT lists reduce readability and make it harder to
// understand column relationships. This rule detects columns that don't align
// with the majority alignment pattern in each SELECT statement.
//
// Rule ID: L006
// Severity: Info
//
// Example violation:
//
//	SELECT
//	    user_id,
//	  username,      <- Not aligned with user_id (violation)
//	    email,
//	    created_at
//	FROM users
//
// Expected output:
//
//	SELECT
//	    user_id,
//	    username,      <- Now aligned
//	    email,
//	    created_at
//	FROM users
//
// The rule finds the most common indentation level among columns and reports
// columns that deviate from this pattern.
//
// Indentation widths are compared with a tab counting as 4 columns, so a tab
// and four spaces align. The reported Location.Column is the 1-based byte
// column of the column's first non-whitespace character (a tab is one byte),
// matching the byte columns documented on models.Location.
type ColumnAlignmentRule struct {
	linter.BaseRule
	dialect keywords.SQLDialect
	host    models.HostSyntax
}

// NewColumnAlignmentRule creates a new L006 rule instance.
//
// Returns a configured ColumnAlignmentRule ready for use with the linter.
func NewColumnAlignmentRule() *ColumnAlignmentRule {
	return &ColumnAlignmentRule{
		BaseRule: linter.NewBaseRule(
			"L006",
			"Column Alignment",
			"SELECT columns should be properly aligned",
			linter.SeverityInfo,
			true,
		),
	}
}

// Check performs the column alignment check on SQL content.
//
// Scans through lines identifying SELECT statements and tracking column indentation
// in multi-line SELECT lists. Computes the most common (mode) indentation level
// among columns and reports any columns that don't match this alignment.
//
// Only multi-line SELECT statements with 2+ columns are checked. Single-line SELECT
// and single-column SELECT statements don't have alignment issues.
//
// Returns a slice of violations (one per misaligned column) and nil error.
func (r *ColumnAlignmentRule) Check(ctx *linter.Context) ([]linter.Violation, error) {
	if ctx.Tokens != nil && ctx.AST != nil && ctx.ParseErr == nil {
		return r.checkTokens(ctx, nil), nil
	}
	return r.checkLines(ctx), nil
}

// selectListEnd are the keywords that end a SELECT list.
var selectListEnd = map[string]bool{
	"FROM": true, "INTO": true, "WHERE": true, "JOIN": true, "ORDER": true,
	"GROUP": true, "HAVING": true, "UNION": true, "EXCEPT": true,
	"INTERSECT": true, "LIMIT": true, "WINDOW": true, "QUALIFY": true,
}

// checkTokens checks the SELECT lists of the query SELECTs the parser built.
// A SELECT that is not in the AST (the body of a PL/SQL function, a $$ body,
// any verbatim or procedural text) has no column list to align, and the list
// ends at the first FROM/INTO/... or ";" token, not at a line that happens to
// begin with one. Only a column that starts its own line, outside any
// parentheses, counts as a column line.
//
// The AST is consulted only for a SELECT whose list spans two or more column
// lines, the only lists that can be misaligned, so most queries are checked
// from the tokens alone.
func (r *ColumnAlignmentRule) checkTokens(ctx *linter.Context, edits *fix.Edits) []linter.Violation {
	violations := []linter.Violation{}
	if ctx.AST == nil || ctx.ParseErr != nil {
		return nil
	}
	var selects map[models.Location]bool // built on the first multi-line list
	var indents, lines, cols []int       // reused for every list
	toks := ctx.Tokens
	for i := range toks {
		if toks[i].Token.Type != models.TokenTypeSelect {
			continue
		}
		selectLine := toks[i].Start.Line
		line := ctx.GetLine(selectLine)
		indents, lines, cols = indents[:0], lines[:0], cols[:0]

		depth := 0
		prevEnd := selectLine
	list:
		for j := i + 1; j < len(toks); j++ {
			t := &toks[j]
			switch {
			case t.Token.Type == models.TokenTypeEOF, t.Token.Type == models.TokenTypeSemicolon:
				break list
			case depth == 0 && t.Token.Type.IsKeyword() && endsSelectList(t.Token.Value):
				break list
			case t.Token.Type == models.TokenTypeRParen && depth == 0:
				break list // end of the enclosing subquery
			}
			switch {
			case t.Start.Line == selectLine:
				if j == i+1 && !strings.EqualFold(t.Token.Value, "DISTINCT") {
					// Columns start on the SELECT line.
					indents = append(indents, getIndentSize(line)+7)
					lines = append(lines, selectLine)
					cols = append(cols, leadingWhitespaceBytes(line)+8)
				}
			case depth == 0 && t.Start.Line > prevEnd:
				colLine := ctx.GetLine(t.Start.Line)
				// A comment may have started on an earlier line.
				if t.Start.Column != leadingWhitespaceBytes(colLine)+1 {
					break
				}
				indents = append(indents, getIndentSize(colLine))
				lines = append(lines, t.Start.Line)
				cols = append(cols, leadingWhitespaceBytes(colLine)+1)
			}
			switch t.Token.Type {
			case models.TokenTypeLParen:
				depth++
			case models.TokenTypeRParen:
				depth--
			}
			if t.End.Line > prevEnd {
				prevEnd = t.End.Line
			}
		}
		if len(indents) < 2 {
			continue
		}
		if selects == nil {
			selects = querySelects(ctx)
		}
		// A parenthesised statement "(SELECT ...)" records the "(" position.
		if !selects[toks[i].Start] && !(i > 0 && toks[i-1].Token.Type == models.TokenTypeLParen && selects[toks[i-1].Start]) {
			continue
		}
		violations = append(violations, r.checkColumnAlignment(indents, lines, cols, ctx, selectLine, edits)...)
	}
	return violations
}

// querySelects returns the positions of the SELECT statements of ctx.AST.
func querySelects(ctx *linter.Context) map[models.Location]bool {
	selects := make(map[models.Location]bool)
	for _, n := range ctx.Nodes() {
		if sel, ok := n.(*ast.SelectStatement); ok && sel.Pos.Line > 0 {
			selects[sel.Pos] = true
		}
	}
	return selects
}

// endsSelectList reports selectListEnd[strings.ToUpper(word)] without
// allocating for ASCII words.
func endsSelectList(word string) bool {
	var buf [16]byte
	if len(word) > len(buf) {
		return selectListEnd[strings.ToUpper(word)]
	}
	for i := 0; i < len(word); i++ {
		c := word[i]
		if c >= 0x80 {
			return selectListEnd[strings.ToUpper(word)]
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		buf[i] = c
	}
	return selectListEnd[string(buf[:len(word)])]
}

// checkLines is the text-only variant used when the SQL has no AST (it does
// not tokenize or parse): it finds SELECT lists by line prefixes.
func (r *ColumnAlignmentRule) checkLines(ctx *linter.Context) []linter.Violation {
	violations := []linter.Violation{}

	// Find SELECT statements and check their column alignment
	inSelectColumns := false

	columnIndents := []int{}
	columnLines := []int{}
	columnCols := []int{} // 1-based byte column of each column's first character

	for lineNum, line := range ctx.Lines {
		trimmed := strings.TrimSpace(line)
		upper := strings.ToUpper(trimmed)

		// Detect start of SELECT
		if strings.HasPrefix(upper, "SELECT") {
			inSelectColumns = true

			columnIndents = []int{}
			columnLines = []int{}
			columnCols = []int{}

			// Check if columns are on same line or start of multi-line
			afterSelect := strings.TrimPrefix(trimmed[6:], " ")
			if afterSelect != "" && !strings.HasPrefix(strings.ToUpper(afterSelect), "DISTINCT") {
				// Columns start on SELECT line
				indent := getIndentSize(line) + 7 // SELECT + space
				col := leadingWhitespaceBytes(line) + 8
				if strings.HasPrefix(upper, "SELECT DISTINCT") {
					indent = getIndentSize(line) + 16 // SELECT DISTINCT + space
					col = leadingWhitespaceBytes(line) + 17
				}
				columnIndents = append(columnIndents, indent)
				columnLines = append(columnLines, lineNum+1)
				columnCols = append(columnCols, col)
			}
			continue
		}

		// Check for end of SELECT columns
		if inSelectColumns {
			if strings.HasPrefix(upper, "FROM") ||
				strings.HasPrefix(upper, "WHERE") ||
				strings.HasPrefix(upper, "JOIN") ||
				strings.HasPrefix(upper, "ORDER") ||
				strings.HasPrefix(upper, "GROUP") ||
				strings.HasPrefix(upper, ";") ||
				trimmed == "" {
				// End of columns, check alignment
				if len(columnIndents) > 1 {
					violations = append(violations, r.checkColumnAlignment(columnIndents, columnLines, columnCols, ctx, 0, nil)...)
				}
				inSelectColumns = false
				continue
			}

			// This line has columns
			indent := getIndentSize(line)
			columnIndents = append(columnIndents, indent)
			columnLines = append(columnLines, lineNum+1)
			columnCols = append(columnCols, leadingWhitespaceBytes(line)+1)
		}
	}

	// Handle case where SELECT is at end of file
	if inSelectColumns && len(columnIndents) > 1 {
		violations = append(violations, r.checkColumnAlignment(columnIndents, columnLines, columnCols, ctx, 0, nil)...)
	}

	return violations
}

// checkColumnAlignment checks if columns in a SELECT are properly aligned.
//
// Calculates the most common indentation level (mode) among columns and reports
// columns that don't match this level. When several indents tie for most common,
// the one belonging to the earliest continuation column wins. The first column
// is skipped as it may appear on the SELECT line with different indentation.
//
// indents holds tab-expanded widths used for comparison; cols holds the
// matching 1-based byte columns used for the reported Location.
//
// Returns a slice of violations for misaligned columns.
func (r *ColumnAlignmentRule) checkColumnAlignment(indents, lines, cols []int, ctx *linter.Context, selectLine int, edits *fix.Edits) []linter.Violation {
	violations := []linter.Violation{}

	if len(indents) < 2 {
		return violations
	}

	// Find the most common indent (mode)
	indentCounts := make(map[int]int)
	for _, indent := range indents[1:] { // Skip first column (might be on SELECT line)
		indentCounts[indent]++
	}

	// Scan in source order (not map order) so ties between equally common
	// indents resolve to the earliest continuation column deterministically.
	var expectedIndent int
	maxCount := 0
	for _, indent := range indents[1:] {
		if count := indentCounts[indent]; count > maxCount {
			maxCount = count
			expectedIndent = indent
		}
	}

	// Leave a tie alone if including a standalone first item reverses it.
	conflict := lines[0] != selectLine && indents[0] != expectedIndent && indentCounts[indents[0]] == maxCount
	// Only copy from another list item. CASE branches can affect the mode.
	sample := 0
	if selectLine > 0 && !conflict && maxCount < len(indents)-1 {
		for i := 1; i < len(lines); i++ {
			if indents[i] == expectedIndent && columnStart(ctx.Tokens, lines[i], cols[i]) {
				sample = i
				break
			}
		}
	}
	// Report misaligned columns
	for i, indent := range indents[1:] { // Skip first column
		if indent != expectedIndent {
			lineNum := lines[i+1]
			pos := models.Location{Line: lineNum, Column: cols[i+1]}
			canFix := sample != 0 && columnStart(ctx.Tokens, lineNum, pos.Column)
			if canFix && edits.Wants(pos) {
				end := edits.Offset(pos)
				edits.Replace(end-pos.Column+1, end, ctx.GetLine(lines[sample])[:cols[sample]-1])
			}
			violations = append(violations, linter.Violation{
				Rule:       r.ID(),
				RuleName:   r.Name(),
				Severity:   r.Severity(),
				Message:    "Column not aligned with other columns",
				Location:   pos,
				Line:       ctx.GetLine(lineNum),
				Suggestion: "Align column to match other columns in the SELECT list",
				CanAutoFix: canFix,
			})
		}
	}

	return violations
}

func columnStart(tokens []models.TokenWithSpan, line, col int) bool {
	i := fix.TokenIndex(tokens, models.Location{Line: line, Column: col})
	return i > 0 && (tokens[i].Token.Type == models.TokenTypeComma || tokens[i-1].Token.Type == models.TokenTypeComma)
}

// getIndentSize calculates the indentation size of a line.
//
// Counts leading spaces (1 each) and tabs (4 each) to compute total indentation.
// Stops at the first non-whitespace character.
//
// Returns the total indentation size in space-equivalent units. The result is
// used only to compare alignment between columns; it is not a byte column (see
// leadingWhitespaceBytes for the reported position).
func getIndentSize(line string) int {
	count := 0
	for _, ch := range line {
		switch ch {
		case ' ':
			count++
		case '\t':
			count += 4 // Treat tab as 4 spaces
		default:
			return count
		}
	}
	return count
}

// leadingWhitespaceBytes returns the number of leading space and tab bytes in
// line, i.e. the 0-based byte offset of its first non-whitespace character.
// Unlike getIndentSize, a tab counts as one byte, so the result plus one is the
// 1-based byte column documented on models.Location.
func leadingWhitespaceBytes(line string) int {
	for i := 0; i < len(line); i++ {
		if line[i] != ' ' && line[i] != '\t' {
			return i
		}
	}
	return len(line)
}

// WithDialect keeps the fix on the same token path as Check.
func (r *ColumnAlignmentRule) WithDialect(d keywords.SQLDialect) linter.Rule {
	c := *r
	c.dialect = d
	return &c
}

// WithHostSyntax implements linter.HostSyntaxAware, so Fix reads what Check does.
func (r *ColumnAlignmentRule) WithHostSyntax(host models.HostSyntax) linter.Rule {
	c := *r
	c.host = host
	return &c
}

// Fix copies the indentation of the first matching continuation column.
func (r *ColumnAlignmentRule) Fix(content string, violations []linter.Violation) (string, error) {
	return fix.Apply(r, r.dialect, r.host, content, violations, r.checkTokens)
}
