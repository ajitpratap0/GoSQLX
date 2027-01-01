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

package performance

import (
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules/internal/fix"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// OrInsteadOfInRule (L021) detects repeated equality conditions on the same column
// joined by OR (e.g., col = A OR col = B OR col = C) and suggests using IN instead.
// Multiple ORs on the same column can prevent index use and are harder to read.
type OrInsteadOfInRule struct {
	linter.BaseRule
	dialect keywords.SQLDialect
	host    models.HostSyntax
}

// NewOrInsteadOfInRule creates a new L021 rule instance.
func NewOrInsteadOfInRule() *OrInsteadOfInRule {
	return &OrInsteadOfInRule{
		BaseRule: linter.NewBaseRule(
			"L021",
			"OR Instead of IN",
			"Multiple equality conditions on same column with OR should use IN",
			linter.SeverityWarning,
			true,
		),
	}
}

// eqChain describes the equality comparisons in an OR chain.
type eqChain struct {
	table  string
	column string // the column of the first comparison
	count  int    // comparisons found
	same   bool   // every comparison is on column
}

// orChainFinder reports each OR chain once, at its outermost OR. Every OR is
// summarized once, so the cost is linear in the length of the chain.
type orChainFinder struct {
	rule       *OrInsteadOfInRule
	ctx        *linter.Context
	edits      *fix.Edits
	offsets    fix.Offsets
	violations []linter.Violation
	seen       map[*ast.BinaryExpression]struct{} // ORs below the top of a chain already summarized
}

// report adds a violation when the chain under or can be written as IN.
func (f *orChainFinder) report(or *ast.BinaryExpression, c eqChain) {
	if or == nil || !c.same || c.count < 3 || c.column == "" {
		return
	}
	f.markSeen(or)
	f.violations = append(f.violations, linter.Violation{
		Rule:       f.rule.ID(),
		RuleName:   f.rule.Name(),
		Severity:   f.rule.Severity(),
		Message:    "Multiple OR conditions on column '" + c.column + "' can be replaced with IN (...)",
		Location:   linter.FirstLocation(or.Pos),
		CanAutoFix: f.matchChain(or),
		Suggestion: "Replace: " + c.column + " = a OR " + c.column + " = b ... with: " + c.column + " IN (a, b, ...)",
	})
}

// markSeen also covers subqueries visited through both FROM and JOIN.
func (f *orChainFinder) markSeen(or *ast.BinaryExpression) {
	if or == nil {
		return
	}
	if f.seen == nil {
		f.seen = make(map[*ast.BinaryExpression]struct{})
	}
	f.seen[or] = struct{}{}
}

// summarize describes the chain under expr. It also returns the OR at the top
// of the chain, nil when expr is not an OR. When the two sides of an OR do not
// form one chain on one column, a side that does is reported on its own.
func (f *orChainFinder) summarize(expr ast.Expression) (eqChain, *ast.BinaryExpression) {
	bin, ok := unwrapParens(expr).(*ast.BinaryExpression)
	if !ok || bin == nil {
		return eqChain{same: true}, nil
	}
	if strings.EqualFold(bin.Operator, "OR") {
		left, leftOr := f.summarize(bin.Left)
		right, rightOr := f.summarize(bin.Right)
		f.markSeen(leftOr)
		f.markSeen(rightOr)
		if left.count == 0 {
			left.column, left.table = right.column, right.table
		}
		same := left.same && right.same && (right.count == 0 || left.column == right.column && left.table == right.table)
		if !same {
			f.report(leftOr, left)
			f.report(rightOr, right)
		}
		return eqChain{table: left.table, column: left.column, count: left.count + right.count, same: same}, bin
	}
	if bin.Operator == "=" {
		if ident, ok := unwrapParens(bin.Left).(*ast.Identifier); ok {
			return eqChain{table: ident.Table, column: ident.Name, count: 1, same: true}, nil
		}
	}
	return eqChain{same: true}, nil
}

// unwrapParens strips enclosing ParenthesizedExpression nodes so that
// grouping parentheses, e.g. `(a = 1) OR (a = 2)`, do not hide an OR chain.
func unwrapParens(expr ast.Expression) ast.Expression {
	for {
		p, ok := expr.(*ast.ParenthesizedExpression)
		if !ok || p == nil {
			return expr
		}
		expr = p.Expr
	}
}

// Check walks the AST looking for OR-based equality chains on the same column.
func (r *OrInsteadOfInRule) Check(ctx *linter.Context) ([]linter.Violation, error) {
	return r.checkChains(ctx, nil), nil
}

func (r *OrInsteadOfInRule) checkChains(ctx *linter.Context, edits *fix.Edits) []linter.Violation {
	if ctx.AST == nil {
		return nil
	}
	f := orChainFinder{rule: r, ctx: ctx, edits: edits}
	// Nodes lists an expression before its operands, so the first OR met in a
	// chain is the outermost one.
	for _, node := range ctx.Nodes() {
		bin, ok := node.(*ast.BinaryExpression)
		if !ok || bin == nil || !strings.EqualFold(bin.Operator, "OR") {
			continue
		}
		if _, inside := f.seen[bin]; inside {
			continue
		}
		chain, _ := f.summarize(bin)
		f.report(bin, chain)
	}
	return f.violations
}

// Match the AST against consecutive tokens. Parentheses outside this OR
// belong to its parent and stay in place.
func (f *orChainFinder) matchChain(or *ast.BinaryExpression) bool {
	// ClickHouse can treat NULL IN (...) as false instead of NULL.
	if f.ctx.Tokens == nil || f.ctx.ParseErr != nil || f.rule.dialect == keywords.DialectClickHouse {
		return false
	}
	if f.offsets == nil {
		if f.edits != nil {
			f.offsets = f.edits.Offsets
		} else {
			f.offsets = fix.LineOffsets(f.ctx)
		}
	}
	m := chainMatch{ctx: f.ctx, offsets: f.offsets, next: -1, collect: f.edits.Wants(or.Pos)}
	if !m.term(or) || f.rule.dialect == keywords.DialectOracle && m.terms > maxOracleIn {
		return false
	}
	if m.collect {
		text := m.column + " IN (" + strings.Join(m.values, ", ") + ")"
		if m.start > 0 && f.ctx.SQL[m.start] == '(' && !strings.ContainsAny(f.ctx.SQL[m.start-1:m.start], " (\t\n\r,") {
			text = " " + text
		}
		f.edits.Replace(m.start, m.end, text)
	}
	return true
}

// maxOracleIn is the most values Oracle before 23ai accepts in an IN list.
const maxOracleIn = 1000

type chainMatch struct {
	ctx              *linter.Context
	offsets          fix.Offsets
	next, start, end int
	terms            int
	column, kind     string
	parts            []models.TokenWithSpan
	collect          bool
	values           []string
}

// take rejects gaps containing comments, which the tokenizer omits.
func (m *chainMatch) take(pos models.Location, typ models.TokenType) bool {
	if m.next < 0 {
		m.next = fix.TokenIndex(m.ctx.Tokens, pos)
		m.start = m.offsets.Offset(pos)
		m.end = m.start
	}
	if m.next < 0 || m.next >= len(m.ctx.Tokens) {
		return false
	}
	t := &m.ctx.Tokens[m.next]
	if (!pos.IsZero() && t.Start != pos) || (typ != 0 && t.Token.Type != typ) {
		return false
	}
	start, end := m.offsets.Offset(t.Start), m.offsets.Offset(t.End)
	if m.end < 0 || start < m.end || end <= start || end > len(m.ctx.SQL) || strings.TrimSpace(m.ctx.SQL[m.end:start]) != "" {
		return false
	}
	m.end = end
	m.next++
	return true
}

func (m *chainMatch) term(expr ast.Expression) bool {
	switch e := expr.(type) {
	case *ast.ParenthesizedExpression:
		return m.take(e.Pos, models.TokenTypeLParen) && m.term(e.Expr) && m.take(models.Location{}, models.TokenTypeRParen)
	case *ast.BinaryExpression:
		if e.Not {
			return false
		}
		if strings.EqualFold(e.Operator, "OR") {
			return m.term(e.Left) && m.take(e.Pos, models.TokenTypeOr) && m.term(e.Right)
		}
		if e.Operator != "=" {
			return false
		}
		return m.identifier(e.Left) && m.take(e.Pos, models.TokenTypeEq) && m.literal(e.Right)
	}
	return false
}

func (m *chainMatch) identifier(expr ast.Expression) bool {
	switch e := expr.(type) {
	case *ast.ParenthesizedExpression:
		return m.take(e.Pos, models.TokenTypeLParen) && m.identifier(e.Expr) && m.take(models.Location{}, models.TokenTypeRParen)
	case *ast.Identifier:
		if e.Pos.IsZero() || !m.take(e.Pos, 0) {
			return false
		}
		first := m.next - 1
		for m.next < len(m.ctx.Tokens) && m.ctx.Tokens[m.next].Token.Type == models.TokenTypePeriod {
			if !m.take(models.Location{}, models.TokenTypePeriod) || !m.take(models.Location{}, 0) {
				return false
			}
		}
		// Compare each name and delimiter, allowing spaces around dots.
		parts := m.ctx.Tokens[first:m.next]
		if m.parts == nil {
			m.parts = parts
			m.column = m.ctx.SQL[m.offsets.Offset(e.Pos):m.end]
			return true
		}
		return slices.EqualFunc(m.parts, parts, func(a, b models.TokenWithSpan) bool {
			return a.Token.Type == b.Token.Type && a.Token.Quote == b.Token.Quote && a.Token.Value == b.Token.Value
		})
	}
	return false
}

func (m *chainMatch) literal(expr ast.Expression) bool {
	if p, ok := expr.(*ast.ParenthesizedExpression); ok {
		return m.take(p.Pos, models.TokenTypeLParen) && m.literal(p.Expr) && m.take(models.Location{}, models.TokenTypeRParen)
	}
	if m.next < 0 || m.next >= len(m.ctx.Tokens) {
		return false
	}
	first := m.next
	if u, ok := expr.(*ast.UnaryExpression); ok {
		if (u.Operator != ast.Plus && u.Operator != ast.Minus) || !m.take(u.Pos, 0) {
			return false
		}
		expr = u.Expr
	}
	lit, ok := expr.(*ast.LiteralValue)
	if !ok || lit.Value == nil || m.next >= len(m.ctx.Tokens) {
		return false
	}
	typ := m.ctx.Tokens[m.next].Token.Type
	kind := lit.Type
	switch kind {
	case "int":
		// Decimals stay: PostgreSQL compares a REAL column with 0.1 as double
		// precision after =, but as REAL inside IN.
		if typ != models.TokenTypeNumber {
			return false
		}
	case "string":
		if first != m.next {
			return false
		}
		switch typ {
		case models.TokenTypeString, models.TokenTypeSingleQuotedString, models.TokenTypeDoubleQuotedString,
			models.TokenTypeTripleSingleQuotedString, models.TokenTypeTripleDoubleQuotedString,
			models.TokenTypeDollarQuotedString, models.TokenTypeNationalStringLiteral,
			models.TokenTypeEscapedStringLiteral, models.TokenTypeUnicodeStringLiteral:
		default:
			return false
		}
	default:
		return false
	}
	if m.kind != "" && kind != m.kind || !m.take(models.Location{}, typ) {
		return false
	}
	if pieces := lit.DialectExtras().Pieces; pieces != nil {
		for i := 1; i < len(pieces.Texts); i++ {
			if !m.take(models.Location{}, 0) {
				return false
			}
		}
	}
	m.kind = kind
	m.terms++
	if m.collect {
		m.values = append(m.values, m.ctx.SQL[m.offsets.Offset(m.ctx.Tokens[first].Start):m.end])
	}
	return true
}

// WithDialect keeps dialect-specific operators and quotes consistent in Fix.
func (r *OrInsteadOfInRule) WithDialect(d keywords.SQLDialect) linter.Rule {
	c := *r
	c.dialect = d
	return &c
}

// WithHostSyntax implements linter.HostSyntaxAware, so Fix reads what Check does.
func (r *OrInsteadOfInRule) WithHostSyntax(host models.HostSyntax) linter.Rule {
	c := *r
	c.host = host
	return &c
}

// Fix replaces only the selected chains of literal comparisons.
func (r *OrInsteadOfInRule) Fix(content string, violations []linter.Violation) (string, error) {
	return fix.Apply(r, r.dialect, r.host, content, violations, r.checkChains)
}
