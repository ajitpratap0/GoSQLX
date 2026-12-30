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
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// OrInsteadOfInRule (L021) detects repeated equality conditions on the same column
// joined by OR (e.g., col = A OR col = B OR col = C) and suggests using IN instead.
// Multiple ORs on the same column can prevent index use and are harder to read.
type OrInsteadOfInRule struct{ linter.BaseRule }

// NewOrInsteadOfInRule creates a new L021 rule instance.
func NewOrInsteadOfInRule() *OrInsteadOfInRule {
	return &OrInsteadOfInRule{
		BaseRule: linter.NewBaseRule(
			"L021",
			"OR Instead of IN",
			"Multiple equality conditions on same column with OR should use IN",
			linter.SeverityWarning,
			false,
		),
	}
}

// eqChain describes the equality comparisons in an OR chain.
type eqChain struct {
	column string // the column of the first comparison
	count  int    // comparisons found
	same   bool   // every comparison is on column
}

// orChainFinder reports each OR chain once, at its outermost OR. Every OR is
// summarized once, so the cost is linear in the length of the chain.
type orChainFinder struct {
	rule       *OrInsteadOfInRule
	violations []linter.Violation
	seen       map[*ast.BinaryExpression]struct{} // ORs below the top of a chain already summarized
}

// report adds a violation when the chain under or can be written as IN.
func (f *orChainFinder) report(or *ast.BinaryExpression, c eqChain) {
	if or == nil || !c.same || c.count < 3 || c.column == "" {
		return
	}
	f.violations = append(f.violations, linter.Violation{
		Rule:       f.rule.ID(),
		RuleName:   f.rule.Name(),
		Severity:   f.rule.Severity(),
		Message:    "Multiple OR conditions on column '" + c.column + "' can be replaced with IN (...)",
		Location:   linter.FirstLocation(or.Pos),
		Suggestion: "Replace: " + c.column + " = a OR " + c.column + " = b ... with: " + c.column + " IN (a, b, ...)",
	})
}

// markSeen records an OR below another OR of its chain. The outermost OR is met
// only once, so the usual condition with one OR needs no map.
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
			left.column = right.column
		}
		same := left.same && right.same && (right.count == 0 || left.column == right.column)
		if !same {
			f.report(leftOr, left)
			f.report(rightOr, right)
		}
		return eqChain{column: left.column, count: left.count + right.count, same: same}, bin
	}
	if bin.Operator == "=" {
		if ident, ok := unwrapParens(bin.Left).(*ast.Identifier); ok {
			return eqChain{column: ident.Name, count: 1, same: true}, nil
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
	if ctx.AST == nil {
		return nil, nil
	}
	f := orChainFinder{rule: r}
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
	return f.violations, nil
}

// Fix is a no-op: refactoring OR to IN requires careful SQL manipulation.
func (r *OrInsteadOfInRule) Fix(content string, violations []linter.Violation) (string, error) {
	return content, nil
}
