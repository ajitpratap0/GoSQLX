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

package naming

import (
	"sync"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// SubqueryCanBeJoinRule (L029) flags correlated EXISTS/IN subqueries in WHERE clauses
// that could be expressed more efficiently as a JOIN.
// EXISTS (SELECT ...) and IN (SELECT ...) can often be replaced with a JOIN or
// LEFT JOIN ... IS NULL for better performance and readability.
type SubqueryCanBeJoinRule struct{ linter.BaseRule }

// NewSubqueryCanBeJoinRule creates a new L029 rule instance.
func NewSubqueryCanBeJoinRule() *SubqueryCanBeJoinRule {
	return &SubqueryCanBeJoinRule{
		BaseRule: linter.NewBaseRule(
			"L029",
			"Subquery Can Be JOIN",
			"EXISTS/IN subquery in WHERE may be rewritable as a JOIN for better performance",
			linter.SeverityWarning,
			false,
		),
	}
}

// subqueryJoinWalk is the state of one Check: the violations found so far and
// the two visitors every SELECT hands its children to. The visitors carry no
// per-SELECT state, so they are built once per Check rather than per SELECT.
type subqueryJoinWalk struct {
	rule       *SubqueryCanBeJoinRule
	violations []linter.Violation
	where      subqueryJoinVisitor // inside WHERE
	nonWhere   subqueryJoinVisitor // everywhere else
}

// subqueryJoinVisitor checks WHERE clauses for EXISTS or IN subqueries.
type subqueryJoinVisitor struct {
	w       *subqueryJoinWalk
	inWhere bool
}

// violationAt returns the location of a violation raised at pos. When the
// parser recorded no position, it is left unset here and filled with the
// enclosing SELECT's position once that SELECT's WHERE has been walked (the
// visitor does not carry the position, so it stays as small as before).
func violationAt(pos models.Location) models.Location {
	if pos.Line > 0 {
		return linter.FirstLocation(pos)
	}
	return models.Location{}
}

func (v *subqueryJoinVisitor) Visit(node ast.Node) (ast.Visitor, error) {
	if node == nil {
		return nil, nil
	}
	// SelectStatement: manually dispatch so we can track which children are in
	// "WHERE context" (flag EXISTS/IN here) vs "non-WHERE context" (recurse
	// for nested SELECTs but do not flag). Returning nil tells Walk to skip
	// default child traversal; we walk every child ourselves to preserve
	// full nested coverage across CTEs, FROM subqueries, JOINs, etc.
	if sel, ok := node.(*ast.SelectStatement); ok {
		whereV, nonWhereV := &v.w.where, &v.w.nonWhere

		if sel.Where != nil {
			first := len(v.w.violations)
			if err := ast.Walk(whereV, sel.Where); err != nil {
				return nil, err
			}
			// Violations of nested SELECTs already have a location; the
			// unset ones belong to this SELECT.
			for i := first; i < len(v.w.violations); i++ {
				if loc := &v.w.violations[i].Location; loc.Line == 0 {
					*loc = linter.FirstLocation(sel.Pos)
				}
			}
		}
		if sel.With != nil {
			if err := ast.Walk(nonWhereV, sel.With); err != nil {
				return nil, err
			}
		}
		for _, col := range sel.Columns {
			if err := ast.Walk(nonWhereV, col); err != nil {
				return nil, err
			}
		}
		for i := range sel.From {
			if err := ast.Walk(nonWhereV, &sel.From[i]); err != nil {
				return nil, err
			}
		}
		for i := range sel.Joins {
			if err := ast.Walk(nonWhereV, &sel.Joins[i]); err != nil {
				return nil, err
			}
		}
		if sel.Having != nil {
			// HAVING is also a filter context, but this rule intentionally
			// only applies to WHERE — keep behavior, recurse as non-WHERE.
			if err := ast.Walk(nonWhereV, sel.Having); err != nil {
				return nil, err
			}
		}
		return nil, nil
	}

	if !v.inWhere {
		return v, nil
	}

	// Check for EXISTS (subquery) in WHERE
	rule := v.w.rule
	if exists, ok := node.(*ast.ExistsExpression); ok {
		v.w.violations = append(v.w.violations, linter.Violation{
			Rule:       rule.ID(),
			RuleName:   rule.Name(),
			Severity:   rule.Severity(),
			Message:    "EXISTS subquery in WHERE may be rewritable as an INNER JOIN",
			Location:   violationAt(exists.Pos),
			Suggestion: "Consider rewriting EXISTS (...) as an INNER JOIN or LEFT JOIN ... IS NULL for better readability",
		})
	}

	// Check for IN (subquery) in WHERE
	if inExpr, ok := node.(*ast.InExpression); ok {
		if inExpr.Subquery != nil && !inExpr.Not {
			v.w.violations = append(v.w.violations, linter.Violation{
				Rule:       rule.ID(),
				RuleName:   rule.Name(),
				Severity:   rule.Severity(),
				Message:    "IN (subquery) in WHERE may be rewritable as an INNER JOIN",
				Location:   violationAt(inExpr.Pos),
				Suggestion: "Consider rewriting col IN (SELECT ...) as an INNER JOIN for better performance",
			})
		}
	}
	return v, nil
}

// hasFilterSubquery reports whether nodes, the whole tree, holds anything this
// rule can flag. Few statements do, and the list is shared by the rules of a
// file, so the others need no walk of their own.
func hasFilterSubquery(nodes []ast.Node) bool {
	for _, n := range nodes {
		switch n := n.(type) {
		case *ast.ExistsExpression:
			return true
		case *ast.InExpression:
			if n.Subquery != nil && !n.Not {
				return true
			}
		}
	}
	return false
}

// subqueryJoinWalks reuses the walk state: Check runs once per rule and file, and most
// files are a single short statement.
var subqueryJoinWalks = sync.Pool{New: func() any { return new(subqueryJoinWalk) }}

// Check walks the AST looking for EXISTS/IN subqueries in WHERE clauses.
func (r *SubqueryCanBeJoinRule) Check(ctx *linter.Context) ([]linter.Violation, error) {
	if ctx.AST == nil {
		return nil, nil
	}
	if !hasFilterSubquery(ctx.Nodes()) {
		return nil, nil
	}
	w, _ := subqueryJoinWalks.Get().(*subqueryJoinWalk)
	*w = subqueryJoinWalk{rule: r}
	w.where = subqueryJoinVisitor{w: w, inWhere: true}
	w.nonWhere = subqueryJoinVisitor{w: w}
	defer func() {
		*w = subqueryJoinWalk{} // keep neither the rule nor the violations
		subqueryJoinWalks.Put(w)
	}()
	for _, stmt := range ctx.AST.Statements {
		if err := ast.Walk(&w.nonWhere, stmt); err != nil {
			return nil, err
		}
	}
	return w.violations, nil
}

// Fix is a no-op: rewriting subqueries as JOINs requires semantic understanding.
func (r *SubqueryCanBeJoinRule) Fix(content string, violations []linter.Violation) (string, error) {
	return content, nil
}
