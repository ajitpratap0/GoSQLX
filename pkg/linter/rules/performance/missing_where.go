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
	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// MissingWhereRule (L017) flags SELECT statements with no WHERE clause and no LIMIT
// on queries that reference at least one table — indicating a potential full table scan.
type MissingWhereRule struct{ linter.BaseRule }

// NewMissingWhereRule creates a new L017 rule instance.
func NewMissingWhereRule() *MissingWhereRule {
	return &MissingWhereRule{
		BaseRule: linter.NewBaseRule(
			"L017",
			"Missing WHERE on Full Scan",
			"SELECT on a table without WHERE or LIMIT may cause a full table scan",
			linter.SeverityWarning,
			false,
		),
	}
}

// Check walks the AST for SELECTs without WHERE/LIMIT on tables. Only the
// query a statement itself runs is judged (including its derived tables): CTE
// bodies, set-operation branches and subqueries (IN, EXISTS, scalar) are
// filtered or combined by the query around them and are not reported.
func (r *MissingWhereRule) Check(ctx *linter.Context) ([]linter.Violation, error) {
	if ctx.AST == nil {
		return nil, nil
	}
	// The node list is shared by every rule of a lint run. Most statements
	// have no unbounded SELECT at all, and then the walk that tells which
	// SELECTs are outermost is not needed.
	unboundedNodes := 0
	for _, n := range ctx.Nodes() {
		if sel, ok := n.(*ast.SelectStatement); ok && unbounded(sel) {
			unboundedNodes++
		}
	}
	if unboundedNodes == 0 {
		return nil, nil
	}
	// A top-level SELECT is always outermost. When every unbounded SELECT of
	// the node list is a statement itself, the walk below would report
	// exactly those, in statement order, so it is skipped.
	topLevel := 0
	for _, stmt := range ctx.AST.Statements {
		if sel, ok := stmt.(*ast.SelectStatement); ok && unbounded(sel) {
			topLevel++
		}
	}
	if topLevel == unboundedNodes {
		violations := make([]linter.Violation, 0, topLevel)
		for _, stmt := range ctx.AST.Statements {
			if sel, ok := stmt.(*ast.SelectStatement); ok && unbounded(sel) {
				violations = append(violations, r.violation(sel))
			}
		}
		return violations, nil
	}
	var violations []linter.Violation
	collect := &outermostSelects{}
	for _, stmt := range ctx.AST.Statements {
		if err := ast.Walk(collect, stmt); err != nil {
			return nil, err
		}
	}
	for _, sel := range collect.found {
		if !unbounded(sel) {
			continue
		}
		violations = append(violations, r.violation(sel))
	}
	return violations, nil
}

// violation reports sel as a full table scan.
func (r *MissingWhereRule) violation(sel *ast.SelectStatement) linter.Violation {
	return linter.Violation{
		Rule:       r.ID(),
		RuleName:   r.Name(),
		Severity:   r.Severity(),
		Message:    "SELECT has no WHERE clause and no LIMIT — may cause a full table scan",
		Location:   linter.FirstLocation(sel.Pos),
		Suggestion: "Add a WHERE clause to filter rows, or add LIMIT to bound the result set",
	}
}

// unbounded reports whether sel reads at least one table reference with no
// WHERE, LIMIT or FETCH.
func unbounded(sel *ast.SelectStatement) bool {
	return len(sel.From) > 0 && sel.Where == nil && sel.Limit == nil && sel.Fetch == nil
}

// outermostSelects collects the SELECT statements a statement itself runs:
// the statement's own query and the derived tables (FROM subqueries) of it. A
// SELECT reached through a CTE, a set operation or an expression (IN, EXISTS
// or scalar subquery) is filtered or combined by the query around it and is
// skipped, together with everything below it.
type outermostSelects struct {
	found []*ast.SelectStatement
}

// Visit implements ast.Visitor.
func (v *outermostSelects) Visit(node ast.Node) (ast.Visitor, error) {
	if node == nil {
		return nil, nil
	}
	switch n := node.(type) {
	case *ast.SelectStatement:
		v.found = append(v.found, n)
		return v, nil
	case *ast.IfBranch:
		// A T-SQL IF branch is an Expression node but holds a statement
		// body: its SELECTs are outermost.
		return v, nil
	case *ast.SetOperation, *ast.PipeQuery, *ast.WithClause, *ast.CommonTableExpr, ast.Expression:
		return nil, nil // nothing below is collected: do not descend
	}
	return v, nil
}

// Fix is a no-op: adding WHERE/LIMIT requires understanding business logic.
func (r *MissingWhereRule) Fix(content string, violations []linter.Violation) (string, error) {
	return content, nil
}
