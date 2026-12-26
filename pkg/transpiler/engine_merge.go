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

package transpiler

import (
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// MERGE for the target engine (see engine_syntax.go).

// checkMerge refuses MERGE where the target has none, and the parts of it
// only some engines read. SQL Server's WHEN NOT MATCHED BY TARGET is written
// as the standard WHEN NOT MATCHED, which means the same.
func (w *hazardWalk) checkMerge(m *ast.MergeStatement, pos models.Location) {
	w.requireChecked(hzMerge, pos)
	if !w.checksTarget() || !hzMerge.allows(w.to) {
		return
	}
	// Oracle requires the parentheses around the ON condition (ORA-00969).
	if _, ok := m.OnCondition.(*ast.ParenthesizedExpression); !ok && w.to == dOracle && m.OnCondition != nil {
		m.OnCondition = &ast.ParenthesizedExpression{Expr: m.OnCondition}
	}
	if w.to != dPostgres {
		w.dropMergeNothing(m, pos)
		if len(m.Returning) > 0 {
			w.syntaxError("MERGE ... RETURNING", "read the changed rows in a separate query", pos)
		}
	}
	target := m.TargetAlias
	if target == "" && m.TargetTable.NameQuote == 0 {
		target = m.TargetTable.Name
	}
	for _, c := range m.WhenClauses {
		if c == nil || c.Action == nil {
			continue
		}
		if w.to == dPostgres {
			unqualifyMergeTargets(c.Action, target)
		}
		if w.to != dSQLServer && c.Type == "NOT_MATCHED_BY_TARGET" {
			c.Type = "NOT_MATCHED"
		}
		if c.Type == "NOT_MATCHED_BY_SOURCE" && w.to == dOracle {
			w.syntaxError("MERGE ... WHEN NOT MATCHED BY SOURCE", "delete or update those rows in a separate statement", pos)
		} else if w.to == dOracle {
			w.oracleMergeClause(m, c, pos)
		}
		if w.to != dOracle && (c.Action.Where != nil || c.Action.DeleteWhere != nil) {
			w.syntaxError("Oracle MERGE action with WHERE", "move the condition to WHEN [NOT] MATCHED AND ...", pos)
		}
	}
}

// dropMergeNothing removes the WHEN ... THEN DO NOTHING clauses of m, which
// only PostgreSQL has. Rows no clause takes are left alone anyway, so the last
// clause of its kind can go; an earlier one keeps its rows from the clauses
// after it, and is refused.
func (w *hazardWalk) dropMergeNothing(m *ast.MergeStatement, pos models.Location) {
	isNothing := func(c *ast.MergeWhenClause) bool {
		return c != nil && c.Action != nil && c.Action.ActionType == "DO NOTHING"
	}
	if !slices.ContainsFunc(m.WhenClauses, isNothing) {
		return
	}
	last := map[string]bool{} // kinds with a clause that acts, from the end
	var kept []*ast.MergeWhenClause
	for _, c := range slices.Backward(m.WhenClauses) {
		if isNothing(c) && !last[mergeKind(c)] {
			continue
		}
		if isNothing(c) {
			w.syntaxError("MERGE ... THEN DO NOTHING before another action", "add the opposite condition to the clauses after it", pos)
			return
		}
		if c != nil {
			last[mergeKind(c)] = true
		}
		kept = append(kept, c)
	}
	if len(kept) == 0 {
		w.syntaxError("MERGE with DO NOTHING only", "remove the statement", pos)
		return
	}
	slices.Reverse(kept)
	m.WhenClauses = kept
}

// mergeKind is the kind of rows a WHEN clause takes. NOT MATCHED BY TARGET is
// the long form of NOT MATCHED.
func mergeKind(c *ast.MergeWhenClause) string {
	if c.Type == "NOT_MATCHED_BY_TARGET" {
		return "NOT_MATCHED"
	}
	return c.Type
}

// oracleMergeClause fits clause c of m to Oracle, which reads one WHEN MATCHED
// and one WHEN NOT MATCHED, has no AND after them (ORA-02000) and puts the
// condition in a WHERE after the action. DELETE there only follows an UPDATE
// of the same rows and sees the updated values, so it is not a translation of
// WHEN MATCHED AND ... THEN DELETE.
func (w *hazardWalk) oracleMergeClause(m *ast.MergeStatement, c *ast.MergeWhenClause, pos models.Location) {
	same := 0
	for _, o := range m.WhenClauses {
		if o != nil && mergeKind(o) == mergeKind(c) {
			same++
		}
	}
	a := c.Action
	switch {
	case a.ActionType == "DELETE":
		w.syntaxError("MERGE ... THEN DELETE", "delete those rows in a separate statement", pos)
	case same > 1:
		w.syntaxError("MERGE with several WHEN clauses of one kind", "use CASE in one UPDATE, or separate statements", pos)
	case a.DefaultValues:
		w.syntaxError("MERGE ... INSERT DEFAULT VALUES", "list the columns with DEFAULT as each value", pos)
	case c.Condition != nil && a.Where == nil && a.DeleteWhere == nil:
		a.Where, c.Condition = c.Condition, nil
	}
}

// unqualifyMergeTargets writes UPDATE SET t.a = 1 as SET a = 1 for
// PostgreSQL, which reads t.a there as field a of a column t. A SET target
// is always a column of the MERGE target, so the two mean the same.
func unqualifyMergeTargets(a *ast.MergeAction, target string) {
	for i := range a.SetClauses {
		c := &a.SetClauses[i]
		if c.ColumnQuote != 0 || c.ColumnDots() != 0 {
			continue
		}
		if q, col, ok := strings.Cut(c.Column, "."); ok && target != "" && strings.EqualFold(q, target) && !strings.Contains(col, ".") {
			c.Column = col
		}
	}
}
