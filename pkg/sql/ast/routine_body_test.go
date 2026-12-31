// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import (
	"slices"
	"testing"
)

func TestRoutineChildrenAndRelease(t *testing.T) {
	for _, mode := range []releaseMode{releaseAll, releaseDrawn} {
		query, stmt := GetSelectStatement(), GetSelectStatement()
		query.TableName, stmt.TableName = "src", "dst"
		e, cond := GetTupleExpression(), GetTupleExpression()
		e.Expressions = []Expression{&Identifier{Name: "a"}}
		cond.Expressions = []Expression{&Identifier{Name: "b"}}
		s := &ProcedureStatement{Query: query, Exprs: []Expression{e}, Parts: []ProcedurePart{{Word: "IF", Condition: cond, Statements: []Statement{stmt}}}}
		part := &s.Parts[0]
		b := &RoutineBody{Statements: []Statement{s}}
		u := &UtilityStatement{Body: b}
		for _, tc := range []struct {
			node Node
			want []Node
		}{
			{u, []Node{b}}, {b, []Node{s}}, {s, []Node{e, query, part}}, {part, []Node{cond, stmt}},
		} {
			if !slices.Equal(tc.node.Children(), tc.want) || !slices.Equal(appendChildren(nil, tc.node), tc.want) {
				t.Errorf("%T: children %v", tc.node, tc.node.Children())
			}
		}
		values, conditions := e.Expressions, cond.Expressions
		releaseStatement(u, mode)
		if u.Body != nil || b.Statements != nil || s.Query != nil || s.Parts != nil || part.Condition != nil || part.Statements != nil || query.TableName != "" || stmt.TableName != "" || len(e.Expressions) != 0 || len(cond.Expressions) != 0 || values[0] != nil || conditions[0] != nil {
			t.Errorf("mode %v retained routine descendants", mode)
		}
		releaseStatement(u, mode)
	}
}
