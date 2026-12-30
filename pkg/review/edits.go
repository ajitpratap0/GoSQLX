// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"slices"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Only expose the changed clauses. Rendered expressions may contain secrets.
// These are review hints, never evidence that behavior is equivalent.
type syntax struct {
	projection, joins, predicates []string
	where                         string
}

func syntaxOf(p gosqlx.ScriptPart, d keywords.SQLDialect) (syntax, bool) {
	if p.Directive {
		return syntax{}, false
	}
	tree, err := gosqlx.ParseWithDialect(p.Text, d)
	if err != nil {
		return syntax{}, false
	}
	defer ast.ReleaseAST(tree)
	if len(tree.Statements) != 1 {
		return syntax{}, false
	}
	s, ok := tree.Statements[0].(*ast.SelectStatement)
	if !ok {
		return syntax{}, false
	}
	var out syntax
	render := func(e ast.Expression) string {
		if x, ok := e.(interface{ SQL() string }); ok {
			return x.SQL()
		}
		return ""
	}
	for _, c := range s.Columns {
		out.projection = append(out.projection, render(c))
	}
	for _, j := range s.Joins {
		out.joins = append(out.joins, j.Type)
		out.predicates = append(out.predicates, render(j.Condition))
	}
	out.where = render(s.Where)
	return out, true
}

func compareSyntax(old, next gosqlx.ScriptPart, d keywords.SQLDialect) []string {
	a, aok := syntaxOf(old, d)
	b, bok := syntaxOf(next, d)
	var changes []string
	if aok && bok {
		if !slices.Equal(a.projection, b.projection) {
			changes = append(changes, "projection")
		}
		if !slices.Equal(a.joins, b.joins) {
			changes = append(changes, "join_type")
		}
		if !slices.Equal(a.predicates, b.predicates) {
			changes = append(changes, "join_on")
		}
		if a.where != b.where {
			changes = append(changes, "where")
		}
	}
	if len(changes) == 0 {
		return []string{"text"}
	}
	return changes
}
