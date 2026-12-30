// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"reflect"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// NestedSelectDependencies gives one SELECT its own outputs, joins and filter.
// Alias is empty for the root. Derived contains the immediate derived sources
// visited in FROM and JOIN order. Complete requires all descendants to resolve.
type NestedSelectDependencies struct {
	SelectDependencies
	Alias   string
	Derived []NestedSelectDependencies
}

// TraceNestedSelectDependencies extends TraceSelectDependencies to aliased,
// non-lateral derived tables with distinct, named outputs. Each SELECT has an
// independent scope. CTEs, correlated references and scalar subqueries are
// unsupported. An incomplete child prevents binding its parent. The caller
// retains ownership of the read-only tree and catalog. The tree is limited
// to 16 SELECT levels and 4,096 total SELECTs, projections and joins.
func TraceNestedSelectDependencies(tree *ast.AST, cat *Catalog) NestedSelectDependencies {
	var r NestedSelectDependencies
	budget := lineageVisits
	n := nestedTrace{result: &r, budget: &budget}
	r.LineageReport = traceSelectLineage(tree, cat, &r.SelectDependencies, &n)
	r.clearUnsupported()
	return r
}

// Charge a shared budget for SELECTs, output slots and joins. Checking the
// active path separately catches cycles without rejecting shared siblings.
type nestedTrace struct {
	parent *nestedTrace
	stmt   *ast.SelectStatement
	result *NestedSelectDependencies
	budget *int
	inputs map[*Column][]gosqlx.QualifiedName
}

func (n *nestedTrace) enter(s *ast.SelectStatement) bool {
	depth := 1
	for p := n.parent; p != nil; p = p.parent {
		depth++
		if p.stmt == s || depth > 16 {
			return false
		}
	}
	n.stmt = s
	*n.budget -= 1 + len(s.Columns) + len(s.Joins)
	return *n.budget >= 0
}

func (t *lineageTrace) bindDerived(ref *ast.TableReference) bool {
	// Compare only the source modifiers. Never descend into a possibly
	// cyclic subtree through reflection.
	modifiers := *ref
	modifiers.Subquery = nil
	plain := ast.TableReference{Alias: ref.Alias, AliasAS: ref.AliasAS, AliasQuote: ref.AliasQuote}
	if ref.Alias == "" || !reflect.DeepEqual(modifiers, plain) || !plainLineageSelect(ref.Subquery) {
		t.incomplete("unsupported derived source")
		return false
	}
	n := t.nested
	child := NestedSelectDependencies{Alias: strings.Clone(ref.Alias)}
	frame := nestedTrace{parent: n, result: &child, budget: n.budget}
	child.LineageReport = traceBlock(ref.Subquery, t.catalog, &child.SelectDependencies, &frame)
	child.clearUnsupported()
	n.result.Derived = append(n.result.Derived, child)
	if !child.Complete {
		t.incomplete("unresolved derived table " + ref.Alias)
		return false
	}

	// The temporary table supplies only labels to the ordinary scope lookup.
	// Column identity, rather than a possibly shadowed label, keys provenance.
	table := NewTable(ref.Alias)
	if n.inputs == nil {
		n.inputs = make(map[*Column][]gosqlx.QualifiedName)
	}
	for _, out := range child.Outputs {
		if _, exists := table.GetColumn(out.Name); exists || out.Name == "" {
			t.incomplete("unnamed or duplicate output in derived table " + ref.Alias)
			return false
		}
		col := &Column{Name: out.Name}
		table.AddColumn(col)
		n.inputs[col] = out.Inputs
	}
	t.registerSource(&t.scope, scopeSource{name: ref.Alias, physical: ref.Alias, table: table}, true)
	return !t.scope.names[qualifierKey(ref.Alias)].duplicate()
}
