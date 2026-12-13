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

package gosqlx_test

import (
	"reflect"
	"slices"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/benchcorpus"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// functionCallDirectChildren lists the children walkFunctionChildren visits
// for a call without Extras, in the order it visits them.
func functionCallDirectChildren(fc *ast.FunctionCall) []ast.Node {
	var out []ast.Node
	for _, a := range fc.Arguments {
		out = append(out, a)
	}
	for _, p := range fc.Parameters {
		out = append(out, p)
	}
	if fc.Over != nil {
		out = append(out, fc.Over)
	}
	if fc.Filter != nil {
		out = append(out, fc.Filter)
	}
	for i := range fc.OrderBy {
		out = append(out, &fc.OrderBy[i])
	}
	for i := range fc.WithinGroup {
		out = append(out, &fc.WithinGroup[i])
	}
	return out
}

// binaryDirectChildren lists the children collectFromNode visits for a
// binary expression.
func binaryDirectChildren(b *ast.BinaryExpression) []ast.Node {
	var out []ast.Node
	if b.Left != nil {
		out = append(out, b.Left)
	}
	if b.Right != nil {
		out = append(out, b.Right)
	}
	if esc := b.DialectExtras().Escape; esc != nil {
		out = append(out, esc)
	}
	return out
}

// TestFunctionCallDirectChildren pins the field-by-field walk the metadata
// collector uses for FunctionCall and BinaryExpression (to avoid the slice
// Children allocates) to Children itself, across the benchmark corpus and
// statements that use every child kind. If the AST gains a child, this fails
// until the collector walks it too.
func TestFunctionCallDirectChildren(t *testing.T) {
	// A new field may be a new child; check the walk before updating these.
	if n := reflect.TypeFor[ast.FunctionCall]().NumField(); n != 12 {
		t.Errorf("ast.FunctionCall has %d fields, the collector's direct walk was written for 12; check walkFunctionChildren", n)
	}
	if n := reflect.TypeFor[ast.BinaryExpression]().NumField(); n != 11 {
		t.Errorf("ast.BinaryExpression has %d fields, the collector's direct walk was written for 11; check collectFromNode", n)
	}

	type input struct {
		sql     string
		dialect keywords.SQLDialect
	}
	inputs := []input{
		{"SELECT ROW_NUMBER() OVER (PARTITION BY a ORDER BY b) FROM t", keywords.DialectPostgreSQL},
		{"SELECT COUNT(*) FILTER (WHERE x > 1) FROM t", keywords.DialectPostgreSQL},
		{"SELECT STRING_AGG(name, ',' ORDER BY name) FROM t", keywords.DialectPostgreSQL},
		{"SELECT PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY v) FROM t", keywords.DialectPostgreSQL},
		{"SELECT quantile(0.5)(x) FROM t", keywords.DialectClickHouse},
		{"SELECT a FROM t WHERE b LIKE 'x!%' ESCAPE '!'", keywords.DialectPostgreSQL},
		{"SELECT DATEADD(day, 1, d), CONVERT(INT, x) FROM t", keywords.DialectSQLServer},
	}
	set, err := benchcorpus.Default()
	if err != nil {
		t.Fatalf("load benchmark corpus: %v", err)
	}
	for _, st := range set.All() {
		inputs = append(inputs, input{st.SQL, keywords.SQLDialect(st.Dialect)})
	}

	var calls, over, filter, orderBy, withinGroup, params, escape int
	for _, in := range inputs {
		tree, err := gosqlx.ParseWithDialect(in.sql, in.dialect)
		if err != nil {
			continue
		}
		for _, stmt := range tree.Statements {
			ast.Inspect(stmt, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.FunctionCall:
					if x.Extras != nil {
						return true // walked through Children
					}
					calls++
					if x.Over != nil {
						over++
					}
					if x.Filter != nil {
						filter++
					}
					if len(x.OrderBy) > 0 {
						orderBy++
					}
					if len(x.WithinGroup) > 0 {
						withinGroup++
					}
					if len(x.Parameters) > 0 {
						params++
					}
					if got, want := functionCallDirectChildren(x), x.Children(); !slices.Equal(got, want) {
						t.Errorf("%q: FunctionCall %s: direct walk %v, Children %v", in.sql, x.Name, got, want)
					}
				case *ast.BinaryExpression:
					if x.DialectExtras().Escape != nil {
						escape++
					}
					if got, want := binaryDirectChildren(x), x.Children(); !slices.Equal(got, want) {
						t.Errorf("%q: BinaryExpression: direct walk %v, Children %v", in.sql, got, want)
					}
				}
				return true
			})
		}
		ast.ReleaseAST(tree)
	}
	for name, n := range map[string]int{
		"calls": calls, "OVER": over, "FILTER": filter, "ORDER BY": orderBy,
		"WITHIN GROUP": withinGroup, "parameters": params, "ESCAPE": escape,
	} {
		if n == 0 {
			t.Errorf("no function call or binary expression with %s was checked", name)
		}
	}
}
