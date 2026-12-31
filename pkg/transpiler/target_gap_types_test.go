// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// TestGapTypesListEveryCase keeps gapTypes in step with the two checks: a type
// that is a case but not in the table would never be checked.
func TestGapTypesListEveryCase(t *testing.T) {
	want, got := map[string]string{}, map[string]string{}
	for _, name := range []string{"target_gaps.go", "target_statements.go"} {
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			if f, ok := d.(*ast.FuncDecl); ok && (f.Name.Name == "checkGap" || f.Name.Name == "checkMoreGaps") {
				flag := "gapBase"
				if f.Name.Name == "checkMoreGaps" {
					flag = "gapMore"
				}
				for _, s := range f.Body.List {
					if sw, ok := s.(*ast.SwitchStmt); ok {
						for _, c := range sw.Body.List {
							for _, e := range c.(*ast.CaseClause).List {
								want[e.(*ast.Ident).Name] += flag
							}
						}
					}
				}
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			v, ok := n.(*ast.ValueSpec)
			if !ok || v.Names[0].Name != "gapTypes" {
				return true
			}
			for _, e := range v.Values[0].(*ast.CompositeLit).Elts {
				kv := e.(*ast.KeyValueExpr)
				var flags strings.Builder
				ast.Inspect(kv.Value, func(n ast.Node) bool {
					if id, ok := n.(*ast.Ident); ok {
						flags.WriteString(id.Name)
					}
					return true
				})
				got[kv.Key.(*ast.Ident).Name] = flags.String()
			}
			return false
		})
	}
	if len(want) == 0 {
		t.Fatal("no cases found")
	}
	for name, flags := range want {
		if got[name] != flags {
			t.Errorf("gapTypes[%s] = %q, want %q", name, got[name], flags)
		}
	}
	for name := range got {
		if want[name] == "" {
			t.Errorf("gapTypes lists %s, which no check reads", name)
		}
	}
}
