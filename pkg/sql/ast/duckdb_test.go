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
package ast_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestDuckDB_TreesRenderWalkAndRelease checks every statement of the DuckDB
// list of pkg/gosqlx: SQL() gives text that parses to the same SQL(), a walk
// reaches its nodes, and the trees parsed after a release are not affected by
// what the released nodes held.
func TestDuckDB_TreesRenderWalkAndRelease(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "gosqlx", "testdata", "duckdb_valid.txt"))
	if err != nil {
		t.Fatal(err)
	}
	render := func(sql string) (string, bool) {
		tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectDuckDB)
		if err != nil {
			t.Errorf("parse %s: %v", sql, err)
			return "", false
		}
		// ReleaseAST drops most trees without a walk; this visits every node.
		defer ast.ReleaseStatements(tree.Statements)
		nodes := 0
		ast.Inspect(tree, func(n ast.Node) bool {
			if n != nil {
				nodes++
				_ = n.TokenLiteral()
			}
			return true
		})
		if nodes < 2 {
			t.Errorf("%s: the walk saw %d nodes", sql, nodes)
		}
		return tree.SQL(), true
	}
	n := 0
	for line := range strings.Lines(string(data)) {
		sql := strings.TrimSpace(line)
		if sql == "" || strings.HasPrefix(sql, "# ") {
			continue
		}
		n++
		first, ok := render(sql)
		if !ok {
			continue
		}
		if again, ok := render(first); ok && again != first {
			t.Errorf("SQL() is not stable for %s\n  first:  %s\n  second: %s", sql, first, again)
		}
	}
	if n == 0 {
		t.Fatal("the list holds no statement")
	}
}

// TestDuckDB_NilNodes checks that the DuckDB nodes, like all others, render a
// nil pointer as nothing.
func TestDuckDB_NilNodes(t *testing.T) {
	for name, node := range map[string]interface{ SQL() string }{
		"PivotStatement":    (*ast.PivotStatement)(nil),
		"ListComprehension": (*ast.ListComprehension)(nil),
		"TupleExpression":   (*ast.TupleExpression)(nil),
	} {
		if got := node.SQL(); got != "" {
			t.Errorf("nil %s renders %q", name, got)
		}
	}
}
