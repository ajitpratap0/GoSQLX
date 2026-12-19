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
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

const (
	walkSmallSQL  = "SELECT id, name FROM users WHERE id = 1"
	walkMediumSQL = "SELECT u.id, u.name, COUNT(o.id) AS orders, SUM(o.total) AS spent FROM users u " +
		"LEFT JOIN orders o ON o.user_id = u.id WHERE u.created_at > '2024-01-01' AND u.status IN ('active', 'trial') " +
		"GROUP BY u.id, u.name HAVING COUNT(o.id) > 2 ORDER BY spent DESC LIMIT 50"
)

// walkCounter is a Visitor that counts nodes and keeps itself for children,
// the shape of most Walk-based analyses (scanner, fingerprint, linter rules).
type walkCounter struct{ n int }

func (c *walkCounter) Visit(n ast.Node) (ast.Visitor, error) {
	if n != nil {
		c.n++
	}
	return c, nil
}

var walkBenchCases = []struct {
	name string
	sql  string
}{
	{"small", walkSmallSQL},
	{"medium", walkMediumSQL},
	{"select_join_window", inspectSelectJoinWindowSQL},
	{"insert_multirow", inspectInsertMultirowSQL},
}

// BenchmarkWalk measures one ast.Walk over a parsed tree with a visitor that
// returns itself; after warm-up it should not allocate.
func BenchmarkWalk(b *testing.B) {
	for _, c := range walkBenchCases {
		b.Run(c.name, func(b *testing.B) {
			tree, err := gosqlx.Parse(c.sql)
			if err != nil {
				b.Fatalf("parse: %v", err)
			}
			defer ast.ReleaseAST(tree)
			v := &walkCounter{}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := ast.Walk(v, tree); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			if v.n == 0 {
				b.Fatal("Walk visited no nodes")
			}
		})
	}
}

// BenchmarkWalkLeaf measures Walk on a single leaf, the floor cost a caller
// pays per Walk call.
func BenchmarkWalkLeaf(b *testing.B) {
	leaf := &ast.Identifier{Name: "id"}
	v := &walkCounter{}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = ast.Walk(v, leaf)
	}
}

// BenchmarkUncheckedStatements measures AST.UncheckedStatements on trees
// without procedural code, the common case of every validate call.
func BenchmarkUncheckedStatements(b *testing.B) {
	for _, c := range walkBenchCases[:2] {
		b.Run(c.name, func(b *testing.B) {
			tree, err := gosqlx.Parse(c.sql)
			if err != nil {
				b.Fatalf("parse: %v", err)
			}
			defer ast.ReleaseAST(tree)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if got := tree.UncheckedStatements(); got != nil {
					b.Fatalf("unexpected unchecked statements: %v", got)
				}
			}
		})
	}
}
