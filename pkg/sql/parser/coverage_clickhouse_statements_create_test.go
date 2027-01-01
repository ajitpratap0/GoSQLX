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

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestClickHouseDDLIdentifierParameters(t *testing.T) {
	for _, tc := range []struct {
		sql   string
		parts []string
	}{
		{"DROP TABLE {db:Identifier}.{t:Identifier}", []string{"db", "t"}},
		{"CREATE TABLE {db:Identifier}.t (a UInt8) ENGINE = Memory", []string{"db", ""}},
		{"DROP TABLE db.{t:Identifier}", []string{"", "t"}},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			tree := parseClickHouseSelect(t, tc.sql)
			defer ast.ReleaseAST(tree)
			var name *ast.ClickHouseParameterizedName
			switch stmt := tree.Statements[0].(type) {
			case *ast.DropStatement:
				name = stmt.ParameterizedNames[0]
			case *ast.CreateTableStatement:
				name = stmt.ClickHouse.Name
			}
			if name == nil || len(name.Parts) != len(tc.parts) {
				t.Fatalf("unexpected name: %#v", name)
			}
			for i, param := range tc.parts {
				if part, ok := name.Parts[i].(*ast.ClickHouseIdentifierParameter); ok {
					if part.Name != param || param == "" {
						t.Errorf("parameter %d = %q, want %q", i, part.Name, param)
					}
				} else if _, ok := name.Parts[i].(*ast.Identifier); !ok || param != "" {
					t.Errorf("unexpected name part %d: %#v", i, name.Parts[i])
				}
			}
			rejectClickHouseStatementElsewhere(t, tc.sql)
		})
	}
	for _, sql := range []string{"DROP TABLE {t:String}", "CREATE TABLE db.{t:UInt8} (a UInt8) ENGINE = Memory"} {
		tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectClickHouse)
		if err == nil {
			ast.ReleaseAST(tree)
			t.Errorf("accepted non-Identifier name substitution %q", sql)
		}
	}
}

func TestClickHouseCreateTableForms(t *testing.T) {
	for _, tc := range []struct {
		sql   string
		check func(*ast.CreateTableStatement) bool
	}{
		{"CREATE TABLE t (a UInt8, b UInt8,) ENGINE = Memory", func(s *ast.CreateTableStatement) bool {
			return len(s.Columns) == 2 && s.ClickHouse != nil && s.ClickHouse.TrailingComma
		}},
		{"CREATE TABLE t (a UInt8) ENGINE = MergeTree ORDER BY ()", func(s *ast.CreateTableStatement) bool {
			return s.Engine.StorageOrder != nil && s.Engine.StorageOrder.Parenthesized && len(s.Engine.StorageOrder.Keys) == 0
		}},
		{"CREATE TABLE t (a UInt8, b UInt8) ENGINE = MergeTree ORDER BY (a, b DESC)", func(s *ast.CreateTableStatement) bool {
			k := s.Engine.StorageOrder.Keys
			return len(k) == 2 && k[0].Expr.TokenLiteral() == "a" && k[0].Direction == "" && k[1].Direction == "DESC"
		}},
		{"CREATE TABLE t (a UInt8 STATISTICS(tdigest)) ENGINE = MergeTree ORDER BY a", func(s *ast.CreateTableStatement) bool {
			c := s.Columns[0].Constraints[0]
			return c.Type == "STATISTICS" && c.Expr.(*ast.TupleExpression).Expressions[0].TokenLiteral() == "tdigest"
		}},
		{"CREATE TABLE t ENGINE = Memory EMPTY AS SELECT 1 AS a", func(s *ast.CreateTableStatement) bool {
			return s.ClickHouse.Empty && s.AsQuery != nil && !s.HasColumnList()
		}},
		{"CREATE TABLE t AS numbers(10)", func(s *ast.CreateTableStatement) bool {
			fn := s.ClickHouse.AsFunction
			return fn.Name == "numbers" && len(fn.Arguments) == 1 && !s.HasColumnList()
		}},
		{"CREATE TABLE ts ENGINE = TimeSeries", func(s *ast.CreateTableStatement) bool {
			return s.ClickHouse.ImplicitSchema && !s.HasColumnList()
		}},
		{"CREATE TABLE t (a UInt8, PROJECTION p (SELECT a ORDER BY a) WITH SETTINGS (index_granularity = 1)) ENGINE = MergeTree ORDER BY a", func(s *ast.CreateTableStatement) bool {
			c := s.Constraints[0]
			p := c.Exprs[0].(*ast.ClickHouseProjection)
			return c.IndexName == "p" && c.Text == "" && len(p.Settings) == 1 && p.Settings[0].Name == "index_granularity" && p.Query != nil
		}},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			tree := parseClickHouseSelect(t, tc.sql)
			defer ast.ReleaseAST(tree)
			stmt := tree.Statements[0].(*ast.CreateTableStatement)
			if !tc.check(stmt) {
				t.Fatalf("incorrect CREATE TABLE tree: %#v", stmt)
			}
			rejectClickHouseStatementElsewhere(t, tc.sql)
		})
	}
}
