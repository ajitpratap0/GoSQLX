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
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

func vendorStatement[T ast.Statement](t *testing.T, d keywords.SQLDialect, sql string) T {
	t.Helper()
	tree, err := parser.ParseWithDialect(sql, d)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ast.ReleaseAST(tree) })
	s, ok := tree.Statements[0].(T)
	if !ok {
		t.Fatalf("unexpected node %T for %s", tree.Statements[0], sql)
	}
	rendered := tree.SQL()
	again, err := parser.ParseWithDialect(rendered, d)
	if err != nil {
		t.Fatalf("%s: %v", rendered, err)
	}
	defer ast.ReleaseAST(again)
	if got := again.SQL(); got != rendered {
		t.Fatalf("unstable SQL: %s -> %s", rendered, got)
	}
	return s
}

func TestBigQueryLeftUnnestJoinBoundary(t *testing.T) {
	for _, sql := range []string{
		"SELECT * FROM t LEFT JOIN UNNEST(t.arr) x JOIN u ON u.id = x.id",
		"SELECT * FROM t LEFT JOIN UNNEST(t.arr) AS x LEFT JOIN u ON u.id = x.id",
	} {
		s := vendorStatement[*ast.SelectStatement](t, keywords.DialectBigQuery, sql)
		if strings.Contains(sql, "AS x") && !strings.Contains(s.SQL(), "AS x") {
			t.Fatalf("lost UNNEST alias syntax: %s", s.SQL())
		}
		if len(s.Joins) != 2 || s.Joins[0].Right.TableFunc == nil || s.Joins[0].Condition != nil || s.Joins[1].Condition == nil {
			t.Fatalf("wrong ON owner: %s", s.SQL())
		}
	}
	s := vendorStatement[*ast.SelectStatement](t, keywords.DialectBigQuery, "SELECT * FROM t LEFT JOIN UNNEST(t.arr) x ON x.id=t.id JOIN u ON u.id=x.id")
	if len(s.Joins) != 2 || s.Joins[0].Condition == nil || s.Joins[1].Condition == nil {
		t.Fatal(s.SQL())
	}
}

func TestBigQueryStructuredForms(t *testing.T) {
	const d = keywords.DialectBigQuery
	s := vendorStatement[*ast.SelectStatement](t, d, "SELECT WITH(a AS 1, b AS a + 1, a + b), EXTRACT(WEEK(MONDAY) FROM d), RANGE<DATE> '[2020-01-01, 2020-12-31)'")
	w, ok := s.Columns[0].(*ast.WithExpression)
	if !ok || len(w.Bindings) != 2 || w.Bindings[1].Name.Name != "b" || len(w.Children()) != 5 {
		t.Fatalf("WITH: %#v", w)
	}
	ex, ok := s.Columns[1].(*ast.ExtractExpression)
	if !ok || ex.Field != "WEEK" || ex.Weekday != "MONDAY" {
		t.Fatalf("EXTRACT: %#v", ex)
	}
	r, ok := s.Columns[2].(*ast.TypedLiteral)
	if !ok || r.TypeName != "RANGE<DATE>" {
		t.Fatalf("RANGE: %#v", r)
	}
	s = vendorStatement[*ast.SelectStatement](t, d, "SELECT WITH DIFFERENTIAL_PRIVACY OPTIONS(epsilon=1,privacy_unit_column=uid) COUNT(*) FROM t")
	if s.Privacy != ast.DifferentialPrivacy || len(s.Settings) != 2 || s.Children()[0] != s.Settings[0].Value {
		t.Fatal(s.SQL())
	}
	v := vendorStatement[*ast.CreateViewStatement](t, d, "CREATE VIEW v (a, b OPTIONS(description='id')) AS SELECT a,b FROM t")
	if len(v.ColumnOptions) != 2 || len(v.ColumnOptions[1]) != 1 || len(v.Children()) != 2 {
		t.Fatal(v.SQL())
	}
	mv := vendorStatement[*ast.CreateMaterializedViewStatement](t, d, "CREATE MATERIALIZED VIEW v PARTITION BY d CLUSTER BY a,b OPTIONS(enable_refresh=true) AS SELECT d,a,b FROM t")
	if mv.PartitionExpr == nil || len(mv.ClusterBy) != 2 || len(mv.Children()) != 5 {
		t.Fatal(mv.SQL())
	}
	f := vendorStatement[*ast.CreateTableFunctionStatement](t, d, "CREATE TABLE FUNCTION ds.f(x INT64) RETURNS TABLE<a INT64> AS (SELECT x AS a)")
	if f.Parameters[0].Type != "INT64" || f.Returns[0].Name != "a" || f.Query == nil || len(f.Children()) != 3 {
		t.Fatal(f.SQL())
	}
	ix := vendorStatement[*ast.CreateIndexStatement](t, d, "CREATE SEARCH INDEX idx ON t(ALL COLUMNS) OPTIONS(analyzer='LOG_ANALYZER')")
	if ix.Kind != "SEARCH" || !ix.AllColumns || len(ix.Children()) != 1 {
		t.Fatal(ix.SQL())
	}
	model := vendorStatement[*ast.ModelOptionsStatement](t, d, "EXPORT MODEL ds.m OPTIONS(uri='gs://bucket/model')")
	if !model.Export || len(model.Children()) != 1 {
		t.Fatal(model.SQL())
	}
}

func TestClickHouseStructuredForms(t *testing.T) {
	const d = keywords.DialectClickHouse
	s := vendorStatement[*ast.SelectStatement](t, d, "SELECT j.a.:Int64, j.^a, 1_000, nan, inf FROM t PASTE JOIN u")
	if len(s.Joins) != 1 || s.Joins[0].Type != "PASTE" {
		t.Fatal(s.SQL())
	}
	a, ok := s.Columns[0].(*ast.FieldAccessExpression)
	if !ok || !a.DynamicType || a.Field != "Int64" || len(a.Children()) != 1 {
		t.Fatalf("typed subcolumn: %#v", a)
	}
	b, ok := s.Columns[1].(*ast.FieldAccessExpression)
	if !ok || !b.Subobject || b.Field != "a" {
		t.Fatalf("subobject: %#v", b)
	}
	for i, typ := range []string{"int", "float", "float"} {
		n, ok := s.Columns[i+2].(*ast.LiteralValue)
		if !ok || n.Type != typ {
			t.Errorf("column %d: %#v", i+2, s.Columns[i+2])
		}
	}
	for _, sql := range []string{"DESCRIBE (SELECT 1)", "DESCRIBE numbers(10)"} {
		desc := vendorStatement[*ast.DescribeStatement](t, d, sql)
		if desc.Source == nil || desc.Children()[0] != desc.Source {
			t.Fatal(desc.SQL())
		}
	}
	ins := vendorStatement[*ast.InsertStatement](t, d, "INSERT INTO t (* EXCEPT(a)) FROM INFILE 'f' FORMAT CSV")
	star, ok := ins.Columns[0].(*ast.StarExpression)
	if !ok || len(star.Exclude) != 1 || star.Exclude[0] != "a" || ins.Extras == nil || ins.Extras.Infile == nil || len(ins.Children()) != 2 || ins.Children()[1] != ins.Extras.Infile {
		t.Fatal(ins.SQL())
	}
	mv := vendorStatement[*ast.CreateMaterializedViewStatement](t, d, "CREATE MATERIALIZED VIEW mv REFRESH EVERY 1 HOUR TO dst AS SELECT a FROM t")
	if mv.RefreshEvery == nil || mv.RefreshEvery.Unit != "HOUR" || mv.Children()[0] != mv.RefreshEvery.Count {
		t.Fatal(mv.SQL())
	}
}

func TestBigQueryClickHouseMalformed(t *testing.T) {
	for d, queries := range map[keywords.SQLDialect][]string{
		keywords.DialectBigQuery:   {"SELECT EXTRACT(WEEK(BOGUS) FROM d)", "SELECT WITH(a AS 1)", "SELECT RANGE<STRING> 'x'", "SELECT * FROM t LEFT JOIN f(arr) x", "SELECT * FROM t LEFT JOIN UNNEST(arr) x JOIN u", "DROP SEARCH INDEX idx", "CREATE TABLE a CLONE AS b", "ALTER MODEL ds.m SET", "EXPORT MODEL ds.m"},
		keywords.DialectClickHouse: {"SELECT j.a.:", "SELECT j.^", "CREATE TABLE a CLONE b", "DESCRIBE (1)", "INSERT INTO t FROM INFILE 5", "CREATE MATERIALIZED VIEW mv REFRESH EVERY 1 AS SELECT 1"},
	} {
		for _, sql := range queries {
			if tree, err := parser.ParseWithDialect(sql, d); err == nil {
				t.Errorf("%s accepted %s", d, sql)
				ast.ReleaseAST(tree)
			}
		}
	}
}

func TestClickHousePasteAlias(t *testing.T) {
	for _, sql := range []string{
		"SELECT * FROM a paste JOIN b ON a.id=b.id",
		"SELECT * FROM a AS paste JOIN b USING (id)",
	} {
		s := vendorStatement[*ast.SelectStatement](t, keywords.DialectClickHouse, sql)
		if s.From[0].Alias != "paste" || s.Joins[0].Type == "PASTE" {
			t.Fatal(s.SQL())
		}
	}
}

func TestBigQueryOptionalClauses(t *testing.T) {
	for _, mode := range []string{"DIFFERENTIAL_PRIVACY", "AGGREGATION_THRESHOLD"} {
		s := vendorStatement[*ast.SelectStatement](t, keywords.DialectBigQuery, "SELECT WITH "+mode+" COUNT(*) FROM t")
		if s.Privacy.String() != mode || strings.Contains(s.SQL(), "OPTIONS") {
			t.Fatal(s.SQL())
		}
	}
	s := vendorStatement[*ast.CreateTableStatement](t, keywords.DialectBigQuery, "CREATE TABLE t CLONE src FOR SYSTEM_TIME AS OF CURRENT_TIMESTAMP()")
	if s.Clone == nil || !s.Clone.SystemTime || s.Clone.Point == nil || s.Children()[0] != s.Clone.Point {
		t.Fatal(s.SQL())
	}
}
