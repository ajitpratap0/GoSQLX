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

func clickHouseQueryTree(t *testing.T, sql string) ast.Statement {
	t.Helper()
	tree := parseClickHouseSelect(t, sql)
	t.Cleanup(func() { ast.ReleaseAST(tree) })
	return tree.Statements[0]
}

func TestClickHouseQuerySettingsAndInsertTargets(t *testing.T) {
	derived := clickHouseQueryTree(t, "SELECT * FROM (SELECT 1 SETTINGS max_threads = 1)").(*ast.SelectStatement)
	insert := clickHouseQueryTree(t, "INSERT INTO t SELECT 1 SETTINGS max_threads = 1").(*ast.InsertStatement)
	for _, q := range []*ast.SelectStatement{derived.From[0].Subquery, insert.Query.(*ast.SelectStatement)} {
		if len(q.Settings) != 1 || q.Settings[0].Name != "max_threads" || q.Settings[0].Value.(*ast.LiteralValue).SQL() != "1" {
			t.Fatalf("unexpected SETTINGS: %+v", q.Settings)
		}
	}
	mapping := clickHouseQueryTree(t, "SELECT 1 SETTINGS additional_table_filters = {'t': 'a = 1'}").(*ast.SelectStatement)
	value, ok := mapping.Settings[0].Value.(*ast.ObjectLiteral)
	if !ok || len(value.Entries) != 1 || value.Entries[0].Key.(*ast.LiteralValue).SQL() != "'t'" || value.Entries[0].Value.(*ast.LiteralValue).SQL() != "'a = 1'" {
		t.Fatalf("unexpected SETTINGS map: %#v", mapping.Settings[0].Value)
	}
	withColumns := clickHouseQueryTree(t, "INSERT INTO t (c0.c1, n.a) VALUES (1, 2)").(*ast.InsertStatement)
	column := withColumns.Columns[0].(*ast.Identifier)
	if column.Table != "c0" || column.Name != "c1" {
		t.Fatalf("unexpected dotted INSERT column: %#v", column)
	}
	intoFunction := clickHouseQueryTree(t, "INSERT INTO FUNCTION file('a.csv') PARTITION BY x SELECT 1 AS x").(*ast.InsertStatement)
	target := intoFunction.DialectExtras()
	if target.TableFunction.Name != "file" || target.FunctionPartitionBy.(*ast.Identifier).Name != "x" {
		t.Fatalf("unexpected INSERT target: %#v", target)
	}
}

func rejectClickHouseQueryIn(t *testing.T, sql string, dialects ...keywords.SQLDialect) {
	t.Helper()
	for _, d := range dialects {
		tree, err := gosqlx.ParseWithDialect(sql, d)
		if err == nil {
			ast.ReleaseAST(tree)
			t.Errorf("%s accepted %q", d, sql)
		}
	}
}

func TestClickHouseQuerySettingsAndInsertTargetDialectGates(t *testing.T) {
	for _, sql := range []string{
		"SELECT * FROM (SELECT 1 SETTINGS max_threads = 1)",
		"INSERT INTO t SELECT 1 SETTINGS max_threads = 1",
		"SELECT 1 SETTINGS additional_table_filters = {'t': 'a = 1'}",
		"INSERT INTO FUNCTION file('a.csv') PARTITION BY x SELECT 1 AS x",
	} {
		rejectClickHouseQueryIn(t, sql, keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectDuckDB, keywords.DialectGeneric)
	}
	// PostgreSQL also accepts a dotted INSERT column as a composite field.
	rejectClickHouseQueryIn(t, "INSERT INTO t (c0.c1, n.a) VALUES (1, 2)",
		keywords.DialectMySQL, keywords.DialectSQLite, keywords.DialectGeneric)
}
