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

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestDataTypes_NestedAndArray covers data types in CAST / :: and column
// definitions that earlier versions rejected: Snowflake ARRAY, ClickHouse
// nested parametrised types, signed type or static-method arguments and
// SQLite free-form type names. Each statement must parse, render to SQL
// containing want, and the rendering must parse again.
func TestDataTypes_NestedAndArray(t *testing.T) {
	cases := []struct {
		dialect keywords.SQLDialect
		sql     string
		want    string
	}{
		{keywords.DialectSnowflake, "SELECT x::ARRAY", "AS ARRAY)"},
		{keywords.DialectSnowflake, "SELECT CAST(x AS ARRAY)", "AS ARRAY)"},
		{keywords.DialectSnowflake, "SELECT CAST(x AS ARRAY(INT))", "ARRAY(INT)"},
		{keywords.DialectPostgreSQL, "SELECT CAST(x AS int ARRAY)", "int ARRAY"},
		{keywords.DialectPostgreSQL, "SELECT x::int ARRAY[3]", "int ARRAY[3]"},
		{keywords.DialectClickHouse, "SELECT y::Array(UInt8)", "Array(UInt8)"},
		{keywords.DialectClickHouse, "SELECT CAST(x AS Array(String))", "Array(String)"},
		{keywords.DialectClickHouse, "SELECT CAST(x AS Nullable(Decimal(18, 4)))", "Nullable(Decimal(18, 4))"},
		{keywords.DialectClickHouse, "SELECT CAST(x AS Nullable(DateTime64(3, 'UTC')))", "DateTime64(3, 'UTC')"},
		{keywords.DialectClickHouse, "SELECT CAST(x AS DateTime64(3,'UTC'))", "DateTime64(3, 'UTC')"},
		{keywords.DialectClickHouse, "SELECT x::LowCardinality(String)", "LowCardinality(String)"},
		{keywords.DialectClickHouse, "SELECT CAST(x AS Map(String, Array(UInt8)))", "Map(String, Array(UInt8))"},
		{keywords.DialectClickHouse, "SELECT CAST(x AS Tuple(a UInt8, b String))", "Tuple(a UInt8, b String)"},
		{keywords.DialectClickHouse, "SELECT CAST(x AS Enum8('a' = 1, 'b' = 2))", "Enum8("},
		{keywords.DialectClickHouse, "SELECT CAST(x AS Decimal(10,2))", "Decimal(10,2)"},
		{keywords.DialectSQLServer, "SELECT geography::Point(47.6, -122.3, 4326)", "geography::Point(47.6, -122.3, 4326)"},
		{keywords.DialectSQLServer, "SELECT geography::Point(@lat, @lng, 4326)", "Point("},
		{keywords.DialectSQLite, "CREATE TABLE t (a INTEGER name TEXT)", "INTEGER name TEXT"},
		{keywords.DialectSQLite, "CREATE TABLE t (a UNSIGNED BIG INT, b VARYING CHARACTER(255), c MY CUSTOM TYPE(10, 2) NOT NULL)", "MY CUSTOM TYPE(10, 2)"},
		{keywords.DialectSQLite, "CREATE TABLE t (a MY TYPE(+10, -2))", "MY TYPE(+10, -2)"},
	}
	for _, tc := range cases {
		t.Run(string(tc.dialect)+"/"+tc.sql, func(t *testing.T) {
			tree, err := gosqlx.ParseWithDialect(tc.sql, tc.dialect)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			defer ast.ReleaseAST(tree)
			out := tree.Statements[0].(ast.Node).(interface{ SQL() string }).SQL()
			if !strings.Contains(out, tc.want) {
				t.Fatalf("SQL() = %q, want it to contain %q", out, tc.want)
			}
			again, err := gosqlx.ParseWithDialect(out, tc.dialect)
			if err != nil {
				t.Fatalf("rendering %q does not parse: %v", out, err)
			}
			ast.ReleaseAST(again)
		})
	}
}

// TestDataTypes_SQLiteTypeWordsStopAtConstraints pins that SQLite's free-form
// type words never swallow a column constraint or a generated-column clause.
func TestDataTypes_SQLiteTypeWordsStopAtConstraints(t *testing.T) {
	for _, sql := range []string{
		"CREATE TABLE t (a INTEGER PRIMARY KEY AUTOINCREMENT, b TEXT NOT NULL DEFAULT 'x', c INT UNIQUE, d REAL CHECK (d > 0), e INT GENERATED ALWAYS AS (a + 1) STORED, f INT COLLATE NOCASE)",
	} {
		tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectSQLite)
		if err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		stmt, ok := tree.Statements[0].(*ast.CreateTableStatement)
		if !ok {
			t.Fatalf("got %T", tree.Statements[0])
		}
		want := []string{"INTEGER", "TEXT", "INT", "REAL", "INT", "INT"}
		for i, c := range stmt.Columns {
			if c.Type != want[i] {
				t.Errorf("column %s type = %q, want %q", c.Name, c.Type, want[i])
			}
		}
		ast.ReleaseAST(tree)
	}
}

// TestDataTypes_RejectedStill pins malformed types that stay errors.
func TestDataTypes_RejectedStill(t *testing.T) {
	for _, tc := range []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{keywords.DialectClickHouse, "SELECT CAST(x AS Array(UInt8)"},
		{keywords.DialectPostgreSQL, "SELECT CAST(x AS numeric('a'))"},
		{keywords.DialectMySQL, "SELECT CAST(x AS Array(UInt8))"},
		{keywords.DialectSQLite, "CREATE TABLE t (a INTEGER 'x')"},
		// SQLite free-form type words take only numeric size arguments, so
		// MySQL's ADD FULLTEXT INDEX is not read as a column FULLTEXT of type
		// "INDEX ft_title (title)" (SQLite rejects it).
		{keywords.DialectSQLite, "ALTER TABLE t ADD FULLTEXT INDEX ft_title (title)"},
		{keywords.DialectSQLite, "CREATE TABLE t (a MY TYPE(x))"},
		{keywords.DialectSQLite, "CREATE TABLE t (a MY TYPE(1, 2, 3))"},
	} {
		if tree, err := gosqlx.ParseWithDialect(tc.sql, tc.dialect); err == nil {
			ast.ReleaseAST(tree)
			t.Errorf("%s: %s should be rejected", tc.dialect, tc.sql)
		}
	}
}

func renderSQL(t *testing.T, sql string, d keywords.SQLDialect) string {
	t.Helper()
	tree, err := gosqlx.ParseWithDialect(sql, d)
	if err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	defer ast.ReleaseAST(tree)
	return tree.Statements[0].(interface{ SQL() string }).SQL()
}

// TestDataTypes_SQLServerStaticMemberRoundTrips pins that Type::Member(args)
// is rendered as the static call it is, never as a CAST.
func TestDataTypes_SQLServerStaticMemberRoundTrips(t *testing.T) {
	for _, sql := range []string{
		"SELECT geography::Point(47.6, -122.3, 4326)",
		"SELECT geography::Point(47.6, 122.3, 4326)",
		"SELECT geography::Point(@a, 1+2, f(x))",
	} {
		out := renderSQL(t, sql, keywords.DialectSQLServer)
		if strings.Contains(out, "CAST") || !strings.HasPrefix(out, "SELECT geography::Point(") {
			t.Errorf("%s renders as %q, want a static call", sql, out)
		}
		if again := renderSQL(t, out, keywords.DialectSQLServer); again != out {
			t.Errorf("%s is not stable: %q then %q", sql, out, again)
		}
	}
}

// TestDataTypes_SQLiteFreeFormTypeRendersBare pins that a free-form SQLite
// type is written unquoted, with its size arguments outside any quotes.
func TestDataTypes_SQLiteFreeFormTypeRendersBare(t *testing.T) {
	for sql, want := range map[string]string{
		"CREATE TABLE t (a INTEGER name TEXT)":                 "CREATE TABLE t (a INTEGER name TEXT)",
		"CREATE TABLE t (b FOO BAR(10,2))":                     "CREATE TABLE t (b FOO BAR(10, 2))",
		"CREATE TABLE t (a INT DEFERRABLE INITIALLY DEFERRED)": "CREATE TABLE t (a INT DEFERRABLE INITIALLY DEFERRED)",
		"CREATE TABLE t (a INT, b MY TYPE NOT NULL DEFAULT 1)": "CREATE TABLE t (a INT, b MY TYPE NOT NULL DEFAULT 1)",
	} {
		got := renderSQL(t, sql, keywords.DialectSQLite)
		if got != want {
			t.Errorf("%s renders as %q, want %q", sql, got, want)
		}
	}
}

// TestDataTypes_ClickHouseBareArrayRejected pins that ClickHouse needs Array(T).
func TestDataTypes_ClickHouseBareArrayRejected(t *testing.T) {
	if tree, err := gosqlx.ParseWithDialect("SELECT CAST(x AS ARRAY)", keywords.DialectClickHouse); err == nil {
		ast.ReleaseAST(tree)
		t.Error("CAST(x AS ARRAY) should be rejected in ClickHouse")
	}
	tree, err := gosqlx.ParseWithDialect("SELECT CAST(x AS ARRAY)", keywords.DialectSnowflake)
	if err != nil {
		t.Fatalf("snowflake: %v", err)
	}
	ast.ReleaseAST(tree)
}

// TestDataTypes_SQLServerStaticMemberReceiver pins that every "::" receiver
// starts a SQL Server static member, whatever the name (#1045). #1054 kept
// v1.18's cast reading for a column receiver (x, [x], t.x, [t].[x]) and
// narrowed static members to CLR system types and the dbo and sys schemas;
// that is superseded. The live engine (Azure SQL Edge, see the #1045 logs)
// binds every name before "::" as a type, even with a column of that name in
// scope: SELECT t.x::Foo(1) FROM s.tbl AS t fails with error 243 "Type t.x is
// not a defined system type", x::Foo(1) and dbo.x::Foo(1) the same, and
// s.MyInt::Foo(1) on an alias type with error 258 "Cannot call methods on
// int". T-SQL has no "::" cast, so reading these as casts gave them a meaning
// SQL Server never gives them.
func TestDataTypes_SQLServerStaticMemberReceiver(t *testing.T) {
	cases := []struct {
		sql    string
		static bool
	}{
		{"SELECT geography::Point(1, 2, 4326)", true},
		{"SELECT [geography]::Point(1, 2, 4326)", true},
		{"SELECT GEOMETRY::STGeomFromText('POINT(1 1)', 0)", true},
		{"SELECT hierarchyid::GetRoot()", true},
		{"SELECT sys.geography::Point(1, 2, 4326)", true},
		{"SELECT [sys].[geography]::Point(1, 2, 4326)", true},
		{"SELECT dbo.MyType::Parse('x')", true},
		{"SELECT [dbo].[MyType]::Parse('x')", true},
		{"SELECT [dbo].MyType::Parse('x')", true},
		{"SELECT dbo.x::Foo(-1) FROM dbo", true},
		{"SELECT x::Foo(1) FROM t", true},
		{"SELECT [x]::Foo(1) FROM t", true},
		{"SELECT t.x::Foo(1) FROM t", true},
		{"SELECT [t].[x]::Foo(1) FROM t", true},
		{"SELECT t.x::Foo(1, 2) FROM t", true},
		{"SELECT t.geography::Point(1, 2, 4326) FROM t", true},
		// Three parts are more than a type name takes (error 117); v1.18
		// accepted it, so it still parses.
		{"SELECT a.b.c::Foo(1) FROM t", true},
		{"SELECT t.x::varchar(10) FROM t", true},
		{"SELECT t.x::varchar(max) FROM t", true},
		{"SELECT geography::varchar(10)", true},
		{"SELECT geography::varchar(-1)", true},
		{"SELECT dbo.x::varchar('a') FROM t", true},
	}
	for _, tc := range cases {
		tree, err := gosqlx.ParseWithDialect(tc.sql, keywords.DialectSQLServer)
		if err != nil {
			t.Errorf("%s: %v", tc.sql, err)
			continue
		}
		sel, ok := tree.Statements[0].(*ast.SelectStatement)
		if !ok || len(sel.Columns) == 0 {
			t.Errorf("%s: got %T, want a SELECT with a column", tc.sql, tree.Statements[0])
			ast.ReleaseAST(tree)
			continue
		}
		expr := sel.Columns[0]
		_, static := expr.(*ast.StaticMemberExpression)
		_, cast := expr.(*ast.CastExpression)
		switch {
		case tc.static && !static:
			t.Errorf("%s: got %T, want a static member call", tc.sql, expr)
		case !tc.static && !cast:
			t.Errorf("%s: got %T, want a cast", tc.sql, expr)
		}
		ast.ReleaseAST(tree)
	}
}
