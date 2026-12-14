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

	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// firstColumn parses sql and returns its first select item.
func firstColumn(t *testing.T, d keywords.SQLDialect, sql string) ast.Expression {
	t.Helper()
	tree, err := gosqlx.ParseWithDialect(sql, d)
	if err != nil {
		t.Fatalf("parse %q: %v", sql, err)
	}
	t.Cleanup(func() { ast.ReleaseAST(tree) })
	sel, ok := tree.Statements[0].(*ast.SelectStatement)
	if !ok || len(sel.Columns) == 0 {
		t.Fatalf("%q: got %T, want a SELECT with a column", sql, tree.Statements[0])
	}
	expr := sel.Columns[0]
	if al, ok := expr.(*ast.AliasedExpression); ok {
		expr = al.Expr
	}
	return expr
}

// TestSQLServerColonIsStaticMember pins that in SQL Server "::" always
// selects a static member of a type (#1045). SQL Server has no :: cast: it
// binds the name before "::" as a type, one-part or schema-qualified, even
// when a column of that name is in scope (live engine, error 243 "Type t.x is
// not a defined system type" for t.x::Foo(1); error 258 "Cannot call methods
// on int" for s.MyInt::Foo(1) on an alias type), and SET PARSEONLY ON accepts
// x::int, x::varchar(10), x::NUMERIC(10, -2), [MyType]::Parse('x') and
// s.T::M alike. Each form is an *ast.StaticMemberExpression, written back as
// it was written by SQL() and the formatter, and stable over a reparse.
func TestSQLServerColonIsStaticMember(t *testing.T) {
	cases := []struct {
		sql      string
		member   string
		property bool // no parentheses after the member
		args     int
	}{
		{"SELECT x::Foo(1) FROM t", "Foo", false, 1},
		{"SELECT x::Foo(-1) FROM t", "Foo", false, 1},
		{"SELECT x::Foo('a') FROM t", "Foo", false, 1},
		{"SELECT x::Foo(a + 1) FROM t", "Foo", false, 1},
		{"SELECT x::Foo() FROM t", "Foo", false, 0},
		{"SELECT x::Foo FROM t", "Foo", true, 0},
		{"SELECT MyType::Parse('x')", "Parse", false, 1},
		{"SELECT x::int FROM t", "int", true, 0},
		{"SELECT x::INT FROM t", "INT", true, 0},
		{"SELECT x :: int FROM t", "int", true, 0},
		{"SELECT x::varchar(10) FROM t", "varchar", false, 1},
		{"SELECT x::varchar(max) FROM t", "varchar", false, 1},
		{"SELECT x::NUMERIC(10, -2) FROM t", "NUMERIC", false, 2},
		{"SELECT x::NUMERIC(10, 2) FROM t", "NUMERIC", false, 2},
		{"SELECT x::varchar('a') FROM t", "varchar", false, 1},
		{"SELECT s.T::M(1)", "M", false, 1},
		{"SELECT s.T::M", "M", true, 0},
		{"SELECT s.T::M()", "M", false, 0},
		{"SELECT s.MyType::Parse('x')", "Parse", false, 1},
		{"SELECT t.x::Foo(1) FROM t", "Foo", false, 1},
		{"SELECT t.x::Foo(-1) FROM t", "Foo", false, 1},
		{"SELECT t.x::Foo('a') FROM t", "Foo", false, 1},
		{"SELECT t.x::int FROM t", "int", true, 0},
		{"SELECT t.x::varchar(-1) FROM t", "varchar", false, 1},
		{"SELECT t.geography::Point(1, 2, 4326) FROM t", "Point", false, 3},
		{"SELECT geography::Point(47.6, -122.3, 4326)", "Point", false, 3},
		{"SELECT hierarchyid::GetRoot()", "GetRoot", false, 0},
		{"SELECT dbo.x::Foo(-1)", "Foo", false, 1},
		{"SELECT x::[MyType] FROM t", "MyType", true, 0},
		{"SELECT x::[select] FROM t", "select", true, 0},
		{"SELECT x::Foo(1) COLLATE Latin1_General_CI_AS FROM t", "", false, 0},
	}
	for _, tc := range cases {
		t.Run(tc.sql, func(t *testing.T) {
			tree := assertRoundTrip(t, keywords.DialectSQLServer, tc.sql)
			if got := tree.SQL(); squash(got) != squash(tc.sql) {
				t.Errorf("SQL() changed the text\n in: %s\nout: %s", tc.sql, got)
			}
			if got, err := gosqlx.FormatWithDialect(tc.sql, gosqlx.FormatOptions{}, keywords.DialectSQLServer); err != nil || squash(got) != squash(tc.sql) {
				t.Errorf("formatter changed the text\n in: %s\nout: %s (%v)", tc.sql, got, err)
			}
			if tc.member == "" {
				return
			}
			expr := firstColumn(t, keywords.DialectSQLServer, tc.sql)
			sm, ok := expr.(*ast.StaticMemberExpression)
			if !ok {
				t.Fatalf("got %T, want *ast.StaticMemberExpression", expr)
			}
			if sm.Member != tc.member || sm.Property != tc.property || len(sm.Args) != tc.args {
				t.Errorf("member %q property %v args %d, want %q %v %d", sm.Member, sm.Property, len(sm.Args), tc.member, tc.property, tc.args)
			}
		})
	}
}

// TestSQLServerColonBracketedReceiver pins static members on a bracketed
// type name. SQL() drops brackets a name does not need, as for any
// identifier, so the text is compared without them.
func TestSQLServerColonBracketedReceiver(t *testing.T) {
	unbracket := strings.NewReplacer("[", "", "]", "")
	for _, tc := range []struct {
		sql, member string
		property    bool
	}{
		{"SELECT [MyType]::Parse('x')", "Parse", false},
		{"SELECT [x]::int FROM t", "int", true},
		{"SELECT [s].[T]::M", "M", true},
		{"SELECT [s].[T]::M(1)", "M", false},
		{"SELECT [dbo].[MyType]::Parse('x')", "Parse", false},
		{"SELECT ([geo]).Lat FROM t", "", false},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			tree, err := gosqlx.ParseWithDialect(tc.sql, keywords.DialectSQLServer)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			defer ast.ReleaseAST(tree)
			want := squash(unbracket.Replace(tc.sql))
			if got := tree.SQL(); squash(got) != want {
				t.Errorf("SQL() = %s", got)
			}
			if got, err := gosqlx.FormatWithDialect(tc.sql, gosqlx.FormatOptions{}, keywords.DialectSQLServer); err != nil || squash(got) != want {
				t.Errorf("format = %s (%v)", got, err)
			}
			if tc.member == "" {
				return
			}
			sm, ok := firstColumn(t, keywords.DialectSQLServer, tc.sql).(*ast.StaticMemberExpression)
			if !ok || sm.Member != tc.member || sm.Property != tc.property {
				t.Errorf("got %#v, want member %s (property %v)", sm, tc.member, tc.property)
			}
		})
	}
}

// TestSQLServerColonParityForms pins the "::" forms that SQL Server itself
// rejects (live engine: error 102 "Incorrect syntax near '::'" after a
// literal, a variable, a parenthesized value, a call or another "::"; error
// 156 near double, varying, public and with; error 117 for a three-part type
// name) but that v1.18 accepted. They keep parsing, as static member
// expressions written back unchanged, so parse acceptance only grows.
func TestSQLServerColonParityForms(t *testing.T) {
	for _, sql := range []string{
		"SELECT 'a'::int",
		"SELECT 'a'::Foo(1)",
		"SELECT 1::int",
		"SELECT N'a'::int",
		"SELECT NULL::int",
		"SELECT (x)::int FROM t",
		"SELECT (x + 1)::int FROM t",
		"SELECT (SELECT 1)::int",
		"SELECT f(x)::int FROM t",
		"SELECT CAST(x AS int)::int FROM t",
		"SELECT @v::int",
		"SELECT @v::Foo(1)",
		"SELECT x::int::varchar(10) FROM t",
		"SELECT x::Foo(1)::Bar(2) FROM t",
		"SELECT db.s.T::M(1)",
		"SELECT db.s.T::M",
		"SELECT x::double precision FROM t",
		"SELECT * FROM t WHERE x::double precision > 1",
		"SELECT x::character varying(10) FROM t",
		"SELECT x::timestamp with time zone FROM t",
		"SELECT x::public.mood FROM t",
		"SELECT x::Foo.Bar FROM t",
		"SELECT x::bigint(1) FROM t",
		"SELECT -x::int FROM t",
		"SELECT x::int + 1 FROM t",
		// Also engine-rejected (156 near IN, BETWEEN, varying and with; 102
		// near |, "C", > and a second "::"; 117 for x.y.z) but accepted by
		// v1.18.2.
		"SELECT x::int IN (1, 2) FROM t",
		"SELECT x::int BETWEEN 1 AND 2 FROM t",
		"SELECT x::int || 'a' FROM t",
		"SELECT x::text COLLATE \"C\" FROM t",
		"SELECT x::jsonb ->> 'a' FROM t",
		"SELECT x::bit varying(5) FROM t",
		"SELECT x.y.z::int FROM t",
		"SELECT x::timestamp(6) with time zone FROM t",
	} {
		t.Run(sql, func(t *testing.T) {
			tree := assertRoundTrip(t, keywords.DialectSQLServer, sql)
			if got := tree.SQL(); squash(got) != squash(sql) {
				t.Errorf("SQL() changed the text\n in: %s\nout: %s", sql, got)
			}
			if strings.Contains(strings.ToUpper(tree.SQL()), "CAST(") && !strings.Contains(strings.ToUpper(sql), "CAST(") {
				t.Errorf("SQL() wrote a CAST: %s", tree.SQL())
			}
		})
	}
	// SQL Server reads the [] in x::text[] as an empty bracketed alias
	// (error 1038, "Aliases defined as \"\" or [] are not allowed"); v1.18.2
	// parsed it the same way, so it still parses, with the alias written out.
	tree := assertRoundTrip(t, keywords.DialectSQLServer, "SELECT x::text[] FROM t")
	if got, want := tree.SQL(), "SELECT x::text AS [] FROM t"; got != want {
		t.Errorf("x::text[]: got %s, want %s", got, want)
	}
}

// TestSQLServerColonRejects pins the "::" forms that stay rejected: those
// SQL Server rejects and no earlier release accepted. Arguments other than a
// v1.18 type parameter (a sign, a string, an expression) are taken only after
// a type name of one or two parts, which SQL Server requires.
func TestSQLServerColonRejects(t *testing.T) {
	for _, sql := range []string{
		"SELECT 'geography'::Point(1, -2, 4326)",
		"SELECT 'a'::Foo('b')",
		"SELECT @v::Foo(-1)",
		"SELECT f(x)::Foo(-1) FROM t",
		"SELECT x::int::Foo(-1) FROM t",
		"SELECT db.s.T::M(-1)",
		"SELECT db.dbo.MyType::Parse('x')",
		"SELECT x::select FROM t",
		"SELECT x::Foo(*) FROM t",
		"SELECT x::Foo(t.*) FROM t",
		"SELECT geography::Point(1, 2, 4326).Lat::Foo",
		"SELECT 'a'.Lat",
		"SELECT a.b.c.d.e.f",
		"SELECT x:: FROM t",
		// A comma must be followed by an argument (error 102 on the live
		// engine for x::Foo(1,) and @g.STDistance(1,)).
		"SELECT x::Foo(1,) FROM t",
		"SELECT geography::Point(1,)",
		"SELECT @g.STDistance(1,)",
		"SELECT geography::Point(1, 2, 4326).STDistance(1,)",
	} {
		if tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectSQLServer); err == nil {
			t.Errorf("%s: accepted as %s, want an error", sql, tree.SQL())
			ast.ReleaseAST(tree)
		}
	}
}

// TestSQLServerStaticMemberThenMember pins CLR member access after a static
// member: x::Foo(1).Bar, x::Foo.Bar and x::Foo(1).Bar() parse on SQL Server
// (SET PARSEONLY ON) as a property or method of the static member's value.
func TestSQLServerStaticMemberThenMember(t *testing.T) {
	for _, tc := range []struct {
		sql, field string
		call       bool
	}{
		{"SELECT x::Foo(1).Bar FROM t", "Bar", false},
		{"SELECT x::Foo(1).Bar() FROM t", "Bar", true},
		{"SELECT x::Foo.Bar FROM t", "Bar", false},
		{"SELECT s.MyType::Parse('x').ToString()", "ToString", true},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			assertRoundTrip(t, keywords.DialectSQLServer, tc.sql)
			fa, ok := firstColumn(t, keywords.DialectSQLServer, tc.sql).(*ast.FieldAccessExpression)
			if !ok || fa.Field != tc.field || fa.IsCall != tc.call {
				t.Fatalf("got %#v, want member %s (call %v)", fa, tc.field, tc.call)
			}
			if _, ok := fa.Expr.(*ast.StaticMemberExpression); !ok {
				t.Errorf("receiver %T, want *ast.StaticMemberExpression", fa.Expr)
			}
		})
	}
}

// TestColonCastOutsideSQLServer pins that "::" stays a cast in every other
// dialect.
func TestColonCastOutsideSQLServer(t *testing.T) {
	for _, d := range []keywords.SQLDialect{
		keywords.DialectGeneric, keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectMariaDB,
		keywords.DialectOracle, keywords.DialectSQLite, keywords.DialectSnowflake, keywords.DialectClickHouse,
		keywords.DialectBigQuery, keywords.DialectRedshift,
	} {
		for _, sql := range []string{"SELECT x::int FROM t", "SELECT t.x::varchar(10) FROM t", "SELECT x::Foo(1) FROM t"} {
			if _, ok := firstColumn(t, d, sql).(*ast.CastExpression); !ok {
				t.Errorf("%s %s: want *ast.CastExpression", d, sql)
			}
		}
	}
}

// TestSQLServerColonLegacyFingerprint pins that the legacy fingerprint
// normal form (fingerprint.ModeLegacy), whose values users store, stays
// byte-identical to v1.18.2 under the SQL Server dialect for every "::" form
// v1.18.2 accepted: the strings below are v1.18.2's output. Forms v1.18.2
// rejected still get a legacy normal form, in the same CAST shape.
func TestSQLServerColonLegacyFingerprint(t *testing.T) {
	for _, tc := range []struct{ sql, want string }{
		{`SELECT x::int FROM t`, `SELECT CAST(x AS int) FROM t`},
		{`SELECT x::INT FROM t`, `SELECT CAST(x AS INT) FROM t`},
		{`SELECT x::varchar(10) FROM t`, `SELECT CAST(x AS varchar(10)) FROM t`},
		{`SELECT x::varchar(max) FROM t`, `SELECT CAST(x AS varchar(max)) FROM t`},
		{`SELECT x::NUMERIC(10, 2) FROM t`, `SELECT CAST(x AS NUMERIC(10,2)) FROM t`},
		{`SELECT x::Foo(1) FROM t`, `SELECT CAST(x AS Foo(1)) FROM t`},
		{`SELECT x::Foo() FROM t`, `SELECT CAST(x AS Foo()) FROM t`},
		{`SELECT x::Foo FROM t`, `SELECT CAST(x AS Foo) FROM t`},
		{`SELECT x::Foo(1, 2) FROM t`, `SELECT CAST(x AS Foo(1,2)) FROM t`},
		{`SELECT [x]::Foo(1) FROM t`, `SELECT CAST(x AS Foo(1)) FROM t`},
		{`SELECT t.x::Foo(1) FROM t`, `SELECT CAST(t.x AS Foo(1)) FROM t`},
		{`SELECT [s].[T]::M(1)`, `SELECT CAST(s.T AS M(1))`},
		{`SELECT db.s.T::M(1)`, `SELECT CAST(db.s.T AS M(1))`},
		{`SELECT hierarchyid::GetRoot()`, `SELECT CAST(hierarchyid AS GetRoot())`},
		{`SELECT x::double precision FROM t`, `SELECT CAST(x AS double precision) FROM t`},
		{`SELECT x::character varying(10) FROM t`, `SELECT CAST(x AS character varying(10)) FROM t`},
		{`SELECT x::public.mood FROM t`, `SELECT CAST(x AS public.mood) FROM t`},
		{`SELECT x::[MyType] FROM t`, `SELECT CAST(x AS [MyType]) FROM t`},
		{`SELECT x::Foo(1)::Bar(2) FROM t`, `SELECT CAST(CAST(x AS Foo(1)) AS Bar(2)) FROM t`},
		{`SELECT 'a'::Foo(1)`, `SELECT CAST(? AS Foo(1))`},
		{`SELECT (x + 1)::int FROM t`, `SELECT CAST((x + ?) AS int) FROM t`},
		{`SELECT @v::Foo(1)`, `SELECT CAST(@v AS Foo(1))`},
		{`SELECT -x::int FROM t`, `SELECT CAST(-x AS int) FROM t`},
		{`SELECT x::Foo.Bar FROM t`, `SELECT CAST(x AS Foo.Bar) FROM t`},
		{`SELECT t.geography::Point(1, 2, 4326) FROM t`, `SELECT CAST(t.geography AS Point(1,2,4326)) FROM t`},
		{`SELECT x::Foo(1) COLLATE Latin1_General_CI_AS FROM t`, `SELECT CAST(x AS Foo(1)) COLLATE Latin1_General_CI_AS FROM t`},
		// Rejected by v1.18.2.
		{`SELECT geography::Point(47.6, -122.3, 4326)`, `SELECT CAST(geography AS Point(47.6,-122.3,4326))`},
		{`SELECT t.x::Foo(-1) FROM t`, `SELECT CAST(t.x AS Foo(-1)) FROM t`},
	} {
		got, err := fingerprint.NormalizeWithOptions(tc.sql, fingerprint.Options{Mode: fingerprint.ModeLegacy, Dialect: keywords.DialectSQLServer})
		if err != nil || got != tc.want {
			t.Errorf("%s:\n got  %s (%v)\n want %s", tc.sql, got, err, tc.want)
		}
	}
}

// TestSQLServerParenthesizedMember pins which (expr).name forms SQL Server
// parses (SET PARSEONLY ON on the live engine): a parenthesized column,
// variable, literal, arithmetic, function call, CASE, CAST, static member or
// subquery takes a CLR property or method; a row value (x, y) and a reserved
// word after the dot do not.
func TestSQLServerParenthesizedMember(t *testing.T) {
	for _, sql := range []string{
		"SELECT (t.geo).Lat FROM t",
		"SELECT (geo).Lat FROM t",
		"SELECT (@g).Lat",
		"SELECT ((@g)).Lat",
		"SELECT (@g.STBuffer(1)).STArea()",
		"SELECT (geography::Point(1, 2, 4326)).Lat",
		"SELECT (SELECT geo FROM t).Lat",
		"SELECT (SELECT geo FROM t).STAsText()",
		// PARSEONLY accepts a member on any scalar subquery; running it
		// fails only in binding when the value is not a CLR type (error 258
		// "Cannot call methods on int"), as for (1).Lat.
		"SELECT (SELECT 1).x",
		"SELECT (SELECT TOP 1 name FROM sys.objects).Lat",
		"SELECT (x + 1).Lat FROM t",
		"SELECT (-x).Lat FROM t",
		"SELECT (dbo.f(x)).Lat FROM t",
		"SELECT (COALESCE(x, y)).Lat FROM t",
		"SELECT (CAST(x AS geography)).Lat FROM t",
		"SELECT (CASE WHEN 1 = 1 THEN x END).Lat FROM t",
		"SELECT ('a').Lat",
		"SELECT (1).Lat",
		"SELECT (NULL).Lat",
		"SELECT (x).[Lat] FROM t",
		"SELECT (x).Lat.Long FROM t",
		"SELECT (x COLLATE Latin1_General_CI_AS).Lat FROM t",
		"SELECT (x::int).Lat FROM t",
		"SELECT (t.x::Foo(1)).Lat FROM t",
		// v1.18 accepted a trailing comma here; it stays for parity.
		"SELECT (x).f(1,) FROM t",
	} {
		t.Run(sql, func(t *testing.T) { assertRoundTrip(t, keywords.DialectSQLServer, sql) })
	}
	for _, sql := range []string{
		"SELECT (x, y).Lat FROM t",
		"SELECT (x).select FROM t",
		"SELECT (x).Lat::Foo FROM t",
	} {
		if tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectSQLServer); err == nil {
			t.Errorf("%s: accepted as %s, want an error", sql, tree.SQL())
			ast.ReleaseAST(tree)
		}
	}
}
