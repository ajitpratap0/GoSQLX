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
	"fmt"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestSQLServerCLRMemberAccess pins the SQL Server CLR member access forms
// (#1045 follow-up): properties and methods read from the result of a static
// member call, a method call, a variable, a cast or a parenthesized value. Each
// statement must parse into a FieldAccessExpression chain, render back to the
// same tokens through SQL() and the formatter, reparse to the same tree, and
// keep a stable fingerprint. Every form here parses on SQL Server (Azure SQL
// Edge, SET PARSEONLY ON).
func TestSQLServerCLRMemberAccess(t *testing.T) {
	cases := []struct {
		sql string
		// chain lists the member names of the outermost select item, outermost
		// first; a trailing "()" marks a method call.
		chain []string
		// bare is false for a member written after a parenthesized value.
		bare bool
		// root is the type of the innermost receiver.
		root string
	}{
		{"SELECT geography::Point(47.6, -122.3, 4326).Lat", []string{"Lat"}, true, "static"},
		{"SELECT geography::Point(47.6, -122.3, 4326).Long", []string{"Long"}, true, "static"},
		{"SELECT geography::Point(47.6, -122.3, 4326).STAsText()", []string{"STAsText()"}, true, "static"},
		{"SELECT geometry::STGeomFromText('POINT(1 2)', 0).STX", []string{"STX"}, true, "static"},
		{"SELECT geometry::STGeomFromText('POINT(1 2)', 0).STBuffer(1).STArea()", []string{"STArea()", "STBuffer()"}, true, "static"},
		{"SELECT geometry::STGeomFromText('POINT(1 2)', 0).STBuffer(1).STArea", []string{"STArea", "STBuffer()"}, true, "static"},
		{"SELECT geometry::STGeomFromText('POINT(1 2)', 0).STX.ToString()", []string{"ToString()", "STX"}, true, "static"},
		{"SELECT geography::Point(1, 2, 4326).[Lat]", []string{"Lat"}, true, "static"},
		{"SELECT geography::Point(1, 2, 4326).[STAsText]()", []string{"STAsText()"}, true, "static"},
		{"SELECT hierarchyid::GetRoot().GetDescendant(NULL, NULL).ToString()", []string{"ToString()", "GetDescendant()"}, true, "static"},
		{"SELECT dbo.MyType::Parse('x').ToString()", []string{"ToString()"}, true, "static"},
		{"SELECT @g.Lat", []string{"Lat"}, true, "variable"},
		{"SELECT @g.Lat.ToString()", []string{"ToString()", "Lat"}, true, "variable"},
		{"SELECT @g.STAsText()", []string{"STAsText()"}, true, "variable"},
		{"SELECT CAST(x AS geography).Lat FROM t", []string{"Lat"}, true, "cast"},
		{"SELECT t.geo.STAsText().Length FROM t", []string{"Length"}, true, "call"},
		{"SELECT -geography::Point(1, 2, 4326).Lat", nil, true, "unary"},
		{"SELECT (geography::Point(1, 2, 4326)).Lat", []string{"Lat"}, false, "paren"},
		{"SELECT (t.geo).Lat FROM t", []string{"Lat"}, false, "paren"},
	}
	for _, tc := range cases {
		t.Run(tc.sql, func(t *testing.T) {
			tree := assertRoundTrip(t, keywords.DialectSQLServer, tc.sql)
			if got := tree.SQL(); squash(got) != squash(tc.sql) {
				t.Errorf("SQL() changed the tokens\n in: %s\nout: %s", tc.sql, got)
			}
			if got, err := gosqlx.FormatWithDialect(tc.sql, gosqlx.FormatOptions{}, keywords.DialectSQLServer); err != nil || squash(got) != squash(tc.sql) {
				t.Errorf("formatter changed the tokens\n in: %s\nout: %s (%v)", tc.sql, got, err)
			}
			sel, ok := tree.Statements[0].(*ast.SelectStatement)
			if !ok || len(sel.Columns) == 0 {
				t.Fatalf("got %T, want a SELECT with a column", tree.Statements[0])
			}
			var expr ast.Expression = sel.Columns[0]
			for i, want := range tc.chain {
				fa, ok := expr.(*ast.FieldAccessExpression)
				if !ok {
					t.Fatalf("member %d: got %T, want *ast.FieldAccessExpression", i, expr)
				}
				got := fa.Field
				if fa.IsCall {
					got += "()"
				}
				if got != want {
					t.Errorf("member %d = %q, want %q", i, got, want)
				}
				if fa.Bare != tc.bare {
					t.Errorf("member %q: Bare = %v, want %v", got, fa.Bare, tc.bare)
				}
				expr = fa.Expr
			}
			var root string
			switch x := expr.(type) {
			case *ast.StaticMemberExpression:
				root = "static"
			case *ast.LiteralValue:
				root = "variable"
			case *ast.CastExpression:
				root = "cast"
			case *ast.FunctionCall:
				root = "call"
			case *ast.ParenthesizedExpression:
				root = "paren"
			case *ast.UnaryExpression:
				root = "unary"
				if fa, ok := x.Expr.(*ast.FieldAccessExpression); !ok || fa.Field != "Lat" || !fa.Bare {
					t.Errorf("unary operand %T, want the .Lat member access", x.Expr)
				}
			default:
				root = "other"
			}
			if root != tc.root {
				t.Errorf("receiver %T, want %s", expr, tc.root)
			}
			for _, mode := range []fingerprint.Mode{fingerprint.ModeTokens, fingerprint.ModeLegacy} {
				opts := fingerprint.Options{Mode: mode, Dialect: keywords.DialectSQLServer}
				first, err := fingerprint.FingerprintWithOptions(tc.sql, opts)
				if err != nil {
					t.Fatalf("fingerprint mode %d: %v", mode, err)
				}
				again, err := fingerprint.FingerprintWithOptions(tree.SQL(), opts)
				if err != nil || again != first {
					t.Errorf("fingerprint mode %d not stable over SQL(): %s vs %s (%v)", mode, first, again, err)
				}
			}
		})
	}
}

// TestSQLServerStaticMemberRoundTrip pins that static member calls on a dbo
// or sys type, and on a member named like a built-in type with arguments a
// cast cannot take, render back to text that parses to the same tree (#1045
// follow-up).
func TestSQLServerStaticMemberRoundTrip(t *testing.T) {
	for _, sql := range []string{
		"SELECT dbo.MyType::Parse('x')",
		"SELECT dbo.MyType::Parse('x').ToString()",
		"SELECT sys.geography::Point(1, -2, 4326)",
		"SELECT geography::varchar(-1)",
		"SELECT dbo.x::varchar(-1) FROM t",
		"SELECT dbo.x::varchar('a') FROM t",
	} {
		t.Run(sql, func(t *testing.T) {
			tree := assertRoundTrip(t, keywords.DialectSQLServer, sql)
			sel, ok := tree.Statements[0].(*ast.SelectStatement)
			if !ok || len(sel.Columns) == 0 {
				t.Fatalf("got %T, want a SELECT with a column", tree.Statements[0])
			}
			var expr ast.Expression = sel.Columns[0]
			if fa, ok := expr.(*ast.FieldAccessExpression); ok {
				expr = fa.Expr
			}
			if _, ok := expr.(*ast.StaticMemberExpression); !ok {
				t.Errorf("got %T, want *ast.StaticMemberExpression", expr)
			}
		})
	}
}

// TestSQLServerCLRMemberAccessBrackets pins that a bracketed member keeps its
// brackets: "Lat" is a string, not a name, when QUOTED_IDENTIFIER is OFF.
func TestSQLServerCLRMemberAccessBrackets(t *testing.T) {
	for _, sql := range []string{
		"SELECT geography::Point(1, 2, 4326).[Lat]",
		"SELECT geography::Point(1, 2, 4326).[STAsText]()",
		"SELECT @g.[Lat]",
	} {
		tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectSQLServer)
		if err != nil {
			t.Errorf("%s: %v", sql, err)
			continue
		}
		if got := tree.SQL(); got != sql {
			t.Errorf("SQL() = %q, want %q", got, sql)
		}
		ast.ReleaseAST(tree)
	}
}

// TestSQLServerCLRMemberAccessKeepsMeaning pins forms whose tree must not
// change: a.b.c and a.b.c(...) are also a three-part column or a three-part
// function name, which syntax alone cannot tell from a member of a column,
// so they keep the reading every earlier release gave them.
func TestSQLServerCLRMemberAccessKeepsMeaning(t *testing.T) {
	cases := []struct {
		sql  string
		want string
	}{
		{"SELECT t.geo.Lat FROM t", "*ast.Identifier"},
		{"SELECT t.geo.STDistance(@p) FROM t", "*ast.FunctionCall"},
		{"SELECT geo.STAsText() FROM t", "*ast.FunctionCall"},
	}
	for _, tc := range cases {
		tree, err := gosqlx.ParseWithDialect(tc.sql, keywords.DialectSQLServer)
		if err != nil {
			t.Errorf("%s: %v", tc.sql, err)
			continue
		}
		sel, ok := tree.Statements[0].(*ast.SelectStatement)
		if !ok || len(sel.Columns) == 0 {
			t.Errorf("%s: got %T", tc.sql, tree.Statements[0])
		} else if got := fmt.Sprintf("%T", sel.Columns[0]); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.sql, got, tc.want)
		}
		if got := tree.SQL(); got != tc.sql {
			t.Errorf("SQL() = %q, want %q", got, tc.sql)
		}
		ast.ReleaseAST(tree)
	}
}

// TestSQLServerMemberStarArgument pins that * and t.* are not arguments of a
// method or static member call in SQL Server, which rejects them with error
// 102 ("Incorrect syntax near '*'"); a bracketed [*] is a column name, and
// COUNT(*) and a qualified function x.value(*) are unchanged.
func TestSQLServerMemberStarArgument(t *testing.T) {
	for _, sql := range []string{
		"SELECT geography::Point(*)",
		"SELECT geography::Point(1, *)",
		"SELECT dbo.T::M(t.*) FROM t",
		"SELECT t.x::Foo(*) FROM t",
		"SELECT t.x::varchar(*) FROM t",
		"SELECT @g.STDistance(*)",
		"SELECT @g.STDistance(t.*) FROM t",
		"SELECT geography::Point(1, 2, 4326).STDistance(*)",
		"SELECT (t.geo).STDistance(*) FROM t",
	} {
		if tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectSQLServer); err == nil {
			t.Errorf("%s: accepted as %s, want an error", sql, tree.SQL())
			ast.ReleaseAST(tree)
		}
	}
	for _, sql := range []string{
		"SELECT dbo.T::M([*]) FROM t",
		"SELECT geography::Point(1, 2, 4326).STDistance(a * b) FROM t",
		"SELECT COUNT(*) FROM t",
		"SELECT x.value(*) FROM t",
	} {
		tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectSQLServer)
		if err != nil {
			t.Errorf("%s: %v", sql, err)
			continue
		}
		ast.ReleaseAST(tree)
	}
}
