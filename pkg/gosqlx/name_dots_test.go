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

package gosqlx

import (
	"errors"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// TestFormat_DottedDelimitedParts checks that a delimited part with a dot in
// its text keeps its delimiters next to other parts, wherever the name is a
// column reference, a function or a table: s."a.b" is not s.a.b.
func TestFormat_DottedDelimitedParts(t *testing.T) {
	pg, bq, ms, my := keywords.DialectPostgreSQL, keywords.DialectBigQuery, keywords.DialectSQLServer, keywords.DialectMySQL
	for _, tc := range []struct {
		dialect   keywords.SQLDialect
		sql, want string
	}{
		{pg, `SELECT "a.b".c FROM t`, "SELECT \"a.b\".c\nFROM t"},
		{pg, `SELECT "a.b"."c.d" FROM t`, "SELECT \"a.b\".\"c.d\"\nFROM t"},
		{pg, `SELECT "a.b".* FROM t`, "SELECT \"a.b\".*\nFROM t"},
		{pg, `SELECT s."a.b.c".d FROM t`, "SELECT s.\"a.b.c\".d\nFROM t"},
		{pg, `SELECT "a.b".s.d FROM t`, "SELECT \"a.b\".s.d\nFROM t"},
		{pg, `SELECT "A"."b.c".d."e.f" FROM t`, "SELECT \"A\".\"b.c\".d.\"e.f\"\nFROM t"},
		{pg, `SELECT a.b.c FROM t`, "SELECT a.b.c\nFROM t"},
		{pg, `SELECT "A".b.c FROM t`, "SELECT \"A\".b.c\nFROM t"},
		{pg, `SELECT "Pkg"."a.b"(1)`, `SELECT "Pkg"."a.b"(1)`},
		{pg, `SELECT "p.q".f(1)`, `SELECT "p.q".f(1)`},
		{pg, `SELECT * FROM s."a.b" x`, "SELECT *\nFROM s.\"a.b\" x"},
		{pg, `SELECT * FROM t JOIN "a.b".c x ON 1 = 1`, "SELECT *\nFROM t\nINNER JOIN \"a.b\".c x ON 1 = 1"},
		{pg, `SELECT * FROM "p.q"."f.g"(1) x`, "SELECT *\nFROM \"p.q\".\"f.g\"(1) x"},
		{pg, `UPDATE t SET a = "x.y".b FROM "x.y"`, "UPDATE t\nSET a = \"x.y\".b\nFROM \"x.y\""},
		{bq, "SELECT * FROM `my-proj.ds`.tbl", "SELECT *\nFROM `my-proj.ds`.tbl"},
		{bq, "SELECT * FROM `a.b.c.d.e.f`", "SELECT *\nFROM `a.b.c.d.e.f`"},
		{bq, "SELECT `a.b.c.d.e.f`(1)", "SELECT `a.b.c.d.e.f`(1)"},
		{ms, `SELECT * FROM db..[a.b]`, "SELECT *\nFROM db..[a.b]"},
		{ms, `SELECT * FROM [my db]..t`, "SELECT *\nFROM [my db]..t"},
		{ms, `SELECT [a.b].[c] FROM [a.b]`, "SELECT [a.b].c\nFROM [a.b]"},
		{my, "SELECT `a.b`.c FROM `a.b`", "SELECT `a.b`.c\nFROM `a.b`"},
	} {
		got, err := FormatWithDialect(tc.sql, DefaultFormatOptions(), tc.dialect)
		if err != nil || got != tc.want {
			t.Errorf("%s: format %q = %q (%v), want %q", tc.dialect, tc.sql, got, err, tc.want)
		}
		// AST.SQL() keeps the parts too: it formats to the same text.
		tree, err := ParseWithDialect(tc.sql, tc.dialect)
		if err != nil {
			t.Fatalf("parse %q: %v", tc.sql, err)
		}
		if got, err := FormatWithDialect(tree.SQL(), DefaultFormatOptions(), tc.dialect); err != nil || got != tc.want {
			t.Errorf("%s: SQL() %q formats to %q (%v), want %q", tc.dialect, tree.SQL(), got, err, tc.want)
		}
	}
}

// TestOracleFunctionDBLink checks a function called over a database link in an
// expression. Oracle takes the link between the name and the arguments only:
// Oracle Database 23ai reads every accepted form here and rejects the
// refused ones as syntax errors (ORA-00923, ORA-03048).
func TestOracleFunctionDBLink(t *testing.T) {
	for _, tc := range []struct{ sql, want string }{
		{"SELECT pkg.f@remote_db(1) FROM dual", "SELECT pkg.f@remote_db(1)\nFROM dual"},
		{"SELECT f@l() FROM dual", "SELECT f@l()\nFROM dual"},
		{"SELECT s.pkg.f@l(1, 2) AS x FROM dual", "SELECT s.pkg.f@l(1, 2) AS x\nFROM dual"},
		{`SELECT "Pkg"."F"@lnk.example.com(1) FROM dual`, "SELECT \"Pkg\".F@lnk.example.com(1)\nFROM dual"},
		{`SELECT "p.q"."F"@l(1) FROM dual`, "SELECT \"p.q\".F@l(1)\nFROM dual"},
		{"SELECT 1 FROM dual WHERE f@l(1) > nvl(g@m(2), 0)", "SELECT 1\nFROM dual\nWHERE f@l(1) > nvl(g@m(2), 0)"},
		{"SELECT f@l(1) OVER () FROM dual", "SELECT f@l(1) OVER ()\nFROM dual"},
		{"SELECT * FROM TABLE(pkg.f@l(1))", "SELECT *\nFROM TABLE(pkg.f@l(1))"},
	} {
		got, err := FormatWithDialect(tc.sql, DefaultFormatOptions(), keywords.DialectOracle)
		if err != nil || got != tc.want {
			t.Errorf("format %q = %q (%v), want %q", tc.sql, got, err, tc.want)
			continue
		}
		tree, err := ParseWithDialect(tc.sql, keywords.DialectOracle)
		if err != nil {
			t.Fatalf("parse %q: %v", tc.sql, err)
		}
		if again, err := FormatWithDialect(tree.SQL(), DefaultFormatOptions(), keywords.DialectOracle); err != nil || again != tc.want {
			t.Errorf("SQL() %q formats to %q (%v), want %q", tree.SQL(), again, err, tc.want)
		}
	}
	for _, sql := range []string{
		"SELECT pkg.f(1)@l FROM dual",
		`SELECT * FROM "Pkg"."F"(1)@r`,
	} {
		if _, err := ParseWithDialect(sql, keywords.DialectOracle); err == nil {
			t.Errorf("%q parses; Oracle rejects it", sql)
		}
	}
	// The link is Oracle's: another dialect does not read it, and a call that
	// has one cannot be written for another engine.
	if _, err := ParseWithDialect("SELECT pkg.f@l(1) FROM t", keywords.DialectPostgreSQL); err == nil {
		t.Error("PostgreSQL parses a database link")
	}
	var unsupported *transpiler.UnsupportedConstructError
	if out, err := Transpile("SELECT pkg.f@l(1) FROM dual", keywords.DialectOracle, keywords.DialectPostgreSQL); !errors.As(err, &unsupported) {
		t.Errorf("transpile = %q, %v; want an UnsupportedConstructError", out, err)
	}
}
