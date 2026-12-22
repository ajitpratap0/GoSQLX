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
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// nameSpelling is a function or CALL name with the delimiters the parser
// recorded for it.
type nameSpelling struct {
	kind, name string
	quote      ast.NameQuote
}

// functionNameSpellings returns, in tree order, every function name and every
// CALL name with its recorded delimiters, and the statements as AST.SQL()
// writes them. Two trees that agree on them name the same routines with the
// same quoted-ness.
func functionNameSpellings(t *testing.T, sql string, d keywords.SQLDialect) (names []nameSpelling, rendered string) {
	t.Helper()
	tree, err := ParseWithDialect(sql, d)
	if err != nil {
		t.Fatalf("%s: parse %q: %v", d, sql, err)
	}
	ast.Inspect(tree, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FunctionCall:
			names = append(names, nameSpelling{"fn", x.Name, x.NameQuote})
		case *ast.CallStatement:
			names = append(names, nameSpelling{"call", x.Name, x.NameQuote})
		}
		return true
	})
	var sb strings.Builder
	for _, s := range tree.Statements {
		stmt, ok := s.(interface{ SQL() string })
		if !ok {
			t.Fatalf("%s: statement %T has no SQL()", d, s)
		}
		sb.WriteString(stmt.SQL())
		sb.WriteString(";")
	}
	return names, sb.String()
}

// keepsReading reports whether got names the same routines as want, with
// every part that was delimited in want delimited in got too. The parser
// records a part only when it must stay delimited, so a part that reads the
// same bare (Oracle "F" is F) is not in want and may lose its delimiters.
func keepsReading(want, got []nameSpelling) bool {
	if len(want) != len(got) {
		return false
	}
	const parts = ast.NameQuote(1<<5 - 1)
	for i := range want {
		w, g := want[i], got[i]
		if w.kind != g.kind || w.name != g.name {
			return false
		}
		if w.quote&parts&^g.quote != 0 {
			return false
		}
	}
	return true
}

// TestFormat_QuotedFunctionNamesKeepDelimiters checks the exact output for
// quoted function and procedure names whose delimiters carry meaning.
func TestFormat_QuotedFunctionNamesKeepDelimiters(t *testing.T) {
	tests := []struct {
		name    string
		dialect keywords.SQLDialect
		in      string
		want    string
	}{
		// Table functions in FROM, qualified, with the Oracle @dblink.
		{"oracle lower-case function keeps quotes and link", keywords.DialectOracle,
			`SELECT * FROM "Pkg"."f"@r(1)`, "SELECT *\nFROM \"Pkg\".\"f\"@r(1)"},
		{"oracle dotted link", keywords.DialectOracle,
			`SELECT * FROM t JOIN "Pkg"."f"@r.example.com(1) x ON 1 = 1`,
			"SELECT *\nFROM t\nINNER JOIN \"Pkg\".\"f\"@r.example.com(1) x ON 1 = 1"},
		// "F" is the same name as F in Oracle, so the quotes may go; the link stays.
		{"oracle upper-case function reads the same bare", keywords.DialectOracle,
			`SELECT * FROM "Pkg"."F"@r(1)`, "SELECT *\nFROM \"Pkg\".F@r(1)"},
		{"oracle without link", keywords.DialectOracle,
			`SELECT * FROM "Pkg"."f"(1)`, "SELECT *\nFROM \"Pkg\".\"f\"(1)"},
		{"oracle select list", keywords.DialectOracle,
			`SELECT "Pkg"."f"(1), "g"(2) FROM dual`, "SELECT \"Pkg\".\"f\"(1), \"g\"(2)\nFROM dual"},
		{"postgresql mixed case", keywords.DialectPostgreSQL,
			`SELECT "Pkg"."Fn"(1), "Fn"(2) FROM "S"."Fn"(3) t`, "SELECT \"Pkg\".\"Fn\"(1), \"Fn\"(2)\nFROM \"S\".\"Fn\"(3) t"},
		{"mysql reserved word", keywords.DialectMySQL,
			"SELECT `db`.`select`(1) FROM `order`(2)", "SELECT db.`select`(1)\nFROM `order`(2)"},
		{"sqlserver space", keywords.DialectSQLServer,
			`SELECT [d].[f g](1) FROM [s].[f g](2)`, "SELECT d.[f g](1)\nFROM s.[f g](2)"},

		// CALL kept no delimiters at all.
		{"oracle call", keywords.DialectOracle, `CALL "Pkg"."Fn"(1)`, `CALL "Pkg"."Fn"(1)`},
		{"oracle call bare upper", keywords.DialectOracle, `CALL "PKG"."FN"(1)`, `CALL PKG.FN(1)`},
		{"oracle call bare", keywords.DialectOracle, `CALL pkg.fn(1)`, `CALL pkg.fn(1)`},
		{"postgresql call", keywords.DialectPostgreSQL, `CALL "Pkg"."Fn"(1)`, `CALL "Pkg"."Fn"(1)`},
		{"postgresql call space", keywords.DialectPostgreSQL, `CALL "my proc"`, `CALL "my proc"`},
		{"snowflake call", keywords.DialectSnowflake, `CALL "Pkg"."Fn"(1)`, `CALL "Pkg"."Fn"(1)`},
		{"mysql call space", keywords.DialectMySQL, "CALL `my proc`(1)", "CALL `my proc`(1)"},
		{"mysql call keyword", keywords.DialectMySQL, "CALL `select`()", "CALL `select`()"},
		{"mysql call bare", keywords.DialectMySQL, "CALL db.proc", "CALL db.proc"},

		// A delimited function name whose text has a dot is one name, not a
		// function b of schema a.
		{"postgresql dotted select", keywords.DialectPostgreSQL,
			`SELECT "a.b"(1) FROM t`, "SELECT \"a.b\"(1)\nFROM t"},
		{"postgresql dotted from", keywords.DialectPostgreSQL,
			`SELECT * FROM "a.b"(1)`, "SELECT *\nFROM \"a.b\"(1)"},
		{"bigquery dotted select", keywords.DialectBigQuery,
			"SELECT `p.d.f`(1) FROM t", "SELECT `p.d.f`(1)\nFROM t"},
		{"bigquery dotted from", keywords.DialectBigQuery,
			"SELECT * FROM `p.d.f`(1)", "SELECT *\nFROM `p.d.f`(1)"},
		{"mysql dotted", keywords.DialectMySQL, "SELECT `a.b`(1)", "SELECT `a.b`(1)"},
		{"sqlserver dotted select", keywords.DialectSQLServer, `SELECT [a.b](1)`, `SELECT [a.b](1)`},
		{"sqlserver dotted from", keywords.DialectSQLServer, `SELECT * FROM [a.b](1)`, "SELECT *\nFROM [a.b](1)"},
		{"sqlite dotted", keywords.DialectSQLite, `SELECT "a.b"(1)`, `SELECT "a.b"(1)`},
		{"clickhouse dotted", keywords.DialectClickHouse, `SELECT "a.b"(1)`, `SELECT "a.b"(1)`},
		{"oracle dotted", keywords.DialectOracle, `SELECT * FROM "a.b"(1)`, "SELECT *\nFROM \"a.b\"(1)"},

		// Unquoted names render as before.
		{"unquoted qualified", keywords.DialectPostgreSQL,
			`SELECT pg_catalog.now(), count(*) FROM generate_series(1, 2) g`,
			"SELECT pg_catalog.now(), count(*)\nFROM generate_series(1, 2) g"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := FormatWithDialect(tt.in, DefaultFormatOptions(), tt.dialect)
			if err != nil {
				t.Fatalf("format %q: %v", tt.in, err)
			}
			if got != tt.want {
				t.Fatalf("format %q:\n got %q\nwant %q", tt.in, got, tt.want)
			}
			// The output is stable and names the same routines the same way.
			again, err := FormatWithDialect(got, DefaultFormatOptions(), tt.dialect)
			if err != nil || again != got {
				t.Fatalf("reformat %q: %q, %v", got, again, err)
			}
			want, rendered := functionNameSpellings(t, tt.in, tt.dialect)
			gotNames, _ := functionNameSpellings(t, got, tt.dialect)
			if !keepsReading(want, gotNames) {
				t.Fatalf("formatted output names %v, source names %v", gotNames, want)
			}
			// AST.SQL() keeps the same names, and reparses to them.
			sqlNames, _ := functionNameSpellings(t, strings.TrimSuffix(rendered, ";"), tt.dialect)
			if !keepsReading(want, sqlNames) {
				t.Fatalf("SQL() %q names %v, source names %v", rendered, sqlNames, want)
			}
		})
	}
}

// Combinations of TestFormat_QuotedFunctionNameMatrix that must fail, listed
// so that any other error fails the test and so does one of these starting
// to work.
var (
	// dialectsWithoutCall have no CALL statement.
	dialectsWithoutCall = map[keywords.SQLDialect]bool{
		keywords.DialectClickHouse: true, keywords.DialectSQLite: true, keywords.DialectSQLServer: true,
	}
	// refusedDottedQualified: a delimited part containing a dot next to
	// other parts cannot be recorded in a NameQuote, so every dialect refuses
	// it with the formatter's delimiter error rather than rewriting the name.
	refusedDottedQualified = "a.b"
)

// expectedFormatFailure returns the reason formatting template tp with name n
// must fail in dialect d, or "" when it must succeed.
func expectedFormatFailure(d keywords.SQLDialect, tp, n string) string {
	switch {
	case strings.HasPrefix(tp, "CALL") && dialectsWithoutCall[d]:
		return "expected statement"
	case n == refusedDottedQualified && strings.Contains(tp, "{p}"):
		return "cannot preserve the delimiters"
	}
	return ""
}

// TestFormat_QuotedFunctionNameMatrix writes function names that need
// delimiters in every dialect, every delimiter style it reads, and every
// position, and requires the output to reparse to the same names with the
// same quoted-ness, through Format and through AST.SQL().
func TestFormat_QuotedFunctionNameMatrix(t *testing.T) {
	type quoting struct{ open, close string }
	styles := map[keywords.SQLDialect][]quoting{
		keywords.DialectGeneric:    {{`"`, `"`}},
		keywords.DialectPostgreSQL: {{`"`, `"`}},
		keywords.DialectRedshift:   {{`"`, `"`}},
		keywords.DialectOracle:     {{`"`, `"`}},
		keywords.DialectSnowflake:  {{`"`, `"`}},
		keywords.DialectSQLite:     {{`"`, `"`}, {"`", "`"}, {"[", "]"}},
		keywords.DialectMySQL:      {{"`", "`"}},
		keywords.DialectMariaDB:    {{"`", "`"}},
		keywords.DialectSQLServer:  {{"[", "]"}, {`"`, `"`}},
		keywords.DialectClickHouse: {{`"`, `"`}, {"`", "`"}},
		keywords.DialectBigQuery:   {{"`", "`"}},
	}
	names := []string{"F", "f", "Fn", "f g", "select", "order", "count", "A_B", "x#", "é", "a.b"}
	templates := []string{
		"SELECT {a}(1) FROM t",
		"SELECT {p}.{a}(1) FROM t",
		"SELECT {c}.{p}.{a}(1) FROM t",
		"SELECT * FROM {a}(1)",
		"SELECT * FROM {p}.{a}(1) x",
		"SELECT * FROM {c}.{p}.{a}(1) AS x",
		"SELECT * FROM t CROSS JOIN LATERAL {p}.{a}(t.x) x",
		"CALL {p}.{a}(1)",
		"CALL {a}",
	}
	for d, qs := range styles {
		for _, q := range qs {
			wrap := func(s string) string { return q.open + strings.ReplaceAll(s, q.close, q.close+q.close) + q.close }
			for _, n := range names {
				for _, tp := range templates {
					in := strings.NewReplacer("{a}", wrap(n), "{p}", wrap("Pkg"), "{c}", wrap("c d")).Replace(tp)
					got, err := FormatWithDialect(in, DefaultFormatOptions(), d)
					if reason := expectedFormatFailure(d, tp, n); reason != "" {
						if err == nil {
							t.Errorf("%s %q now formats (%q): update expectedFormatFailure", d, in, got)
						} else if !strings.Contains(err.Error(), reason) {
							t.Errorf("%s %q: error %v, want one containing %q", d, in, err, reason)
						}
						continue
					}
					if err != nil {
						t.Errorf("%s %q: unexpected format error: %v", d, in, err)
						continue
					}
					// Compare how the output reads, not how the source spelled it:
					// a name spelled the same under the dialect's folding may
					// drop its quotes, but never one that reads differently.
					again, err := FormatWithDialect(got, DefaultFormatOptions(), d)
					if err != nil || again != got {
						t.Errorf("%s %q: format not stable: %q -> %q (%v)", d, in, got, again, err)
						continue
					}
					src, rendered := functionNameSpellings(t, in, d)
					out, _ := functionNameSpellings(t, got, d)
					if !keepsReading(src, out) {
						t.Errorf("%s %q formats to %q: names %v became %v", d, in, got, src, out)
					}
					viaSQL, _ := functionNameSpellings(t, strings.TrimSuffix(rendered, ";"), d)
					if !keepsReading(src, viaSQL) {
						t.Errorf("%s %q: SQL() %q names %v, want %v", d, in, rendered, viaSQL, src)
					}
				}
			}
		}
	}
}

// TestFormat_QuotedFunctionNameDottedPartRefusedNotCorrupted pins that a
// dotted delimited part next to other parts, which a NameQuote cannot record,
// is refused rather than written as a different name.
func TestFormat_QuotedFunctionNameDottedPartRefusedNotCorrupted(t *testing.T) {
	in := `SELECT "Pkg"."a.b"(1)`
	got, err := FormatWithDialect(in, DefaultFormatOptions(), keywords.DialectPostgreSQL)
	if err == nil {
		t.Fatalf("format %q = %q, want an error: the name cannot keep its delimiters", in, got)
	}
}
