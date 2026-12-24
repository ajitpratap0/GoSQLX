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

// TestDottedTargetNames keeps the names of objects distinct from their parts
// through formatting, AST rendering and same-dialect transpilation.
func TestDottedTargetNames(t *testing.T) {
	for _, tc := range []struct {
		dialect   keywords.SQLDialect
		sql, want string
	}{
		{"postgresql", "INSERT INTO s.\"a.b\" (x) VALUES (1)", "INSERT INTO s.\"a.b\" (x)\nVALUES (1)"},
		{"postgresql", "UPDATE s.\"a.b\" SET x = 1", "UPDATE s.\"a.b\"\nSET x = 1"},
		{"postgresql", "DELETE FROM s.\"a.b\" WHERE x = 1", "DELETE FROM s.\"a.b\"\nWHERE x = 1"},
		{"postgresql", "CALL s.\"a.b\"(1)", "CALL s.\"a.b\"(1)"},
		{"postgresql", "CREATE TABLE s.\"a.b\" (x INT)", "CREATE TABLE s.\"a.b\" (\n  x INT\n)"},
		{"postgresql", "CREATE VIEW s.\"a.b\" AS SELECT 1", "CREATE VIEW s.\"a.b\" AS\nSELECT 1"},
		{"postgresql", "CREATE INDEX i ON s.\"a.b\" (x)", "CREATE INDEX i ON s.\"a.b\" (x)"},
		{"sqlite", "CREATE INDEX s.\"a.b\" ON t (x)", "CREATE INDEX s.\"a.b\" ON t (x)"},
		{"postgresql", "DROP TABLE s.\"a.b\"", "DROP TABLE s.\"a.b\""},
		{"postgresql", "DROP VIEW s.\"a.b\"", "DROP VIEW s.\"a.b\""},
		{"postgresql", "DROP TABLE a, s.\"a.b\"", "DROP TABLE a, s.\"a.b\""},
		{"postgresql", "TRUNCATE TABLE s.\"a.b\"", "TRUNCATE TABLE s.\"a.b\""},
		{"postgresql", "TRUNCATE TABLE a, s.\"a.b\"", "TRUNCATE TABLE a, s.\"a.b\""},
		{"postgresql", "ALTER TABLE s.\"a.b\" ADD COLUMN x INT", "ALTER TABLE s.\"a.b\"\nADD COLUMN x INT"},
		{"postgresql", "ALTER TABLE t RENAME TO s.\"a.b\"", "ALTER TABLE t\nRENAME TO s.\"a.b\""},
		{"mysql", "ALTER TABLE t EXCHANGE PARTITION p WITH TABLE s.`a.b`", "ALTER TABLE t\nEXCHANGE PARTITION p WITH TABLE s.`a.b`"},
		{"postgresql", "CREATE TABLE t (x INT REFERENCES s.\"a.b\"(x))", "CREATE TABLE t (\n  x INT REFERENCES s.\"a.b\" (x)\n)"},
		{"postgresql", "CREATE TABLE t (x INT, FOREIGN KEY (x) REFERENCES s.\"a.b\"(x))", "CREATE TABLE t (\n  x INT,\n  FOREIGN KEY (x) REFERENCES s.\"a.b\" (x)\n)"},
		{"postgresql", "CREATE MATERIALIZED VIEW s.\"a.b\" AS SELECT 1", "CREATE MATERIALIZED VIEW s.\"a.b\" AS\nSELECT 1"},
		{"clickhouse", "CREATE MATERIALIZED VIEW v TO s.\"a.b\" AS SELECT 1", "CREATE MATERIALIZED VIEW v TO s.\"a.b\" AS\nSELECT 1"},
		{"postgresql", "REFRESH MATERIALIZED VIEW s.\"a.b\"", "REFRESH MATERIALIZED VIEW s.\"a.b\""},
		{"postgresql", "CREATE TABLE p PARTITION OF s.\"a.b\" DEFAULT", "CREATE TABLE p PARTITION OF s.\"a.b\" DEFAULT"},
		{"postgresql", "CREATE TABLE t (x INT) INHERITS (s.\"a.b\")", "CREATE TABLE t (\n  x INT\n) INHERITS (s.\"a.b\")"},
		{"postgresql", "CREATE TRIGGER g AFTER INSERT ON s.\"a.b\" EXECUTE FUNCTION s.\"f.g\"()", "CREATE TRIGGER g AFTER INSERT ON s.\"a.b\" EXECUTE FUNCTION s.\"f.g\"()"},
		{"mysql", "DROP INDEX i ON s.`a.b`", "DROP INDEX i ON s.`a.b`"},
		{"mysql", "REPLACE INTO s.`a.b` (x) VALUES (1)", "REPLACE INTO s.`a.b` (x) VALUES (1)"},
		{"mariadb", "REPLACE INTO s.`a.b` (x) VALUES (1)", "REPLACE INTO s.`a.b` (x) VALUES (1)"},
		{"oracle", "INSERT ALL INTO s.\"a.b\" (x) VALUES (1) INTO t (x) VALUES (2) SELECT 1 FROM dual", "INSERT ALL INTO s.\"a.b\" (x) VALUES (1) INTO t (x) VALUES (2) SELECT 1 FROM dual"},
		{"oracle", "INSERT INTO t (x) VALUES (1) LOG ERRORS INTO s.\"a.b\"", "INSERT INTO t (x)\nVALUES (1)\nLOG ERRORS INTO s.\"a.b\""},
		{"postgresql", "INSERT INTO db.\"s.x\".\"a.b\" (x) VALUES (1)", "INSERT INTO db.\"s.x\".\"a.b\" (x)\nVALUES (1)"},
		{"postgresql", "UPDATE \"a.b\" SET x = 1", "UPDATE \"a.b\"\nSET x = 1"},
		{"sqlserver", "UPDATE [s].[a.b] SET x = 1", "UPDATE s.[a.b]\nSET x = 1"},
		{"postgresql", "DELETE FROM s.ab WHERE x = 1", "DELETE FROM s.ab\nWHERE x = 1"},
		{"postgresql", `UPDATE "@s.x".t SET x = 1`, "UPDATE \"@s.x\".t\nSET x = 1"},
		{"postgresql", `ALTER POLICY p ON s."a.b" RENAME TO q`, "ALTER POLICY p ON s.\"a.b\"\nRENAME TO q"},
		{"postgresql", `ALTER TABLE t ADD UNIQUE USING INDEX s."a.b"`, "ALTER TABLE t\nADD UNIQUE USING INDEX s.\"a.b\""},
		{"sqlserver", "INSERT INTO t EXEC s.[a.b]", "INSERT INTO t\nEXEC s.[a.b]"},
		{"mysql", "UPDATE s.`a.b`, s.`c.d` SET x = 1", "UPDATE s.`a.b`, s.`c.d`\nSET x = 1"},
		{"bigquery", "INSERT INTO x.`p.d` (a) VALUES (1)", "INSERT INTO x.`p.d` (a)\nVALUES (1)"},
		{"bigquery", "DELETE FROM `p.d`.t WHERE a = 1", "DELETE FROM `p.d`.t\nWHERE a = 1"},
		{"postgresql", `DROP TABLE s."a.b.c.d.e.f.g.h.i"`, `DROP TABLE s."a.b.c.d.e.f.g.h.i"`},
		{"mariadb", "DELETE HISTORY FROM s.`a.b`", "DELETE HISTORY FROM s.`a.b`"},
		{"mariadb", "CREATE SEQUENCE s.`a.b`", "CREATE SEQUENCE s.`a.b`"},
		{"mariadb", "DROP SEQUENCE s.`a.b`", "DROP SEQUENCE s.`a.b`"},
		{"postgresql", "ALTER TABLE t ALTER COLUMN x TYPE INT COLLATE s.\"a.b\"", "ALTER TABLE t\nALTER COLUMN x TYPE INT COLLATE s.\"a.b\""},
		{"mysql", "CREATE TABLE t LIKE s.`a.b`", "CREATE TABLE t LIKE s.`a.b`"},
		{"snowflake", "CREATE TABLE t CLONE s.\"a.b\"", "CREATE TABLE t CLONE s.\"a.b\""},
		{"clickhouse", "CREATE TABLE t AS s.\"a.b\"", "CREATE TABLE t AS s.\"a.b\""},
		{"postgresql", "CREATE TABLE t AS TABLE s.\"a.b\"", "CREATE TABLE t AS TABLE s.\"a.b\""},
		{"oracle", "DROP MATERIALIZED VIEW LOG ON s.\"a.b\"", "DROP MATERIALIZED VIEW LOG ON s.\"a.b\""},
		{"postgresql", "COMMENT ON TABLE s.\"a.b\" IS 'x'", "COMMENT ON TABLE s.\"a.b\" IS 'x'"},
		{"postgresql", "GRANT SELECT ON s.\"a.b\" TO u", "GRANT SELECT ON s.\"a.b\" TO u"},
		{"postgresql", "REVOKE SELECT ON s.\"a.b\" FROM u", "REVOKE SELECT ON s.\"a.b\" FROM u"},
		{"postgresql", "CREATE TABLE t (x INT) INHERITS (p, s.\"a.b\")", "CREATE TABLE t (\n  x INT\n) INHERITS (p, s.\"a.b\")"},
	} {
		t.Run(string(tc.dialect)+"/"+tc.sql, func(t *testing.T) {
			got, err := FormatWithDialect(tc.sql, DefaultFormatOptions(), tc.dialect)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("format = %q, want %q", got, tc.want)
			}
			again, err := FormatWithDialect(got, DefaultFormatOptions(), tc.dialect)
			if err != nil || again != got {
				t.Fatalf("second format = %q, %v; want %q", again, err, got)
			}
			original, err := ParseWithDialect(tc.sql, tc.dialect)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(original)
			reparsed, err := ParseWithDialect(got, tc.dialect)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(reparsed)
			if reparsed.SQL() != original.SQL() {
				t.Errorf("reparsed SQL = %q, want %q", reparsed.SQL(), original.SQL())
			}
			rendered, err := FormatWithDialect(original.SQL(), DefaultFormatOptions(), tc.dialect)
			if err != nil || rendered != tc.want {
				t.Errorf("AST.SQL() formats to %q, %v; want %q", rendered, err, tc.want)
			}
			out, err := Transpile(tc.sql, tc.dialect, tc.dialect)
			if err != nil {
				t.Fatal(err)
			}
			formatted, err := FormatWithDialect(out, DefaultFormatOptions(), tc.dialect)
			if err != nil || formatted != tc.want {
				t.Errorf("same-dialect transpile = %q, %v; want %q", formatted, err, tc.want)
			}
		})
	}
}

// TestDottedNamesKeywordCase formats names that expressions and MERGE hold
// with every keyword case, which writes some of them on a separate path.
func TestDottedNamesKeywordCase(t *testing.T) {
	for _, tc := range []struct {
		d         keywords.SQLDialect
		sql, name string
	}{
		{keywords.DialectMariaDB, "SELECT NEXT VALUE FOR s.`a.b`", "s.`a.b`"},
		{keywords.DialectSQLServer, "SELECT NEXT VALUE FOR s.[a.b]", "s.[a.b]"},
		{keywords.DialectPostgreSQL, `MERGE INTO t USING u ON t.x = u.x WHEN MATCHED THEN UPDATE SET s."a.b" = 1`, `s."a.b"`},
		{keywords.DialectPostgreSQL, `CREATE TABLE t (LIKE s."a.b")`, `s."a.b"`},
	} {
		for _, upper := range []bool{false, true} {
			opts := DefaultFormatOptions()
			opts.UppercaseKeywords = upper
			got, err := FormatWithDialect(tc.sql, opts, tc.d)
			if err != nil {
				t.Errorf("%s (upper %v): %v", tc.sql, upper, err)
				continue
			}
			if !strings.Contains(got, tc.name) {
				t.Errorf("%s (upper %v) = %q, want %s kept", tc.sql, upper, got, tc.name)
			}
			if again, err := FormatWithDialect(got, opts, tc.d); err != nil || again != got {
				t.Errorf("%s (upper %v): second pass %q, %v", tc.sql, upper, again, err)
			}
		}
	}
	out, err := Transpile("SELECT NEXT VALUE FOR s.`a.b`", keywords.DialectMariaDB, keywords.DialectSQLServer)
	if err != nil || !strings.Contains(out, "s.[a.b]") {
		t.Errorf("mariadb -> sqlserver = %q, %v; want s.[a.b]", out, err)
	}
}

func TestDottedTargetNamesUnrecordable(t *testing.T) {
	for _, sql := range []string{
		`INSERT INTO s."a.b.c.d.e.f.g.h.i.j" (x) VALUES (1)`,
		`UPDATE "a.b.c.d.e.f.g.h.i.j" SET x = 1`,
		`DROP TABLE s."a.b.c.d.e.f.g.h.i.j"`,
	} {
		tree, err := ParseWithDialect(sql, keywords.DialectPostgreSQL)
		if err != nil {
			t.Fatal(err)
		}
		defer ast.ReleaseAST(tree)
		if _, lost := tree.LostNameDelimiter(); !lost {
			t.Errorf("%q: the tree does not report the name it cannot write", sql)
		}
		if out, err := Transpile(sql, keywords.DialectPostgreSQL, keywords.DialectPostgreSQL); err == nil {
			t.Errorf("transpile %q = %q, want refusal", sql, out)
		}
		if out, err := FormatWithDialect(sql, DefaultFormatOptions(), keywords.DialectPostgreSQL); err == nil {
			t.Errorf("format %q = %q, want refusal", sql, out)
		}
	}
}

func TestDottedTargetReplacedAfterParse(t *testing.T) {
	tree, err := ParseWithDialect(`DELETE FROM s."a.b"`, keywords.DialectPostgreSQL)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	stmt, ok := tree.Statements[0].(*ast.DeleteStatement)
	if !ok {
		t.Fatalf("got %T, want DELETE", tree.Statements[0])
	}
	stmt.TableName, stmt.TableNameQuote = "other.t", ast.NameQuoteOf('"')
	if got := tree.SQL(); got != "DELETE FROM other.t" {
		t.Errorf("SQL() after rename = %q", got)
	}
}

func TestDottedTargetNamesTranspile(t *testing.T) {
	for _, sql := range []string{
		`INSERT INTO s."a.b" (x) VALUES (1)`,
		`UPDATE s."a.b" SET x = 1`,
		`DELETE FROM s."a.b" WHERE x = 1`,
		`CREATE TABLE s."a.b" (x INT)`,
		`DROP TABLE s."a.b"`,
	} {
		for _, target := range []struct {
			dialect keywords.SQLDialect
			name    string
		}{
			{keywords.DialectMySQL, "s.`a.b`"},
			{keywords.DialectSQLServer, "s.[a.b]"},
		} {
			t.Run(string(target.dialect)+"/"+sql, func(t *testing.T) {
				out, err := Transpile(sql, keywords.DialectPostgreSQL, target.dialect)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(out, target.name) {
					t.Errorf("transpile = %q, want name %q", out, target.name)
				}
				got, err := ParseWithDialect(out, target.dialect)
				if err != nil {
					t.Fatal(err)
				}
				defer ast.ReleaseAST(got)
				expected := strings.ReplaceAll(sql, `s."a.b"`, target.name)
				want, err := ParseWithDialect(expected, target.dialect)
				if err != nil {
					t.Fatal(err)
				}
				defer ast.ReleaseAST(want)
				if got.SQL() != want.SQL() {
					t.Errorf("transpile SQL = %q, want %q", got.SQL(), want.SQL())
				}
			})
		}
	}
}
