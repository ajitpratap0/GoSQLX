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
	"errors"
	"strings"
	"testing"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestDMLForms covers the INSERT, MERGE, UPDATE, DELETE and TRUNCATE forms
// that were rejected: each statement parses, and every rendering of the tree
// (SQL() and the formatter styles) re-parses to the same SQL().
func TestDMLForms(t *testing.T) {
	tests := []struct {
		name    string
		dialect keywords.SQLDialect
		sql     string
		want    string // SQL() of the parsed tree
	}{
		{"insert exec", keywords.DialectSQLServer,
			"INSERT INTO r EXEC dbo.p @a = 1",
			"INSERT INTO r EXEC dbo.p @a = 1"},
		{"insert exec columns return var output default", keywords.DialectSQLServer,
			"INSERT INTO r (a, b) EXECUTE @rc = dbo.p 1, N'x', @o = @v OUTPUT, DEFAULT",
			"INSERT INTO r (a, b) EXECUTE @rc = dbo.p 1, N'x', @o = @v OUTPUT, DEFAULT"},
		{"insert exec dynamic", keywords.DialectSQLServer,
			"INSERT INTO #t EXEC ('select 1')",
			"INSERT INTO #t EXEC ('select 1')"},
		{"insert exec module variable", keywords.DialectSQLServer,
			"INSERT INTO r EXEC @proc 1",
			"INSERT INTO r EXEC @proc 1"},
		{"merge target hint", keywords.DialectSQLServer,
			"MERGE t WITH (HOLDLOCK) AS x USING s ON x.k = s.k WHEN MATCHED THEN UPDATE SET v = s.v",
			"MERGE INTO t WITH (HOLDLOCK) x USING s ON x.k = s.k WHEN MATCHED THEN UPDATE SET v = s.v"},
		{"merge tuple set", keywords.DialectGeneric,
			"MERGE INTO t USING s ON t.a = s.a WHEN MATCHED THEN UPDATE SET (a, b) = (s.a, s.b), c = 1",
			"MERGE INTO t USING s ON t.a = s.a WHEN MATCHED THEN UPDATE SET (a, b) = (s.a, s.b), c = 1"},
		{"values row", keywords.DialectMySQL,
			"INSERT INTO t VALUES ROW(1, 2), ROW(3, 4)",
			"INSERT INTO t VALUES ROW(1, 2), ROW(3, 4)"},
		{"any values row", keywords.DialectMySQL,
			"SELECT * FROM t WHERE a = ANY (VALUES ROW(1), ROW(2))",
			"SELECT * FROM t WHERE a = ANY (VALUES ROW(1), ROW(2))"},
		{"any values", keywords.DialectPostgreSQL,
			"SELECT * FROM t WHERE a = ANY (VALUES (1), (2))",
			"SELECT * FROM t WHERE a = ANY (VALUES (1), (2))"},
		{"insert partition", keywords.DialectMySQL,
			"INSERT INTO t PARTITION (p0, p1) (a) VALUES (1)",
			"INSERT INTO t PARTITION (p0, p1) (a) VALUES (1)"},
		{"delete for portion of", keywords.DialectMariaDB,
			"DELETE FROM t FOR PORTION OF p FROM '2024-01-01' TO '2024-02-01'",
			"DELETE FROM t FOR PORTION OF p FROM '2024-01-01' TO '2024-02-01'"},
		{"update for portion of alias", keywords.DialectMariaDB,
			"UPDATE t FOR PORTION OF p FROM '2024-01-01' TO '2024-02-01' AS x SET a = 1 WHERE b = 2",
			"UPDATE t FOR PORTION OF p FROM '2024-01-01' TO '2024-02-01' x SET a = 1 WHERE b = 2"},
		{"truncate if exists", keywords.DialectClickHouse,
			"TRUNCATE TABLE IF EXISTS logs",
			"TRUNCATE TABLE IF EXISTS logs"},
		{"truncate if exists without table", keywords.DialectClickHouse,
			"TRUNCATE IF EXISTS logs",
			"TRUNCATE TABLE IF EXISTS logs"},
		{"truncate only", keywords.DialectPostgreSQL,
			"TRUNCATE ONLY t, u RESTART IDENTITY",
			"TRUNCATE TABLE ONLY t, u RESTART IDENTITY"},
		{"truncate second only", keywords.DialectPostgreSQL,
			"TRUNCATE t, ONLY u",
			"TRUNCATE TABLE t, ONLY u"},
		{"insert into table", keywords.DialectClickHouse,
			"INSERT INTO TABLE events (a) VALUES (1)",
			"INSERT INTO TABLE events (a) VALUES (1)"},
		{"insert format inline json", keywords.DialectClickHouse,
			`INSERT INTO t FORMAT JSONEachRow {"a":1}`,
			`INSERT INTO t FORMAT JSONEachRow {"a":1}`},
		{"insert format inline csv lines", keywords.DialectClickHouse,
			"INSERT INTO t FORMAT CSV\n1,'x'\n2,'y'",
			"INSERT INTO t FORMAT CSV\n1,'x'\n2,'y'"},
		{"insert multi-table snowflake", keywords.DialectSnowflake,
			"INSERT ALL INTO t (a) VALUES (1) INTO u (a) VALUES (2) SELECT 1 FROM x",
			"INSERT ALL INTO t (a) VALUES (1) INTO u (a) VALUES (2) SELECT 1 FROM x"},
		{"oracle insert alias", keywords.DialectOracle,
			"INSERT INTO t x (a) VALUES (1)",
			"INSERT INTO t x (a) VALUES (1)"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tree, err := parseIn(tc.dialect, tc.sql)
			if err != nil {
				t.Fatalf("parse %q: %v", tc.sql, err)
			}
			defer ast.ReleaseAST(tree)
			if got := tree.SQL(); got != tc.want {
				t.Fatalf("SQL() = %q, want %q", got, tc.want)
			}
			for i, out := range formatterOutputs(tree) {
				re, err := parseIn(tc.dialect, out)
				if err != nil {
					t.Errorf("rendering %d %q does not re-parse: %v", i, out, err)
					continue
				}
				if got := re.SQL(); got != tc.want {
					t.Errorf("rendering %d %q re-parses to %q, want %q", i, out, got, tc.want)
				}
				ast.ReleaseAST(re)
			}
		})
	}
}

// INSERT ... EXEC fills InsertDialectFields.Exec.
func TestInsertExecFillsExtras(t *testing.T) {
	tree, err := parseIn(keywords.DialectSQLServer, "INSERT INTO r EXEC dbo.p @a = 1, 2")
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	ins, ok := tree.Statements[0].(*ast.InsertStatement)
	if !ok {
		t.Fatalf("expected *ast.InsertStatement, got %T", tree.Statements[0])
	}
	exec := ins.DialectExtras().Exec
	if exec == nil {
		t.Fatal("Extras.Exec is nil")
	}
	if exec.Module.Name != "dbo.p" || len(exec.Args) != 2 || exec.Args[0].Name != "@a" || exec.Args[1].Name != "" {
		t.Errorf("Exec = module %q args %+v", exec.Module.Name, exec.Args)
	}
	if ins.Query != nil || len(ins.Values) != 0 {
		t.Errorf("Query/Values set next to Exec: %v %v", ins.Query, ins.Values)
	}
}

// A dangling comma after the last VALUES row is a syntax error at the comma:
// no engine accepts it and the formatter used to drop it silently.
func TestInsertValuesTrailingComma(t *testing.T) {
	dialects := []keywords.SQLDialect{
		keywords.DialectGeneric, keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectSnowflake,
		keywords.DialectSQLite, keywords.DialectPostgreSQL, keywords.DialectSQLServer, keywords.DialectOracle,
	}
	// ClickHouse accepts a comma after the last row (verified on a live
	// server), so it keeps parsing; a comma followed by a non-row does not.
	for _, sql := range []string{"INSERT INTO t (a) VALUES (1),;", "INSERT INTO t (a) VALUES (1), (2),"} {
		tree, err := parseIn(keywords.DialectClickHouse, sql)
		if err != nil {
			t.Errorf("[clickhouse] %q: %v", sql, err)
			continue
		}
		ast.ReleaseAST(tree)
	}
	if tree, err := parseIn(keywords.DialectClickHouse, "INSERT INTO t (a) VALUES (1), x"); err == nil {
		ast.ReleaseAST(tree)
		t.Error("[clickhouse] comma before a non-row accepted")
	}
	for _, d := range dialects {
		for _, sql := range []string{
			"INSERT INTO t (a) VALUES (1),;",
			"INSERT INTO t (a) VALUES (1),",
			"INSERT INTO t (a) VALUES (1), (2),",
			"INSERT INTO t (a) VALUES (1),  ;",
		} {
			tree, err := parseIn(d, sql)
			if err == nil {
				ast.ReleaseAST(tree)
				t.Errorf("[%s] %q: accepted", d, sql)
				continue
			}
			var perr *goerrors.Error
			if !errors.As(err, &perr) || perr.Code != goerrors.ErrCodeExpectedToken {
				t.Errorf("[%s] %q: error %v is not E2002", d, sql, err)
				continue
			}
			if perr.Location.Column != strings.Index(strings.TrimRight(sql, "; "), ",")+1 &&
				perr.Location.Column != strings.LastIndex(strings.TrimRight(sql, "; "), ",")+1 {
				t.Errorf("[%s] %q: error at column %d, want the comma", d, sql, perr.Location.Column)
			}
		}
	}
	// Multi-row inserts without a dangling comma still parse.
	tree, err := parseIn(keywords.DialectGeneric, "INSERT INTO t (a) VALUES (1), (2);")
	if err != nil {
		t.Fatal(err)
	}
	ast.ReleaseAST(tree)
}

// Forms that need positions the token stream cannot give stay refused.
func TestInsertInlineDataTabFormatsRefused(t *testing.T) {
	for _, f := range []string{"TSV", "TabSeparated", "TSKV", "TemplateIgnoreSpaces"} {
		tree, err := parseIn(keywords.DialectClickHouse, "INSERT INTO t FORMAT "+f+" 1 2")
		if err == nil {
			ast.ReleaseAST(tree)
			t.Errorf("FORMAT %s with inline data was accepted", f)
		}
	}
	// A format without data still parses.
	tree, err := parseIn(keywords.DialectClickHouse, "INSERT INTO t FORMAT TSV;")
	if err != nil {
		t.Fatal(err)
	}
	ast.ReleaseAST(tree)
}

// The new forms stay dialect-specific.
func TestDMLFormsStayInTheirDialect(t *testing.T) {
	tests := []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{keywords.DialectPostgreSQL, "INSERT INTO r EXEC dbo.p"},
		{keywords.DialectMySQL, "DELETE FROM t FOR PORTION OF p FROM 1 TO 2"},
		{keywords.DialectPostgreSQL, "INSERT INTO t PARTITION (p0) VALUES (1)"},
		{keywords.DialectPostgreSQL, "INSERT INTO t VALUES ROW(1)"},
		{keywords.DialectMariaDB, "INSERT INTO t VALUES ROW(1)"},
		{keywords.DialectPostgreSQL, "INSERT INTO TABLE t VALUES (1)"},
		{keywords.DialectPostgreSQL, "INSERT INTO t x (a) VALUES (1)"},
		{keywords.DialectPostgreSQL, "MERGE t WITH (HOLDLOCK) AS x USING s ON x.k = s.k WHEN MATCHED THEN DELETE"},
	}
	for _, tc := range tests {
		tree, err := parseIn(tc.dialect, tc.sql)
		if err == nil {
			ast.ReleaseAST(tree)
			t.Errorf("[%s] %q: accepted", tc.dialect, tc.sql)
		}
	}
}
