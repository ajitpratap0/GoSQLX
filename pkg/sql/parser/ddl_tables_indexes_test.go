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

// TestCreateTableTrailingClauses covers the CREATE TABLE / CREATE INDEX
// trailing clauses: SQL Server filegroups and graph tables, Oracle physical
// attributes, subpartitioning, MariaDB IGNORED indexes, Redshift attributes
// and CTAS / LIKE forms. Each renders back through SQL() and re-parses to the
// same rendering.
func TestCreateTableTrailingClauses(t *testing.T) {
	tests := []struct {
		name    string
		dialect keywords.SQLDialect
		sql     string
		want    string // SQL() output; empty means the input itself
	}{
		// SQL Server
		{"tsql on filegroup", keywords.DialectSQLServer, "CREATE TABLE t (a INT) ON [PRIMARY]", ""},
		{"tsql textimage", keywords.DialectSQLServer, "CREATE TABLE dbo.t (a INT, b TEXT) ON [PRIMARY] TEXTIMAGE_ON [PRIMARY]", ""},
		{"tsql filestream", keywords.DialectSQLServer, "CREATE TABLE t (a INT) ON fg1 TEXTIMAGE_ON fg2 FILESTREAM_ON fs", ""},
		{"tsql partition scheme", keywords.DialectSQLServer, "CREATE TABLE t (a INT) ON ps(a)", ""},
		{"tsql with then on", keywords.DialectSQLServer, "CREATE TABLE t (a INT) WITH (DATA_COMPRESSION = PAGE) ON [PRIMARY]", ""},
		{"tsql system versioning", keywords.DialectSQLServer,
			"CREATE TABLE t (a INT, f datetime2 GENERATED ALWAYS AS ROW START, e datetime2 GENERATED ALWAYS AS ROW END, PERIOD FOR SYSTEM_TIME (f, e)) WITH (SYSTEM_VERSIONING = ON (HISTORY_TABLE = dbo.h))", ""},
		{"tsql graph node", keywords.DialectSQLServer, "CREATE TABLE g (id int) AS NODE", ""},
		{"tsql graph edge", keywords.DialectSQLServer, "CREATE TABLE e (id int) AS EDGE ON [PRIMARY]", ""},
		{"tsql index include on", keywords.DialectSQLServer, "CREATE INDEX ix ON t (a) INCLUDE (b) ON [PRIMARY]", ""},
		{"tsql index where with on", keywords.DialectSQLServer, "CREATE INDEX ix ON t (a) WHERE a > 1 WITH (PAD_INDEX = OFF) ON ps(a)", ""},
		{"tsql clustered columnstore", keywords.DialectSQLServer, "CREATE CLUSTERED COLUMNSTORE INDEX cci ON t", ""},
		{"tsql nonclustered columnstore", keywords.DialectSQLServer, "CREATE NONCLUSTERED COLUMNSTORE INDEX cci ON t (a, b)", ""},
		{"tsql columnstore on", keywords.DialectSQLServer, "CREATE CLUSTERED COLUMNSTORE INDEX cci ON t WITH (DROP_EXISTING = ON) ON [PRIMARY]", ""},

		// Oracle
		{"oracle storage", keywords.DialectOracle, "CREATE TABLE t (a NUMBER) TABLESPACE users STORAGE (INITIAL 64K NEXT 1M)", ""},
		{"oracle compress for", keywords.DialectOracle, "CREATE TABLE t (a NUMBER) COMPRESS FOR OLTP", ""},
		{"oracle compress for query high", keywords.DialectOracle, "CREATE TABLE t (a NUMBER) COMPRESS FOR QUERY HIGH", ""},
		{"oracle row store compress", keywords.DialectOracle, "CREATE TABLE t (a NUMBER) ROW STORE COMPRESS ADVANCED", ""},
		{"oracle organization external", keywords.DialectOracle,
			"CREATE TABLE t (a NUMBER) ORGANIZATION EXTERNAL (TYPE ORACLE_LOADER DEFAULT DIRECTORY d LOCATION ('a.csv')) REJECT LIMIT UNLIMITED", ""},
		{"oracle lob store as", keywords.DialectOracle,
			"CREATE TABLE t (a CLOB) LOB (a) STORE AS SECUREFILE lobseg (TABLESPACE users ENABLE STORAGE IN ROW)", ""},
		{"oracle lob params only", keywords.DialectOracle, "CREATE TABLE t (a CLOB, b CLOB) LOB (a, b) STORE AS (TABLESPACE users) NOLOGGING", ""},
		{"oracle private temporary", keywords.DialectOracle, "CREATE PRIVATE TEMPORARY TABLE ora$ptt_t (a NUMBER) ON COMMIT DROP DEFINITION", ""},
		{"oracle subpartition template", keywords.DialectOracle,
			"CREATE TABLE t (a NUMBER, b DATE) PARTITION BY RANGE (b) SUBPARTITION BY HASH (a) SUBPARTITIONS 4 (PARTITION p1 VALUES LESS THAN (DATE '2020-01-01'))", ""},
		{"oracle subpartition list", keywords.DialectOracle,
			"CREATE TABLE t (a NUMBER, b DATE) PARTITION BY RANGE (b) SUBPARTITION BY LIST (a) (PARTITION p1 VALUES LESS THAN (10) (SUBPARTITION s1 VALUES (1, 2) TABLESPACE ts1, SUBPARTITION s2 VALUES (DEFAULT)))", ""},
		{"oracle local index partitions", keywords.DialectOracle, "CREATE INDEX i ON t (a) LOCAL (PARTITION p1, PARTITION p2 TABLESPACE ts)", ""},
		{"oracle global partitioned index", keywords.DialectOracle,
			"CREATE INDEX i ON t (a) GLOBAL PARTITION BY RANGE (a) (PARTITION p1 VALUES LESS THAN (10), PARTITION p2 VALUES LESS THAN (MAXVALUE))", ""},

		// MySQL / MariaDB
		{"mysql subpartition", keywords.DialectMySQL,
			"CREATE TABLE t (a INT, b DATE) PARTITION BY RANGE (YEAR(b)) SUBPARTITION BY HASH (a) SUBPARTITIONS 2 (PARTITION p0 VALUES LESS THAN (2000) (SUBPARTITION s0, SUBPARTITION s1), PARTITION p1 VALUES LESS THAN (MAXVALUE) (SUBPARTITION s2, SUBPARTITION s3))", ""},
		{"mariadb ignored", keywords.DialectMariaDB, "CREATE INDEX i ON t (c) IGNORED", ""},
		{"mariadb not ignored", keywords.DialectMariaDB, "CREATE INDEX i ON t (c) NOT IGNORED", ""},
		{"mariadb page compressed", keywords.DialectMariaDB, "CREATE TABLE t (a INT) PAGE_COMPRESSED=1 PAGE_COMPRESSION_LEVEL=5", ""},

		// Redshift
		{"redshift dist sort", keywords.DialectRedshift, "CREATE TABLE t (a INT, b INT) DISTSTYLE KEY DISTKEY (a) SORTKEY (a, b)", ""},
		{"redshift compound sortkey", keywords.DialectRedshift, "CREATE TABLE t (a INT) DISTSTYLE ALL COMPOUND SORTKEY (a, b) BACKUP NO", ""},
		{"redshift interleaved", keywords.DialectRedshift, "CREATE TABLE t (a INT) INTERLEAVED SORTKEY (a)", ""},
		{"redshift sortkey auto", keywords.DialectRedshift, "CREATE TABLE t (a INT) DISTSTYLE AUTO SORTKEY AUTO", ""},

		// CTAS / LIKE
		{"ctas column list", keywords.DialectGeneric, "CREATE TABLE c (id, v) AS SELECT 1, 2", ""},
		{"ctas quoted columns", keywords.DialectPostgreSQL, `CREATE TABLE c ("Id", v) AS SELECT 1, 2 WITH NO DATA`, ""},
		{"ctas as table", keywords.DialectPostgreSQL, "CREATE TABLE t2 AS TABLE t1", ""},
		{"ctas as table with data", keywords.DialectPostgreSQL, "CREATE TABLE t2 AS TABLE s.t1 WITH NO DATA", ""},
		{"like generic", keywords.DialectGeneric, "CREATE TABLE t2 (LIKE t1)", ""},
		{"like generic including", keywords.DialectGeneric, "CREATE TABLE t2 (LIKE t1 INCLUDING ALL EXCLUDING INDEXES)", ""},
		{"like postgres", keywords.DialectPostgreSQL, "CREATE TABLE t2 (LIKE t1 INCLUDING DEFAULTS)", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stmt := parseOne(t, tc.dialect, tc.sql)
			got := sqlOf(t, stmt)
			want := tc.want
			if want == "" {
				want = tc.sql
			}
			if got != want {
				t.Fatalf("SQL() mismatch\n got: %s\nwant: %s", got, want)
			}
			// The rendering parses again to the same text.
			again := sqlOf(t, parseOne(t, tc.dialect, got))
			if again != got {
				t.Fatalf("re-parse changed the rendering\n got: %s\nwant: %s", again, got)
			}
		})
	}
}

// TestCreateTableTrailingClauses_AST pins the structure the clauses produce.
func TestCreateTableTrailingClauses_AST(t *testing.T) {
	t.Run("like generic is a LIKE element not a column", func(t *testing.T) {
		stmt, ok := parseOne(t, keywords.DialectGeneric, "CREATE TABLE t2 (LIKE t1)").(*ast.CreateTableStatement)
		if !ok {
			t.Fatal("not a CreateTableStatement")
		}
		if len(stmt.Columns) != 0 {
			t.Fatalf("columns = %d, want 0 (LIKE was read as a column)", len(stmt.Columns))
		}
		if len(stmt.Constraints) != 1 || stmt.Constraints[0].Type != "LIKE" || stmt.Constraints[0].LikeTable != "t1" {
			t.Fatalf("constraints = %+v, want one LIKE t1", stmt.Constraints)
		}
	})
	t.Run("ctas column list", func(t *testing.T) {
		stmt, ok := parseOne(t, keywords.DialectGeneric, "CREATE TABLE c (id, v) AS SELECT 1, 2").(*ast.CreateTableStatement)
		if !ok {
			t.Fatal("not a CreateTableStatement")
		}
		if len(stmt.Columns) != 0 || len(stmt.AsColumns) != 2 || stmt.AsColumns[0] != "id" || stmt.AsColumns[1] != "v" || stmt.AsQuery == nil {
			t.Fatalf("got columns=%d asColumns=%v query=%v", len(stmt.Columns), stmt.AsColumns, stmt.AsQuery)
		}
	})
	t.Run("column definitions before AS keep their types", func(t *testing.T) {
		stmt, ok := parseOne(t, keywords.DialectMySQL, "CREATE TABLE c (id INT) AS SELECT 1").(*ast.CreateTableStatement)
		if !ok {
			t.Fatal("not a CreateTableStatement")
		}
		if len(stmt.Columns) != 1 || len(stmt.AsColumns) != 0 {
			t.Fatalf("columns=%d asColumns=%v", len(stmt.Columns), stmt.AsColumns)
		}
	})
	t.Run("graph kind", func(t *testing.T) {
		stmt, ok := parseOne(t, keywords.DialectSQLServer, "CREATE TABLE g (id int) AS NODE").(*ast.CreateTableStatement)
		if !ok {
			t.Fatal("not a CreateTableStatement")
		}
		if stmt.GraphKind != "NODE" || stmt.AsQuery != nil {
			t.Fatalf("GraphKind=%q AsQuery=%v", stmt.GraphKind, stmt.AsQuery)
		}
	})
	t.Run("subpartitions", func(t *testing.T) {
		stmt, ok := parseOne(t, keywords.DialectMySQL,
			"CREATE TABLE t (a INT) PARTITION BY RANGE (a) SUBPARTITION BY KEY (a) SUBPARTITIONS 3 (PARTITION p0 VALUES LESS THAN (1) (SUBPARTITION s0, SUBPARTITION s1))").(*ast.CreateTableStatement)
		if !ok {
			t.Fatal("not a CreateTableStatement")
		}
		if stmt.PartitionBy == nil || stmt.PartitionBy.Sub == nil || stmt.PartitionBy.Sub.Type != "KEY" || stmt.PartitionBy.Sub.Partitions == nil {
			t.Fatalf("PartitionBy = %+v", stmt.PartitionBy)
		}
		if len(stmt.Partitions) != 1 || len(stmt.Partitions[0].SubPartitions) != 2 || stmt.Partitions[0].SubPartitions[1].Name != "s1" {
			t.Fatalf("Partitions = %+v", stmt.Partitions)
		}
	})
	t.Run("index kind and options", func(t *testing.T) {
		stmt, ok := parseOne(t, keywords.DialectSQLServer, "CREATE CLUSTERED COLUMNSTORE INDEX cci ON t ON [PRIMARY]").(*ast.CreateIndexStatement)
		if !ok {
			t.Fatal("not a CreateIndexStatement")
		}
		if stmt.Kind != "CLUSTERED COLUMNSTORE" || len(stmt.Columns) != 0 || len(stmt.Options) != 1 ||
			stmt.Options[0].Name != "ON" || stmt.Options[0].Value != "[PRIMARY]" {
			t.Fatalf("kind=%q columns=%d options=%+v", stmt.Kind, len(stmt.Columns), stmt.Options)
		}
	})
}

// TestCreateTableTrailingClauses_Gating checks the dialect gates: SQL Server
// filegroups and graph tables are not read in other dialects, and a column
// list that carries types is still a column list.
func TestCreateTableTrailingClauses_Gating(t *testing.T) {
	for _, tc := range []struct {
		d   keywords.SQLDialect
		sql string
	}{
		{keywords.DialectPostgreSQL, "CREATE TABLE t (a INT) ON [PRIMARY]"},
		{keywords.DialectMySQL, "CREATE TABLE t (a INT) AS NODE"},
		{keywords.DialectOracle, "CREATE TABLE t (a INT) TEXTIMAGE_ON x"},
		{keywords.DialectSQLServer, "CREATE TABLE t (a INT) ON"},
		{keywords.DialectOracle, "CREATE TABLE t (a CLOB) LOB (a) STORE"},
		{keywords.DialectOracle, "CREATE TABLE t (a NUMBER) STORAGE (INITIAL 64K"},
		{keywords.DialectOracle, "CREATE TABLE t (a NUMBER) COMPRESS FOR"},
		{keywords.DialectGeneric, "CREATE TABLE t (a, b)"},
	} {
		if _, err := gosqlx.ParseWithDialect(tc.sql, tc.d); err == nil {
			t.Errorf("%s: %q parsed, want an error", tc.d, tc.sql)
		}
	}
}

// TestCreateTableTrailingClauses_UnsafeText checks that option text a
// hand-built AST holds is not written unless it is a closed, comment-free
// clause.
func TestCreateTableTrailingClauses_UnsafeText(t *testing.T) {
	for _, v := range []string{"", "(a); DROP TABLE x", "(a) -- c", "(a /* c */)", "((a)", "(a))", "('x)", "[x"} {
		if ast.RawClauseIsSafe(v) {
			t.Errorf("RawClauseIsSafe(%q) = true", v)
		}
	}
	for _, v := range []string{"[PRIMARY]", "ps(a)", "(INITIAL 64K NEXT 1M)", "('a;b.csv')", `("x y")`, "FOR OLTP"} {
		if !ast.RawClauseIsSafe(v) {
			t.Errorf("RawClauseIsSafe(%q) = false", v)
		}
	}
	stmt := &ast.CreateTableStatement{Name: "t", Columns: []ast.ColumnDef{{Name: "a", Type: "INT"}}}
	stmt.Options = []ast.TableOption{{Name: "STORAGE", Form: ast.TableOptionText, Value: "(x); DROP TABLE y"}}
	if got, want := stmt.SQL(), "CREATE TABLE t (a INT)"; got != want {
		t.Errorf("SQL() = %q, want %q", got, want)
	}
}

// TestCreateTableGenericLikeColumnParity pins that a column called like keeps
// parsing under the generic dialect while LIKE source_table is an element.
func TestCreateTableGenericLikeColumnParity(t *testing.T) {
	columns := []string{
		"CREATE TABLE t (like INT, b int)",
		"CREATE TABLE t (like TEXT NOT NULL)",
		"CREATE TABLE t (like text)",
		"CREATE TABLE t (a int, like VARCHAR(10) DEFAULT 'x')",
	}
	for _, sql := range columns {
		stmt, ok := parseOne(t, keywords.DialectGeneric, sql).(*ast.CreateTableStatement)
		if !ok {
			t.Fatalf("%s: not a CreateTableStatement", sql)
		}
		if len(stmt.Constraints) != 0 {
			t.Errorf("%s: read as a LIKE element: %+v", sql, stmt.Constraints)
		}
	}
	elements := []string{
		"CREATE TABLE t (LIKE s)",
		"CREATE TABLE t (LIKE sch.s)",
		"CREATE TABLE t (LIKE int INCLUDING ALL)",
	}
	for _, sql := range elements {
		stmt, ok := parseOne(t, keywords.DialectGeneric, sql).(*ast.CreateTableStatement)
		if !ok {
			t.Fatalf("%s: not a CreateTableStatement", sql)
		}
		if len(stmt.Constraints) != 1 || stmt.Constraints[0].Type != "LIKE" {
			t.Errorf("%s: want one LIKE element, got %+v", sql, stmt.Constraints)
		}
	}
}

// TestTableOptionTextNeverDropped pins that option text the renderer cannot
// write is a parse error, and that closed word sets and filegroup names are
// not looser than the engine grammars.
func TestTableOptionTextNeverDropped(t *testing.T) {
	bad := []struct {
		d   keywords.SQLDialect
		sql string
	}{
		{keywords.DialectRedshift, "CREATE TABLE t (a int) DISTKEY(a#)"},
		{keywords.DialectPostgreSQL, "CREATE TABLE t (a int) STORAGE (x a # b)"},
		{keywords.DialectOracle, "CREATE TABLE t (a int) ROW STORE COMPRESS ADVANCED ADVANCED"},
		{keywords.DialectSQLServer, "CREATE TABLE t (a int) ON a ON b"},
		{keywords.DialectSQLServer, "CREATE TABLE t (a int) ON 'x'"},
	}
	for _, tc := range bad {
		if _, err := gosqlx.ParseWithDialect(tc.sql, tc.d); err == nil {
			t.Errorf("%s accepted: %s", tc.d, tc.sql)
		}
	}
}
