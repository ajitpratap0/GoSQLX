// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// The typed forms of formerly verbatim statements (#1047) stay as written
// for their own dialect and are refused, naming the statement, for any other
// known target. Before #1047 CREATE TASK reached PostgreSQL unchanged, and
// COPY INTO, materialized view logs and ALTER ... COMPILE failed only in the
// final re-parse.
func TestTranspileTypedUtilityStatements(t *testing.T) {
	tests := []struct {
		name     string
		sql      string
		from, to keywords.SQLDialect
		refusal  string // empty: the output is the input
	}{
		{"copy same dialect", "COPY INTO t FROM @s/p/ FILE_FORMAT = (TYPE = 'CSV') ON_ERROR = CONTINUE", sf, sf, ""},
		{"copy to postgres", "COPY INTO t FROM @s/p/ FILE_FORMAT = (TYPE = 'CSV')", sf, pg, "Snowflake COPY INTO"},
		{"copy location to mysql", "COPY INTO @s/out/ FROM (SELECT a FROM t)", sf, my, "Snowflake COPY INTO"},
		{"task same dialect", "CREATE OR REPLACE TASK tk WAREHOUSE = wh SCHEDULE = '5 MINUTE' AS INSERT INTO t SELECT 1", sf, sf, ""},
		{"task to postgres", "CREATE TASK tk WAREHOUSE = wh SCHEDULE = '5 MINUTE' AS INSERT INTO t SELECT 1", sf, pg, "Snowflake CREATE TASK"},
		{"task to clickhouse", "CREATE TASK tk AFTER a AS SELECT 1", sf, ch, "Snowflake CREATE TASK"},
		{"mview log same dialect", "CREATE MATERIALIZED VIEW LOG ON t WITH ROWID, SEQUENCE (a) INCLUDING NEW VALUES", ora, ora, ""},
		{"mview log to postgres", "CREATE MATERIALIZED VIEW LOG ON t WITH ROWID", ora, pg, "Oracle CREATE MATERIALIZED VIEW LOG"},
		{"drop mview log to sqlserver", "DROP MATERIALIZED VIEW LOG ON t", ora, ms, "Oracle DROP MATERIALIZED VIEW LOG"},
		{"compile same dialect", "ALTER PACKAGE p COMPILE BODY", ora, ora, ""},
		{"compile to postgres", "ALTER PACKAGE p COMPILE BODY", ora, pg, "Oracle ALTER PACKAGE ... COMPILE"},
		{"compile procedure to mysql", "ALTER PROCEDURE p COMPILE", ora, my, "Oracle ALTER PROCEDURE ... COMPILE"},
		{"pg trigger same dialect", "CREATE TRIGGER trg BEFORE UPDATE ON t FOR EACH ROW WHEN (OLD.a IS DISTINCT FROM NEW.a) EXECUTE FUNCTION touch()", pg, pg, ""},
		{"pg trigger to mysql", "CREATE TRIGGER trg BEFORE UPDATE ON t FOR EACH ROW EXECUTE FUNCTION touch()", pg, my, "CREATE TRIGGER"},
		{"mysql trigger to mariadb", "CREATE TRIGGER tr BEFORE INSERT ON t FOR EACH ROW SET NEW.a = 1", my, mar, ""},
		{"mysql trigger to postgres", "CREATE TRIGGER tr BEFORE INSERT ON t FOR EACH ROW SET NEW.a = 1", my, pg, "CREATE TRIGGER"},
		{"sqlite trigger same dialect", "CREATE TRIGGER trg AFTER INSERT ON t BEGIN UPDATE u SET n = n + 1; END", sl, sl, ""},
		{"oracle trigger same dialect", "CREATE OR REPLACE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW BEGIN :NEW.id := s.NEXTVAL; END;", ora, ora, ""},
		{"tsql trigger same dialect", "CREATE TRIGGER dbo.trg ON t AFTER INSERT AS BEGIN SET NOCOUNT ON; UPDATE t SET a = 1; END", ms, ms, ""},
		{"tsql trigger to postgres", "CREATE TRIGGER dbo.trg ON t AFTER INSERT AS UPDATE t SET a = 1", ms, pg, "CREATE TRIGGER"},
		// A generic target is written unchecked, as on main.
		{"task to generic", "CREATE TASK tk AS SELECT 1", sf, gen, ""},
		// Redshift and BigQuery have none of these statements; the verbatim
		// forms were refused for them as procedural units (checkStatementUnit),
		// and the typed forms are too. Redshift has no triggers.
		{"task to bigquery", "CREATE TASK tk WAREHOUSE = wh SCHEDULE = '5 MINUTE' AS INSERT INTO t SELECT 1", sf, bq, "Snowflake CREATE TASK"},
		{"compile to redshift", "ALTER PROCEDURE p COMPILE", ora, rs, "Oracle ALTER PROCEDURE ... COMPILE"},
		{"mview log to bigquery", "CREATE MATERIALIZED VIEW LOG ON t WITH ROWID", ora, bq, "Oracle CREATE MATERIALIZED VIEW LOG"},
		{"pg trigger to redshift", "CREATE TRIGGER trg BEFORE UPDATE ON t FOR EACH ROW EXECUTE FUNCTION touch()", pg, rs, "CREATE TRIGGER"},
		{"sqlite trigger to bigquery", "CREATE TRIGGER trg AFTER INSERT ON t BEGIN UPDATE u SET n = n + 1; END", sl, bq, "CREATE TRIGGER"},
		// Bind parameters inside a typed statement (#1043): kept as written
		// where the statement is kept (the same dialect, the same binding
		// family, a generic target), and the statement, not the parameter,
		// is refused elsewhere.
		{"copy bind same dialect", "COPY INTO t FROM (SELECT $1 FROM @s WHERE a = ?)", sf, sf, ""},
		{"copy numeric bind same dialect", "COPY INTO t FROM (SELECT $1 FROM @s WHERE a = :1)", sf, sf, ""},
		{"copy bind to generic", "COPY INTO t FROM (SELECT $1 FROM @s WHERE a = ?)", sf, gen, ""},
		{"copy bind to postgres", "COPY INTO t FROM (SELECT $1 FROM @s WHERE a = ?)", sf, pg, "Snowflake COPY INTO"},
		{"copy bind to redshift", "COPY INTO t FROM (SELECT $1 FROM @s WHERE a = ?)", sf, rs, "Snowflake COPY INTO"},
		{"task bind same dialect", "CREATE TASK tk AS INSERT INTO t VALUES (?)", sf, sf, ""},
		{"task bind to bigquery", "CREATE TASK tk AS INSERT INTO t VALUES (?)", sf, bq, "Snowflake CREATE TASK"},
		{"mysql trigger bind to mariadb", "CREATE TRIGGER tr BEFORE INSERT ON t FOR EACH ROW SET NEW.a = ?", my, mar, ""},
		{"sqlite trigger bind to oracle", "CREATE TRIGGER trg AFTER INSERT ON t BEGIN UPDATE u SET n = ? WHERE id = :id; END", sl, ora, "CREATE TRIGGER"},
		{"oracle trigger bind same dialect", "CREATE OR REPLACE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW BEGIN :NEW.id := :1; END;", ora, ora, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Transpile(tc.sql, tc.from, tc.to)
			if tc.refusal == "" {
				if err != nil {
					t.Fatalf("Transpile error: %v", err)
				}
				if got != tc.sql {
					t.Fatalf("Transpile = %q, want the input", got)
				}
				return
			}
			var uc *UnsupportedConstructError
			if !errors.As(err, &uc) {
				t.Fatalf("Transpile = %q, %v; want an UnsupportedConstructError", got, err)
			}
			if !strings.HasPrefix(uc.Construct, tc.refusal) {
				t.Fatalf("Construct = %q, want prefix %q", uc.Construct, tc.refusal)
			}
			if uc.Pos.Line != 1 || uc.Pos.Column != 1 {
				t.Fatalf("Pos = %+v, want the statement start", uc.Pos)
			}
		})
	}
}

// Oracle WHERE ROWNUM <= n (or < n) on a plain query block is a row limit;
// every target writes it as its own row limit. The translations were run on
// live engines against the Oracle source (#1047). Other uses of ROWNUM keep
// the refusal, because a row limit applies after GROUP BY, aggregation,
// DISTINCT and ORDER BY while ROWNUM applies before them.
func TestTranspileOracleRownumLimit(t *testing.T) {
	limit := []struct {
		name string
		sql  string
		want map[keywords.SQLDialect]string
	}{
		{"empty inclusive", "SELECT id FROM t WHERE ROWNUM <= 0", map[keywords.SQLDialect]string{pg: "SELECT id FROM t WHERE 1 = 0"}},
		{"empty exclusive", "SELECT id FROM t WHERE ROWNUM < 1", map[keywords.SQLDialect]string{pg: "SELECT id FROM t WHERE 1 = 0"}},
		{"two bounds", "SELECT id FROM t WHERE ROWNUM <= 3 AND ROWNUM <= 2", map[keywords.SQLDialect]string{pg: "SELECT id FROM t FETCH FIRST 2 ROWS ONLY"}},
		{"projected", "SELECT ROWNUM, id FROM t WHERE ROWNUM <= 3", map[keywords.SQLDialect]string{pg: "SELECT ROW_NUMBER() OVER (), id FROM t ORDER BY ROW_NUMBER() OVER () FETCH FIRST 3 ROWS ONLY"}},
		{"first", "SELECT id FROM t WHERE ROWNUM = 1", map[keywords.SQLDialect]string{pg: "SELECT id FROM t FETCH FIRST 1 ROW ONLY"}},
		{"le", "SELECT id FROM t WHERE ROWNUM <= 3", map[keywords.SQLDialect]string{
			pg:  "SELECT id FROM t FETCH FIRST 3 ROWS ONLY",
			my:  "SELECT id FROM t LIMIT 3",
			mar: "SELECT id FROM t LIMIT 3",
			sl:  "SELECT id FROM t LIMIT 3",
			ms:  "SELECT id FROM t ORDER BY (SELECT NULL) OFFSET 0 ROWS FETCH FIRST 3 ROWS ONLY",
			sf:  "SELECT id FROM t FETCH FIRST 3 ROWS ONLY",
			ch:  "SELECT id FROM t FETCH FIRST 3 ROWS ONLY",
		}},
		{"lt with other conjuncts", "SELECT id, UPPER(name) FROM t WHERE status = 'a' AND ROWNUM < 4", map[keywords.SQLDialect]string{
			pg: "SELECT id, UPPER(name) FROM t WHERE status = 'a' FETCH FIRST 3 ROWS ONLY",
			my: "SELECT id, UPPER(name) FROM t WHERE status = 'a' LIMIT 3",
		}},
		{"reversed in the middle", "SELECT id FROM t WHERE id > 2 AND 1 >= ROWNUM AND status = 'b'", map[keywords.SQLDialect]string{
			pg: "SELECT id FROM t WHERE id > 2 AND status = 'b' FETCH FIRST 1 ROW ONLY",
			sl: "SELECT id FROM t WHERE id > 2 AND status = 'b' LIMIT 1",
		}},
		{"join", "SELECT a.id FROM a JOIN b ON a.id = b.id WHERE ROWNUM <= 2", map[keywords.SQLDialect]string{
			pg: "SELECT a.id FROM a INNER JOIN b ON a.id = b.id FETCH FIRST 2 ROWS ONLY",
		}},
		// A CTE without ORDER BY is an unordered row source like a table;
		// an ordered CTE the root does not read does not matter (its ORDER BY
		// still gets the NULL placement rewrite, null_ordering.go).
		{"unordered cte", "WITH c AS (SELECT id FROM t), d AS (SELECT id FROM t ORDER BY id) SELECT id FROM c WHERE ROWNUM <= 2", map[keywords.SQLDialect]string{
			mar: "WITH c AS (SELECT id FROM t), d AS (SELECT id FROM t ORDER BY CASE WHEN id IS NULL THEN 1 ELSE 0 END, id) SELECT id FROM c LIMIT 2",
		}},
	}
	for _, tc := range limit {
		for to, want := range tc.want {
			t.Run(tc.name+"/"+string(to), func(t *testing.T) {
				got, err := Transpile(tc.sql, ora, to)
				if err != nil {
					t.Fatalf("Transpile error: %v", err)
				}
				if got != want {
					t.Fatalf("Transpile = %q, want %q", got, want)
				}
			})
		}
	}

	refused := []string{
		"SELECT COUNT(*) FROM t WHERE ROWNUM <= 3",
		"SELECT id FROM t WHERE ROWNUM <= 3 ORDER BY id",
		"SELECT DISTINCT a FROM t WHERE ROWNUM <= 3",
		"SELECT a FROM t WHERE ROWNUM <= 3 GROUP BY a",
		"SELECT ROW_NUMBER() OVER (ORDER BY a) FROM t WHERE ROWNUM <= 3",
		"SELECT my_agg(a) FROM t WHERE ROWNUM <= 3",
		"SELECT id + 1 FROM (SELECT id FROM t ORDER BY id) WHERE ROWNUM <= 3",
		// An ordered CTE is the same top-N idiom as an ordered derived table,
		// read directly, through a derived table or through another CTE.
		"WITH c AS (SELECT id FROM t ORDER BY id DESC) SELECT id FROM c WHERE ROWNUM <= 2",
		"WITH c AS (SELECT id FROM t ORDER BY id DESC) SELECT id FROM (SELECT id FROM c) x WHERE ROWNUM <= 2",
		"WITH c AS (SELECT id FROM t ORDER BY id DESC), d AS (SELECT id FROM c) SELECT id FROM d WHERE ROWNUM <= 2",
		"WITH c AS (SELECT id FROM t ORDER BY id DESC) SELECT u.id FROM u JOIN C ON u.id = C.id WHERE ROWNUM <= 2",
		"WITH c AS (SELECT id FROM t UNION ALL SELECT id FROM u ORDER BY 1) SELECT id FROM c WHERE ROWNUM <= 2",
		"SELECT id FROM t WHERE ROWNUM <= 3 OR id = 1",
		"SELECT id FROM t WHERE ROWNUM <= 3 FOR UPDATE",
		"SELECT id FROM t WHERE ROWNUM <= 3 UNION SELECT id FROM u",
		"SELECT id FROM t WHERE id IN (SELECT id FROM u WHERE ROWNUM <= 3)",
		"UPDATE t SET a = 1 WHERE ROWNUM <= 3",
	}
	for _, sql := range refused {
		t.Run("refused/"+sql, func(t *testing.T) {
			got, err := Transpile(sql, ora, pg)
			var uc *UnsupportedConstructError
			if !errors.As(err, &uc) || !strings.Contains(uc.Construct, "ROWNUM") {
				t.Fatalf("Transpile = %q, %v; want a ROWNUM refusal", got, err)
			}
		})
	}

	// Same dialect: written as the source has it.
	const src = "SELECT id FROM t WHERE ROWNUM <= 3"
	if got, err := Transpile(src, ora, ora); err != nil || got != src {
		t.Fatalf("Transpile(oracle->oracle) = %q, %v", got, err)
	}
	// A quoted "ROWNUM" is a column, not the pseudo-column.
	if got, err := Transpile(`SELECT id FROM t WHERE "ROWNUM" <= 3`, ora, pg); err != nil || strings.Contains(got, "FETCH") {
		t.Fatalf(`Transpile("ROWNUM" column) = %q, %v`, got, err)
	}
}

// rownumToFetch leaves a hierarchical query alone: ROWNUM there numbers rows
// in hierarchy order. (Every target refuses CONNECT BY itself, so this is
// not reachable through Transpile today.)
func TestRownumToFetchSkipsConnectBy(t *testing.T) {
	for _, sql := range []string{
		"SELECT id FROM t WHERE ROWNUM <= 3 START WITH id = 1 CONNECT BY PRIOR id = parent",
		"SELECT id FROM t WHERE ROWNUM <= 3 FOR UPDATE",
	} {
		tree, err := parser.ParseWithDialect(sql, ora)
		if err != nil {
			t.Fatalf("parse %q: %v", sql, err)
		}
		if rownumToFetch(tree.Statements[0]) {
			t.Errorf("rownumToFetch(%q) rewrote the query", sql)
		}
		ast.ReleaseAST(tree)
	}
	for _, sql := range []string{
		"SELECT id FROM t WHERE ROWNUM <= 3",
		// A recursive CTE reads itself: the ordered-source scan terminates.
		"WITH c (id) AS (SELECT 1 FROM dual UNION ALL SELECT id + 1 FROM c WHERE id < 5) SELECT id FROM c WHERE ROWNUM <= 3",
	} {
		tree, err := parser.ParseWithDialect(sql, ora)
		if err != nil {
			t.Fatalf("parse %q: %v", sql, err)
		}
		if !rownumToFetch(tree.Statements[0]) {
			t.Errorf("rownumToFetch(%q) did not rewrite the query", sql)
		}
		ast.ReleaseAST(tree)
	}
}

// MySQL, MariaDB and SQL Server reject a derived table without an alias
// (checked on the live engines, #1047: the ROWNUM translation made such
// queries reach them), so it gets one; the other targets accept it.
func TestTranspileDerivedTableAlias(t *testing.T) {
	const sql = "SELECT * FROM (SELECT a FROM t) WHERE a > 1"
	for _, to := range []keywords.SQLDialect{my, mar, ms} {
		const want = "SELECT * FROM (SELECT a FROM t) derived_1 WHERE a > 1"
		if got, err := Transpile(sql, ora, to); err != nil || got != want {
			t.Errorf("Transpile(oracle->%s) = %q, %v; want %q", to, got, err, want)
		}
	}
	for _, to := range []keywords.SQLDialect{pg, sl, sf, ch} {
		if got, err := Transpile(sql, ora, to); err != nil || got != sql {
			t.Errorf("Transpile(oracle->%s) = %q, %v; want the input", to, got, err)
		}
	}
	if got, err := Transpile("SELECT * FROM (SELECT a FROM t) x WHERE a > 1", ora, my); err != nil || got != "SELECT * FROM (SELECT a FROM t) x WHERE a > 1" {
		t.Errorf("aliased derived table = %q, %v", got, err)
	}
}
