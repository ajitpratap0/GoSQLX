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

package lsp

import (
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"strings"
	"testing"
)

// Each | marks the start of an occurrence of the same symbol. Check both
// cursor boundaries and ensure no additional identifier got bound.
func TestSymbolOccurrences(t *testing.T) {
	for _, tc := range []struct {
		d    keywords.SQLDialect
		kind symbolKind
		sql  string
	}{
		{"postgresql", cteKind, "WITH RECURSIVE |r(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM |r) SEARCH DEPTH FIRST BY n SET ord CYCLE n SET seen USING path SELECT * FROM |r"},
		{"sqlserver", cteKind, "WITH |r AS (SELECT * FROM users) UPDATE |r SET id=1"},
		{"postgresql", aliasKind, "SELECT u.id, (SELECT u.id FROM (a |u JOIN b ON |u.id=b.id) j) FROM users u"},
		{"generic", tableKind, "WITH users AS (SELECT * FROM |users) SELECT * FROM users"},
		{"postgresql", cteKind, "WITH |users AS (SELECT * FROM users), y AS (SELECT * FROM |users) SELECT |users.x FROM |users"},
		{"postgresql", cteKind, "WITH RECURSIVE x AS (SELECT * FROM |y), |y AS (SELECT * FROM |y) SELECT * FROM |y"},
		{"generic", cteKind, "WITH RECURSIVE x AS (SELECT * FROM |y), |y AS (SELECT * FROM x) SELECT * FROM |y"},
		{"bigquery", cteKind, "WITH RECURSIVE x AS (SELECT * FROM |y), |y AS (SELECT 1) SELECT * FROM |y"},
		{"sqlite", cteKind, "WITH x AS (SELECT * FROM |y), |y AS (SELECT * FROM |y) SELECT * FROM |y"},
		{"sqlserver", cteKind, "WITH |x AS (SELECT * FROM |x) SELECT * FROM |x"},
		{"oracle", cteKind, "WITH |x(a) AS (SELECT a FROM |x) SELECT * FROM |X"},
		{"snowflake", cteKind, "WITH |x AS (SELECT * FROM |x) SELECT * FROM |x"},
		{"mysql", cteKind, "WITH RECURSIVE a AS (SELECT * FROM b), |b AS (SELECT * FROM |b) SELECT * FROM |b"},
		{"generic", aliasKind, "SELECT |u.*, (SELECT |u.y FROM t p), (SELECT u.x FROM t u) FROM users |u"},
		{"generic", aliasKind, "SELECT |u.x FROM users AS |u UNION ALL SELECT u.y FROM other u"},
		{"generic", aliasKind, "SELECT x.a FROM a x EXCEPT SELECT |x.b FROM b |x INTERSECT SELECT x.c FROM c x MINUS SELECT x.d FROM d x"},
		{"bigquery", aliasKind, "SELECT * EXCEPT (extra), |u.x FROM users |u"},
		{"generic", tableKind, "SELECT a.x,b.x,|c.x FROM (a JOIN b ON a.id=b.id), |c"},
		{"generic", aliasKind, "SELECT |d.x FROM (SELECT x FROM t) AS |d"},
		{"generic", aliasKind, "SELECT |d.x FROM (VALUES(1),(2)) AS |d(x)"},
		{"postgresql", aliasKind, "SELECT |d.x FROM generate_series(1,5) AS |d(x)"},
		{"sqlserver", aliasKind, "SELECT |d.x FROM t CROSS APPLY fn(t.a) |d"},
		{"mariadb", tableKind, "REPLACE |t VALUES (1); REPLACE INTO |t VALUES (2); INSERT |t VALUES (3); INSERT INTO |t(a) VALUES (4)"},
		{"oracle", tableKind, "INSERT ALL INTO |t(a) VALUES(1) INTO |t(b) VALUES(2) SELECT * FROM dual"},
		{"sqlserver", aliasKind, "UPDATE |a SET x=1 FROM t |a WHERE |a.id=1"},
		{"mysql", aliasKind, "DELETE |a FROM t |a WHERE |a.id=1"},
		{"mysql", aliasKind, "DELETE FROM |a USING t |a WHERE |a.id=1"},
		{"sqlserver", aliasKind, "MERGE INTO target AS t USING source AS |s ON t.id=|s.id WHEN MATCHED THEN UPDATE SET x=|s.x WHEN NOT MATCHED THEN INSERT VALUES(|s.x) WHEN MATCHED THEN DELETE"},
		{"generic", tableKind, "CREATE TABLE |t(x INT); ALTER TABLE |t ADD y INT; TRUNCATE TABLE |t; DROP TABLE IF EXISTS |t"},
		{"generic", tableKind, "CREATE VIEW |v AS SELECT * FROM t; ALTER VIEW |v AS SELECT 1; DROP VIEW |v"},
		{"generic", tableKind, "CREATE INDEX ix ON |t(x); CREATE TRIGGER tr AFTER UPDATE ON |t FOR EACH ROW EXECUTE FUNCTION f(); CREATE TABLE c (id INT REFERENCES |t(id) ON DELETE CASCADE)"},
		{"snowflake", tableKind, "CREATE TABLE c LIKE |t; CREATE TABLE d CLONE |t; COMMENT ON TABLE |t IS 'a'; GRANT SELECT, UPDATE ON TABLE |t TO a"},
		{"sqlserver", tableKind, "SELECT * INTO |#tmp FROM t\nGO\nUPDATE t SET x=1 OUTPUT inserted.x INTO |#tmp\nSELECT * FROM |#tmp"},
		{"generic", tableKind, "SELECT * INTO |#tmp FROM t\nGO\nSELECT * FROM |#tmp"},
		{"sqlserver", aliasKind, "SELECT |a.x FROM t |a\nSELECT a.x FROM u a"},
		{"sqlserver", tableKind, "SELECT * FROM |t FOR UPDATE; CREATE TABLE z (a INT REFERENCES |t ON DELETE CASCADE); GRANT SELECT, INSERT, UPDATE, DELETE ON |t TO u"},
		{"mysql", tableKind, "INSERT INTO |t SELECT * FROM |t ON DUPLICATE KEY UPDATE x=1"},
		{"postgresql", tableKind, "INSERT INTO |t VALUES(1) ON CONFLICT DO UPDATE SET x=1; SELECT * FROM |t"},
		{"mysql", tableKind, "SELECT x INTO t FROM |t"},
		{"mariadb", tableKind, "SELECT x INTO t FROM |t"},
		{"oracle", tableKind, "SELECT x INTO t FROM |t"},
		{"generic", tableKind, "SELECT EXTRACT(year FROM t), TRIM(x FROM t), SUBSTRING(x FROM t) FROM |t WHERE z IS DISTINCT FROM t OR y IS NOT DISTINCT FROM t"},
		{"clickhouse", tableKind, "SELECT * FROM |t ARRAY JOIN t"},
		{"clickhouse", aliasKind, "SELECT |a.x FROM t FINAL |a"},
		{"mysql", aliasKind, "SELECT |a.x FROM t PARTITION(p0) |a"},
		{"sqlserver", aliasKind, "SELECT |a.x FROM t WITH (NOLOCK) AS |a"},
		{"sqlserver", aliasKind, "SELECT |a.x FROM t FOR SYSTEM_TIME AS OF '2020-01-01' |a"},
		{"snowflake", aliasKind, "SELECT |a.x FROM t AT (OFFSET => -1) |a"},
		{"snowflake", aliasKind, "SELECT |a.x FROM t BEFORE (STATEMENT => 'x') AS |a"},
		{"sqlserver", aliasKind, "SELECT |a.x FROM t PIVOT(SUM(x) FOR y IN (z)) AS |a"},
		{"generic", aliasKind, "SELECT |source.x FROM target AS |source"},
		{"generic", tableKind, "SELECT app.|users.x, |users.* FROM app.|users; SELECT * FROM db.app.|users; SELECT * FROM |users"},
		{"generic", tableKind, "SELECT * FROM app.users; SELECT * FROM other.users; SELECT * FROM |users"},
		{"generic", tableKind, "SELECT users.x, u.x FROM |users u"},
		{"postgresql", tableKind, "SELECT * FROM |users; SELECT * FROM |\"users\"; SELECT * FROM \"Users\""},
		{"oracle", tableKind, "SELECT * FROM |users; SELECT * FROM |\"USERS\"; SELECT * FROM \"users\""},
		{"snowflake", tableKind, "SELECT * FROM |users; SELECT * FROM |\"USERS\"; SELECT * FROM \"users\""},
		{"clickhouse", tableKind, "SELECT * FROM |users; SELECT * FROM Users; SELECT * FROM |`users`"},
		{"sqlserver", tableKind, "SELECT * FROM |[Users]; SELECT * FROM |USERS"},
		{"redshift", tableKind, "SELECT * FROM |\"Users\"; SELECT * FROM |users"},
		{"bigquery", tableKind, "SELECT |t.x FROM `p.d.|t`"},
		{"bigquery", tableKind, "SELECT * FROM |\"Users\"; SELECT * FROM |users"},
		{"generic", tableKind, "SELECT * FROM /* FROM t */ |t -- JOIN t"},
		{"duckdb", tableKind, "FROM |t; FROM |t SELECT a, t WHERE |t.b > 1; EXPLAIN FROM |t; CREATE TABLE u AS FROM |t"},
		{"duckdb", aliasKind, "SELECT |o.a FROM (FROM t SELECT a, b) |o JOIN u ON |o.a = u.a"},
		{"duckdb", tableKind, "SELECT a FROM u UNION ALL BY NAME SELECT a FROM |t; FROM u UNION BY NAME FROM |t"},
		{"duckdb", cteKind, "WITH RECURSIVE |r(a, n) USING KEY (a) AS (SELECT 1, 0 UNION SELECT a, n + 1 FROM |r) FROM |r"},
		{"duckdb", cteKind, "WITH |c AS (FROM t) PIVOT |c ON x USING sum(y), max(z)"},
		{"duckdb", tableKind, "PIVOT |t ON x; UNPIVOT |t ON a, b INTO NAME n VALUE v; CREATE TABLE p AS PIVOT |t ON x; SELECT * FROM (PIVOT |t ON x)"},
		{"duckdb", aliasKind, "SELECT |o.a FROM |o: orders, u: users WHERE |o.id = u.id"},
		{"duckdb", tableKind, "SELECT * FROM o: |orders, |orders"},
		{"duckdb", tableKind, "SELECT * FROM a JOIN b ON a.x IN [b.y, t], |t"},
		{"duckdb", tableKind, "SELECT trim(FROM t) FROM |t"},
	} {
		t.Run(string(tc.d)+"/"+tc.sql, func(t *testing.T) {
			parts := strings.Split(tc.sql, "|")
			r := resolveSymbols(strings.Join(parts, ""), tc.d)
			s := r.lookup(len(parts[0]))
			if s == nil || s.kind != tc.kind || len(s.occurrences) != len(parts)-1 {
				t.Fatalf("want %d %s, got %+v", len(parts)-1, tc.kind, s)
			}
			offset := 0
			for i, o := range s.occurrences {
				offset += len(parts[i])
				if o.start != offset || r.lookup(o.end) != s {
					t.Fatalf("want start %d, got %+v", offset, o)
				}
			}
		})
	}
}

// DuckDB can name a table where navigation does not follow it. A rename
// must be refused there, because it would miss that use.
func TestDuckDBRenameRefused(t *testing.T) {
	for _, sql := range []string{
		"SELECT * FROM t; SELECT * FROM (DESCRIBE t)",
		"SELECT * FROM t; SELECT * FROM (SUMMARIZE t)",
		"SELECT * FROM t; SUMMARIZE t",
		"SELECT * FROM t; SELECT * FROM query_table('t')",
		"SELECT * FROM t; SELECT * FROM query_table(['t', 'u'])",
		"SELECT * FROM t; COPY t TO 't.csv'",
		"SELECT * FROM t; CREATE MACRO m() AS TABLE SELECT * FROM t",
	} {
		if _, err := parseForDialect(sql, "duckdb"); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		r := resolveSymbols(sql, "duckdb")
		s := r.lookup(len("SELECT * FROM "))
		if s == nil {
			t.Fatalf("%s: no symbol", sql)
		}
		if _, err := r.rename(s, "fresh", true); err == nil {
			t.Errorf("%s: rename was not refused", sql)
		}
	}
}

func TestSymbolsGiveUp(t *testing.T) {
	for _, sql := range []string{"SELECT * FROM t WHERE x='", "SELECT * FROM t WHERE " + strings.Repeat("(", 501) + "1" + strings.Repeat(")", 501)} {
		if len(resolveSymbols(sql, "generic").symbols) != 0 {
			t.Fatal("expected no symbols")
		}
	}
}

func TestFlatWithRecovery(t *testing.T) {
	// Invalid clauses in a SELECT list cannot introduce hundreds of
	// sibling scopes. A following statement must still resolve normally.
	for _, head := range []string{"SELECT 1", "INSERT INTO t SELECT 1"} {
		sql := head + strings.Repeat(" AS WITH c AS (SELECT * FROM missing)", 1000) + "; SELECT a.id FROM users a"
		r := resolveSymbols(sql, "generic")
		count := 0
		for _, sym := range r.symbols {
			if sym.kind == cteKind {
				count++
			}
		}
		if count > 1 || r.lookup(len(sql)) == nil {
			t.Fatalf("%d CTEs, trailing alias %v", count, r.lookup(len(sql)))
		}
	}
}

func FuzzResolveSymbols(f *testing.F) {
	for _, seed := range []string{"SELECT a.x FROM t a", "WITH x AS (SELECT * FROM t) SELECT * FROM x", "SELECT * FROM t FOR SYSTEM_TIME", "SELECT * FROM (", "\xff"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, sql string) {
		for _, d := range []keywords.SQLDialect{"generic", "sqlserver", "bigquery", "clickhouse", "snowflake", "duckdb"} {
			r := resolveSymbols(sql, d)
			for _, s := range r.symbols {
				for _, o := range s.occurrences {
					_ = sql[o.start:o.end]
				}
			}
		}
	})
}

func TestParenthesesRecoverPerStatement(t *testing.T) {
	for _, fragment := range []string{"SELECT (id FROM broken", "SELECT id) FROM broken", "SELECT " + strings.Repeat("(", 501) + "id" + strings.Repeat(")", 501) + " FROM broken"} {
		for _, sep := range []string{";", "\nGO\n"} {
			sql := "SELECT * FROM users" + sep + fragment + sep + "SELECT * FROM users"
			r := resolveSymbols(sql, "generic")
			sym := r.lookup(len(sql))
			if sym == nil || len(sym.occurrences) != 2 || len(r.symbols) != 1 || sym.unsure != 0 {
				t.Fatalf("bad recovery: %+v", sym)
			}
		}
	}
}
