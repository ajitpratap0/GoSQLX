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
	"slices"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// metaCase pins ExtractMetadata for one statement. A nil want slice means
// "nothing", so every case states all three outputs.
type metaCase struct {
	name      string
	dialect   keywords.SQLDialect
	sql       string
	tables    []string
	columns   []string
	functions []string
}

func runMetaCases(t *testing.T, cases []metaCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree, err := ParseWithDialect(tc.sql, tc.dialect)
			if err != nil {
				t.Fatalf("parse %q: %v", tc.sql, err)
			}
			m := ExtractMetadata(tree)
			check := func(kind string, got, want []string) {
				if len(got) == 0 && len(want) == 0 {
					return
				}
				if !slices.Equal(got, want) {
					t.Errorf("%s of %q = %v, want %v", kind, tc.sql, got, want)
				}
			}
			check("tables", m.Tables, tc.tables)
			check("columns", m.Columns, tc.columns)
			check("functions", m.Functions, tc.functions)
			// The single-purpose extractors agree with ExtractMetadata.
			check("ExtractTables", ExtractTables(tree), tc.tables)
			check("ExtractColumns", ExtractColumns(tree), tc.columns)
			check("ExtractFunctions", ExtractFunctions(tree), tc.functions)
		})
	}
}

func TestExtractMetadata_StatementTargets(t *testing.T) {
	const (
		ansi   = keywords.DialectGeneric
		pg     = keywords.DialectPostgreSQL
		mysql  = keywords.DialectMySQL
		sqlite = keywords.DialectSQLite
		oracle = keywords.DialectOracle
		ch     = keywords.DialectClickHouse
	)
	runMetaCases(t, []metaCase{
		{"merge", ansi, "MERGE INTO inventory i USING shipments s ON i.sku = s.sku WHEN MATCHED THEN UPDATE SET qty = i.qty + s.qty WHEN NOT MATCHED THEN INSERT (sku, qty) VALUES (s.sku, s.qty)",
			[]string{"inventory", "shipments"}, []string{"qty", "sku"}, nil},
		{"merge subquery source", pg, "MERGE INTO customer_account ca USING (SELECT customer_id, sum(amount) AS amount FROM recent_txns GROUP BY customer_id) t ON ca.customer_id = t.customer_id WHEN MATCHED THEN UPDATE SET balance = balance + t.amount",
			[]string{"customer_account", "recent_txns"}, []string{"amount", "balance", "customer_id"}, []string{"sum"}},
		{"oracle merge", oracle, "MERGE INTO t USING s ON (t.id = s.id) WHEN MATCHED THEN UPDATE SET t.v = s.v WHEN NOT MATCHED THEN INSERT (id, v) VALUES (s.id, s.v)",
			[]string{"s", "t"}, []string{"id", "v"}, nil},
		{"oracle insert all", oracle, "INSERT ALL INTO t1 (a) VALUES (1) INTO t2 (b) VALUES (2) SELECT * FROM dual",
			[]string{"dual", "t1", "t2"}, []string{"a", "b"}, nil},
		{"oracle insert first", oracle, "INSERT FIRST WHEN x > 1 THEN INTO t1 (a) VALUES (x) ELSE INTO t2 (a) VALUES (x) SELECT x FROM src",
			[]string{"src", "t1", "t2"}, []string{"a", "x"}, nil},
		{"mysql replace values", mysql, "REPLACE INTO t (a, b) VALUES (1, 2)",
			[]string{"t"}, []string{"a", "b"}, nil},
		{"mysql replace select", mysql, "REPLACE INTO c (k) SELECT k FROM config",
			[]string{"c", "config"}, []string{"k"}, nil},
		{"sqlite replace", sqlite, "REPLACE INTO t (a) VALUES (1)",
			[]string{"t"}, []string{"a"}, nil},
		{"create index", ansi, "CREATE INDEX i ON orders (c)",
			[]string{"orders"}, nil, nil},
		{"alter table", ansi, "ALTER TABLE customers ADD COLUMN p INT",
			[]string{"customers"}, nil, nil},
		{"oracle alter table", oracle, "ALTER TABLE emp ADD (c NUMBER)",
			[]string{"emp"}, nil, nil},
		{"drop tables", ansi, "DROP TABLE a, b",
			[]string{"a", "b"}, nil, nil},
		{"drop view", ansi, "DROP VIEW v",
			[]string{"v"}, nil, nil},
		{"drop index on table", mysql, "DROP INDEX i ON t",
			[]string{"t"}, nil, nil},
		{"drop index without table", pg, "DROP INDEX ix", nil, nil, nil},
		{"truncate", ansi, "TRUNCATE TABLE a, b",
			[]string{"a", "b"}, nil, nil},
		{"create table", mysql, "CREATE TABLE t (a INT)",
			[]string{"t"}, nil, nil},
		{"create table as select", ansi, "CREATE TABLE n AS SELECT a FROM t",
			[]string{"n", "t"}, []string{"a"}, nil},
		{"create table like", mysql, "CREATE TABLE c LIKE src",
			[]string{"c", "src"}, nil, nil},
		{"create table foreign key", ansi, "CREATE TABLE t2 (id INT REFERENCES parent(id))",
			[]string{"parent", "t2"}, nil, nil},
		{"create view", ansi, "CREATE VIEW v AS SELECT a FROM t",
			[]string{"t", "v"}, []string{"a"}, nil},
		{"clickhouse alter update", ch, "ALTER TABLE t UPDATE a = 1 WHERE b = 2",
			[]string{"t"}, []string{"a", "b"}, nil},
		{"clickhouse alter delete", ch, "ALTER TABLE t DELETE WHERE b = 2",
			[]string{"t"}, []string{"b"}, nil},
	})
}

func TestExtractMetadata_CTENamesAreNotTables(t *testing.T) {
	const (
		ansi   = keywords.DialectGeneric
		mysql  = keywords.DialectMySQL
		sqlite = keywords.DialectSQLite
		snow   = keywords.DialectSnowflake
	)
	runMetaCases(t, []metaCase{
		{"select", ansi, "WITH x AS (SELECT id FROM a) SELECT id FROM x",
			[]string{"a"}, []string{"id"}, nil},
		{"snowflake", snow, "WITH x AS (SELECT id FROM a) SELECT id FROM x",
			[]string{"a"}, []string{"id"}, nil},
		{"sqlite", sqlite, "WITH c AS (SELECT 1) SELECT * FROM c", nil, nil, nil},
		{"mysql recursive", mysql, "WITH RECURSIVE seq AS (SELECT 1 AS n UNION ALL SELECT n + 1 FROM seq WHERE n < 5) SELECT n FROM seq",
			nil, []string{"n"}, nil},
		{"recursive without keyword", keywords.DialectOracle, "WITH t (n) AS (SELECT 1 FROM dual UNION ALL SELECT n + 1 FROM t WHERE n < 5) SELECT n FROM t",
			[]string{"dual"}, []string{"n"}, nil},
		{"later CTE sees earlier", ansi, "WITH a AS (SELECT 1 AS x), b AS (SELECT x FROM a) SELECT x FROM b JOIN real_t ON real_t.x = b.x",
			[]string{"real_t"}, []string{"x"}, nil},
		{"earlier CTE does not see later", ansi, "WITH a AS (SELECT x FROM b), b AS (SELECT 1 AS x) SELECT x FROM a",
			[]string{"b"}, []string{"x"}, nil},
		{"set operation arms", ansi, "WITH x AS (SELECT 1 AS a) SELECT a FROM x UNION ALL SELECT a FROM x",
			nil, []string{"a"}, nil},
		{"schema qualified is a table", ansi, "WITH x AS (SELECT 1) SELECT * FROM s.x",
			[]string{"s.x"}, nil, nil},
		{"scope ends with its statement", ansi, "SELECT * FROM (WITH x AS (SELECT 1 AS a) SELECT a FROM x) d JOIN x ON d.a = x.a",
			[]string{"x"}, []string{"a"}, nil},
		{"CTE name case folds", ansi, "WITH Cte AS (SELECT 1) SELECT * FROM cte", nil, nil, nil},
		{"insert from CTE", ansi, "WITH x AS (SELECT a FROM src) INSERT INTO dst (a) SELECT a FROM x",
			[]string{"dst", "src"}, []string{"a"}, nil},
		{"delete using CTE", keywords.DialectPostgreSQL, "WITH old AS (SELECT id FROM log) DELETE FROM t USING old WHERE t.id = old.id",
			[]string{"log", "t"}, []string{"id"}, nil},
		{"non-recursive CTE reads the base table of its name", mysql, "WITH o AS (SELECT * FROM o WHERE x > 1) SELECT * FROM o",
			[]string{"o"}, []string{"x"}, nil},
		{"plain SELECT CTE naming itself", ansi, "WITH t AS (SELECT a FROM t) SELECT a FROM t",
			[]string{"t"}, []string{"a"}, nil},
		{"clickhouse scalar WITH", keywords.DialectClickHouse, "WITH 1 AS x SELECT x + a FROM t",
			[]string{"t"}, []string{"a"}, nil},
	})
}

func TestExtractMetadata_TableFunctionsAreFunctions(t *testing.T) {
	const (
		pg     = keywords.DialectPostgreSQL
		sqlite = keywords.DialectSQLite
		oracle = keywords.DialectOracle
		snow   = keywords.DialectSnowflake
		mysql  = keywords.DialectMySQL
		ch     = keywords.DialectClickHouse
	)
	runMetaCases(t, []metaCase{
		{"generate_series", pg, "SELECT * FROM generate_series(1, 10) g(n) JOIN t ON t.a = g.n",
			[]string{"t"}, []string{"a", "n"}, []string{"generate_series"}},
		{"generate_series alias column", pg, "SELECT i FROM generate_series(1, 10) AS i",
			nil, []string{"i"}, []string{"generate_series"}},
		{"unnest", pg, "SELECT * FROM unnest(ARRAY[1, 2]) AS u(x)",
			nil, nil, []string{"unnest"}},
		{"json_each", sqlite, "SELECT j.value FROM t, json_each(t.doc) j",
			[]string{"t"}, []string{"doc", "value"}, []string{"json_each"}},
		{"oracle TABLE", oracle, "SELECT * FROM TABLE(f(1))",
			nil, nil, []string{"f"}},
		{"oracle JSON_TABLE", oracle, "SELECT jt.* FROM JSON_TABLE(doc, '$' COLUMNS (a NUMBER PATH '$.a')) jt",
			nil, []string{"doc"}, []string{"JSON_TABLE"}},
		{"mysql JSON_TABLE", mysql, "SELECT jt.* FROM JSON_TABLE(doc, '$[*]' COLUMNS (a INT PATH '$.a')) jt",
			nil, []string{"doc"}, []string{"JSON_TABLE"}},
		{"snowflake FLATTEN", snow, "SELECT f.value FROM t, LATERAL FLATTEN(input => t.arr) f",
			[]string{"t"}, []string{"arr", "value"}, []string{"FLATTEN"}},
		{"snowflake GENERATOR", snow, "SELECT seq4() FROM TABLE(GENERATOR(ROWCOUNT => 10))",
			nil, nil, []string{"GENERATOR", "seq4"}},
		{"clickhouse remote", ch, "SELECT * FROM remote('host', db, tbl)",
			[]string{"db.tbl"}, nil, []string{"remote"}},
		{"clickhouse remote single name", ch, "SELECT * FROM remote('host', db.tbl)",
			[]string{"db.tbl"}, nil, []string{"remote"}},
		{"clickhouse cluster", ch, "SELECT a FROM cluster('c', db.tbl)",
			[]string{"db.tbl"}, []string{"a"}, []string{"cluster"}},
		{"clickhouse s3", ch, "SELECT * FROM s3('url', 'k', 'v')",
			nil, nil, []string{"s3"}},
	})
}

func TestExtractMetadata_KeywordsAreNotColumns(t *testing.T) {
	const (
		pg     = keywords.DialectPostgreSQL
		oracle = keywords.DialectOracle
		mysql  = keywords.DialectMySQL
		tsql   = keywords.DialectSQLServer
		bq     = keywords.DialectBigQuery
	)
	runMetaCases(t, []metaCase{
		{"CURRENT_TIMESTAMP", mysql, "SELECT CURRENT_TIMESTAMP, CURRENT_DATE FROM t WHERE a = CURRENT_TIMESTAMP",
			[]string{"t"}, []string{"a"}, nil},
		{"quoted niladic name is a column", pg, `SELECT "CURRENT_TIMESTAMP" FROM t`,
			[]string{"t"}, []string{"CURRENT_TIMESTAMP"}, nil},
		{"SYSDATE ROWNUM NEXTVAL", oracle, "SELECT seq.NEXTVAL, SYSDATE, ROWNUM FROM t",
			[]string{"t"}, nil, nil},
		{"LEVEL under CONNECT BY", oracle, "SELECT LEVEL FROM dual CONNECT BY LEVEL <= 3",
			[]string{"dual"}, nil, nil},
		{"LEVEL elsewhere is a column", pg, "SELECT level FROM emp",
			[]string{"emp"}, []string{"level"}, nil},
		{"DATEPART unit", tsql, "SELECT DATEPART(day, d), DATEADD(month, 1, d), DATEDIFF(year, a, b) FROM t",
			[]string{"t"}, []string{"a", "b", "d"}, []string{"DATEADD", "DATEDIFF", "DATEPART"}},
		{"BigQuery trailing unit", bq, "SELECT DATE_TRUNC(d, MONTH) FROM t",
			[]string{"t"}, []string{"d"}, []string{"DATE_TRUNC"}},
		{"unit name outside a date function is a column", pg, "SELECT day FROM t WHERE coalesce(day, 1) > 0",
			[]string{"t"}, []string{"day"}, []string{"coalesce"}},
		{"CONVERT leading type", tsql, "SELECT CONVERT(INT, x), TRY_CONVERT(DATE, y) FROM t",
			[]string{"t"}, []string{"x", "y"}, []string{"CONVERT", "TRY_CONVERT"}},
		{"CAST type and EXTRACT field", pg, "SELECT CAST(a AS INT), EXTRACT(YEAR FROM d) FROM t",
			[]string{"t"}, []string{"a", "d"}, nil},
	})
}

func TestExtractMetadata_ClickHouseNames(t *testing.T) {
	const ch = keywords.DialectClickHouse
	runMetaCases(t, []metaCase{
		{"lambda parameter", ch, "SELECT arrayMap(x -> x + 1, arr) FROM t",
			[]string{"t"}, []string{"arr"}, []string{"arrayMap"}},
		{"lambda tuple parameters", ch, "SELECT arrayMap((x, y) -> x + y + z, a, b) FROM t",
			[]string{"t"}, []string{"a", "b", "z"}, []string{"arrayMap"}},
		{"ORDER BY ALL", ch, "SELECT a, b FROM t ORDER BY ALL",
			[]string{"t"}, []string{"a", "b"}, nil},
		{"tuple index", ch, "SELECT t.1 FROM t",
			[]string{"t"}, []string{"t"}, nil},
		{"alias reference in ORDER BY", ch, "SELECT lower(a) AS y, count() FROM t GROUP BY lower(a) ORDER BY y",
			[]string{"t"}, []string{"a"}, []string{"count", "lower"}},
		{"engine arguments", ch, "CREATE TABLE t (a Int32) ENGINE = Distributed(cl, db, tb, rand())",
			[]string{"t"}, nil, []string{"rand"}},
		{"MergeTree family engine arguments are columns", ch, "CREATE TABLE t (id UInt64, ver UInt32) ENGINE = ReplacingMergeTree(ver) ORDER BY id",
			[]string{"t"}, []string{"id", "ver"}, nil},
		{"lambda body with a subquery", ch, "SELECT arrayFilter(x -> x IN (SELECT id FROM u), arr) FROM s",
			[]string{"s", "u"}, []string{"arr", "id"}, []string{"arrayFilter"}},
		{"scalar WITH subquery", ch, "WITH (SELECT max(ts) FROM e) AS latest SELECT count() FROM e WHERE ts = latest",
			[]string{"e"}, []string{"ts"}, []string{"count", "max"}},
		{"engine and partition", ch, "CREATE TABLE t (a Int32) ENGINE = MergeTree() ORDER BY a PARTITION BY toYYYYMM(d)",
			[]string{"t"}, []string{"a", "d"}, []string{"toYYYYMM"}},
		{"function in ARRAY JOIN", ch, "SELECT a FROM t ARRAY JOIN arrayFilter(x -> x > 0, arr) AS y",
			[]string{"t"}, []string{"a", "arr"}, []string{"arrayFilter"}},
		{"function in WHERE after ARRAY JOIN", ch, "SELECT a FROM t ARRAY JOIN arr AS x WHERE toDate(d) > 1",
			[]string{"t"}, []string{"a", "arr", "d"}, []string{"toDate"}},
		{"SELECT star REPLACE", ch, "SELECT * REPLACE (lower(a) AS a) FROM t",
			[]string{"t"}, []string{"a"}, []string{"lower"}},
		{"WITH FILL STEP", ch, "SELECT a FROM t ORDER BY a WITH FILL STEP toInterval(1, 'day')",
			[]string{"t"}, []string{"a"}, []string{"toInterval"}},
		{"LIMIT BY", ch, "SELECT a FROM t ORDER BY a LIMIT 1 BY lower(b)",
			[]string{"t"}, []string{"a", "b"}, []string{"lower"}},
		{"PREWHERE", ch, "SELECT a FROM t PREWHERE lower(b) = 'x'",
			[]string{"t"}, []string{"a", "b"}, []string{"lower"}},
	})
}

func TestExtractMetadata_FunctionsInEveryClause(t *testing.T) {
	const snow = keywords.DialectSnowflake
	runMetaCases(t, []metaCase{
		{"QUALIFY", snow, "SELECT a FROM t QUALIFY row_number() OVER (PARTITION BY a ORDER BY b) = 1",
			[]string{"t"}, []string{"a", "b"}, []string{"row_number"}},
		{"JOIN ON", snow, "SELECT * FROM a JOIN b ON lower(a.x) = lower(b.x)",
			[]string{"a", "b"}, []string{"x"}, []string{"lower"}},
		{"DEFAULT in CREATE TABLE", keywords.DialectPostgreSQL, "CREATE TABLE t (c timestamp DEFAULT now())",
			[]string{"t"}, nil, []string{"now"}},
	})
}

// TestExtractTables_QualifiedNameContract pins what Tables holds for a
// schema-qualified table: the name as written, dot-joined. TablesQualified
// splits the same name into its parts.
func TestExtractTables_QualifiedNameContract(t *testing.T) {
	tree, err := ParseWithDialect("SELECT t.a FROM public.t AS t JOIN db.sch.u ON u.id = t.id", keywords.DialectPostgreSQL)
	if err != nil {
		t.Fatal(err)
	}
	m := ExtractMetadata(tree)
	if want := []string{"db.sch.u", "public.t"}; !slices.Equal(m.Tables, want) {
		t.Errorf("Tables = %v, want %v", m.Tables, want)
	}
	want := []QualifiedName{{Schema: "db", Table: "sch", Name: "u"}, {Schema: "public", Name: "t"}}
	if !slices.Equal(m.TablesQualified, want) {
		t.Errorf("TablesQualified = %v, want %v", m.TablesQualified, want)
	}
}

func TestExtractTablesQualifiedDottedTargets(t *testing.T) {
	for _, tc := range []struct {
		sql  string
		want []QualifiedName
	}{
		{`INSERT INTO s."a.b" VALUES (1)`, []QualifiedName{{Schema: "s", Name: "a.b"}}},
		{`UPDATE s."a.b" SET x = 1`, []QualifiedName{{Schema: "s", Name: "a.b"}}},
		{`DELETE FROM s."a.b"`, []QualifiedName{{Schema: "s", Name: "a.b"}}},
		{`CREATE TABLE s."a.b" (x INT)`, []QualifiedName{{Schema: "s", Name: "a.b"}}},
		{`CREATE VIEW s."a.b" AS SELECT 1`, []QualifiedName{{Schema: "s", Name: "a.b"}}},
		{`CREATE INDEX i ON s."a.b" (x)`, []QualifiedName{{Schema: "s", Name: "a.b"}}},
		{`DROP TABLE s."a.b"`, []QualifiedName{{Schema: "s", Name: "a.b"}}},
		{`TRUNCATE TABLE s."a.b"`, []QualifiedName{{Schema: "s", Name: "a.b"}}},
		{`ALTER TABLE s."a.b" ADD COLUMN x INT`, []QualifiedName{{Schema: "s", Name: "a.b"}}},
		{`REFRESH MATERIALIZED VIEW s."a.b"`, []QualifiedName{{Schema: "s", Name: "a.b"}}},
		{`SELECT * FROM s."a.b"`, []QualifiedName{{Schema: "s", Name: "a.b"}}},
		{`SELECT * FROM db."s.x"."a.b"`, []QualifiedName{{Schema: "db", Table: "s.x", Name: "a.b"}}},
		{`SELECT * FROM "a.b"`, []QualifiedName{{Name: "a.b"}}},
		{`SELECT * FROM s.ab`, []QualifiedName{{Schema: "s", Name: "ab"}}},
		{`CREATE TABLE t (x INT REFERENCES s."a.b"(x))`, []QualifiedName{{Name: "t"}, {Schema: "s", Name: "a.b"}}},
		{`CREATE TABLE t (x INT) INHERITS (s."a.b")`, []QualifiedName{{Name: "t"}, {Schema: "s", Name: "a.b"}}},
		{`DROP TABLE t, s."a.b"`, []QualifiedName{{Name: "t"}, {Schema: "s", Name: "a.b"}}},
		{`TRUNCATE TABLE t, s."a.b"`, []QualifiedName{{Name: "t"}, {Schema: "s", Name: "a.b"}}},
		{`INSERT INTO db."s.x"."a.b" VALUES (1)`, []QualifiedName{{Schema: "db", Table: "s.x", Name: "a.b"}}},
		{`UPDATE "a.b" SET x = 1`, []QualifiedName{{Name: "a.b"}}},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			tree, err := ParseWithDialect(tc.sql, keywords.DialectPostgreSQL)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			if got := ExtractTablesQualified(tree); !slices.Equal(got, tc.want) {
				t.Errorf("qualified tables = %#v, want %#v", got, tc.want)
			}
		})
	}
}
