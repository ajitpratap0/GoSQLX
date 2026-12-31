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
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// gateDialects is the column order of the accept masks in
// TestQueryGrammarDialectGates: an 'O' accepts, a '.' rejects.
var gateDialects = [...]keywords.SQLDialect{
	keywords.DialectGeneric, keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectMariaDB,
	keywords.DialectSQLServer, keywords.DialectOracle, keywords.DialectSQLite, keywords.DialectSnowflake,
	keywords.DialectClickHouse, keywords.DialectBigQuery, keywords.DialectRedshift,
}

// TestQueryGrammarDialectGates pins, per dialect, the query and expression
// grammar added after main: each form is accepted only in the dialects whose
// engine accepts it (checked against live PostgreSQL 17, MySQL 8.4, MariaDB
// 11, SQL Server, Oracle 23ai, ClickHouse and SQLite 3), plus the generic
// dialect for standard forms. Snowflake, BigQuery and Redshift were not
// checked on live engines; their columns follow vendor docs (#1044):
//   - GROUP BY () on its own: BigQuery documents it
//     (https://cloud.google.com/bigquery/docs/reference/standard-sql/query-syntax#group_by_clause);
//     https://docs.snowflake.com/en/sql-reference/constructs/group-by and
//     https://docs.aws.amazon.com/redshift/latest/dg/r_GROUP_BY_clause.html do not.
//   - COUNT(ALL x): Redshift documents it
//     (https://docs.aws.amazon.com/redshift/latest/dg/r_COUNT.html);
//     https://docs.snowflake.com/en/sql-reference/functions/count and
//     https://cloud.google.com/bigquery/docs/reference/standard-sql/aggregate_functions#count
//     show DISTINCT only.
//   - Zone-typed literals (TIMESTAMP WITH TIME ZONE '..'):
//     https://docs.snowflake.com/en/sql-reference/data-types-datetime shows
//     DATE / TIME / TIMESTAMP only, and the Redshift datetime pages show none.
//   - VALUES ... ORDER BY: https://docs.snowflake.com/en/sql-reference/constructs/values
//     shows VALUES in FROM only.
//
// Dialect-specific type grammar includes Snowflake ARRAY / OBJECT(...) and
// BigQuery ARRAY<T>.
// The main mask records historical acceptance for the parity check.
//
// Columns: generic postgresql mysql mariadb sqlserver oracle sqlite
// snowflake clickhouse bigquery redshift.
func TestQueryGrammarDialectGates(t *testing.T) {
	cases := []struct {
		sql, want, main string
	}{
		{`SELECT a FROM t GROUP BY ()`, "OO..OO..OO.", "..........."},
		{`SELECT a FROM t GROUP BY (), a`, "OO..OO..O..", "..........."},
		{`SELECT count(*) FROM t GROUP BY GROUPING SETS ((a), ())`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT * FROM t1, t2 FOR SHARE OF t1 FOR UPDATE OF t2`, "OOO........", "..........."},
		{`SELECT * FROM t1 FOR UPDATE FOR SHARE`, "OOO........", "..........."},
		{`SELECT * FROM t FOR UPDATE OF t`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT * FROM t FOR UPDATE OF t.a`, "OOO..O.....", "..........."},
		{`SELECT * FROM t FOR UPDATE OF s.t`, "OOO..O.....", "..........."},
		{`SELECT * FROM t WHERE x = ANY (VALUES (1), (2))`, "OO.O....O..", "..........."},
		{`SELECT * FROM t WHERE x > ALL (VALUES (1), (2))`, "OO.O....O..", "..........."},
		{`SELECT * FROM t WHERE x = SOME (VALUES (1), (2))`, "OO.O....O..", "..........."},
		{`SELECT * FROM t WHERE x = ANY (VALUES ROW(1), ROW(2))`, "..O........", "..........."},
		{`SELECT * FROM t WHERE x IN (VALUES (1), (2))`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT x FROM t WHERE x = SOME (VALUES (1))`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT * FROM t WHERE x = ANY (VALUES (1))`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT * FROM t WHERE EXISTS (VALUES (1))`, "OO.O..O....", "..........."},
		{`SELECT * FROM t WHERE NOT EXISTS (VALUES (1))`, "OO.O..O....", "..........."},
		{`SELECT {'a': 1, 'b': 2} AS m`, ".......O...", ".......O..."},
		{`INSERT INTO e VALUES (1, {'k': 'v'})`, ".......OO..", ".......O..."},
		{`SELECT JSON_VALUE(j, '$.b' RETURNING SIGNED) FROM t`, "OOO..O.....", "..........."},
		{`SELECT JSON_VALUE(j, '$.b' RETURNING CHAR(10)) FROM t`, "OOO.OO.....", "..........."},
		{`SELECT JSON_VALUE(j, '$.b' RETURNING INT) FROM t`, "OO..OO.....", "..........."},
		{`SELECT JSON_VALUE(j, '$.b' RETURNING NUMBER) FROM t`, "OO...O.....", "..........."},
		{`SELECT JSON_VALUE(j, '$.b' DEFAULT 'x' ON EMPTY) FROM t`, "OOO..O.....", "..........."},
		{`SELECT JSON_VALUE(j, '$.b' NULL ON ERROR) FROM t`, "OOO..O.....", "..........."},
		{`SELECT JSON_VALUE(j, '$.b') FROM t`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT JSON_QUERY(j, '$.b' WITH WRAPPER) FROM t`, "OO...O.....", "..........."},
		{`SELECT JSON_QUERY(j, '$.b' RETURNING VARCHAR2(100) WITH CONDITIONAL ARRAY WRAPPER) FROM t`, "OO...O.....", "..........."},
		{`SELECT JSON_ARRAYAGG(x ORDER BY y RETURNING CLOB) FROM t`, "OO...O.....", "..........."},
		{`SELECT JSON_OBJECTAGG(k VALUE v RETURNING CLOB) FROM t`, ".O...O.....", "..........."},
		{`SELECT JSON_SERIALIZE(doc RETURNING CLOB PRETTY) FROM t`, "OO...O.....", "..........."},
		{`SELECT JSON_TRANSFORM(doc, SET '$.a' = 1, REMOVE '$.b') FROM t`, "O....O.....", "..........."},
		{`SELECT COUNT(ALL x) FROM t`, "OOOOOOO.O.O", "..........."},
		{`SELECT SUBSTRING(x SIMILAR 'a' ESCAPE '#') FROM t`, "OO.........", "..........."},
		{`SELECT SUBSTRING(x FROM 1 FOR 2) FROM t`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT TREAT(x AS ty) FROM t`, "OO...O.....", "..........."},
		{`SELECT TREAT(x AS REF ty) FROM t`, "O....O.....", "..........."},
		{`SELECT TREAT(x) FROM t`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT COLUMN_CREATE('a', 1, 'b', 'x' AS CHAR)`, "...O.......", "..........."},
		{`SELECT COLUMN_ADD(d, 'a', 1 AS INTEGER) FROM t`, "...O.......", "..........."},
		{`SELECT COLUMN_GET(d, 'a' AS INT) FROM t`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT a FROM t PROCEDURE ANALYSE()`, "...O.......", "..........."},
		{`VALUES (1), (2) ORDER BY 1`, "OO.O.O.....", "..........."},
		{`VALUES (1) UNION VALUES (2) ORDER BY 1`, "OO.O.O.....", "..........."},
		{`VALUES ROW(1, 2), ROW(3, 4) ORDER BY 1`, "..O........", "..........."},
		{`VALUES (1), (2)`, "OO.OOOOOOOO", "OO.OOOOOOOO"},
		{`SELECT TIMESTAMP WITH TIME ZONE '2024-01-01 00:00:00+00'`, "OO.........", "..........."},
		{`SELECT TIME WITHOUT TIME ZONE '10:00:00'`, "OO.........", "..........."},
		{`SELECT CAST(x AS DECIMAL(10, -2)) FROM t`, "...........", "..........."},
		{`CREATE TABLE t (a NUMERIC(10, -2))`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT geography::Point(47.6, -122.3, 4326)`, "....O......", "..........."},
		{`SELECT geography::Point(47.6, 122.3, 4326)`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT x::NUMERIC(10, -2) FROM t`, "....O......", "..........."},
		{`SELECT x::NUMERIC(10, +2) FROM t`, "....O......", "..........."},
		{`SELECT x::DECIMAL(10,-2) FROM t`, "....O......", "..........."},
		{`SELECT x::DECIMAL(10, 2) FROM t`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT geography::STGeomFromText('POINT(1 2)', -1)`, "....O......", "..........."},
		{`SELECT [geography]::Point(1, -2, 4326)`, "....O......", "..........."},
		{`SELECT hierarchyid::GetRoot()`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		// #1045: in SQL Server "::" always selects a static member of a type.
		// SQL Server binds every name before "::" as a type, one-part or
		// schema-qualified, even a column in scope (error 243), and has no
		// "::" cast, so a signed, string or expression argument is accepted
		// after any such name (SET PARSEONLY ON accepts each form below).
		{`SELECT t.x::Foo(-1) FROM t`, "....O......", "..........."},
		{`SELECT t.x::Foo('a') FROM t`, "....O...O..", "..........."},
		{`SELECT [t].[x]::Foo(-1) FROM t`, "....O......", "..........."},
		{`SELECT [x]::Foo(-1) FROM t`, "....O......", "..........."},
		{`SELECT [x]::Foo(1) FROM t`, "....O.OOOO.", "....O.OOO.."},
		{`SELECT t.x::Foo(1) FROM t`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT t.x::Foo(1, 2) FROM t`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT [MyType]::Parse('x')`, "....O...O..", "..........."},
		{`SELECT s.MyType::Parse('x')`, "....O...O..", "..........."},
		{`SELECT [s].[MyType]::Parse('x')`, "....O......", "..........."},
		{`SELECT s.MyType::Parse('x').ToString()`, "....O......", "..........."},
		{`SELECT dbo.MyType::Parse('x').ToString()`, "....O......", "..........."},
		{`SELECT dbo.MyType::Parse('x').Prop`, "....O......", "..........."},
		{`SELECT db.dbo.MyType::Parse('x')`, "........O..", "..........."},
		{`SELECT db.s.MyType::Parse('x')`, "........O..", "..........."},
		{`SELECT s.MyType::Parse`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		// A member named like a built-in type is a static member too:
		// x::varchar(10), geography::varchar(-1), t.x::varchar(-1).
		{`SELECT geography::varchar(-1)`, "....O......", "..........."},
		{`SELECT dbo.x::varchar('a') FROM t`, "....O...O..", "..........."},
		{`SELECT t.x::varchar(-1) FROM t`, "....O......", "..........."},
		{`SELECT t.x::varchar(10) FROM t`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		// SQL Server rejects * and t.* as a method or static member argument
		// (error 102, "Incorrect syntax near '*'"); a bracketed [*] is a
		// column name.
		{`SELECT t.x::Foo(*) FROM t`, "...........", "..........."},
		{`SELECT t.x::Foo(t.*) FROM t`, "...........", "..........."},
		{`SELECT t.x::varchar(*) FROM t`, "...........", "..........."},
		{`SELECT t.x::number(*, 2) FROM t`, "...........", "..........."},
		{`SELECT geography::Point(*)`, "...........", "..........."},
		{`SELECT dbo.T::M(t.*) FROM t`, "...........", "..........."},
		{`SELECT @g.STDistance(*)`, "...........", "..........."},
		{`SELECT geography::Point(1, 2, 4326).STDistance(t.*) FROM t`, "...........", "..........."},
		{`SELECT dbo.T::M([*]) FROM t`, "....O.O....", "....O.O...."},
		// CLR member access after a call result, a variable or a
		// parenthesized value (#1045 follow-up): a property (.Lat) or a method
		// (.STAsText()), chained. The member name is a word that is not
		// reserved, or a bracketed or quoted name.
		{`SELECT geography::Point(47.6, -122.3, 4326).Lat`, "....O......", "..........."},
		{`SELECT geography::Point(47.6, -122.3, 4326).Long`, "....O......", "..........."},
		{`SELECT geography::Point(47.6, -122.3, 4326).STAsText()`, "....O......", "....O......"},
		{`SELECT geometry::STGeomFromText('POINT(1 2)', 0).STX`, "....O......", "..........."},
		{`SELECT geometry::STGeomFromText('POINT(1 2)', 0).STBuffer(1).STArea()`, "....O......", "....O......"},
		{`SELECT geometry::STGeomFromText('POINT(1 2)', 0).STBuffer(1).STArea`, "....O......", "..........."},
		{`SELECT geometry::STGeomFromText('POINT(1 2)', 0).STX.ToString()`, "....O......", "..........."},
		{`SELECT geography::Point(1, 2, 4326).[Lat]`, "....O......", "..........."},
		{`SELECT geography::Point(1, 2, 4326)."Lat"`, "....O......", "..........."},
		{`SELECT geography::Point(1, 2, 4326).[STAsText]()`, "....O......", "..........."},
		{`SELECT (geography::Point(1, 2, 4326)).Lat`, "OO..OO..OO.", "OO...O..OO."},
		{`SELECT (t.geo).Lat FROM t`, "OO..OO..OO.", "OO...O..OO."},
		{`SELECT hierarchyid::GetRoot().ToString()`, "....O......", "....O......"},
		{`SELECT @g.STAsText()`, "....O......", "....O......"},
		{`SELECT @g.Lat`, "..OOO......", "..OO......."},
		{`SELECT @g.Lat.ToString()`, "....O......", "..........."},
		{`SELECT t.geo.Lat FROM t`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT t.geo.STDistance(@p) FROM t`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT t.geo.STBuffer(1).STArea() FROM t`, "....OO.....", "....OO....."},
		{`SELECT t.geo.STAsText().Length FROM t`, "....OO...O.", ".....O....."},
		{`SELECT CAST(x AS geography).Lat FROM t`, "....O....O.", "..........."},
		{`SELECT dbo.f(x).Lat`, "....OO...O.", ".....O....."},
		{`SELECT 1 WHERE geography::Point(1, 2, 4326).Lat > 0`, "....O......", "..........."},
		{`SELECT -geography::Point(1, 2, 4326).Lat`, "....O......", "..........."},
		// SQL Server rejects these: a reserved word, a number, *, a variable
		// or a :: after the member.
		{`SELECT geography::Point(1, 2, 4326).select`, "...........", "..........."},
		{`SELECT geography::Point(1, 2, 4326).from`, "...........", "..........."},
		{`SELECT geography::Point(1, 2, 4326).123`, "........O..", "........O.."},
		{`SELECT geography::Point(1, 2, 4326).*`, "...........", "..........."},
		{`SELECT geography::Point(1, 2, 4326).@x`, "...........", "..........."},
		{`SELECT geography::Point(1, 2, 4326).Lat::Foo`, "...........", "..........."},
		{`SELECT (geography::Point(1, 2, 4326)).*`, "OO......OO.", "OO......OO."},
		{`SELECT 'geography'::Point(1, -2, 4326)`, "...........", "..........."},
		{`SELECT geometry::STGeomFromText('POINT(1 1)', 0)`, "....O...O..", "..........."},
		{`SELECT [geometry]::STGeomFromText('POINT(1 1)', 0)`, "....O...O..", "..........."},
		{`SELECT hierarchyid::Parse('/1/')`, "....O...O..", "..........."},
		{`SELECT sys.geography::Point(1, -2, 4326)`, "....O......", "..........."},
		{`SELECT [sys].[geography]::Point(1, -2, 4326)`, "....O......", "..........."},
		{`SELECT dbo.MyType::Parse('x')`, "....O...O..", "..........."},
		{`SELECT [dbo].[MyType]::Parse('x')`, "....O......", "..........."},
		{`SELECT [dbo].[MyType]::Parse('x').ToString()`, "....O......", "..........."},
		{`SELECT geography::Point(1, 2, 4326).STAsText()`, "....O......", "..........."},
		// SQL Server reads every a.b:: receiver as a type, so a table or alias
		// named dbo or sys gives a static member, as any other (#1045).
		{`SELECT dbo.x::Foo(-1) FROM dbo`, "....O......", "..........."},
		{`SELECT sys.x::Foo('a')`, "....O...O..", "..........."},
		{`SELECT CAST(x AS NUMERIC(+10, 2)) FROM t`, "...........", "..........."},
		{`SELECT CAST(x AS DECIMAL(10.5, 2)) FROM t`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT * FROM t WHERE x IN (VALUES ROW(1), ROW(2))`, "..O........", "..........."},
		{`SELECT * FROM t WHERE x IN (VALUES(a), b)`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT * FROM t WHERE x IN (VALUES(1), 2)`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`INSERT INTO t OVERRIDING SYSTEM VALUE VALUES (1, 'a')`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`INSERT INTO t OVERRIDING USER VALUE VALUES (1, 'a')`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT * FROM t WHERE x IN (VALUES(a) + 1, b)`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT * FROM t WHERE x IN (VALUES(1), (2) + 1)`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT * FROM t WHERE x IN (VALUES (1), (2) UNION VALUES (3))`, "OO.O..O.O..", "..........."},
		{`INSERT INTO t VALUES (1, 1) ON DUPLICATE KEY UPDATE b = IF(b IN (VALUES(b), 0), 1, 2)`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT CAST(x AS Nullable(Decimal(18, 4))) FROM t`, "........O..", "..........."},
		{`SELECT CAST(x AS Nullable(Decimal(10, -2))) FROM t`, "...........", "..........."},
		{`SELECT CAST(x AS Decimal(10, -(2))) FROM t`, "...........", "..........."},
		{`SELECT CAST(x AS Decimal(10, 1+1)) FROM t`, "...........", "..........."},
		{`SELECT x::Decimal(10, -(2)) FROM t`, "....O......", "..........."},
		{`SELECT CAST(x AS Enum8('a' = -1, 'b' = 2)) FROM t`, "........O..", "..........."},
		{`SELECT CAST(x AS Array(String)) FROM t`, ".......OO..", "..........."},
		{`SELECT CAST(x AS ARRAY) FROM t`, ".......O...", "..........."},
		{`SELECT CAST(x AS ARRAY<INT64>) FROM t`, ".........O.", "..........."},
		{`SELECT CAST(x AS OBJECT(a INT)) FROM t`, ".......OO..", "..........."},
		{`UPDATE t SET a = 1 WHERE CURRENT OF c`, "OO..OO.....", "..........."},
		{`DELETE FROM t WHERE CURRENT OF c`, "OO..OO.....", "..........."},
		{`MERGE INTO t USING s ON t.a = s.a WHEN MATCHED THEN UPDATE SET (a, b) = (s.a, s.b)`, "OO.........", "..........."},
		{`MERGE INTO t USING s ON t.a = s.a WHEN MATCHED THEN UPDATE SET a = s.a`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`INSERT INTO TABLE events (a) VALUES (1)`, "........O..", "..........."},
		{`INSERT INTO t x (a) VALUES (1)`, ".....O.....", "..........."},
		{`WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n FROM c) CYCLE n RESTRICT SELECT * FROM c`, "...O.......", "..........."},
		{`SELECT a FROM t GROUP BY a WITH ROLLUP`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		// Snowflake ? and :N bind variables (qmark and numeric binding, #1043);
		// after an operand ? stays the generic operator and v:1 stays
		// rejected (a path needs a name).
		{`SELECT * FROM t WHERE a = ?`, "..OO..OO.O.", "..OO..O..O."},
		{`SELECT * FROM t WHERE a = :1`, ".....OOO...", ".....OO...."},
		{`SELECT ?, :2 FROM t`, "......OO...", "......O...."},
		{`SELECT * FROM t ORDER BY a LIMIT ? OFFSET ?`, "..OO..OO.O.", "..OO..O..O."},
		{`SELECT * FROM t ORDER BY a LIMIT :1 OFFSET :2`, "......OO...", "......O...."},
		{`INSERT INTO t VALUES (?, :1)`, "......OO...", "......O...."},
		{`SELECT a ? b FROM t`, "OO..OO.O..O", "OO..OO.O..O"},
		{`SELECT v:a FROM t`, ".......O...", ".......O..."},
		{`SELECT v:1 FROM t`, "...........", "..........."},
		{`SELECT a[:2] FROM t`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT {'a': 1} AS o`, ".......O...", ".......O..."},
		// WITH ... MERGE (#1049): PostgreSQL 15+ and SQL Server run it; Oracle
		// 23ai rejects it (ORA-00928), MySQL, MariaDB, SQLite and ClickHouse
		// have no MERGE, and PostgreSQL rejects WITH RECURSIVE before MERGE
		// ("WITH RECURSIVE is not supported for MERGE statement").
		{`WITH s AS (SELECT 1 AS id) MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN UPDATE SET x = 1`, "OO..O......", "..........."},
		{`WITH s AS (SELECT 1 AS id), u AS (SELECT id FROM s) MERGE t AS tgt USING u ON tgt.id = u.id WHEN MATCHED THEN DELETE`, "OO..O......", "..........."},
		{`WITH s (id) AS (SELECT 1) MERGE INTO t USING s ON t.id = s.id WHEN NOT MATCHED THEN INSERT (id) VALUES (s.id)`, "OO..O......", "..........."},
		{`WITH RECURSIVE s (id) AS (SELECT 1) MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE`, "...........", "..........."},
		{`WITH s AS (SELECT 1 AS id) MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN UPDATE SET x = 1 RETURNING t.id`, "OO..O......", "..........."},
		{`(VALUES (1), (2))`, "OO.O.......", "..........."},
		{`(VALUES ROW(1), ROW(2))`, "..O........", "..........."},
		{`(VALUES (1)) UNION (VALUES (2))`, "OO.O.......", "..........."},
		{`(VALUES (1), (2)) ORDER BY 1 LIMIT 1`, "OO.O.......", "..........."},
		{`(VALUES ROW(1)) ORDER BY 1`, "..O........", "..........."},
		{`SELECT (VALUES ROW(1))`, "..O........", "..........."},
		{`SELECT (VALUES (1))`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT 1 + (VALUES (1)) FROM t`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`INSERT INTO t (a, b) VALUES (1, 5) ON DUPLICATE KEY UPDATE b = (VALUES(b))`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT (VALUES()) FROM t`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
		{`SELECT (VALUES(), (1)) FROM t`, "OOOOOOOOOOO", "OOOOOOOOOOO"},
	}
	for _, tc := range cases {
		if len(tc.want) != len(gateDialects) || len(tc.main) != len(gateDialects) {
			t.Fatalf("%s: masks must have %d columns", tc.sql, len(gateDialects))
		}
		for i, d := range gateDialects {
			_, err := gosqlx.ParseWithDialect(tc.sql, d)
			got := err == nil
			if want := tc.want[i] == 'O'; got != want {
				t.Errorf("%-10s %s: accepted=%v, want %v (err: %v)", d, tc.sql, got, want, err)
			}
			if tc.main[i] == 'O' && tc.want[i] != 'O' {
				t.Errorf("%-10s %s: main accepted it, the mask rejects it (parity)", d, tc.sql)
			}
		}
	}
}
