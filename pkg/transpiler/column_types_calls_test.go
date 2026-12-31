// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// divisionSchema is one table in the spelling of the source dialect.
func divisionSchema(from keywords.SQLDialect) string {
	const schema = "CREATE TABLE t (a INT, b INT, n DECIMAL(10,2), f DOUBLE PRECISION, s VARCHAR(20), d DATE, ts TIMESTAMP);"
	switch from {
	case dMySQL, dSQLServer:
		return strings.ReplaceAll(schema, "TIMESTAMP", "DATETIME")
	case dBigQuery:
		return "CREATE TABLE t (a INT64, b INT64, n NUMERIC, f FLOAT64, s STRING, d DATE, ts TIMESTAMP);"
	case dClickHouse:
		return "CREATE TABLE t (a Int32, b Int32, n Decimal(10,2), f Float64, s String, d Date, ts DateTime);"
	}
	return schema
}

// TestSchemaDivisionOfCalls divides the result of each function whose type the
// source dialect documents. MySQL, SQLite, PostgreSQL and ClickHouse gave the
// same numbers for these on both sides. The type is that of the source call,
// also when the target spells it in another way.
func TestSchemaDivisionOfCalls(t *testing.T) {
	for _, tc := range []struct {
		from, to  keywords.SQLDialect
		sql, want string
	}{
		{dMySQL, dPostgres, "SELECT YEAR(d) / 7, WEEKDAY(d) / 2 FROM t",
			"SELECT EXTRACT(YEAR FROM d) * 1.0 / 7, (EXTRACT(ISODOW FROM d) - 1) * 1.0 / 2 FROM t"},
		{dMySQL, dPostgres, "SELECT IF(a > 1, a, b) / 2, IFNULL(a, b) / 2 FROM t",
			"SELECT CASE WHEN a > 1 THEN a ELSE b END * 1.0 / 2, COALESCE(a, b) * 1.0 / 2 FROM t"},
		{dMySQL, dPostgres, "SELECT SIGN(n) / 2, FLOOR(n) / 7, ROUND(a) / 4, FLOOR(f) / 2 FROM t",
			"SELECT SIGN(n) * 1.0 / 2, FLOOR(n) * 1.0 / 7, ROUND(a) * 1.0 / 4, FLOOR(f) / 2 FROM t"},
		{dMySQL, dPostgres, "SELECT CHAR_LENGTH(s) / 4, LOCATE('a', s) / 2, POSITION('a' IN s) / 2 FROM t",
			"SELECT CHAR_LENGTH(s) * 1.0 / 4, POSITION('a' IN s) * 1.0 / 2, POSITION('a' IN s) * 1.0 / 2 FROM t"},
		{dMySQL, dPostgres, "SELECT LAG(a) OVER (ORDER BY a) / 2, LEAD(a, 1, 0) OVER (ORDER BY a) / 2, NTILE(3) OVER (ORDER BY a) / 2 FROM t",
			"SELECT LAG(a) OVER (ORDER BY a NULLS FIRST) * 1.0 / 2, LEAD(a, 1, 0) OVER (ORDER BY a NULLS FIRST) * 1.0 / 2, NTILE(3) OVER (ORDER BY a NULLS FIRST) * 1.0 / 2 FROM t"},
		{dMySQL, dPostgres, "SELECT ISNULL(a) / 2, a MOD 3 / 2 FROM t",
			"SELECT ISNULL(a) * 1.0 / 2, a % 3 * 1.0 / 2 FROM t"},
		{dMySQL, dSQLite, "SELECT MOD(a, 3) / 2, DATEDIFF(d, d) / 4 FROM t",
			"SELECT MOD(a, 3) * 1.0 / 2, CAST(julianday(date(d)) - julianday(date(d)) AS INTEGER) * 1.0 / 4 FROM t"},
		{dPostgres, dSQLite, "SELECT EXTRACT(YEAR FROM d) / 7 FROM t",
			"SELECT CAST(strftime('%Y', d) AS INTEGER) * 1.0 / 7 FROM t"},
		{dPostgres, dSQLite, "SELECT MOD(b, 3) / 2, a / MOD(b, 3) FROM t",
			"SELECT CAST(MOD(b, 3) AS INTEGER) / 2, a / CAST(MOD(b, 3) AS INTEGER) FROM t"},
		{dPostgres, dMySQL, "SELECT EXTRACT(YEAR FROM d) / 7, SIGN(a) / 2, CHAR_LENGTH(s) / 4 FROM t",
			"SELECT EXTRACT(YEAR FROM d) / 7, SIGN(a) / 2, CHAR_LENGTH(s) DIV 4 FROM t"},
		{dPostgres, dMySQL, "SELECT FLOOR(n) / 7, ABS(a) / 2, (DATE '2026-03-10' - d) / 4 FROM t",
			"SELECT FLOOR(n) / 7, ABS(a) DIV 2, (DATEDIFF(DATE '2026-03-10', d)) DIV 4 FROM t"},
		{dPostgres, dClickHouse, "SELECT FLOOR(n) / 7, SUM(a) / 2, AVG(a) / 2 FROM t GROUP BY n",
			"SELECT FLOOR(n) * 1.0 / 7, SUM(a) DIV 2, AVG(a) * 1.0 / 2 FROM t GROUP BY n"},
		{dSQLServer, dPostgres, "SELECT YEAR(d) / 7, DATEPART(month, d) / 5, SIGN(a) / 2, a / SIGN(b) FROM t",
			"SELECT CAST(EXTRACT(YEAR FROM d) AS INTEGER) / 7, CAST(EXTRACT(MONTH FROM d) AS INTEGER) / 5, CAST(SIGN(a) AS INTEGER) / 2, a / CAST(SIGN(b) AS INTEGER) FROM t"},
		{dSQLServer, dPostgres, "SELECT DATEDIFF(day, d, d) / 4 FROM t",
			"SELECT (CAST(d AS DATE) - CAST(d AS DATE)) / 4 FROM t"},
		{dSQLServer, dMySQL, "SELECT YEAR(d) / 7, DATEPART(month, d) / 5, IIF(a > 1, a, b) / 2, COUNT_BIG(*) / 2 FROM t",
			"SELECT YEAR(d) DIV 7, EXTRACT(MONTH FROM d) DIV 5, CASE WHEN a > 1 THEN a ELSE b END DIV 2, COUNT(*) DIV 2 FROM t"},
		{dSQLServer, dMySQL, "SELECT CHARINDEX('a', s) / 2, ROUND(a, 0) / 2, ISNULL(a, b) / 2 FROM t",
			"SELECT LOCATE('a', s) DIV 2, ROUND(a, 0) DIV 2, COALESCE(a, b) DIV 2 FROM t"},
		{dSQLServer, dBigQuery, "SELECT CHOOSE(1, a, b) / 2, LEN(s) / 2 FROM t",
			"SELECT DIV(CHOOSE(1, a, b), 2), DIV(LEN(s), 2) FROM t"},
		{dSQLite, dMySQL, "SELECT IIF(a > 1, a, b) / 2, MAX(a, b) / 2, SIGN(a) / 2 FROM t",
			"SELECT CASE WHEN a > 1 THEN a ELSE b END DIV 2, GREATEST(a, b) DIV 2, SIGN(a) DIV 2 FROM t"},
		{dSQLite, dMySQL, "SELECT MAX(a) / 2 FROM t",
			"SELECT MAX(a) DIV 2 FROM t"},
		// PostgreSQL gives SUM of a BIGINT a numeric type.
		{dSQLServer, dPostgres, "SELECT SUM(CAST(a AS BIGINT)) / 2, SUM(a) / 2 FROM t",
			"SELECT CAST(SUM(CAST(a AS BIGINT)) AS BIGINT) / 2, SUM(a) / 2 FROM t"},
		{dSQLite, dPostgres, "SELECT SUM(a) / 2 FROM t",
			"SELECT CAST(SUM(a) AS BIGINT) / 2 FROM t"},
		{dSQLite, dPostgres, "SELECT MOD(a, 3) / 2, 7 / MOD(a, 3) FROM t",
			"SELECT MOD(a, 3) * 1.0 / 2, 7 * 1.0 / MOD(a, 3) FROM t"},
		{dSQLite, dPostgres, "SELECT SIGN(a) / 2 FROM t",
			"SELECT CAST(SIGN(a) AS INTEGER) / 2 FROM t"},
		{dOracle, dPostgres, "SELECT NVL(a, b) / 2, NVL2(a, a, b) / 2, DECODE(a, 1, a, b) / 2, DECODE(a, 1, b) / 2 FROM t",
			"SELECT COALESCE(a, b) * 1.0 / 2, CASE WHEN a IS NOT NULL THEN a ELSE b END * 1.0 / 2, CASE WHEN a = 1 THEN a ELSE b END * 1.0 / 2, CASE WHEN a = 1 THEN b END * 1.0 / 2 FROM t"},
		{dOracle, dPostgres, "SELECT TRUNC(n) / 2, SIGN(a) / 2 FROM t",
			"SELECT TRUNC(n) / 2, SIGN(a) * 1.0 / 2 FROM t"},
		{dSnowflake, dPostgres, "SELECT DIV0(a, b) FROM t",
			"SELECT CASE WHEN b = 0 THEN 0 ELSE a * 1.0 / b END FROM t"},
		{dSnowflake, dPostgres, "SELECT DIV0(a, b) / 2, IFF(a > 1, a, b) / 2, ZEROIFNULL(a) / 2 FROM t",
			"SELECT CASE WHEN b = 0 THEN 0 ELSE a * 1.0 / b END / 2, CASE WHEN a > 1 THEN a ELSE b END * 1.0 / 2, COALESCE(a, 0) * 1.0 / 2 FROM t"},
		{dSnowflake, dPostgres, "SELECT YEAR(d) / 7, DATEDIFF(day, d, d) / 4, COUNT_IF(a > 1) / 2 FROM t",
			"SELECT EXTRACT(YEAR FROM d) * 1.0 / 7, (CAST(d AS DATE) - CAST(d AS DATE)) * 1.0 / 4, COUNT(CASE WHEN a > 1 THEN 1 END) * 1.0 / 2 FROM t"},
		{dBigQuery, dPostgres, "SELECT IF(a > 1, a, b) / 2, STRPOS(s, 'a') / 2, SIGN(a) / 2 FROM t",
			"SELECT IF(a > 1, a, b) * 1.0 / 2, STRPOS(s, 'a') * 1.0 / 2, SIGN(a) * 1.0 / 2 FROM t"},
		{dClickHouse, dPostgres, "SELECT if(a > 1, a, b) / 2, multiIf(a > 1, a, b) / 2, toYear(d) / 7, countIf(a > 1) / 2 FROM t",
			"SELECT CASE WHEN a > 1 THEN a ELSE b END * 1.0 / 2, CASE WHEN a > 1 THEN a ELSE b END * 1.0 / 2, EXTRACT(YEAR FROM d) * 1.0 / 7, COUNT(CASE WHEN a > 1 THEN 1 END) * 1.0 / 2 FROM t"},
		{dClickHouse, dPostgres, "SELECT dateDiff('day', d, toDate('2026-03-10')) / 4 FROM t",
			"SELECT (CAST(CAST('2026-03-10' AS DATE) AS DATE) - CAST(d AS DATE)) * 1.0 / 4 FROM t"},
		{dRedshift, dMySQL, "SELECT NVL(a, b) / 2, NVL2(a, a, b) / 2, CHAR_LENGTH(s) / 2 FROM t",
			"SELECT COALESCE(a, b) DIV 2, NVL2(a, a, b) DIV 2, CHAR_LENGTH(s) DIV 2 FROM t"},
	} {
		wantWithSchema(t, divisionSchema(tc.from), tc.sql, tc.from, tc.to, tc.want)
	}
}

// TestSchemaDivisionRefusals holds divisions whose result depends on how the
// source stored each value.
func TestSchemaDivisionRefusals(t *testing.T) {
	for _, tc := range []struct {
		from, to       keywords.SQLDialect
		sql, construct string
	}{
		{dSQLite, dPostgres, "SELECT FLOOR(n) / 2 FROM t", "sqlite decimal division FLOOR(n) / 2"},
		{dSQLite, dPostgres, "SELECT COALESCE(n, 0) / 2 FROM t", "sqlite decimal division COALESCE(n, 0) / 2"},
		{dClickHouse, dPostgres, "SELECT floor(n) / 2 FROM t", "clickhouse decimal division floor(n) / 2"},
		{dMySQL, dPostgres, "SELECT DATE(ts) + 1 FROM t", "mysql date arithmetic +"},
		{dMySQL, dPostgres, "SELECT CURDATE() + 1 FROM t", "mysql date arithmetic +"},
	} {
		got, err := TranspileWithOptions(tc.sql, tc.from, tc.to, Options{Schema: divisionSchema(tc.from)})
		var refused *UnsupportedConstructError
		if !errors.As(err, &refused) || refused.Construct != tc.construct || got != "" {
			t.Errorf("%s to %s for %q got %q, %v, want a refusal of %q", tc.from, tc.to, tc.sql, got, err, tc.construct)
		}
	}
}

// TestSchemaFollowsDefinitions changes the tables in the script itself. A
// table whose columns are no longer known gives no type.
func TestSchemaFollowsDefinitions(t *testing.T) {
	for _, tc := range []struct {
		from, to  keywords.SQLDialect
		sql, want string
	}{
		{dMySQL, dPostgres, "CREATE VIEW v AS SELECT a AS x FROM t; SELECT x / 2 FROM v",
			"CREATE VIEW v AS SELECT a AS x FROM t;\nSELECT x * 1.0 / 2 FROM v"},
		{dMySQL, dPostgres, "ALTER TABLE t ADD COLUMN z INT; SELECT z / 2 FROM t",
			"ALTER TABLE t ADD COLUMN z INT;\nSELECT z * 1.0 / 2 FROM t"},
		{dMySQL, dPostgres, "ALTER TABLE t DROP COLUMN a; SELECT a / 2 FROM t",
			"ALTER TABLE t DROP COLUMN a;\nSELECT a / 2 FROM t"},
		{dMySQL, dPostgres, "ALTER TABLE t RENAME COLUMN a TO z; SELECT z / 2, a / 2 FROM t",
			"ALTER TABLE t RENAME COLUMN a TO z;\nSELECT z * 1.0 / 2, a / 2 FROM t"},
		{dMySQL, dPostgres, "ALTER TABLE t RENAME TO q; SELECT a / 2 FROM q",
			"ALTER TABLE t RENAME TO q;\nSELECT a * 1.0 / 2 FROM q"},
		{dPostgres, dClickHouse, "CREATE MATERIALIZED VIEW v (x, y) AS SELECT a, SUM(b) FROM t GROUP BY a; SELECT x / 2, y / 2 FROM v",
			"CREATE MATERIALIZED VIEW v (x, y) AS SELECT a, SUM(b) FROM t GROUP BY a;\nSELECT x DIV 2, y DIV 2 FROM v"},
		{dPostgres, dClickHouse, "CREATE TABLE c (LIKE t); SELECT a / b FROM c",
			"CREATE TABLE c (LIKE t);\nSELECT a DIV b FROM c"},
		{dPostgres, dClickHouse, "CREATE TABLE c (LIKE nope); SELECT a / b FROM c",
			"CREATE TABLE c (LIKE nope);\nSELECT a / b FROM c"},
		{dPostgres, dClickHouse, "DROP TABLE t; SELECT a / b FROM t",
			"DROP TABLE t;\nSELECT a / b FROM t"},
		{dPostgres, dMySQL, "CREATE TABLE s.t (a INT); ALTER TABLE s.t RENAME TO q; SELECT a / 2 FROM s.q",
			"CREATE TABLE s.t (a INT);\nALTER TABLE s.t RENAME TO q;\nSELECT a DIV 2 FROM s.q"},
	} {
		wantWithSchema(t, divisionSchema(tc.from), tc.sql, tc.from, tc.to, tc.want)
	}
}
