// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// checkTypeTargets transpiles sql to every dialect of want and compares the
// output; a want that starts with "!" is a refusal whose text holds the rest.
func checkTypeTargets(t *testing.T, from keywords.SQLDialect, sql string, want map[keywords.SQLDialect]string) {
	t.Helper()
	for to, w := range want {
		got, err := transpiler.Transpile(sql, from, to)
		if refused, isRefusal := strings.CutPrefix(w, "!"); isRefusal {
			var uc *transpiler.UnsupportedConstructError
			if !errors.As(err, &uc) || !strings.Contains(err.Error(), refused) || uc.Hint == "" {
				t.Errorf("%s -> %s %q = %q, %v; want a refusal with %q and a hint", from, to, sql, got, err, refused)
			}
			continue
		}
		if err != nil || got != w {
			t.Errorf("%s -> %s %q = %q, %v; want %q", from, to, sql, got, err, w)
		}
	}
}

func TestTranspileDateTimeCastsToSQLite(t *testing.T) {
	const sl = keywords.DialectSQLite
	for _, c := range []struct {
		from      keywords.SQLDialect
		sql, want string
	}{
		{dPostgres, "SELECT a FROM t WHERE c >= '2024-01-01'::date AND c < '2024-02-01'::timestamp",
			"SELECT a FROM t WHERE c >= DATE('2024-01-01') AND c < DATETIME('2024-02-01')"},
		{dPostgres, "SELECT d::date, CAST(d AS DATE), '10:30'::time", "SELECT DATE(d), DATE(d), TIME('10:30')"},
		{dPostgres, "SELECT '2024-01-01 10:00:00'::timestamp(3), CURRENT_DATE::timestamp",
			"SELECT DATETIME('2024-01-01 10:00:00'), DATETIME(CURRENT_DATE)"},
		{dPostgres, "SELECT '2024-01-01'::date + 1", "SELECT DATE('2024-01-01', '+1 days')"},
		{dSnowflake, "SELECT CAST(o.d AS date) FROM o", "SELECT DATE(o.d) FROM o"},
		{dOracle, "SELECT CAST(d AS DATE) FROM t", "SELECT DATETIME(d) FROM t"},
		{dClickHouse, "SELECT CAST(a AS DateTime), CAST(b AS Date) FROM t", "SELECT DATETIME(a), DATE(b) FROM t"},
		{dSQLServer, "SELECT CAST(GETDATE() AS DATE)", "SELECT DATE(CURRENT_TIMESTAMP)"},

		{dPostgres, "SELECT c::timestamp FROM t", "!fractional seconds"},
		{dPostgres, "SELECT c::time FROM t", "!fractional seconds"},
		{dPostgres, "SELECT c::timestamptz FROM t", "!time-zone"},
		{dPostgres, "SELECT '2024-01-01 10:00:00.5'::timestamp", "!fractional seconds"},
		{dPostgres, "SELECT '2024-01-01 10:00:00+02:00'::timestamp", "!offsets"},
		{dPostgres, "SELECT '2024-01-01 10:00:00+02:00'::date", "!offsets"},
		{dPostgres, "SELECT '01/02/2024'::date", "!ISO 8601"},
		{dPostgres, "SELECT '2024-02-30'::date", "!ISO 8601"},
		{dMySQL, "SELECT CAST(x AS DATETIME) FROM t", "!fractional seconds"},
		{dMySQL, "SELECT CAST(20240101 AS DATE)", "!ISO 8601"},
		{dPostgres, "SELECT TIMESTAMP '2024-01-01 10:00:00.5'", "!fractional seconds"},
	} {
		checkTypeTargets(t, c.from, c.sql, map[keywords.SQLDialect]string{sl: c.want})
	}
}

func TestTranspileTimestampToSQLServer(t *testing.T) {
	for _, c := range []struct {
		from      keywords.SQLDialect
		sql, want string
	}{
		{dPostgres, "CREATE TABLE t (a TIMESTAMP, b timestamp(3) without time zone, c TIMESTAMPTZ)",
			"CREATE TABLE t (a DATETIME2(6), b DATETIME2(3), c DATETIMEOFFSET(6))"},
		{dPostgres, "SELECT c::timestamp FROM t", "SELECT CAST(c AS DATETIME2(6)) FROM t"},
		{dPostgres, "SELECT '2024-01-01 10:00:00+02:00'::timestamptz", "SELECT CAST('2024-01-01 10:00:00+02:00' AS DATETIMEOFFSET(6))"},
		{dPostgres, "ALTER TABLE t ADD COLUMN a timestamp", "ALTER TABLE t ADD COLUMN a DATETIME2(6)"},
		{dMySQL, "CREATE TABLE t (a TIMESTAMP, b TIMESTAMP(3))", "CREATE TABLE t (a DATETIME2(0), b DATETIME2(3))"},
		{dMariaDB, "CREATE TABLE t (a TIMESTAMP)", "CREATE TABLE t (a DATETIME2(0))"},
		{dOracle, "CREATE TABLE t (a TIMESTAMP, b TIMESTAMP(3) WITH TIME ZONE)",
			"CREATE TABLE t (a DATETIME2(6), b DATETIMEOFFSET(3))"},
		{dRedshift, "CREATE TABLE t (a TIMESTAMP)", "CREATE TABLE t (a DATETIME2(6))"},
		{dClickHouse, "CREATE TABLE t (a TIMESTAMP)", "CREATE TABLE t (a DATETIME2(0))"},
		{dBigQuery, "CREATE TABLE t (a TIMESTAMP)", "CREATE TABLE t (a DATETIMEOFFSET(6))"},
		{dSQLite, "CREATE TABLE t (a TIMESTAMP)", "CREATE TABLE t (a DATETIME2)"},
		{dGeneric, "CREATE TABLE t (a TIMESTAMP)", "CREATE TABLE t (a DATETIME2(6))"},
		{dSnowflake, "CREATE TABLE t (a TIMESTAMP_NTZ(3))", "CREATE TABLE t (a DATETIME2(3))"},

		{dSnowflake, "CREATE TABLE t (a TIMESTAMP)", "!9 fractional digits"},
		{dOracle, "CREATE TABLE t (a TIMESTAMP(9))", "!at most 7"},
		{dPostgres, "SELECT c::timestamptz FROM t", "!time-zone offset"},
		{dPostgres, "SELECT '2024-01-01 10:00:00'::timestamptz", "!time-zone offset"},
	} {
		checkTypeTargets(t, c.from, c.sql, map[keywords.SQLDialect]string{dSQLServer: c.want})
	}

	want := map[keywords.SQLDialect]string{dSQLServer: "CREATE TABLE t (a TIMESTAMP, b ROWVERSION)"}
	for _, to := range []keywords.SQLDialect{dPostgres, dMySQL, dMariaDB, dSQLite, dOracle, dSnowflake, dClickHouse, dBigQuery, dRedshift, dGeneric} {
		want[to] = "!row version"
	}
	checkTypeTargets(t, dSQLServer, "CREATE TABLE t (a TIMESTAMP, b ROWVERSION)", want)
	checkTypeTargets(t, dSQLServer, "SELECT CAST(x AS ROWVERSION) FROM t", map[keywords.SQLDialect]string{dPostgres: "!row version"})
}

func TestTranspileOffsetDefaultToSQLServer(t *testing.T) {
	const ss = keywords.DialectSQLServer
	for sql, want := range map[string]string{
		"CREATE TABLE t (a timestamptz DEFAULT now(), b INT DEFAULT 1)": "CREATE TABLE t (a DATETIMEOFFSET(6) DEFAULT SYSDATETIMEOFFSET(), b INT DEFAULT 1)",
		"CREATE TABLE t (a timestamptz DEFAULT CURRENT_TIMESTAMP)":      "CREATE TABLE t (a DATETIMEOFFSET(6) DEFAULT SYSDATETIMEOFFSET())",
		"CREATE TABLE t (a timestamp DEFAULT CURRENT_TIMESTAMP)":        "CREATE TABLE t (a DATETIME2(6) DEFAULT CURRENT_TIMESTAMP)",
		"ALTER TABLE t ADD COLUMN a timestamptz DEFAULT now()":          "ALTER TABLE t ADD COLUMN a DATETIMEOFFSET(6) DEFAULT SYSDATETIMEOFFSET()",
	} {
		checkTypeTargets(t, dPostgres, sql, map[keywords.SQLDialect]string{ss: want})
	}
}

func TestTranspileBareNumeric(t *testing.T) {
	// A source that keeps every digit.
	for _, sql := range []string{"CREATE TABLE t (p NUMERIC)", "SELECT x::numeric FROM t", "ALTER TABLE t ALTER COLUMN p TYPE decimal"} {
		want := map[keywords.SQLDialect]string{}
		for _, to := range []keywords.SQLDialect{dMySQL, dMariaDB, dSQLServer, dSnowflake, dClickHouse, dBigQuery, dRedshift} {
			want[to] = "!without a precision keeps every digit"
		}
		checkTypeTargets(t, dPostgres, sql, want)
	}
	checkTypeTargets(t, dPostgres, "CREATE TABLE t (p NUMERIC)", map[keywords.SQLDialect]string{
		dPostgres: "CREATE TABLE t (p NUMERIC)", dSQLite: "CREATE TABLE t (p NUMERIC)",
		dGeneric: "CREATE TABLE t (p NUMERIC)", dOracle: "CREATE TABLE t (p NUMBER)",
	})
	checkTypeTargets(t, dPostgres, "SELECT CAST(1 AS numeric)", map[keywords.SQLDialect]string{
		dSQLServer: "SELECT CAST(1 AS numeric(38,0))", dMySQL: "SELECT CAST(1 AS DECIMAL(38,0))",
		dBigQuery: "SELECT CAST(1 AS BIGNUMERIC(38,0))",
	})
	checkTypeTargets(t, dOracle, "CREATE TABLE t (p NUMBER)", map[keywords.SQLDialect]string{
		dPostgres: "CREATE TABLE t (p NUMERIC)", dMySQL: "!keeps every digit", dSQLServer: "!keeps every digit",
		dSnowflake: "!keeps every digit", dRedshift: "!keeps every digit",
	})
	// Oracle NUMERIC and DECIMAL, unlike NUMBER, have scale 0.
	checkTypeTargets(t, dOracle, "CREATE TABLE t (p NUMERIC)", map[keywords.SQLDialect]string{
		dPostgres: "CREATE TABLE t (p NUMERIC(38,0))", dMySQL: "CREATE TABLE t (p NUMERIC(38,0))",
		dSnowflake: "CREATE TABLE t (p NUMERIC)",
	})
	// The source's default is written where the target's differs.
	checkTypeTargets(t, dMySQL, "CREATE TABLE t (p DECIMAL)", map[keywords.SQLDialect]string{
		dPostgres: "CREATE TABLE t (p DECIMAL(10,0))", dSQLServer: "CREATE TABLE t (p DECIMAL(10,0))",
		dOracle: "CREATE TABLE t (p NUMBER(10,0))", dMariaDB: "CREATE TABLE t (p DECIMAL)",
		dClickHouse: "CREATE TABLE t (p DECIMAL)", dSQLite: "CREATE TABLE t (p DECIMAL)",
	})
	checkTypeTargets(t, dSQLServer, "CREATE TABLE t (p DECIMAL)", map[keywords.SQLDialect]string{
		dPostgres: "CREATE TABLE t (p DECIMAL(18,0))", dRedshift: "CREATE TABLE t (p DECIMAL)",
		dMySQL: "CREATE TABLE t (p DECIMAL(18,0))",
	})
	checkTypeTargets(t, dSnowflake, "CREATE TABLE t (p NUMBER)", map[keywords.SQLDialect]string{
		dPostgres: "CREATE TABLE t (p DECIMAL(38,0))", dOracle: "CREATE TABLE t (p NUMBER(38,0))",
		dBigQuery: "CREATE TABLE t (p BIGNUMERIC(38,0))",
	})
}

func TestTranspileOracleDate(t *testing.T) {
	checkTypeTargets(t, dOracle, "CREATE TABLE t (d DATE)", map[keywords.SQLDialect]string{
		dPostgres:   "CREATE TABLE t (d TIMESTAMP(0))",
		dMySQL:      "CREATE TABLE t (d DATETIME)",
		dMariaDB:    "CREATE TABLE t (d DATETIME)",
		dSQLite:     "CREATE TABLE t (d DATETIME)",
		dSQLServer:  "CREATE TABLE t (d DATETIME2(0))",
		dOracle:     "CREATE TABLE t (d DATE)",
		dSnowflake:  "CREATE TABLE t (d TIMESTAMP_NTZ(0))",
		dClickHouse: "CREATE TABLE t (d DateTime64(0))",
		dBigQuery:   "CREATE TABLE t (d DATETIME)",
		dRedshift:   "CREATE TABLE t (d TIMESTAMP)",
		dGeneric:    "CREATE TABLE t (d TIMESTAMP(0))",
	})
	checkTypeTargets(t, dOracle, "SELECT CAST(x AS DATE) FROM t", map[keywords.SQLDialect]string{
		dPostgres: "SELECT CAST(x AS TIMESTAMP(0)) FROM t", dMySQL: "SELECT CAST(x AS DATETIME) FROM t",
		dSQLServer: "SELECT CAST(x AS DATETIME2(0)) FROM t",
	})
	checkTypeTargets(t, dOracle, "SELECT CAST(x AS DATE) + 1 FROM t", map[keywords.SQLDialect]string{
		dPostgres: "!count days", dSQLServer: "!count days", dSnowflake: "!count days",
	})
	checkTypeTargets(t, dPostgres, "CREATE TABLE t (d DATE)", map[keywords.SQLDialect]string{dOracle: "CREATE TABLE t (d DATE)"})
}
