// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestSQLiteEpoch(t *testing.T) {
	for _, tc := range []struct {
		to                     keywords.SQLDialect
		epoch, fromEpoch, days string
	}{
		{dPostgres, "CAST(FLOOR(EXTRACT(EPOCH FROM x)) AS BIGINT)", "TO_TIMESTAMP(x) AT TIME ZONE 'UTC'", "(EXTRACT(EPOCH FROM CAST(a AS TIMESTAMP) - CAST(b AS TIMESTAMP)) / 86400.0)"},
		{dRedshift, "CAST(FLOOR(EXTRACT(EPOCH FROM x)) AS BIGINT)", "TIMESTAMP 'epoch' + x * INTERVAL '1 second'", "(DATEDIFF(microsecond, b, a) / 1000000.0 / 86400.0)"},
		{dMySQL, "TIMESTAMPDIFF(SECOND, '1970-01-01', x)", "", "(TIMESTAMPDIFF(microsecond, b, a) / 1000000.0 / 86400.0)"},
		{dMariaDB, "TIMESTAMPDIFF(SECOND, '1970-01-01', x)", "", "(TIMESTAMPDIFF(microsecond, b, a) / 1000000.0 / 86400.0)"},
		{dSQLServer, "DATEDIFF_BIG(second, '19700101', x)", "", "(DATEDIFF_BIG(microsecond, b, a) / 1000000.0 / 86400.0)"},
		{dClickHouse, "toUnixTimestamp(x, 'UTC')", "toDateTime64(x, 0, 'UTC')", "(dateDiff('microsecond', b, a) / 1000000.0 / 86400.0)"},
		{dSnowflake, "DATE_PART(epoch_second, x)", "TO_TIMESTAMP_NTZ(x)", "(DATEDIFF(microsecond, b, a) / 1000000.0 / 86400.0)"},
		{dBigQuery, "UNIX_SECONDS(CAST(x AS TIMESTAMP))", "", "(TIMESTAMP_DIFF(CAST(a AS TIMESTAMP), CAST(b AS TIMESTAMP), microsecond) / 1000000.0 / 86400.0)"},
		{dOracle, "FLOOR((TRUNC(x) - TO_DATE('1970-01-01', 'YYYY-MM-DD')) * 86400 + TO_NUMBER(TO_CHAR(CAST(x AS TIMESTAMP), 'SSSSSFF3')) / 1000)", "", "(((TRUNC(a) - TRUNC(b)) * 86400 + (TO_NUMBER(TO_CHAR(CAST(a AS TIMESTAMP), 'SSSSSFF3')) / 1000 - TO_NUMBER(TO_CHAR(CAST(b AS TIMESTAMP), 'SSSSSFF3')) / 1000)) / 86400.0)"},
	} {
		for _, fn := range []string{"unixepoch(x)", "strftime('%s', x)"} {
			wantTranspiled(t, "SELECT "+fn+" FROM t", dSQLite, tc.to, "SELECT "+tc.epoch+" FROM t")
		}
		wantTranspiled(t, "SELECT julianday(a)-julianday(b) FROM t", dSQLite, tc.to, "SELECT "+tc.days+" FROM t")
		wantRefusal(t, "SELECT julianday(a) FROM t", dSQLite, tc.to, "JULIANDAY")
		const sql = "SELECT datetime(x, 'unixepoch') FROM t"
		if tc.fromEpoch == "" {
			wantRefusal(t, sql, dSQLite, tc.to, "unixepoch")
		} else {
			wantTranspiled(t, sql, dSQLite, tc.to, "SELECT "+tc.fromEpoch+" FROM t")
		}
	}
}

func TestSQLiteDates(t *testing.T) {
	for _, tc := range []dateCase{
		{dSQLite, dPostgres, "CURRENT_TIMESTAMP", "CURRENT_TIMESTAMP AT TIME ZONE 'UTC'"},
		{dSQLite, dPostgres, "date('now'), CURRENT_TIMESTAMP", "CAST(CURRENT_TIMESTAMP AT TIME ZONE 'UTC' AS DATE), CURRENT_TIMESTAMP AT TIME ZONE 'UTC'"},
		{dSQLite, dOracle, "date('now'), time('now')", "TRUNC(SYS_EXTRACT_UTC(SYSTIMESTAMP)), TO_CHAR(SYS_EXTRACT_UTC(SYSTIMESTAMP), 'HH24:MI:SS')"},
		{dSQLite, dMySQL, "unixepoch('now')", "UNIX_TIMESTAMP()"},
		{dSQLite, dClickHouse, "unixepoch('now')", "toUnixTimestamp(now())"},
		{dSQLite, dPostgres, "datetime('2024-03-15 20:30', '-2 days', '1 hour', '+3 minutes','-1 second')", "CAST('2024-03-15 20:30' AS TIMESTAMP) - INTERVAL '2 DAY' + INTERVAL '1 HOUR' + INTERVAL '3 MINUTE' - INTERVAL '1 SECOND'"},
		{dSQLite, dPostgres, "datetime('2024-01-31', 'start of month', '+1 month')", "DATE_TRUNC('month', CAST('2024-01-31' AS DATE)) + INTERVAL '1 MONTH'"},
		{dSQLite, dOracle, "datetime(x, 'start of year','-1 year')", "TRUNC(x, 'YYYY') - NUMTOYMINTERVAL(1, 'YEAR')"},
		{dSQLite, dSnowflake, "date (x,'start of day','+1 day')", "CAST(DATE_TRUNC('day', x) + INTERVAL '1 DAY' AS DATE)"},
		{dSQLite, dPostgres, "\"datetime\"(x)", "\"datetime\"(x)"},
		{dPostgres, dMySQL, "unixepoch(x), julianday(x)", "unixepoch(x), julianday(x)"},
	} {
		wantTranspiled(t, "SELECT "+tc.sql+" FROM t", tc.from, tc.to, "SELECT "+tc.want+" FROM t")
	}
	for _, m := range []string{"localtime", "utc", "weekday 3", "1 month", "-1 year", "1.5 days", "subsec"} {
		wantRefusal(t, "SELECT date('now', '"+m+"')", dSQLite, dPostgres, m)
	}
	for _, arg := range []string{"'2024-02-30'", "'abc'", "123", "x, modifier", "x, 'start of month', '+30 days', '+1 month'"} {
		wantRefusal(t, "SELECT datetime("+arg+")", dSQLite, dPostgres, "DATETIME")
	}
	_, err := Transpile("SELECT date(x,'utc'),julianday(a),time(x,'localtime')", dSQLite, dMySQL)
	var many *UnsupportedConstructsError
	if !errors.As(err, &many) || len(many.Errors) != 3 {
		t.Fatalf("Expected all three refusals, got %v", err)
	}
}

func TestSQLiteDefaultTimestamp(t *testing.T) {
	const sql = "CREATE TABLE a (c TIMESTAMP DEFAULT CURRENT_TIMESTAMP)"
	wantTranspiled(t, sql, dSQLite, dMySQL, sql)
	wantTranspiled(t, sql, dSQLite, dPostgres, sql)
}
