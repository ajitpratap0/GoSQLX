// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestWarehouseSyntaxRefusals(t *testing.T) {
	for _, tc := range []struct {
		from, to  keywords.SQLDialect
		sql, want string
	}{
		{keywords.DialectDuckDB, dPostgres, "CREATE VIEW v WITH (a = 1) AS SELECT 1", "DuckDB CREATE VIEW WITH"},
		{keywords.DialectDuckDB, dBigQuery, "SELECT ARRAY_AGG(x ORDER BY ALL) FROM t", "ORDER BY ALL"},
		{dBigQuery, dPostgres, "SELECT r'a' \"b\"", "adjacent STRING or BYTES literals"},
		{dBigQuery, dMySQL, "SELECT `a\\`b` FROM t", "backtick-quoted identifier"},
		{dBigQuery, dRedshift, "CREATE TABLE t (a STRUCT<b INT64 OPTIONS (description = 'x')>)", "STRUCT field OPTIONS"},
		{dBigQuery, dRedshift, "SELECT STRING_AGG(x, ',' LIMIT 2) FROM t", "aggregate LIMIT"},
		{dBigQuery, dPostgres, "SELECT ANY_VALUE(x HAVING MIN y) FROM t", "HAVING MIN"},
		{dBigQuery, dSQLite, "SELECT a ^ b FROM t", "bitwise XOR operator ^"},
		{dRedshift, dPostgres, "SELECT k, v FROM t AS c, UNPIVOT c.arr[0] AS v AT k", "UNPIVOT SUPER path"},
		{dRedshift, dBigQuery, "ALTER TABLE t ALTER DISTSTYLE KEY DISTKEY c", "ALTER DISTSTYLE"},
		{dRedshift, dPostgres, "ALTER TABLE t ALTER DISTKEY c", "ALTER DISTKEY"},
		{dRedshift, dPostgres, "ALTER TABLE t ALTER SORTKEY (c)", "ALTER SORTKEY"},
		{dRedshift, dBigQuery, "ALTER TABLE s.t DROP PARTITION (d = '2020')", "DROP PARTITION (values)"},
		{dRedshift, dBigQuery, "REVOKE ALL ON SCHEMA s FROM IAM_ROLE 'arn'", "REVOKE IAM_ROLE"},
		{dRedshift, dPostgres, "CREATE MODEL m FROM t TARGET y FUNCTION f IAM_ROLE default SETTINGS (S3_BUCKET 'b')", "Redshift CREATE MODEL"},
		{dSQLite, dRedshift, "SELECT a COLLATE NOCASE -> 'b' FROM t", "COLLATE with JSON ->"},
		{dSQLite, dBigQuery, "SELECT a ->> 'b' COLLATE BINARY FROM t", "COLLATE with JSON ->>"},
		{dBigQuery, keywords.DialectDuckDB, "SELECT b'a' /* separator */ br'b'", "adjacent STRING or BYTES literals"},
		{dSQLite, dPostgres, "INSERT INTO t VALUES (1) ON CONFLICT (lower(a) COLLATE NOCASE ASC) DO NOTHING", "ON CONFLICT target ASC"},
		{dSQLite, dBigQuery, "INSERT INTO t VALUES (1) ON CONFLICT (a DESC) DO NOTHING", "ON CONFLICT target DESC"},
	} {
		out, err := Transpile(tc.sql, tc.from, tc.to)
		if err == nil || out != "" || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s to %s: want refusal naming %q, got %q, %v", tc.from, tc.to, tc.want, out, err)
		}
	}
}
