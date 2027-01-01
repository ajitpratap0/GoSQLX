// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestDialectCoverageCompactRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{keywords.DialectClickHouse, "ALTER TABLE mv MODIFY QUERY SELECT a, b FROM t SETTINGS max_threads = 2, max_block_size = 100"},
		{keywords.DialectClickHouse, "SELECT * APPLY quantile(0.9) FROM t"},
		{keywords.DialectClickHouse, `CREATE TABLE t (s String, INDEX ix s TYPE text(tokenizer = splitByString([ '\\' ])) GRANULARITY 1) ENGINE=MergeTree ORDER BY s`},
		{keywords.DialectBigQuery, "SELECT offset AS offset, values AS values FROM t"},
		{keywords.DialectBigQuery, "SELECT offset, values, a[OFFSET(0)] FROM t LIMIT 1 OFFSET 2"},
		{keywords.DialectBigQuery, "SELECT ds.offset(x), ds.values(x) FROM t"},
		{keywords.DialectClickHouse, "SELECT all AS all, interval AS interval, key AS key FROM t"},
		{keywords.DialectClickHouse, "SELECT key(x), interval + 1, INTERVAL 1 DAY FROM t"},
		{keywords.DialectClickHouse, "SELECT db.all(x), db.interval(x), db.key(x) FROM t"},
		{keywords.DialectSQLServer, "SELECT start AS start, window AS window FROM t"},
		{keywords.DialectSQLServer, "SELECT start(x), window(x) FROM t"},
		{keywords.DialectSQLServer, "SELECT dbo.start(x), dbo.window(x) FROM t"},
		{keywords.DialectSQLServer, "SELECT * FROM t AS start WITH (NOLOCK) INNER JOIN u AS window WITH (NOLOCK) ON start.id = window.id"},
		{keywords.DialectMySQL, "SELECT CHAR(n USING utf8mb4), COUNT(DISTINCT a, b) FROM t"},
		{keywords.DialectMariaDB, "SELECT CHAR(n USING utf8mb4), COUNT(DISTINCT a, b) FROM t"},
		{keywords.DialectPostgreSQL, "SELECT j.id FROM (a INNER JOIN b USING (id)) AS j WHERE j.id = 1"},
		{keywords.DialectSQLite, "SELECT j.id FROM (a INNER JOIN b USING (id)) AS j WHERE j.id = 1"},
		{keywords.DialectSQLServer, "SELECT id FROM db..t"},
		{keywords.DialectSQLServer, "TRUNCATE TABLE db..t"},
		{keywords.DialectSQLServer, "DROP TABLE db..t"},
		{keywords.DialectSQLServer, "CREATE TABLE db..t (id INT)"},
		{keywords.DialectSQLServer, "CREATE INDEX ix ON db..t (id)"},
	} {
		t.Run(string(tc.dialect)+"/"+tc.sql, func(t *testing.T) {
			style := ast.CompactStyle()
			style.Dialect = string(tc.dialect)
			style.SourceDialect = style.Dialect
			if got := formatWithDialect(t, tc.sql, tc.dialect, style); got != tc.sql {
				t.Errorf("got %q, want %q", got, tc.sql)
			}
		})
	}
}
