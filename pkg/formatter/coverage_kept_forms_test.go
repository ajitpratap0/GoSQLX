// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestTypedFormsKeepEarlierStatements lists valid statements next to the
// typed syntax added in v1.21.0 that an earlier reader accepted as text. Each
// one must still be read and come back with every word, name and quote.
func TestTypedFormsKeepEarlierStatements(t *testing.T) {
	for _, tc := range []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{keywords.DialectMySQL, `SELECT * FROM JSON_TABLE('["abc"]', '$[*]' COLUMNS (s VARCHAR(20) CHARACTER SET utf8mb4 PATH '$')) jt`},
		{keywords.DialectPostgreSQL, `SELECT * FROM JSON_TABLE('[1]', '$[*]' COLUMNS (nested INT PATH '$')) jt`},
		{keywords.DialectMySQL, `TABLE sales ORDER BY id LIMIT 1 INTO @id, @total`},
		{keywords.DialectMySQL, `TABLE sales INTO OUTFILE '/tmp/sales.csv'`},
		{keywords.DialectPostgreSQL, `ALTER SUBSCRIPTION s OWNER TO by`},
		{keywords.DialectSnowflake, `ALTER TASK count_tables MODIFY AS SHOW TABLES IN SCHEMA sales ->> SELECT COUNT(*) FROM $1`},
		{keywords.DialectBigQuery, `CREATE TEMP FUNCTION f(x STRING) AS (DATE_ADD(CURRENT_DATE(), INTERVAL CAST(x AS INT64) DAY))`},
		{keywords.DialectSQLite, `CREATE TABLE contacts (email TEXT MASKED)`},
		{keywords.DialectClickHouse, `CREATE TABLE dist (group String) ENGINE=Distributed('cluster', 'db', 'src', cityHash64(group))`},
		{keywords.DialectClickHouse, `ALTER TABLE metrics MATERIALIZE STATISTICS interval`},
		{keywords.DialectClickHouse, `SELECT * FROM remote('127.0.0.1', system, settings)`},
		{keywords.DialectClickHouse, `DROP DATABASE $1`},
		{keywords.DialectClickHouse, `CREATE TABLE foo (bar String, projection p (select * apply groupUniqArray(100))) ENGINE=MergeTree ORDER BY bar`},
		{keywords.DialectClickHouse, `ALTER TABLE foo ADD projection p (select * apply groupUniqArray(100) ORDER BY (a))`},
		{keywords.DialectClickHouse, "CREATE TABLE dist ON CLUSTER \"Hash\" (a String) ENGINE=MergeTree ORDER BY a"},
		// Bare, ClickHouse reads two of these names as numbers and rejects
		// the letters outside ASCII.
		{keywords.DialectClickHouse, "SELECT \"Inf\", `NaN`, t.`inf`, inf, -nan, \"é\" FROM `é`"},
	} {
		t.Run(string(tc.dialect)+"/"+tc.sql, func(t *testing.T) {
			opts := formatter.Options{Compact: true, Dialect: string(tc.dialect)}
			out, err := formatter.New(opts).Format(tc.sql)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(strings.Fields(out), " "); got != tc.sql {
				t.Errorf("written as %q, want %q", got, tc.sql)
			}
		})
	}
}
