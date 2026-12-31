// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import "testing"

func TestFaithfulOperators(t *testing.T) {
	for _, op := range []string{"~~", "~~*", "?-", "?-|", "?||", "?#"} {
		sql := "SELECT a " + op + " b FROM t"
		wantRefusal(t, sql, dPostgres, dBigQuery, op)
		wantRefusal(t, sql, dPostgres, dMySQL, op)
	}
}

func TestFaithfulClickHouseExpressions(t *testing.T) {
	for query, name := range map[string]string{
		"SELECT medianGK()(x) FROM t":                               "medianGK",
		"SELECT medianGK( ) /* gap */ (x) FROM t":                   "medianGK",
		"SELECT * FROM t WHERE x GLOBAL NOT IN ()":                  "GLOBAL NOT IN",
		"SELECT * REPLACE (x+1 AS x) EXCEPT (b) APPLY (sum) FROM t": "REPLACE",
	} {
		wantRefusal(t, query, dClickHouse, dPostgres, name)
		wantRefusal(t, query, dClickHouse, dBigQuery, name)
	}
}
