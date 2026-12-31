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

func TestFaithfulClickHouseDDL(t *testing.T) {
	for sql, name := range map[string]string{
		"CREATE TABLE t (a UInt8) ENGINE = S3(c, filename = currentDatabase() || 'x')":                    "ENGINE",
		"CREATE TABLE a (x UInt8) ENGINE = Memory PARALLEL WITH CREATE TABLE b (x UInt8) ENGINE = Memory": "PARALLEL WITH",
	} {
		wantRefusal(t, sql, dClickHouse, dMySQL, name)
		wantRefusal(t, sql, dClickHouse, dBigQuery, name)
	}
}

func TestFaithfulMySQL(t *testing.T) {
	for sql, name := range map[string]string{
		"SELECT CONVERT(x USING utf8mb4)":                   "CONVERT USING",
		"SELECT CAST(x AS CHAR CHARACTER SET latin1)":       "CHARACTER SET",
		"SELECT CAST(x AS CHAR CHARSET utf8mb4)":            "CHARSET",
		"SELECT CONVERT(x USING `my charset`)":              "CONVERT USING",
		"SELECT CAST(x AS CHAR CHARACTER SET `my charset`)": "CHARACTER SET",
		"SELECT CAST(x AS CHAR(10) CHARSET `my charset`)":   "CHARSET",
		"CREATE TABLE t (p POINT SRID 0x10E6)":              "SRID",
	} {
		wantRefusal(t, sql, dMySQL, dBigQuery, name)
		wantRefusal(t, sql, dMySQL, dPostgres, name)
	}
}
