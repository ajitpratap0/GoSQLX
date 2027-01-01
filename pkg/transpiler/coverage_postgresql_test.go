// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"
	"testing"
)

func TestCoveragePostgreSQLOperatorRefusal(t *testing.T) {
	for sql, want := range map[string]string{
		"SELECT a <+> b":                         "<+> operator",
		"SELECT @@ box '((0,0),(2,2))'":          "@@ prefix operator",
		"SELECT # path '((1,0),(0,1))'":          "# prefix operator",
		"SELECT a ORDER BY a USING ~<~":          "ORDER BY USING ~<~",
		"SELECT array_agg(a ORDER BY a USING <)": "ORDER BY USING <",
	} {
		t.Run(sql, func(t *testing.T) {
			_, err := Transpile(sql, dPostgres, dMySQL)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("got %v, want refusal naming %s", err, want)
			}
		})
	}
}

func TestCoveragePostgreSQLQueryRefusal(t *testing.T) {
	for sql, want := range map[string]string{
		"SELECT ALL FROM t":                     "SELECT with an empty target list",
		"SELECT * FROM f() AS (a text)":         "table function record column definitions",
		"SELECT * FROM f() f(a public.ty)":      "table function record column definitions",
		"SELECT * FROM (a JOIN b USING (id)) j": "alias after a parenthesized join group",
		"WITH x AS (SELECT 1) VALUES (FALSE)":   "WITH ... VALUES",
	} {
		t.Run(sql, func(t *testing.T) {
			_, err := Transpile(sql, dPostgres, dMySQL)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("got %v, want refusal naming %s", err, want)
			}
		})
	}
}

func TestCoveragePostgreSQLIntervalAndCollationRefusal(t *testing.T) {
	for sql, want := range map[string]string{
		"SELECT COLLATION FOR ('a')":             "COLLATION FOR",
		"SELECT interval '1.234' second(2)":      "INTERVAL SECOND precision",
		"SELECT '1 day'::interval day to minute": "INTERVAL cast with a field qualifier",
	} {
		_, err := Transpile(sql, dPostgres, dMySQL)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want refusal naming %s", sql, err, want)
		}
	}
}

func TestCoveragePostgreSQLTableRefusal(t *testing.T) {
	for sql, want := range map[string]string{
		"CREATE TABLE t ()": "empty column list",
		"CREATE TABLE p PARTITION OF t (a DEFAULT 1) DEFAULT":               "PARTITION OF with column or constraint overrides",
		"CREATE TABLE t (a text STORAGE EXTERNAL)":                          "column STORAGE EXTERNAL",
		"CREATE TABLE t (i int) WITH (autovacuum_vacuum_scale_factor = -1)": "storage parameter autovacuum_vacuum_scale_factor",
	} {
		_, err := Transpile(sql, dPostgres, dMySQL)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want refusal naming %s", sql, err, want)
		}
	}
}

func TestCoveragePostgreSQLDDLQueryAndIndexRefusal(t *testing.T) {
	for sql, want := range map[string]string{
		"CREATE TABLE t AS EXECUTE q(1)":                                         "CREATE TABLE AS EXECUTE",
		"CREATE MATERIALIZED VIEW v USING heap AS SELECT 1":                      "CREATE MATERIALIZED VIEW USING",
		"EXPLAIN (COSTS OFF) CREATE MATERIALIZED VIEW v AS SELECT 1":             "EXPLAIN CREATE MATERIALIZED VIEW",
		"EXPLAIN (ANALYZE, BUFFERS) EXECUTE q(2)":                                "EXPLAIN EXECUTE",
		"CREATE INDEX i ON t USING gist (a gist_trgm_ops(siglen=32))":            "operator class gist_trgm_ops",
		"INSERT INTO t VALUES ('a') ON CONFLICT (a text_pattern_ops) DO NOTHING": "operator class text_pattern_ops",
	} {
		_, err := Transpile(sql, dPostgres, dMySQL)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want refusal naming %s", sql, err, want)
		}
	}
}

func TestCoveragePostgreSQLMergeAndAlterRefusal(t *testing.T) {
	for sql, want := range map[string]string{
		"MERGE INTO ONLY t USING u ON t.a = u.a WHEN MATCHED THEN DELETE":                                     "MERGE INTO ONLY",
		"MERGE INTO t USING a JOIN b ON a.x = b.x ON t.a = a.a WHEN MATCHED THEN DO NOTHING":                  "MERGE USING joined table",
		"MERGE INTO t USING u ON t.a = u.a WHEN NOT MATCHED THEN INSERT (a) OVERRIDING USER VALUE VALUES (1)": "MERGE INSERT OVERRIDING USER VALUE",
		"ALTER TABLE t OF ty":              "ALTER TABLE OF",
		"ALTER TABLE t NOT OF":             "ALTER TABLE NOT OF",
		"ALTER TABLE t* ADD COLUMN e int4": "ALTER TABLE inheritance marker *",
	} {
		_, err := Transpile(sql, dPostgres, dMySQL)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want refusal naming %s", sql, err, want)
		}
	}
}

func TestCoveragePostgreSQLQualifiedAndQuantifiedOperatorRefusal(t *testing.T) {
	for sql, want := range map[string]string{
		`SELECT OPERATOR("My.Schema".@@) b FROM t`:                   `OPERATOR("My.Schema".@@) prefix operator`,
		`SELECT a FROM t ORDER BY a USING OPERATOR("My.Schema".~<~)`: `ORDER BY USING OPERATOR("My.Schema".~<~)`,
		`SELECT a <+> ANY (ARRAY[1, 2]) FROM t`:                      "<+> ANY operator",
	} {
		_, err := Transpile(sql, dPostgres, dMySQL)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want refusal naming %s", sql, err, want)
		}
	}
}
