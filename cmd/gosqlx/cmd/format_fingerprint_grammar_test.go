// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import "testing"

// TestFormat_FingerprintPreservingGrammarGaps formats statements of the
// grammar added for #1048 that the corpus does not cover, in every format
// mode, and checks that the output keeps the input's fingerprint, parses
// and formats to itself: spellings the source chose (a bare XMLATTRIBUTES
// alias, APPLY f, a dashed BigQuery name, br'..', _binary 'a' 'b', FOR
// SYSTEM_TIME after the alias) are written back as written.
func TestFormat_FingerprintPreservingGrammarGaps(t *testing.T) {
	tests := []struct{ dialect, sql string }{
		{"oracle", `SELECT XMLELEMENT(NAME employee, XMLATTRIBUTES(employee_id id)) FROM employees`},
		{"oracle", `SELECT XMLELEMENT(foo, XMLATTRIBUTES(1 AS "b", 2 c), 'x') FROM dual`},
		{"clickhouse", `SELECT * APPLY toString FROM t`},
		{"clickhouse", `SELECT * APPLY toString APPLY (length) FROM t`},
		{"bigquery", `SELECT * FROM my-project.d.t`},
		{"bigquery", `SELECT * FROM my-dashed-project.d.t AS x`},
		{"bigquery", `DROP VIEW IF EXISTS my-project.d.v`},
		{"bigquery", `CREATE TABLE d.t2 (a INT64 REFERENCES my-project.d.t (a))`},
		{"bigquery", `SELECT b'\xff', B"\x00\xfe\X41", b'\377\101é', rb'\xff', br'a\''`},
		{"bigquery", "SELECT o.id FROM orders o JOIN order_history h FOR SYSTEM_TIME AS OF TIMESTAMP '2024-01-01' ON o.id = h.order_id"},
		{"mysql", `SELECT _binary 'a' 'b' 'c'`},
		{"mariadb", `SELECT _binary 'a' 'b'`},
	}
	for _, tt := range tests {
		for _, mode := range fingerprintFormatModes() {
			t.Run(tt.dialect+"/"+mode.name+"/"+tt.sql, func(t *testing.T) {
				if !parsesIn(tt.sql, tt.dialect) {
					t.Fatalf("does not parse in %s", tt.dialect)
				}
				if kind, out := checkFingerprintPreserved(tt.sql, tt.dialect, mode); kind != "" {
					t.Errorf("%s: %s", kind, out)
				}
			})
		}
	}
}
