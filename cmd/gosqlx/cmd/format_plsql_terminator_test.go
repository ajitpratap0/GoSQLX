// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"strings"
	"testing"
)

// TestFormat_OraclePLSQLUnitKeepsTerminator: Oracle rejects a PL/SQL unit
// without the ";" after its final END, so format keeps it even when the unit
// is the last statement, in readable and compact output, with and without
// comments.
func TestFormat_OraclePLSQLUnitKeepsTerminator(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"BEGIN NULL; END;", "BEGIN NULL; END;"},
		{"CREATE OR REPLACE PROCEDURE p IS BEGIN NULL; END p;", "CREATE OR REPLACE PROCEDURE p IS BEGIN NULL; END p;"},
		{"CREATE OR REPLACE PACKAGE pk AS PROCEDURE a; END pk;", "CREATE OR REPLACE PACKAGE pk AS PROCEDURE a; END pk;"},
		{"-- deploy\nBEGIN NULL; END; -- done", "-- deploy\nBEGIN NULL; END; -- done"},
		{"SELECT 1 FROM dual;\nBEGIN NULL; END;", "SELECT 1\nFROM dual;\n\nBEGIN NULL; END;"},
		{"BEGIN NULL; END;\nSELECT 1 FROM dual;", "BEGIN NULL; END;\n\nSELECT 1\nFROM dual"},
	} {
		got, err := formatWith(tc.in, CLIFormatterOptions{IndentSize: 2, Uppercase: true, Dialect: "oracle"})
		if err != nil {
			t.Errorf("format(%q): %v", tc.in, err)
			continue
		}
		if strings.TrimRight(got, "\n") != tc.want {
			t.Errorf("format(%q)\n got %q\nwant %q", tc.in, got, tc.want)
		}
		compact, err := formatWith(tc.in, CLIFormatterOptions{Compact: true, Uppercase: true, Dialect: "oracle"})
		if err != nil {
			t.Errorf("format --compact(%q): %v", tc.in, err)
			continue
		}
		// The compact output ends the same way as the readable one.
		want := strings.TrimSuffix(tc.want, " -- done")
		want = want[strings.LastIndexAny(want, "\n ")+1:]
		if c := strings.TrimSuffix(strings.TrimRight(compact, "\n"), " -- done"); !strings.HasSuffix(c, want) {
			t.Errorf("format --compact(%q) = %q, want it to end with %q", tc.in, compact, want)
		}
	}
	// Other dialects keep the usual rule: no ";" after the last statement.
	got, err := formatWith("CREATE PROCEDURE p() BEGIN SELECT 1; END;", CLIFormatterOptions{IndentSize: 2, Uppercase: true, Dialect: "mysql"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasSuffix(strings.TrimRight(got, "\n"), ";") {
		t.Errorf("mysql procedure: got %q, want no final ';'", got)
	}
}

// TestFormat_ExecutableCommentOnlyStatement: validate accepts a MySQL
// executable comment followed by ";", so format keeps it verbatim instead of
// failing with E2005.
func TestFormat_ExecutableCommentOnlyStatement(t *testing.T) {
	for _, d := range []string{"mysql", "mariadb"} {
		for _, in := range []string{"/*! SET x=1 */;", "/*!40101 SET NAMES utf8 */;\n/*!40014 SET FOREIGN_KEY_CHECKS=0 */;"} {
			got, err := formatWith(in, CLIFormatterOptions{IndentSize: 2, Uppercase: true, Dialect: d})
			if err != nil {
				t.Errorf("%s format(%q): %v", d, in, err)
				continue
			}
			if strings.TrimRight(got, "\n") != in {
				t.Errorf("%s format(%q) = %q, want the input", d, in, got)
			}
		}
	}
}
