// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package execmask

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestMask(t *testing.T) {
	const sql = "select 1;\nINSERT INTO t /*!VALUES (1)*/ ;\n/*!40101 SET x = 1 */;\nselect 2 /* c */;"
	m, ok := Mask(sql, keywords.DialectMySQL, 0)
	if !ok {
		t.Fatal("Mask refused a script the server runs")
	}
	want := "select 1;\n/*!GOSQLX_EXEC_0*/ ;\n/*!GOSQLX_EXEC_1*/;\nselect 2 /* c */;"
	if m.SQL != want {
		t.Fatalf("masked:\n%s\nwant:\n%s", m.SQL, want)
	}
	out, ok := m.Restore(strings.ToUpper(m.SQL[:9]) + m.SQL[9:])
	if !ok || out != "SELECT 1;\n"+sql[10:] {
		t.Errorf("Restore = %q, %v", out, ok)
	}
	// A placeholder lost or repeated in the output refuses the result.
	if _, ok := m.Restore("select 1;"); ok {
		t.Error("Restore accepted output without the placeholders")
	}
	if _, ok := m.Restore(m.SQL + m.SQL); ok {
		t.Error("Restore accepted output with a placeholder twice")
	}
}

func TestMaskPlaceholderNotInSource(t *testing.T) {
	const sql = "SELECT '/*!GOSQLX_EXEC_' AS a;\nINSERT INTO t /*!VALUES (1)*/;"
	m, ok := Mask(sql, keywords.DialectMariaDB, 0)
	if !ok || !strings.Contains(m.SQL, "/*!GOSQLX_EXEC_X0*/") {
		t.Fatalf("Mask = %+v, %v", m, ok)
	}
}

func TestMaskRefuses(t *testing.T) {
	for _, tc := range []struct {
		sql     string
		dialect keywords.SQLDialect
	}{
		{"INSERT INTO t /*!VALUES (1)*/;", keywords.DialectPostgreSQL},
		{"INSERT INTO t /*!VALUES (1)*/;", ""},
		{"SELECT 1;", keywords.DialectMySQL},                         // no executable comment
		{"SELECT 1 /* ! */;", keywords.DialectMySQL},                 // ordinary comment
		{"SELECT '/*!x*/';", keywords.DialectMySQL},                  // inside a string
		{"INSERT INTO t /*!VALUES (1*/;", keywords.DialectMySQL},     // does not parse when run
		{"INSERT INTO t /*!VALUES (1)*/ 'x;", keywords.DialectMySQL}, // does not tokenize
	} {
		if m, ok := Mask(tc.sql, tc.dialect, 0); ok {
			t.Errorf("Mask(%q, %q) = %q, want refused", tc.sql, tc.dialect, m.SQL)
		}
	}
}
