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
