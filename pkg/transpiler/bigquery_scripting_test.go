// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestBigQueryScriptingRefusal(t *testing.T) {
	for _, tc := range []struct{ sql, kind string }{
		{"declare x int64 default 1", "DECLARE"},
		{"create procedure d.p() begin select 1; end", "CREATE PROCEDURE"},
		{"begin select 1; exception when error then select 2; end", "BEGIN"},
		{"if x then select 1; end if", "IF"},
		{"while true do break; end while", "WHILE"},
		{"outer_loop: loop leave outer_loop; end loop outer_loop", "LOOP"},
		{"repeat select 1; until true end repeat", "REPEAT"},
		{"for r in (select 1) do select 2; end for", "FOR"},
		{"create temp function f(x any type) as (x)", "CREATE FUNCTION"},
	} {
		if !vendorSyntaxNeeded(tc.sql, dBigQuery, dPostgres) {
			t.Errorf("prefilter missed %s", tc.sql)
		}
		for _, to := range []string{"postgresql", "sqlite", "sqlserver", "mysql", "snowflake"} {
			_, err := Transpile(tc.sql, dBigQuery, keywords.SQLDialect(to))
			var refusal *UnsupportedConstructError
			if !errors.As(err, &refusal) || !strings.Contains(refusal.Construct, tc.kind) || refusal.Pos.Line != 1 || refusal.Pos.Column != 1 {
				t.Errorf("%s to %s: %v", tc.sql, to, err)
			}
		}
		if _, err := Transpile(tc.sql, dBigQuery, dBigQuery); err != nil {
			t.Error(err)
		}
	}
}
