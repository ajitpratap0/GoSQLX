// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"strings"
	"testing"
)

func TestBigQueryScriptingRefusal(t *testing.T) {
	for _, tc := range []struct{ sql, kind string }{
		{"declare x int64 default 1", "DECLARE"},
		{"create temp function f(x any type) as (x)", "CREATE FUNCTION"},
	} {
		if !vendorSyntaxNeeded(tc.sql, dBigQuery, dPostgres) {
			t.Errorf("prefilter missed %s", tc.sql)
		}
		for _, to := range []string{"postgresql", "sqlite", "sqlserver", "mysql", "snowflake"} {
			_, err := Transpile(tc.sql, dBigQuery, keywords.SQLDialect(to))
			var refusal *UnsupportedConstructError
			if !errors.As(err, &refusal) || !strings.Contains(refusal.Construct, tc.kind) {
				t.Errorf("%s to %s: %v", tc.sql, to, err)
			}
		}
		if _, err := Transpile(tc.sql, dBigQuery, dBigQuery); err != nil {
			t.Error(err)
		}
	}
}
