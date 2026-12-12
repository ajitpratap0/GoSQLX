// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// TestSourceOnlyTypesFailClosed pins that types with no equivalent in the
// target are refused instead of being written out unchanged.
func TestSourceOnlyTypesFailClosed(t *testing.T) {
	for _, tc := range []struct {
		sql      string
		from, to keywords.SQLDialect
		want     string
	}{
		{"SELECT x::ARRAY", keywords.DialectSnowflake, keywords.DialectPostgreSQL, "ARRAY"},
		{"SELECT CAST(y AS ARRAY(INT))", keywords.DialectSnowflake, keywords.DialectPostgreSQL, "ARRAY(INT)"},
		{"SELECT CAST(x AS Nullable(Decimal(18, 4)))", keywords.DialectClickHouse, keywords.DialectPostgreSQL, "Nullable"},
		{"SELECT CAST(x AS DateTime64(3, 'UTC'))", keywords.DialectClickHouse, keywords.DialectMySQL, "DateTime64"},
		{"SELECT geography::Point(47.6, -122.3, 4326)", keywords.DialectSQLServer, keywords.DialectPostgreSQL, "static member"},
		{"CREATE TABLE t (a INTEGER name TEXT)", keywords.DialectSQLite, keywords.DialectPostgreSQL, "free-form"},
	} {
		out, err := transpiler.Transpile(tc.sql, tc.from, tc.to)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got (%q, %v), want an error mentioning %q", tc.sql, out, err, tc.want)
		}
	}
	// Same-dialect and plain types are unaffected.
	for _, tc := range []struct {
		sql      string
		from, to keywords.SQLDialect
	}{
		{"SELECT x::ARRAY", keywords.DialectSnowflake, keywords.DialectSnowflake},
		{"SELECT CAST(x AS Decimal(10, 2))", keywords.DialectClickHouse, keywords.DialectPostgreSQL},
		{"CREATE TABLE t (a INTEGER)", keywords.DialectSQLite, keywords.DialectPostgreSQL},
	} {
		if _, err := transpiler.Transpile(tc.sql, tc.from, tc.to); err != nil {
			t.Errorf("%s: %v", tc.sql, err)
		}
	}
}
