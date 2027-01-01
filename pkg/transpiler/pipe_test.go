// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler_test

import (
	"errors"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// The forms of the dialect guides that no other dialect reads the same way are
// refused by name.
func TestTranspile_DialectFormsRefused(t *testing.T) {
	const match = "SELECT * FROM t MATCH_RECOGNIZE (PARTITION BY a ORDER BY b MEASURES FIRST(b) AS f PATTERN (x+) DEFINE x AS b > 0)"
	for _, tc := range []struct {
		from, to       keywords.SQLDialect
		sql, construct string
	}{
		{"bigquery", "snowflake", "FROM t |> WHERE a > 1", "BigQuery pipe syntax (|>)"},
		{"bigquery", "postgresql", "SELECT * FROM (FROM t |> LIMIT 1) AS s", "BigQuery pipe syntax (|>)"},
		{"bigquery", "snowflake", "SELECT 1 AS a UNION ALL BY NAME SELECT 2 AS a", "set operation that matches columns by name"},
		{"snowflake", "bigquery", "SELECT 1 AS a UNION ALL BY NAME SELECT 2 AS a", "set operation that matches columns by name"},
		{"oracle", "bigquery", match, "MATCH_RECOGNIZE"},
		{"bigquery", "oracle", match, "MATCH_RECOGNIZE"},
		{"redshift", "postgresql", "CREATE MATERIALIZED VIEW v AUTO REFRESH YES AS SELECT 1 AS a", "Redshift materialized view AUTO REFRESH"},
	} {
		_, err := transpiler.Transpile(tc.sql, tc.from, tc.to)
		var refused *transpiler.UnsupportedConstructError
		if !errors.As(err, &refused) {
			t.Errorf("%s to %s: %s: %v", tc.from, tc.to, tc.sql, err)
		} else if refused.Construct != tc.construct {
			t.Errorf("%s to %s: construct %q, want %q", tc.from, tc.to, refused.Construct, tc.construct)
		}
	}
	for _, tc := range []struct {
		from, to  keywords.SQLDialect
		sql, want string
	}{
		{"bigquery", "bigquery", "FROM t |> WHERE a > 1", "FROM t |> WHERE a > 1"},
		{"clickhouse", "postgresql", "FROM t SELECT a", "SELECT a FROM t"},
		{"bigquery", "snowflake", "SELECT a, FROM t", "SELECT a FROM t"},
	} {
		if got, err := transpiler.Transpile(tc.sql, tc.from, tc.to); err != nil || got != tc.want {
			t.Errorf("%s to %s: %q, %v; want %q", tc.from, tc.to, got, err, tc.want)
		}
	}
}
