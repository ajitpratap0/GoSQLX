// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler_test

import (
	"errors"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

func TestTranspileEngineSyntaxExactRefusals(t *testing.T) {
	const (
		pg = keywords.DialectPostgreSQL
		sf = keywords.DialectSnowflake
		bq = keywords.DialectBigQuery
	)
	for _, tc := range []struct {
		name           string
		from, to       keywords.SQLDialect
		sql, construct string
	}{
		{"JSON constructor null treatment", pg, keywords.DialectMySQL,
			"SELECT JSON_ARRAY(id, note ABSENT ON NULL) FROM orders", "JSON_ARRAY constructor options"},
		{"merge returning old row", pg, bq,
			"MERGE INTO orders AS d USING staging AS s ON d.id = s.id WHEN MATCHED THEN DELETE RETURNING WITH (OLD AS o) o.id",
			"RETURNING WITH"},
		{"assign to field of array element", pg, bq,
			"UPDATE orders SET items[1].quantity = 2", "composite field assignment target"},
		{"typed lambda", sf, keywords.DialectClickHouse,
			"SELECT TRANSFORM(items, x INT -> x + 1) FROM orders", "Snowflake typed lambda parameter"},
		{"truncate temporary table", keywords.DialectRedshift, pg,
			"TRUNCATE TABLE #orders", "Redshift #temporary table"},
		{"copy view grants", sf, pg,
			"CREATE VIEW v COPY GRANTS AS SELECT id FROM orders", "Snowflake view COPY GRANTS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := transpiler.Transpile(tc.sql, tc.from, tc.to)
			var refusal *transpiler.UnsupportedConstructError
			var multiple *transpiler.UnsupportedConstructsError
			if got != "" || errors.As(err, &multiple) || !errors.As(err, &refusal) ||
				refusal.Construct != tc.construct || refusal.Target != tc.to || refusal.Output {
				t.Fatalf("transpile %q to %s = %q, %v, want a single refusal named %q", tc.sql, tc.to, got, err, tc.construct)
			}
		})
	}
}

func TestTranspileSQLServerJSONNullOptionToOracle(t *testing.T) {
	// Both dialects take NULL ON NULL to keep a JSON null array element
	// where the SQL argument is null.
	const sql = "SELECT JSON_ARRAY(1, NULL NULL ON NULL) FROM orders"
	got, err := transpiler.Transpile(sql, keywords.DialectSQLServer, keywords.DialectOracle)
	if err != nil || got != sql {
		t.Fatalf("transpile = %q, %v, want %q", got, err, sql)
	}
}
