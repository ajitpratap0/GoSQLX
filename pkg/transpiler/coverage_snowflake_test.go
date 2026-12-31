// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");

package transpiler_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

func TestSnowflakeCoverageRefusals(t *testing.T) {
	for _, tc := range []struct {
		sql, clause string
	}{
		{"SELECT * FROM t WHERE x ILIKE ANY ('a%', 'b%') ESCAPE '!'", "ILIKE ANY ESCAPE"},
		{"SELECT * FROM t CHANGES (INFORMATION => DEFAULT) AT (OFFSET => -100) END (OFFSET => -60)", "CHANGES ... END"},
		{"SELECT NTH_VALUE(a, 2) FROM LAST IGNORE NULLS OVER (ORDER BY b) FROM t", "NTH_VALUE FROM FIRST/LAST"},
		{"CREATE TABLE t (id INT IDENTITY START WITH = 2 INCREMENT BY = 3)", "IDENTITY START WITH / INCREMENT BY"},
		{"ALTER TABLE t ADD COLUMN IF NOT EXISTS a INT, IF NOT EXISTS b INT", "ADD COLUMN with per-column IF NOT EXISTS"},
		{"CREATE MATERIALIZED VIEW v COPY GRANTS (a, b) AS SELECT 1, 2", "COPY GRANTS before materialized view columns"},
		{"SELECT CAST(a AS OBJECT(x INT) RENAME FIELDS) FROM t", "CAST ... RENAME FIELDS"},
		{"CREATE TABLE t (a INT FOREIGN KEY REFERENCES u (a))", "inline FOREIGN KEY REFERENCES"},
		{"CREATE TABLE a LIKE b COPY TAGS", "CREATE TABLE LIKE ... COPY TAGS"},
		{"SELECT IDENTIFIER('f')(1)", "IDENTIFIER(...)(...)"},
		{"SELECT model!PREDICT(INPUT_DATA => {*}) FROM t", "Snowflake model method (!)"},
		{"CALL model!FORECAST(FORECASTING_PERIODS => 3)", "Snowflake model method (!)"},
		{"SELECT {t.*} FROM t", "Snowflake qualified object wildcard"},
		{"SELECT {* ILIKE 'a%'} FROM t", "Snowflake object wildcard filter"},
		{"SELECT * FROM TABLE(:b)", "TABLE(:name)"},
		{`SELECT * FROM @"stage"`, "Snowflake stage reference"},
		{"SELECT * FROM '@stage/path' (FILE_FORMAT => 'f')", "Snowflake stage reference"},
		{"SELECT * FROM @ns.%t/path", "Snowflake stage reference"},
		{"SHOW TABLES LIKE 'a%' IN SCHEMA s ->> SELECT * FROM $1", "Snowflake SHOW TABLES clauses"},
		{"CREATE SEMANTIC VIEW v TABLES (t PRIMARY KEY (a)) METRICS (t.c AS COUNT(*))", "CREATE SEMANTIC VIEW"},
	} {
		t.Run(tc.clause, func(t *testing.T) {
			for _, target := range keywords.AllDialects() {
				if target == keywords.DialectDuckDB || target == keywords.DialectSnowflake || target == keywords.DialectOracle && strings.HasPrefix(tc.clause, "NTH_VALUE") ||
					target == keywords.DialectSQLServer && tc.clause == "inline FOREIGN KEY REFERENCES" {
					continue
				}
				out, err := transpiler.Transpile(tc.sql, keywords.DialectSnowflake, target)
				match := func(e *transpiler.UnsupportedConstructError) bool {
					return e.Construct == tc.clause && e.Target == target && !e.Output
				}
				var group *transpiler.UnsupportedConstructsError
				var one *transpiler.UnsupportedConstructError
				found := false
				if errors.As(err, &group) {
					found = slices.ContainsFunc(group.Errors, match)
				} else if errors.As(err, &one) {
					found = match(one)
				}
				if !found || out != "" {
					t.Errorf("%s: got %q, %v, want unsupported %s", target, out, err, tc.clause)
				}
			}
		})
	}
}
