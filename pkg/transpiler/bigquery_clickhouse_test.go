// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package transpiler_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

func TestBigQueryClickHouseSyntaxGates(t *testing.T) {
	for _, tc := range []struct {
		from      keywords.SQLDialect
		sql, name string
	}{
		{keywords.DialectBigQuery, "SELECT EXTRACT(WEEK(MONDAY) FROM d)", "EXTRACT(WEEK"},
		{keywords.DialectBigQuery, "SELECT INTERVAL '1-2 3' YEAR TO DAY", "YEAR TO DAY"},
		{keywords.DialectBigQuery, "SELECT * FROM t LEFT JOIN UNNEST(arr) x", "LEFT JOIN UNNEST"},
		{keywords.DialectBigQuery, "SELECT x LIKE ANY UNNEST(arr)", "LIKE ANY UNNEST"},
		{keywords.DialectBigQuery, "SELECT RANGE<DATE> '[2020-01-01, 2020-12-31)'", "RANGE<DATE>"},
		{keywords.DialectBigQuery, "SELECT WITH(a AS 1, b AS a + 1, a + b)", "WITH expression"},
		{keywords.DialectBigQuery, "SELECT WITH DIFFERENTIAL_PRIVACY OPTIONS(epsilon=1, delta=0.01, privacy_unit_column=uid) COUNT(*) FROM t", "DIFFERENTIAL_PRIVACY"},
		{keywords.DialectBigQuery, "SELECT WITH AGGREGATION_THRESHOLD OPTIONS(threshold=5, privacy_unit_column=uid) COUNT(*) FROM t", "AGGREGATION_THRESHOLD"},
		{keywords.DialectBigQuery, "SELECT COLLATE('a', 'und:ci')", "COLLATE()"},
		{keywords.DialectBigQuery, "CREATE TABLE t (a INT64, PRIMARY KEY (a) NOT ENFORCED)", "PRIMARY KEY NOT ENFORCED"},
		{keywords.DialectBigQuery, "CREATE TABLE t (a INT64, FOREIGN KEY (a) REFERENCES u(a) NOT ENFORCED)", "FOREIGN KEY NOT ENFORCED"},
		{keywords.DialectBigQuery, "CREATE TABLE t COPY src", "CREATE TABLE COPY"},
		{keywords.DialectBigQuery, "CREATE TABLE t CLONE src", "CREATE TABLE CLONE"},
		{keywords.DialectBigQuery, "CREATE VIEW v (a OPTIONS(description='id')) AS SELECT a FROM t", "column OPTIONS"},
		{keywords.DialectBigQuery, "CREATE MATERIALIZED VIEW mv PARTITION BY d CLUSTER BY a OPTIONS(enable_refresh=true) AS SELECT d, a FROM t", "PARTITION BY"},
		{keywords.DialectBigQuery, "CREATE TABLE FUNCTION ds.f(x INT64) AS (SELECT x AS a)", "CREATE TABLE FUNCTION"},
		{keywords.DialectBigQuery, "DROP TABLE FUNCTION ds.f", "DROP TABLE FUNCTION"},
		{keywords.DialectBigQuery, "CREATE SEARCH INDEX idx ON t(ALL COLUMNS)", "CREATE SEARCH INDEX"},
		{keywords.DialectBigQuery, "DROP SEARCH INDEX idx ON t", "DROP SEARCH INDEX"},
		{keywords.DialectBigQuery, "CREATE VECTOR INDEX idx ON t(embedding) OPTIONS(index_type='IVF')", "CREATE VECTOR INDEX"},
		{keywords.DialectBigQuery, "DROP VECTOR INDEX idx ON t", "DROP VECTOR INDEX"},
		{keywords.DialectBigQuery, "DROP ALL ROW ACCESS POLICIES ON t", "DROP ALL ROW ACCESS POLICIES"},
		{keywords.DialectBigQuery, "ALTER TABLE t SET DEFAULT COLLATE 'und:ci'", "SET DEFAULT COLLATE"},
		{keywords.DialectBigQuery, "ALTER MODEL ds.m SET OPTIONS(description='model')", "ALTER MODEL"},
		{keywords.DialectBigQuery, "UNDROP SCHEMA ds", "UNDROP SCHEMA"},
		{keywords.DialectBigQuery, "EXPORT MODEL ds.m OPTIONS(uri='gs://bucket/model')", "EXPORT MODEL"},
		{keywords.DialectClickHouse, "SELECT * FROM t PASTE JOIN u", "PASTE JOIN"},
		{keywords.DialectClickHouse, "SELECT j.a.:Int64 FROM t", "JSON .:"},
		{keywords.DialectClickHouse, "SELECT j.^a FROM t", "JSON .^"},
		{keywords.DialectClickHouse, "DESCRIBE (SELECT 1)", "DESCRIBE (SELECT)"},
		{keywords.DialectClickHouse, "DESCRIBE numbers(10)", "DESCRIBE table function"},
		{keywords.DialectClickHouse, "SELECT * FROM view(SELECT 1)", "view(SELECT)"},
		{keywords.DialectClickHouse, "INSERT INTO t (* EXCEPT(a)) VALUES (1)", "INSERT (* EXCEPT)"},
		{keywords.DialectClickHouse, "INSERT INTO t FROM INFILE 'f' FORMAT CSV", "FROM INFILE"},
		{keywords.DialectClickHouse, "CREATE TABLE a CLONE AS b", "CLONE AS"},
		{keywords.DialectClickHouse, "CREATE MATERIALIZED VIEW mv REFRESH EVERY 1 HOUR TO dst AS SELECT a FROM t", "REFRESH EVERY"},
		{keywords.DialectClickHouse, "SELECT 1_000", "underscore"},
		{keywords.DialectClickHouse, "SELECT nan", "nan literal"},
		{keywords.DialectClickHouse, "SELECT inf", "inf literal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "SET DEFAULT COLLATE" || tc.name == "UNDROP SCHEMA" {
				checkLegacyParse(t, tc.sql, "")
			}
			for _, d := range keywords.AllDialects() {
				if d == tc.from {
					continue
				}
				// DuckDB has these forms too.
				if d == keywords.DialectDuckDB && (tc.name == "DESCRIBE (SELECT)" || tc.name == "underscore") {
					continue
				}
				// Snowflake also has CLONE and UNDROP SCHEMA. Numeric separators
				// exist in PostgreSQL and SQLite. MySQL permits digit-leading names.
				if d == keywords.DialectSnowflake && (tc.name == "CREATE TABLE CLONE" || tc.name == "UNDROP SCHEMA") {
					continue
				}
				if tc.name == "underscore" && (d == keywords.DialectPostgreSQL || d == keywords.DialectSQLite) {
					continue
				}
				// Preserve older interpretations of these words as an alias,
				// a generic utility command, or an ordinary ALTER operation.
				if (tc.name == "PASTE JOIN" && (d == keywords.DialectMySQL || d == keywords.DialectMariaDB || d == keywords.DialectSQLite)) ||
					(tc.name == "UNDROP SCHEMA" && d == keywords.DialectGeneric) ||
					(tc.name == "SET DEFAULT COLLATE" && (d == keywords.DialectSQLServer || d == keywords.DialectPostgreSQL || d == keywords.DialectSnowflake || d == keywords.DialectRedshift || d == keywords.DialectGeneric)) {
					checkLegacyParse(t, tc.sql, d)
					continue
				}
				if tree, err := parser.ParseWithDialect(tc.sql, d); err == nil {
					// nan and inf remain ordinary identifiers in other dialects.
					sel, ok := tree.Statements[0].(*ast.SelectStatement)
					var identifier bool
					if ok && len(sel.Columns) == 1 {
						_, identifier = sel.Columns[0].(*ast.Identifier)
					}
					ast.ReleaseAST(tree)
					if !identifier || (tc.name != "nan literal" && tc.name != "inf literal" && tc.name != "underscore") {
						t.Errorf("%s accepted %s", d, tc.sql)
					}
				}
			}
			for _, to := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectRedshift} {
				out, err := transpiler.Transpile(tc.sql, tc.from, to)
				var refusal *transpiler.UnsupportedConstructError
				if out != "" || !errors.As(err, &refusal) || !strings.Contains(err.Error(), tc.name) || refusal.Output {
					t.Errorf("%s -> %s: expected named refusal for %s, got %q, %v", tc.from, to, tc.name, out, err)
				}
			}
		})
	}
}

func checkLegacyParse(t *testing.T, sql string, d keywords.SQLDialect) {
	t.Helper()
	tree, err := parser.ParseWithDialect(sql, d)
	if err != nil {
		t.Fatalf("%s lost %s: %v", d, sql, err)
	}
	defer ast.ReleaseAST(tree)
	switch s := tree.Statements[0].(type) {
	case *ast.SelectStatement:
		if s.From[0].Alias != "PASTE" || s.Joins[0].Type == "PASTE" {
			t.Errorf("%s expected ordinary alias in %s", d, sql)
		}
	case *ast.AlterStatement:
		if op, ok := s.Operation.(*ast.AlterTableOperation); ok && op.Type == ast.SetDefaultCollate {
			t.Errorf("%s accepted BigQuery operation", d)
		}
	case *ast.UtilityStatement:
		if (d != "" && d != keywords.DialectGeneric) || !strings.HasPrefix(sql, "UNDROP") {
			t.Errorf("%s unexpected utility statement for %s", d, sql)
		}
	default:
		t.Errorf("%s unexpected %T for %s", d, s, sql)
	}
}
