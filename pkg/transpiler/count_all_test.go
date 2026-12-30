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

package transpiler

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// The expected output follows the vendor documentation; none of it was run on
// an engine:
//
//	https://www.postgresql.org/docs/17/sql-expressions.html#SYNTAX-AGGREGATES
//	https://docs.aws.amazon.com/redshift/latest/dg/r_COUNT.html
//	https://docs.aws.amazon.com/redshift/latest/dg/r_WF_COUNT.html
//	https://docs.cloud.google.com/bigquery/docs/reference/standard-sql/aggregate-function-calls

// countAllCases are COUNT(ALL x) queries and their BigQuery form.
var countAllCases = []struct{ sql, want string }{
	{`SELECT COUNT(ALL x) FROM t`, `SELECT COUNT(x) FROM t`},
	{`SELECT count(all t.x) FROM t`, `SELECT count(t.x) FROM t`},
	{`SELECT COUNT(ALL a + b) FROM t`, `SELECT COUNT(a + b) FROM t`},
	// NULL: the argument decides what is counted and stays as written.
	{`SELECT COUNT(ALL NULL) FROM t`, `SELECT COUNT(NULL) FROM t`},
	{`SELECT COUNT(ALL CASE WHEN a = 1 THEN 1 END) FROM t`, `SELECT COUNT(CASE WHEN a = 1 THEN 1 END) FROM t`},
	{`SELECT COUNT(ALL COALESCE(x, 0)) FROM t`, `SELECT COUNT(COALESCE(x, 0)) FROM t`},
	// Window calls.
	{`SELECT COUNT(ALL x) OVER () FROM t`, `SELECT COUNT(x) OVER () FROM t`},
	{`SELECT COUNT(ALL x) OVER (PARTITION BY y) FROM t`, `SELECT COUNT(x) OVER (PARTITION BY y) FROM t`},
	// Every other place a call can stand.
	{`SELECT y FROM t GROUP BY y HAVING COUNT(ALL x) > 1`, `SELECT y FROM t GROUP BY y HAVING COUNT(x) > 1`},
	{`SELECT a FROM (SELECT COUNT(ALL x) AS a FROM t) s`, `SELECT a FROM (SELECT COUNT(x) AS a FROM t) s`},
	{`WITH c AS (SELECT COUNT(ALL x) AS n FROM t) SELECT n FROM c`, `WITH c AS (SELECT COUNT(x) AS n FROM t) SELECT n FROM c`},
	{`SELECT COUNT(ALL x) FROM t UNION ALL SELECT COUNT(ALL y) FROM u`, `SELECT COUNT(x) FROM t UNION ALL SELECT COUNT(y) FROM u`},
	{`INSERT INTO u SELECT COUNT(ALL x) FROM t`, `INSERT INTO u SELECT COUNT(x) FROM t`},
	// DISTINCT, * and a plain COUNT(x) are not touched.
	{`SELECT COUNT(DISTINCT x), COUNT(ALL x), COUNT(*), COUNT(x) FROM t`,
		`SELECT COUNT(DISTINCT x), COUNT(x), COUNT(*), COUNT(x) FROM t`},
	{`SELECT 'COUNT(ALL x)' FROM t`, `SELECT 'COUNT(ALL x)' FROM t`},
}

func checkCountAllToBigQuery(t *testing.T, from keywords.SQLDialect) {
	t.Helper()
	for _, tc := range countAllCases {
		got, err := Transpile(tc.sql, from, bq)
		if err != nil || got != tc.want {
			t.Errorf("%s -> bigquery %q:\n got  %q, %v\n want %q", from, tc.sql, got, err, tc.want)
			continue
		}
		tree, err := parser.ParseWithDialect(got, bq)
		if err != nil {
			t.Errorf("%s -> bigquery %q: output %q does not parse: %v", from, tc.sql, got, err)
			continue
		}
		ast.ReleaseAST(tree)
	}
}

func TestTranspileCountAllToBigQuery(t *testing.T) {
	checkCountAllToBigQuery(t, pg)
	checkCountAllToBigQuery(t, rs)
}

// TestTranspileCountAllRefused pins the calls the rewrite leaves alone. They
// keep ALL, so the BigQuery output check refuses them: dropping ALL would hide
// a construct BigQuery does not document.
func TestTranspileCountAllRefused(t *testing.T) {
	refused := func(from keywords.SQLDialect, sql string) {
		t.Helper()
		if got, err := Transpile(sql, from, bq); err == nil || !strings.Contains(err.Error(), "ALL") {
			t.Errorf("%s -> bigquery %q: got %q, %v; want an error about ALL", from, sql, got, err)
		}
	}
	for _, sql := range []string{
		`SELECT SUM(ALL x) FROM t`,
		`SELECT my_count(ALL x) FROM t`,
		`SELECT s.count(ALL x) FROM t`,
		`SELECT "COUNT"(ALL x) FROM t`,
		`SELECT COUNT(ALL *) FROM t`,
		`SELECT COUNT(ALL t.*) FROM t`,
		`SELECT COUNT(ALL x, y) FROM t`,
		`SELECT COUNT(ALL x) FILTER (WHERE y > 1) FROM t`,
	} {
		refused(pg, sql)
	}
	// Sources whose documentation was not checked for this.
	refused(my, `SELECT COUNT(ALL x) FROM t`)
	refused(ora, `SELECT COUNT(ALL x) FROM t`)
}

// TestTranspileCountAllKept: targets that have ALL keep it.
func TestTranspileCountAllKept(t *testing.T) {
	const sql = `SELECT COUNT(ALL x) FROM t`
	for _, to := range []keywords.SQLDialect{my, ora, rs, pg} {
		if got, err := Transpile(sql, pg, to); err != nil || got != sql {
			t.Errorf("postgresql -> %s: got %q, %v; want it unchanged", to, got, err)
		}
	}
}

// TestTranspileCountAllPrefilter compares the prefiltered path with the full
// one: the word test must never skip a needed rewrite.
func TestTranspileCountAllPrefilter(t *testing.T) {
	for _, tc := range countAllCases {
		fast, fastErr := transpile(tc.sql, pg, bq, true)
		full, fullErr := transpile(tc.sql, pg, bq, false)
		if fast != full || (fastErr == nil) != (fullErr == nil) {
			t.Errorf("%q: prefiltered %q, %v; full %q, %v", tc.sql, fast, fastErr, full, fullErr)
		}
	}
}
