// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package keywords_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules/keywords"
)

func TestClickHouseArgumentCase(t *testing.T) {
	rule := dialectRule(keywords.CaseUpper, "clickhouse")
	const sql = "SELECT sum(distinct), sum(all), f(distinct, x, All), sum(DISTINCT x), sum(DISTINCT + 1) FROM t"
	if got, err := rule.Check(linter.NewContext(sql, "test.sql")); err != nil || len(got) != 0 {
		t.Errorf("Check: %v, %v", got, err)
	}
	if got, err := rule.Fix("select sum(distinct), sum(all), f(distinct, x, All), sum(distinct x), sum(distinct + 1) from t", nil); err != nil || got != sql {
		t.Errorf("Fix: %q, %v", got, err)
	}
}

func TestLoneCRLineCommentLint(t *testing.T) {
	const sql = "SELECT id FROM invoices -- only this customer\rwhere customer_id=17"
	for _, d := range []string{"postgresql", "redshift", "duckdb"} {
		r := dialectRule(keywords.CaseUpper, d)
		if got, err := r.Fix(sql, nil); err != nil || got != "SELECT id FROM invoices -- only this customer\rWHERE customer_id=17" {
			t.Errorf("%s: got %q, %v", d, got, err)
		}
	}
}

func TestClickHouseMultiplicationAndAliasCase(t *testing.T) {
	r := dialectRule(keywords.CaseUpper, "clickhouse")
	for sql, want := range map[string]string{
		"select rows * 2 from t":                            "SELECT rows * 2 FROM t",
		"select 1 as materialized":                          "SELECT 1 AS materialized",
		"select count(*) as materialized from t":            "SELECT count(*) AS materialized FROM t",
		"select all * from t":                               "SELECT ALL * FROM t",
		"create table t as select 1":                        "CREATE TABLE t AS SELECT 1",
		"with t as materialized (select 1) select * from t": "WITH t AS MATERIALIZED (SELECT 1) SELECT * FROM t",
	} {
		if got, err := r.Fix(sql, nil); err != nil || got != want {
			t.Errorf("%s: got %q, %v, want %q", sql, got, err, want)
		}
	}
}
