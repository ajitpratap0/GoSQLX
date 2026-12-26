// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

func TestTranspileVerifiesBigQueryTarget(t *testing.T) {
	for _, sql := range []string{
		"SELECT a FROM t WHERE a ILIKE 'x'",
		"SELECT * FROM (SELECT a FROM t WHERE a ILIKE 'x') q",
		"SELECT 1; SELECT a FROM t WHERE a ILIKE 'x'",
	} {
		t.Run(sql, func(t *testing.T) {
			out, err := transpiler.Transpile(sql, keywords.DialectPostgreSQL, keywords.DialectBigQuery)
			var refusal *transpiler.UnsupportedConstructError
			if !errors.As(err, &refusal) {
				t.Fatalf("got %q, %v; want a target-parser refusal", out, err)
			}
			if out != "" || refusal.Target != keywords.DialectBigQuery || !refusal.Output ||
				!strings.Contains(refusal.Construct, "ILIKE") || refusal.Cause == nil || refusal.Pos.Line == 0 {
				t.Fatalf("got %q, %+v; want an output refusal naming ILIKE and its location", out, refusal)
			}
		})
	}
}

func TestTranspileVerifiesRedshiftTarget(t *testing.T) {
	out, err := transpiler.Transpile("SELECT AS STRUCT 1 AS a", keywords.DialectBigQuery, keywords.DialectRedshift)
	var refusal *transpiler.UnsupportedConstructError
	if !errors.As(err, &refusal) {
		t.Fatalf("got %q, %v; want a target-parser refusal", out, err)
	}
	if out != "" || refusal.Target != keywords.DialectRedshift || !refusal.Output ||
		refusal.Construct == "" || refusal.Cause == nil || refusal.Pos.Line == 0 {
		t.Fatalf("got %q, %+v; want an output refusal with a location", out, refusal)
	}
}

func TestTranspileTargetVerificationKeepsSupportedOutput(t *testing.T) {
	const ilike = "SELECT a FROM t WHERE a ILIKE 'x'"
	for _, tc := range []struct {
		name      string
		from, to  keywords.SQLDialect
		sql, want string
	}{
		{"redshift ILIKE", keywords.DialectPostgreSQL, keywords.DialectRedshift, ilike, ilike},
		{"same dialect", keywords.DialectPostgreSQL, keywords.DialectPostgreSQL, ilike, ilike},
		{"generic target", keywords.DialectPostgreSQL, keywords.DialectGeneric, ilike, ilike},
		{"default target", keywords.DialectPostgreSQL, "", ilike, ilike},
		{"bigquery names", keywords.DialectPostgreSQL, keywords.DialectBigQuery,
			`SELECT "a b" FROM "ds"."my table" WHERE "id" = 1`,
			"SELECT `a b` FROM ds.`my table` WHERE id = 1"},
		{"bigquery same dialect path", keywords.DialectBigQuery, keywords.DialectBigQuery,
			"SELECT `a b` FROM `p.d.t`", "SELECT `a b` FROM `p.d.t`"},
		{"bigquery same dialect struct", keywords.DialectBigQuery, keywords.DialectBigQuery,
			"SELECT AS STRUCT 1 AS a", "SELECT AS STRUCT 1 AS a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := transpiler.Transpile(tc.sql, tc.from, tc.to)
			if err != nil || out != tc.want {
				t.Fatalf("got %q, %v; want %q", out, err, tc.want)
			}
		})
	}
}
