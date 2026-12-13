// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package fingerprint_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestLegacyNormalizeIgnoresFormatterQuoting pins the legacy normal form of
// statements whose formatting changed when the formatter learned to keep the
// quotes an engine needs (reserved words, double-quoted values, BigQuery
// paths, keyword aliases). Stored fingerprints are hashes of these strings, so
// they must stay byte-identical; the expected values are the output of the
// release before that change.
func TestLegacyNormalizeIgnoresFormatterQuoting(t *testing.T) {
	cases := []struct {
		dialect keywords.SQLDialect
		sql     string
		want    string
	}{
		{keywords.DialectSnowflake, "SELECT 1 AS share", `SELECT ? AS "share"`},
		{keywords.DialectMySQL, "SELECT a AS share, b AS next FROM t", `SELECT a AS "share", b AS "next" FROM t`},
		{keywords.DialectPostgreSQL, `SELECT "window", "do" FROM t WHERE "returning" = 1`, "SELECT window, do FROM t WHERE returning = ?"},
		{keywords.DialectSQLServer, "SELECT [Open], [Schema] AS [File] FROM [dbo].[Function] WHERE [Public] = 1", "SELECT Open, Schema AS File FROM dbo.Function WHERE Public = ?"},
		{keywords.DialectOracle, `SELECT "DATE", "COMMENT", "SIZE", "NUMBER" FROM "T"`, "SELECT DATE, COMMENT, SIZE, NUMBER FROM T"},
		{keywords.DialectSQLite, `SELECT * FROM t WHERE k = "gold" AND "isnull" = 1`, "SELECT * FROM t WHERE k = gold AND isnull = ?"},
		{keywords.DialectBigQuery, "SELECT a FROM `shop.orders`", "SELECT a FROM shop.`orders`"},
		{keywords.DialectBigQuery, "SELECT 'it\\'s', '\\u00e9' FROM `proj.ds.t`", "SELECT ?, ? FROM proj.ds.`t`"},
		{keywords.DialectMySQL, "SELECT 'a\nb', \"dq\" FROM t", "SELECT ?, dq FROM t"},
		{keywords.DialectPostgreSQL, `SELECT "Srv".db.s.t.c FROM x`, `SELECT "Srv".db.s.t.c FROM x`},
		{"", `SELECT a AS share, "window" FROM t`, `SELECT a AS "share", window FROM t`},
	}
	for _, tc := range cases {
		got, err := fingerprint.NormalizeWithOptions(tc.sql, fingerprint.Options{Dialect: tc.dialect, Mode: fingerprint.ModeLegacy})
		if err != nil {
			t.Errorf("%s %q: %v", tc.dialect, tc.sql, err)
			continue
		}
		if got != tc.want {
			t.Errorf("%s %q:\n got %q\nwant %q", tc.dialect, tc.sql, got, tc.want)
		}
	}
}
