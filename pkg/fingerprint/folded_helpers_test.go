// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package fingerprint_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// foldedDialects lists every dialect the folded tests cover; "" is the
// default (no dialect) tokenizer.
var foldedDialects = []keywords.SQLDialect{
	"", keywords.DialectPostgreSQL, keywords.DialectRedshift, keywords.DialectMySQL,
	keywords.DialectMariaDB, keywords.DialectSQLite, keywords.DialectSQLServer,
	keywords.DialectOracle, keywords.DialectSnowflake, keywords.DialectBigQuery,
	keywords.DialectClickHouse,
}

func folded(t *testing.T, sql string, d keywords.SQLDialect) string {
	t.Helper()
	n, err := fingerprint.NormalizeWithOptions(sql, fingerprint.Options{Mode: fingerprint.ModeFolded, Dialect: d})
	if err != nil {
		t.Fatalf("folded Normalize(%q, %q): %v", sql, d, err)
	}
	return n
}

func tokensNormal(t *testing.T, sql string, d keywords.SQLDialect) string {
	t.Helper()
	n, err := fingerprint.NormalizeWithOptions(sql, fingerprint.Options{Dialect: d})
	if err != nil {
		t.Fatalf("Normalize(%q, %q): %v", sql, d, err)
	}
	return n
}

func containsDialect(ds []keywords.SQLDialect, d keywords.SQLDialect) bool {
	for _, x := range ds {
		if x == d {
			return true
		}
	}
	return false
}

// foldedPairs checks that each pair has equal (same) or different folded
// fingerprints in the dialects given ("all" means foldedDialects).
func foldedPairs(t *testing.T, ds []keywords.SQLDialect, pairs [][2]string, same bool) {
	t.Helper()
	for _, d := range ds {
		for _, p := range pairs {
			a, b := folded(t, p[0], d), folded(t, p[1], d)
			if (a == b) != same {
				t.Errorf("%q: folded(%q) = %q, folded(%q) = %q, want same=%v", d, p[0], a, p[1], b, same)
			}
		}
	}
}
