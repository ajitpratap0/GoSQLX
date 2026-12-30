// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package namequote

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestIsEngineReserved(t *testing.T) {
	cases := []struct {
		name string
		d    keywords.SQLDialect
		want bool
	}{
		{"window", keywords.DialectPostgreSQL, true},
		{"WINDOW", keywords.DialectPostgreSQL, true},
		{"returning", keywords.DialectPostgreSQL, true},
		{"date", keywords.DialectPostgreSQL, false},
		{"date", keywords.DialectOracle, true},
		{"comment", keywords.DialectOracle, true},
		{"open", keywords.DialectSQLServer, true},
		{"public", keywords.DialectSQLServer, true},
		{"isnull", keywords.DialectSQLite, true},
		{"name", keywords.DialectSQLite, false},
		{"key", keywords.DialectMySQL, true},
		{"share", keywords.DialectMySQL, false},
		{"window", keywords.DialectClickHouse, true},
		{"rank", keywords.DialectClickHouse, false},
		{"a b", keywords.DialectPostgreSQL, false},
		{"x", keywords.DialectPostgreSQL, false},
		{"aVeryLongNameThatIsNotAnyReservedWordAtAll", keywords.DialectPostgreSQL, false},
		{"window", keywords.DialectGeneric, true},
	}
	for _, tc := range cases {
		if got := IsEngineReserved(tc.name, tc.d); got != tc.want {
			t.Errorf("IsEngineReserved(%q, %s) = %v, want %v", tc.name, tc.d, got, tc.want)
		}
	}
}

func TestIsEngineReservedDoesNotAllocate(t *testing.T) {
	if n := testing.AllocsPerRun(100, func() {
		_ = IsEngineReserved("Window", keywords.DialectPostgreSQL)
		_ = IsEngineReserved("customer_id", keywords.DialectOracle)
	}); n != 0 {
		t.Errorf("IsEngineReserved allocates %v times per run, want 0", n)
	}
}

// TestIsEngineReservedFindsEveryListedWord checks that the prefilter in front
// of the word map never rejects a listed word, in either case.
func TestIsEngineReservedFindsEveryListedWord(t *testing.T) {
	for _, d := range []keywords.SQLDialect{
		keywords.DialectPostgreSQL, keywords.DialectRedshift, keywords.DialectMySQL, keywords.DialectMariaDB,
		keywords.DialectSQLServer, keywords.DialectOracle, keywords.DialectSQLite, keywords.DialectSnowflake,
		keywords.DialectBigQuery,
	} {
		set := EngineOf(d).words()
		if set == nil || len(set.words) == 0 {
			t.Fatalf("%s: empty reserved word set", d)
		}
		for k := range set.words {
			w := strings.TrimRight(string(k[:]), "\x00")
			if !IsEngineReserved(w, d) || !IsEngineReserved(strings.ToLower(w), d) {
				t.Errorf("IsEngineReserved(%q, %s) = false for a listed word", w, d)
			}
		}
	}
}
