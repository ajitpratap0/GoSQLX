// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package namequote

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// engineListsByDialect maps each dialect to the word lists its engine
// reserves, written independently of engineReservedSet so the tests below
// check the set selection as well as the set contents.
var engineListsByDialect = map[keywords.SQLDialect][]string{
	keywords.DialectGeneric:    {pgReservedWords},
	keywords.DialectPostgreSQL: {pgReservedWords},
	keywords.DialectRedshift:   {pgReservedWords, redshiftExtraReservedWords},
	keywords.DialectMySQL:      {mysqlReservedWords},
	keywords.DialectMariaDB:    {mysqlReservedWords, mariadbExtraReservedWords},
	keywords.DialectSQLServer:  {sqlServerReservedWords},
	keywords.DialectOracle:     {oracleReservedWords},
	keywords.DialectSQLite:     {sqliteReservedWords},
	keywords.DialectSnowflake:  {snowflakeReservedWords},
	keywords.DialectBigQuery:   {bigQueryReservedWords},
	keywords.DialectClickHouse: nil,
}

// allReservedLists is every word list in engine_reserved.go.
var allReservedLists = []string{
	pgReservedWords, redshiftExtraReservedWords, mysqlReservedWords, mariadbExtraReservedWords,
	sqlServerReservedWords, oracleReservedWords, sqliteReservedWords, snowflakeReservedWords,
	bigQueryReservedWords,
}

func wordsOf(lists []string) map[string]bool {
	m := map[string]bool{}
	for _, l := range lists {
		for _, w := range strings.Fields(l) {
			m[w] = true
		}
	}
	return m
}

// TestMaxEngineReservedLen pins the key length of the word sets to the
// longest listed word: a longer word would be truncated into its key, and a
// shorter key length would turn listed words away.
func TestMaxEngineReservedLen(t *testing.T) {
	longest := ""
	for w := range wordsOf(allReservedLists) {
		if len(w) > len(longest) {
			longest = w
		}
		if w != strings.ToUpper(w) {
			t.Errorf("listed word %q is not upper case", w)
		}
	}
	if len(longest) != maxEngineReservedLen {
		t.Errorf("longest listed word %q has %d bytes, maxEngineReservedLen = %d",
			longest, len(longest), maxEngineReservedLen)
	}
}

// mixedCase returns w with every other letter lower case.
func mixedCase(w string) string {
	b := []byte(w)
	for i := 0; i < len(b); i += 2 {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

// TestIsEngineReservedTable checks, for every dialect, that every listed word
// is reserved in upper, lower and mixed case, and that at least 200 other
// names (near misses of listed words, words of other engines, over-long and
// malformed names) are not.
func TestIsEngineReservedTable(t *testing.T) {
	all := wordsOf(allReservedLists)
	fixed := []string{
		"", "A", "x", "_", "users", "customer_id", "name", "id", "SELECTS", "SELEC", "FRO", "FROMM",
		"SELECT ", " SELECT", "SEL ECT", "SELECT\x00", "SEL\x00ECT", "\x00", "SELECTé", "ÉLECT",
		"SELECT-", "SELECT.", "\"SELECT\"", "[SELECT]", "`SELECT`", "SELECT;",
		strings.Repeat("A", maxEngineReservedLen+1), strings.Repeat("Z", 64),
		"SEMANTICSIMILARITYDETAILSTABLES", "SEMANTICSIMILARITYDETAILSTABLE_X",
		"MASTER_SSL_VERIFY_SERVER_CERT_", "XMASTER_SSL_VERIFY_SERVER_CERT",
	}
	for d, lists := range engineListsByDialect {
		listed := wordsOf(lists)
		for w := range listed {
			for _, v := range []string{w, strings.ToLower(w), mixedCase(w)} {
				if !IsEngineReserved(v, d) {
					t.Errorf("IsEngineReserved(%q, %s) = false, want true", v, d)
				}
			}
		}

		// Names that are not listed for d: near misses of every word, words
		// that only other engines reserve, and the fixed cases above.
		var others []string
		others = append(others, fixed...)
		for w := range all {
			others = append(others, w+"X", "X"+w, w+"_", w[:len(w)-1], w+w)
			if w[0] != 'Q' {
				others = append(others, "Q"+w[1:])
			}
		}
		checked := 0
		for _, v := range others {
			if listed[strings.ToUpper(v)] {
				continue
			}
			checked++
			if IsEngineReserved(v, d) || IsEngineReserved(strings.ToLower(v), d) {
				t.Errorf("IsEngineReserved(%q, %s) = true for a name the engine does not reserve", v, d)
			}
		}
		if checked < 200 {
			t.Errorf("%s: only %d non-words checked, want at least 200", d, checked)
		}
	}
}

// TestEngineReservedSetSizes checks that each built set holds exactly its
// listed words.
func TestEngineReservedSetSizes(t *testing.T) {
	for d, lists := range engineListsByDialect {
		set := engineReservedSet(d)
		if lists == nil {
			if set != nil {
				t.Errorf("%s: got a reserved word set, want none", d)
			}
			continue
		}
		if got, want := len(set.words), len(wordsOf(lists)); got != want {
			t.Errorf("%s: set holds %d words, want %d", d, got, want)
		}
	}
}
