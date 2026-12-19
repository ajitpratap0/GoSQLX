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

package ast

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The maps below are frozen copies of the word maps quote_names.go used to
// hold. The renderer now keeps those words in constants and switches, which
// add no heap the garbage collector must mark; the maps keep their names so
// that the guard tests (TestReservedNameWordsRejectedBare,
// TestKeywordFunctionNames, TestConstraintNameWords and the index invariant
// tests) check them against the parser, and the tests in this file check
// the renderer's lookups against them. A deliberate change to a word list
// must update both.

// reservedNameWords is the former reservedNameWords map: true for the words
// rejected bare in every name position, false for those rejected only in
// CTE/view column lists.
var reservedNameWords = map[string]bool{
	// Reserved in every name position.
	"ADD": true, "ALL": true, "ALTER": true, "AND": true, "ARRAY": true,
	"AS": true, "ASC": true, "AUTOINCREMENT": true, "BETWEEN": true, "BY": true,
	"CASCADE": true, "CASE": true, "CAST": true, "CHECK": true, "COLLATE": true,
	"CONCURRENTLY": true, "CONSTRAINT": true, "CREATE": true, "CROSS": true, "CUBE": true,
	"CURRENT": true, "DELETE": true, "DESC": true, "DESCRIBE": true, "DISTINCT": true,
	"DROP": true, "ELSE": true, "END": true, "EXCEPT": true, "EXCLUDE": true,
	"EXISTS": true, "EXPLAIN": true, "FALSE": true, "FETCH": true, "FILTER": true,
	"FIRST": true, "FOLLOWING": true, "FOR": true, "FOREIGN": true,
	"FROM": true, "FULL": true, "GROUP": true, "GROUPING": true, "GROUPS": true,
	"HASH": true, "HAVING": true, "IF": true, "ILIKE": true, "IN": true,
	"INNER": true, "INSERT": true, "INTERSECT": true, "INTERVAL": true, "INTO": true,
	"IS": true, "JOIN": true, "LAST": true, "LATERAL": true, "LEFT": true,
	"LESS": true, "LIKE": true, "LIMIT": true, "LIST": true, "LOCKED": true,
	"MATERIALIZED": true, "MAXVALUE": true, "MERGE": true, "NATURAL": true, "NEXT": true,
	"NOT": true, "NOWAIT": true, "NULL": true, "NULLS": true, "OF": true,
	"OFFSET": true, "ON": true, "ONLY": true, "OR": true, "ORDER": true,
	"OUTER": true, "OVER": true, "PERCENT": true, "PRECEDING": true, "PREWHERE": true,
	"PRIMARY": true, "RANGE": true, "RECURSIVE": true, "REFERENCES": true, "REFRESH": true,
	"RENAME": true, "REPLACE": true, "RESTRICT": true, "RIGHT": true, "ROLLUP": true,
	"ROW": true, "SELECT": true, "SET": true, "SETS": true, "SHARE": true,
	"SHOW": true, "SKIP": true, "TABLESPACE": true, "TEMPORARY": true, "THAN": true,
	"THEN": true, "TIES": true, "TO": true, "TRUE": true, "TRUNCATE": true,
	"UNBOUNDED": true, "UNION": true, "UNIQUE": true, "UPDATE": true, "USING": true,
	"VALUES": true, "WHEN": true, "WHERE": true, "WITH": true, "WITHIN": true,

	// Reserved only in CTE/view column lists.
	"COLUMN": false, "DATABASES": false, "DEFAULT": false, "INDEX": false, "KEY": false,
	"MATCHED": false, "PARTITION": false, "ROWS": false, "SOURCE": false, "TABLE": false,
	"TABLES": false, "TARGET": false, "VIEW": false,
}

// constraintNameWords is the former constraintNameWords map.
var constraintNameWords = map[string]bool{
	"ANY": true, "AUTO_INCREMENT": true, "CONNECTOR": true, "DCPROPERTIES": true,
	"FINAL": true, "MEMBER": true, "NOCREATEDB": true, "NOCREATEROLE": true, "NOLOGIN": true,
	"NOSUPERUSER": true, "OWNER": true, "POLICY": true, "RESET": true,
	"SOME": true, "UNTIL": true, "URL": true, "VALID": true,
}

// keywordFunctionNames is the former keywordFunctionNames map.
var keywordFunctionNames = map[string]bool{
	"FIRST": true, "IF": true, "LAST": true, "MERGE": true, "NULL": true,
	"REPLACE": true, "VALUES": true,
	// Keyword-named functions: LEFT(s, 2), RIGHT(s, 2), GROUPING(a),
	// ROW(1, 2), TRUNCATE(x, 1), INSERT(s, 1, 2, 'x'), ClickHouse range(n)
	// and Snowflake HASH(a), and MySQL INTERVAL(n, n1, n2).
	"GROUPING": true, "HASH": true, "INSERT": true, "INTERVAL": true, "LEFT": true, "RANGE": true,
	"RIGHT": true, "ROW": true, "TRUNCATE": true,
}

// oldTypeModifierWords returns the former typeModifierWords map.
func oldTypeModifierWords() map[string]bool {
	return map[string]bool{
		"PRECISION": true, "VARYING": true, "CHARACTER": true, "CHAR": true, "VARCHAR": true,
		"WITH": true, "WITHOUT": true, "LOCAL": true, "TIME": true, "ZONE": true,
		"UNSIGNED": true, "SIGNED": true, "ZEROFILL": true, "LARGE": true, "OBJECT": true,
		"RAW": true, "BINARY": true, "CODEC": true, "INTEGER": true, "INT": true,
		"BIG": true, "VARBINARY": true, "ARRAY": true, "TO": true,
		"YEAR": true, "MONTH": true, "DAY": true, "HOUR": true, "MINUTE": true, "SECOND": true,
	}
}

// quoteWordProbe returns the words the renderer's lookups are compared on:
// every word of the maps above and every keyword of every dialect, in upper,
// lower and mixed case, with near misses (a letter more or less, a leading
// space, a trailing digit) and the empty word.
func quoteWordProbe() []string {
	set := map[string]bool{"": true, "_": true, "A": true}
	add := func(w string) {
		lower := strings.ToLower(w)
		mixed := []byte(lower)
		for i := 0; i < len(mixed); i += 2 {
			mixed[i] = w[i]
		}
		for _, v := range []string{w, lower, string(mixed), w + "S", w + "1", " " + w} {
			set[v] = true
		}
		if len(w) > 1 {
			set[w[:len(w)-1]] = true
		}
	}
	for _, m := range []map[string]bool{reservedNameWords, constraintNameWords, keywordFunctionNames, oldTypeModifierWords()} {
		for w := range m {
			add(w)
		}
	}
	for _, kws := range [][]keywords.Keyword{keywords.RESERVED_FOR_TABLE_ALIAS, keywords.ADDITIONAL_KEYWORDS} {
		for _, kw := range kws {
			add(kw.Word)
		}
	}
	for _, d := range keywords.AllDialects() {
		for _, kw := range keywords.DialectKeywords(d) {
			add(kw.Word)
		}
	}
	out := make([]string, 0, len(set))
	for w := range set {
		out = append(out, w)
	}
	return out
}

// TestQuoteWordLookupsMatchMaps checks the renderer's word lookups against
// the maps they replace.
func TestQuoteWordLookupsMatchMaps(t *testing.T) {
	typeModifiers := oldTypeModifierWords()
	for _, w := range quoteWordProbe() {
		upper := strings.ToUpper(w)
		all, reserved := reservedNameWords[upper]
		if got, want := isReservedName(w, true), reserved && all; got != want {
			t.Errorf("isReservedName(%q, true) = %v, want %v", w, got, want)
		}
		if got := isReservedName(w, false); got != reserved {
			t.Errorf("isReservedName(%q, false) = %v, want %v", w, got, reserved)
		}
		if got, want := isConstraintNameWord(w), constraintNameWords[w]; got != want {
			t.Errorf("isConstraintNameWord(%q) = %v, want %v", w, got, want)
		}
		if got, want := isKeywordFunctionName(w), keywordFunctionNames[w]; got != want {
			t.Errorf("isKeywordFunctionName(%q) = %v, want %v", w, got, want)
		}
		if got, want := typeModifierWord(w), typeModifiers[w]; got != want {
			t.Errorf("typeModifierWord(%q) = %v, want %v", w, got, want)
		}
	}
}
