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

package parser

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The functions below return frozen copies of the package-level word maps
// that the utility, ALTER, DESCRIBE and DDL grammars used to look words up
// in. They were replaced by switches and arrays, which add no heap that every
// garbage collection cycle must mark (see TestInitHeapBudget); the copies are
// built on demand for the same reason, as this package's test globals count
// towards that budget. They are the oracle the new lookups must match on
// every word: a deliberate change to a word set must update both.

// TestWordSetSwitchesMatchMaps checks each word-set switch against the map it
// replaces.
func TestWordSetSwitchesMatchMaps(t *testing.T) {
	cases := []struct {
		name string
		old  map[string]bool
		fn   func(string) bool
	}{
		{"implicitEndLeaders", oldImplicitEndLeaders(), isImplicitEndLeader},
		{"tsqlCursorFlowWords", oldTsqlCursorFlowWords(), isTSQLCursorFlowWord},
		{"tsqlRoutineObjects", oldTsqlRoutineObjects(), isTSQLRoutineObject},
		{"tsqlDDLObjects", oldTsqlDDLObjects(), isTSQLDDLObject},
		{"restoreTargets", oldRestoreTargets(), isRestoreTarget},
		{"tsqlCursorOperandOperators", oldTsqlCursorOperandOperators(), isTSQLCursorOperandOperator},
		{"lineEndLeaders", oldLineEndLeaders(), isLineEndLeader},
		{"lineClosedObjects", oldLineClosedObjects(), isLineClosedObject},
		{"lineDDLObjects", oldLineDDLObjects(), isLineDDLObject},
		{"lineDDLEndWords", oldLineDDLEndWords(), isLineDDLEndWord},
		{"bigQueryScriptWords", oldBigQueryScriptWords(), isBigQueryScriptWord},
		{"mariaDBBlockStatementWords", oldMariaDBBlockStatementWords(), isMariaDBBlockStatementWord},
		{"mariaDBBodyWords", oldMariaDBBodyWords(), isMariaDBBodyWord},
		{"mariaDBOracleBodyWords", oldMariaDBOracleBodyWords(), isMariaDBOracleBodyWord},
		{"standaloneUtility", oldStandaloneUtility(), func(w string) bool {
			return slices.Contains(standaloneUtility[:], w)
		}},
		{"lineBodyObjects", oldLineBodyObjects(), isLineBodyObject},
		{"compoundStatementWords", oldCompoundStatementWords(), isCompoundStatementWord},
		{"tsqlReservedWords", oldTsqlReservedWords(), isTSQLReservedWord},
		{"alterKeywordWords", oldAlterKeywordWords(), isAlterKeywordWord},
		{"partitionMethodWords", oldPartitionMethodWords(), isPartitionMethodWord},
		{"createModifierWords", oldCreateModifierWords(), isCreateModifierWord},
		{"describeObjectKinds", keySet(oldDescribeObjectKinds()), isDescribeObjectKind},
	}
	probe := lookupProbeWords()
	for _, c := range cases {
		for _, w := range probe {
			if got, want := c.fn(w), c.old[w]; got != want {
				t.Errorf("%s: %q = %v, want %v", c.name, w, got, want)
			}
		}
	}
	// The listed sets hold each word once, so a membership test and a
	// range over them agree with the maps.
	for name, c := range map[string]struct {
		list []string
		old  map[string]bool
	}{
		"tsqlCursorFlowWords": {tsqlCursorFlowWords[:], oldTsqlCursorFlowWords()},
		"standaloneUtility":   {standaloneUtility[:], oldStandaloneUtility()},
	} {
		if got := slices.Sorted(slices.Values(c.list)); !slices.Equal(got, slices.Sorted(maps.Keys(c.old))) {
			t.Errorf("%s = %v, want the keys of the old map", name, got)
		}
	}
}

// TestDialectTableSwitchesMatchMaps checks each word-to-dialects switch
// against the map it replaces, including whether the word is listed at all.
func TestDialectTableSwitchesMatchMaps(t *testing.T) {
	cases := []struct {
		name string
		old  map[string]alterDialects
		fn   func(string) (alterDialects, bool)
	}{
		{"lineStatementWords", oldLineStatementWords(), lineStatementDialects},
		{"utilityDialects", oldUtilityDialects(), utilityDialects},
		{"alterGenericRules", oldAlterGenericRules(), alterGenericRule},
		{"alterObjectKinds", oldAlterObjectKinds(), alterObjectKind},
	}
	probe := lookupProbeWords()
	for _, c := range cases {
		keys := slices.Sorted(maps.Keys(c.old))
		for _, w := range slices.Concat(probe, keys) {
			gotM, gotOK := c.fn(w)
			wantM, wantOK := c.old[w]
			if gotM != wantM || gotOK != wantOK {
				t.Errorf("%s: %q = (%#x, %v), want (%#x, %v)", c.name, w, gotM, gotOK, wantM, wantOK)
			}
		}
	}
}

// TestUtilitySecondWordsMatchMap checks isUtilitySecondWord against
// utilitySecondWords on every pair of probe words.
func TestUtilitySecondWordsMatchMap(t *testing.T) {
	probe := lookupProbeWords()
	old := oldUtilitySecondWords()
	for _, w := range probe {
		for _, next := range probe {
			if got, want := isUtilitySecondWord(w, next), old[w][next]; got != want {
				t.Errorf("isUtilitySecondWord(%q, %q) = %v, want %v", w, next, got, want)
			}
		}
	}
}

// TestDescribeSnowflakeKindMatchesMap checks describeSnowflakeKind against
// describeSnowflakeKinds, follow-up words in order.
func TestDescribeSnowflakeKindMatchesMap(t *testing.T) {
	old := oldDescribeSnowflakeKinds()
	for _, w := range lookupProbeWords() {
		follow, ok := describeSnowflakeKind(w)
		want, wantOK := old[w]
		var got []string
		if follow != "" {
			got = strings.Split(follow, "|")
		}
		if ok != wantOK || !slices.Equal(got, want) {
			t.Errorf("describeSnowflakeKind(%q) = (%q, %v), want (%q, %v)", w, got, ok, want, wantOK)
		}
	}
}

// TestUtilityWordInternMatchesMaps checks that utilityWordIntern holds the
// same words as when it was built from the statement-start maps.
func TestUtilityWordInternMatchesMaps(t *testing.T) {
	want := map[string]string{}
	add := func(w string) {
		if w == "" || len(w) > maxUpperWordLen {
			return
		}
		for j := 0; j < len(w); j++ {
			if c := w[j]; c != '_' && (c < 'A' || c > 'Z') {
				return
			}
		}
		want[w] = w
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
	for _, table := range []map[string]bool{
		tsqlStatementWords, implicitStartWords, oldImplicitEndLeaders(),
		oldTsqlCursorFlowWords(), oldStandaloneUtility(),
	} {
		for w := range table {
			add(w)
		}
	}
	for _, w := range []string{
		"BEGIN", "END", "TRY", "CATCH", "TRAN", "TRANSACTION", "WORK", "ATOMIC",
		"IF", "ELSE", "ELSEIF", "THEN", "CASE", "WHEN", "WHILE", "LOOP", "REPEAT",
		"FOR", "DO", "NOT", "NULL", "AND", "OR", "IS", "IN", "AS", "ON", "TO",
		"FROM", "INTO", "WHERE", "VALUES", "TABLE", "VIEW", "PROCEDURE", "PROC",
		"FUNCTION", "TRIGGER", "INDEX", "SCHEMA", "DATABASE", "CURSOR", "NEXT",
		"COMMIT", "ROLLBACK", "SAVE", "SAVEPOINT", "RELEASE", "START", "GO",
	} {
		add(w)
	}
	if got := utilityWordIntern(); !maps.Equal(got, want) {
		for w := range want {
			if _, ok := got[w]; !ok {
				t.Errorf("utilityWordIntern lacks %q", w)
			}
		}
		for w := range got {
			if _, ok := want[w]; !ok {
				t.Errorf("utilityWordIntern has extra %q", w)
			}
		}
	}
}
