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

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// lookupProbeWords returns the words the lookups are compared on: every key
// of every oracle, every keyword of every dialect, near misses of each
// (lower case, a letter more or less, a leading space) and the empty word.
func lookupProbeWords() []string {
	set := map[string]bool{"": true, " ": true, "NOT A WORD": true}
	add := func(w string) {
		set[w] = true
		set[strings.ToLower(w)] = true
		set[w+"S"] = true
		set[" "+w] = true
		if len(w) > 1 {
			set[w[:len(w)-1]] = true
		}
	}
	boolMaps := []map[string]bool{
		oldImplicitEndLeaders(), oldTsqlCursorFlowWords(), oldTsqlRoutineObjects(), oldTsqlDDLObjects(),
		oldRestoreTargets(), oldTsqlCursorOperandOperators(), oldLineEndLeaders(), oldLineClosedObjects(),
		oldLineDDLObjects(), oldLineDDLEndWords(), oldBigQueryScriptWords(), oldMariaDBBlockStatementWords(),
		oldMariaDBBodyWords(), oldMariaDBOracleBodyWords(), oldStandaloneUtility(), oldLineBodyObjects(),
		oldCompoundStatementWords(), oldTsqlReservedWords(), oldAlterKeywordWords(), oldPartitionMethodWords(),
		oldCreateModifierWords(), implicitStartWords, tsqlStatementWords,
	}
	for _, m := range boolMaps {
		for w := range m {
			add(w)
		}
	}
	for _, m := range []map[string]alterDialects{
		oldLineStatementWords(), oldUtilityDialects(), oldAlterGenericRules(), oldAlterObjectKinds(),
	} {
		for w := range m {
			add(w)
			if prefix, word, ok := strings.Cut(w, " "); ok {
				add(prefix)
				add(word)
			}
		}
	}
	for w, next := range oldUtilitySecondWords() {
		add(w)
		for n := range next {
			add(n)
		}
	}
	for _, m := range []map[string][]string{oldDescribeObjectKinds(), oldDescribeSnowflakeKinds()} {
		for w, follow := range m {
			add(w)
			for _, f := range follow {
				add(f)
			}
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
	for _, op := range []string{",", ";", "(", ")", "=", ":=", "+", "-", "*", "/", "%", "<", ">", "<=",
		">=", "<>", "!=", "&", "|", "^", "~", "||", "&&", "<<", ">>", "::", "@", "."} {
		set[op] = true
	}
	return slices.Sorted(maps.Keys(set))
}

func keySet[V any](m map[string]V) map[string]bool {
	out := make(map[string]bool, len(m))
	for k := range m {
		out[k] = true
	}
	return out
}

// createModifierWords yields the words of the former createModifierWords map,
// which TestDDLWordSwitchesMatchMaps probes the DDL word switches with.
func createModifierWords(yield func(string) bool) {
	for w := range oldCreateModifierWords() {
		if !yield(w) {
			return
		}
	}
}
