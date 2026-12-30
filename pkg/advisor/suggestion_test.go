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

package advisor

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/scaletest"
)

// OPT-006 reports an OR whose two sides name columns but share none.
func TestOrInWhereRule_Columns(t *testing.T) {
	for _, tt := range []struct {
		where string
		want  bool
	}{
		{"a = 1 OR b = 2", true},
		{"a = 1 OR A = 2", false},
		{"a = 1 OR a = 2 OR b = 3", true},
		{"a = 1 AND (b = 1 OR c = 2)", false}, // parentheses hide the OR, as before
		{"a = b OR b = c", false},
		{"a = 1 OR 1 = 1", false},
		{"a = 1 AND b = 2", false},
		{"a = 1 AND b = 2 OR c = 3", true},
	} {
		result := mustAnalyze(t, New(), "SELECT id FROM t WHERE "+tt.where)
		if got := hasSuggestion(result, "OPT-006"); got != tt.want {
			t.Errorf("WHERE %s: OPT-006 = %t, want %t", tt.where, got, tt.want)
		}
	}
}

// OPT-006 gathered the columns of every operand again at every OR, which took
// 15 seconds for 2,000 conditions on one column. OPT-005, OPT-007 and OPT-008
// copied the findings of the left side at every OR.
func TestLongConditions_LinearGrowth(t *testing.T) {
	analyze := func(n int, term string) func() {
		terms := make([]string, n)
		for i := range terms {
			terms[i] = fmt.Sprintf(term, i)
		}
		sql := "SELECT id FROM t WHERE " + strings.Join(terms, " OR ")
		return func() { mustAnalyze(t, New(), sql) }
	}
	for _, term := range []string{"a = %d", "a = c%d", "a LIKE '%%x%d'", "LOWER(a) = 'x%d'", "a IN (SELECT b%d FROM u)"} {
		scaletest.AssertLinearGrowth(t, term, 10, analyze(500, term), analyze(2000, term))
	}
}

// Every suggestion used to say line 1, column 1, whatever the file held.
func TestSuggestionLocations(t *testing.T) {
	const sql = `SELECT id FROM t WHERE id = 1;
SELECT * FROM a;
SELECT id FROM a
WHERE a.x LIKE '%x'
  OR b.z = 2 OR LOWER(b.y) = 'y';
UPDATE a SET b = 1;
  DELETE FROM a;
SELECT COUNT(DISTINCT id),
  (SELECT MAX(x) FROM b) FROM a;
SELECT id FROM a WHERE
 id NOT IN (SELECT id FROM b)
`
	type place struct{ line, column int }
	want := map[string]place{
		"SELECT *":            {2, 1},
		"Leading wildcard":    {4, 11},
		"OR condition":        {5, 3},
		"Function LOWER()":    {5, 17},
		"UPDATE on table":     {6, 1},
		"DELETE from table":   {7, 3},
		"Correlated subquery": {9, 3},
		"COUNT(DISTINCT":      {8, 8},
		"NOT IN (subquery)":   {10, 1},
	}
	result := mustAnalyze(t, New(), sql)
	for _, s := range result.Suggestions {
		for prefix, p := range want {
			if strings.HasPrefix(s.Message, prefix) || strings.Contains(s.Message, prefix) {
				if s.Line != p.line || s.Column != p.column {
					t.Errorf("%s: at %d:%d, want %d:%d", s.Message, s.Line, s.Column, p.line, p.column)
				}
				delete(want, prefix)
			}
		}
		if s.Line == 0 {
			t.Errorf("%s: no location", s.Message)
		}
	}
	for prefix := range want {
		t.Errorf("no suggestion %q", prefix)
	}
}
