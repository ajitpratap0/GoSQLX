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
