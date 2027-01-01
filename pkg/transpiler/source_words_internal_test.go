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

package transpiler

import (
	"strings"
	"testing"
)

func TestFindWords(t *testing.T) {
	if 1<<(len(sourceWords)-1) != wordRightSpaceCall {
		t.Fatalf("%d words do not match the constants", len(sourceWords))
	}
	for k, words := range sourceWords {
		for w := range strings.SplitSeq(words, "|") {
			bit := wordSet(1) << k
			for _, sql := range []string{w, "a" + strings.ToUpper(w) + "_b", "SELECT 1, " + w[:1] + strings.ToUpper(w[1:])} {
				if !findWords(sql).has(bit) {
					t.Errorf("findWords(%q) misses %q", sql, w)
				}
			}
			// "year(" and "year (" share a constant.
			cut := w[:len(w)-1]
			spaced := cut + " " + w[len(w)-1:]
			if findWords(cut).has(bit) || findWords(spaced).has(bit) && !strings.Contains(words, spaced) {
				t.Errorf("findWords finds %q in part of it", w)
			}
		}
	}
	for _, sql := range []string{"", "o", "SELECT id, name FROM users WHERE id = 1"} {
		if got := findWords(sql); got != 0 {
			t.Errorf("findWords(%q) = %b, want none", sql, got)
		}
	}
}
