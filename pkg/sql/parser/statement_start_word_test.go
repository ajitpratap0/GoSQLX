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

import "testing"

func TestIsStatementStartWord(t *testing.T) {
	for _, w := range []string{"select", "SELECT", "Commit", "begin", "grant", "CALL", "do", "COPY",
		"set", "values", "SYSTEM", "use", "kill", "optimize", "vacuum", "declare", "table", "end",
		"savepoint", "execute", "pragma", "with", "merge", "show", "describe", "list"} {
		if !IsStatementStartWord(w) {
			t.Errorf("IsStatementStartWord(%q) = false, want true", w)
		}
	}
	for _, w := range []string{"", "selec", "hello", "from", "where", "users", "averyveryverylongword", "x.sql"} {
		if IsStatementStartWord(w) {
			t.Errorf("IsStatementStartWord(%q) = true, want false", w)
		}
	}
	words := StatementStartWords()
	if len(words) < 80 {
		t.Fatalf("StatementStartWords() has %d words", len(words))
	}
	for _, w := range words {
		if !IsStatementStartWord(w) {
			t.Errorf("listed word %q not recognised", w)
		}
	}
}
