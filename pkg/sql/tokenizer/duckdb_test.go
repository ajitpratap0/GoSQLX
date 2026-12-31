// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package tokenizer

import (
	"slices"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestDuckDB_Tokens(t *testing.T) {
	for sql, want := range map[string][]string{
		"a ~~ b":  {"a", "~~", "b"},
		"a ~~* b": {"a", "~~*", "b"},
		"a ~~~ b": {"a", "~~~", "b"},
		"a ~ b":   {"a", "~", "b"},
		"1 AS 🦆🙂": {"1", "AS", "🦆🙂"},
	} {
		tkz, err := NewWithDialect(keywords.DialectDuckDB)
		if err != nil {
			t.Fatal(err)
		}
		tokens, err := tkz.Tokenize([]byte(sql))
		if err != nil {
			t.Errorf("%s: %v", sql, err)
			continue
		}
		var got []string
		for _, tok := range tokens[:len(tokens)-1] {
			got = append(got, tok.Token.Value)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", sql, got, want)
		}
	}
	tkz, err := NewWithDialect(keywords.DialectPostgreSQL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tkz.Tokenize([]byte("SELECT 1 AS 🦆")); err == nil {
		t.Error("PostgreSQL accepts an emoji as a name")
	}
}
