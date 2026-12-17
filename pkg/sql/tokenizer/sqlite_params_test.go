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

package tokenizer

import (
	"reflect"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestSQLiteParameterTails pins how the SQLite dialect reads a parameter
// (#1043), as SQLite's tokenizer does (checked on SQLite 3.55 by binding
// each name): name characters after digits (:1a, $1a, @1), the Tcl-style
// "::" scope ($a::b, $::a) and a final "(...)" without white space
// ($a(1), @a(1)) are part of the parameter. "?1a" is ?1 and an alias, and
// "$a(1 2)" stays an error ($a then a parenthesis), as in SQLite.
func TestSQLiteParameterTails(t *testing.T) {
	cases := []struct {
		sql  string
		want []string // placeholder token values, in order
	}{
		{"SELECT $a::b, @a(1), $a(1), @1, :1a, $1a", []string{"$a::b", "@a(1)", "$a(1)", "@1", ":1a", "$1a"}},
		{"SELECT $::a, @::b, $a::b::c(x)", []string{"$::a", "@::b", "$a::b::c(x)"}},
		{"SELECT :a$b, @a1", []string{":a$b", "@a1"}},
		{"SELECT ?1a", []string{"?1"}},
		{"SELECT $a(1 2)", []string{"$a"}},
		{"SELECT x::int, '$a::b'", nil},
	}
	for _, tc := range cases {
		tkz := GetTokenizer()
		tkz.SetDialect(keywords.DialectSQLite)
		toks, err := tkz.Tokenize([]byte(tc.sql))
		if err != nil {
			PutTokenizer(tkz)
			t.Errorf("%q: %v", tc.sql, err)
			continue
		}
		var got []string
		for _, tok := range toks {
			if tok.Token.Type == models.TokenTypePlaceholder {
				got = append(got, tok.Token.Value)
			}
		}
		PutTokenizer(tkz)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%q: placeholders %q, want %q", tc.sql, got, tc.want)
		}
	}
	// Other dialects are unchanged: PostgreSQL $a::b is $a cast to b.
	for _, d := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectOracle} {
		tkz := GetTokenizer()
		tkz.SetDialect(d)
		toks, err := tkz.Tokenize([]byte("SELECT :a::b"))
		if err != nil {
			PutTokenizer(tkz)
			t.Fatalf("%s: %v", d, err)
		}
		for _, tok := range toks {
			if tok.Token.Type == models.TokenTypePlaceholder && tok.Token.Value != ":a" {
				t.Errorf("%s: placeholder %q, want :a", d, tok.Token.Value)
			}
		}
		PutTokenizer(tkz)
	}
}
