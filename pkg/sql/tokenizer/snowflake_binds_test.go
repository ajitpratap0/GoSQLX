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

package tokenizer_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// TestSnowflakeBindTokens pins Snowflake bind variables (#1043): ? (qmark)
// and :N (numeric binding) are placeholder tokens where an operand starts.
// After an operand, ? stays the generic ? operator and : the semi-structured
// path or object-constant colon; :N must be written without a space.
func TestSnowflakeBindTokens(t *testing.T) {
	cases := []struct {
		sql  string
		want string // significant tokens as type:value, '|' separated
	}{
		{"SELECT ?", "kw:SELECT|ph:?"},
		{"SELECT * FROM t WHERE a = :1 AND b = ?", "kw:SELECT|op:*|kw:FROM|id:t|kw:WHERE|id:a|op:=|ph::1|kw:AND|id:b|op:=|ph:?"},
		{"VALUES (?, :12)", "kw:VALUES|op:(|ph:?|op:,|ph::12|op:)"},
		{"SELECT a LIMIT ? OFFSET :2", "kw:SELECT|id:a|kw:LIMIT|ph:?|kw:OFFSET|ph::2"},
		{"SELECT CASE WHEN ? THEN :1 ELSE ? END", "kw:SELECT|kw:CASE|kw:WHEN|ph:?|kw:THEN|ph::1|kw:ELSE|ph:?|kw:END"},
		{"SELECT a ? b", "kw:SELECT|id:a|op:?|id:b"},
		{"SELECT v:1", "kw:SELECT|id:v|op::|num:1"},
		{"SELECT v:a", "kw:SELECT|id:v|op::|id:a"},
		{"SELECT a[:2]", "kw:SELECT|id:a|op:[|op::|num:2|op:]"},
		{"SELECT {'a': 1}", "kw:SELECT|op:{|str:a|op::|num:1|op:}"},
		{"SELECT : 1", "kw:SELECT|op::|num:1"},
		{"SELECT :1.5", "kw:SELECT|op::|num:1.5"},
		{"SELECT x::INT", "kw:SELECT|id:x|op:::|id:INT"},
		{"SELECT f(?) ? 1", "kw:SELECT|id:f|op:(|ph:?|op:)|op:?|num:1"},
		// Reserved words an operand follows (FROM, FOR, IN).
		{"SELECT a IS NOT DISTINCT FROM ?", "kw:SELECT|id:a|kw:IS|kw:NOT|kw:DISTINCT|kw:FROM|ph:?"},
		{"SELECT a IS DISTINCT FROM :1", "kw:SELECT|id:a|kw:IS|kw:DISTINCT|kw:FROM|ph::1"},
		{"SELECT SUBSTRING(x FROM :1 FOR :2)", "kw:SELECT|id:SUBSTRING|op:(|id:x|kw:FROM|ph::1|kw:FOR|ph::2|op:)"},
		{"SELECT POSITION('a' IN ?)", "kw:SELECT|id:POSITION|op:(|str:a|kw:IN|ph:?|op:)"},
		// Words that are column names elsewhere start an operand only in
		// their keyword position.
		{"SELECT first ? 'a', next ? 'b'", "kw:SELECT|kw:first|op:?|str:a|op:,|kw:next|op:?|str:b"},
		{"SELECT a FETCH FIRST ? ROWS ONLY", "kw:SELECT|id:a|kw:FETCH|kw:FIRST|ph:?|kw:ROWS|kw:ONLY"},
		{"SELECT a FETCH NEXT :1 ROWS ONLY", "kw:SELECT|id:a|kw:FETCH|kw:NEXT|ph::1|kw:ROWS|kw:ONLY"},
		{"SELECT x LIKE ? ESCAPE ?", "kw:SELECT|id:x|kw:LIKE|ph:?|id:ESCAPE|ph:?"},
		{"SELECT escape ? 'a'", "kw:SELECT|id:escape|op:?|str:a"},
		{"SELECT x RLIKE ?, y REGEXP :1", "kw:SELECT|id:x|id:RLIKE|ph:?|op:,|id:y|id:REGEXP|ph::1"},
		{"SELECT rlike ? 'a'", "kw:SELECT|id:rlike|op:?|str:a"},
		{"SELECT TRIM(BOTH ? FROM x), TRIM(LEADING :1 FROM x)", "kw:SELECT|id:TRIM|op:(|id:BOTH|ph:?|kw:FROM|id:x|op:)|op:,|id:TRIM|op:(|id:LEADING|ph::1|kw:FROM|id:x|op:)"},
		{"SELECT both ? 'a', f(trailing ? 'b')", "kw:SELECT|id:both|op:?|str:a|op:,|id:f|op:(|id:trailing|op:?|str:b|op:)"},
		// The look-back after a merged :N sees the merged placeholder.
		{"SELECT :1 ? :2, :3:4, a[:5]", "kw:SELECT|ph::1|op:?|ph::2|op:,|ph::3|op::|num:4|op:,|id:a|op:[|op::|num:5|op:]"},
	}
	for _, tc := range cases {
		tkz := tokenizer.GetTokenizer()
		tkz.SetDialect(keywords.DialectSnowflake)
		toks, err := tkz.Tokenize([]byte(tc.sql))
		tokenizer.PutTokenizer(tkz)
		if err != nil {
			t.Errorf("%q: %v", tc.sql, err)
			continue
		}
		if got := describeTokens(toks); got != tc.want {
			t.Errorf("%q:\n got  %s\n want %s", tc.sql, got, tc.want)
		}
	}
	// The merged :N token spans the colon and the digits.
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.SetDialect(keywords.DialectSnowflake)
	toks, err := tkz.Tokenize([]byte("SELECT\n  :10 , ?"))
	if err != nil {
		t.Fatal(err)
	}
	ph := toks[1]
	if ph.Token.Type != models.TokenTypePlaceholder || ph.Token.Value != ":10" ||
		ph.Start != (models.Location{Line: 2, Column: 3}) || ph.End != (models.Location{Line: 2, Column: 6}) {
		t.Errorf(":10 = %+v", ph)
	}
	// Other dialects without ? parameters keep the ? and : tokens.
	tkz.SetDialect(keywords.DialectPostgreSQL)
	toks, err = tkz.Tokenize([]byte("SELECT ?, :1"))
	if err != nil {
		t.Fatal(err)
	}
	if got := describeTokens(toks); got != "kw:SELECT|op:?|op:,|op::|num:1" {
		t.Errorf("postgresql: %s", got)
	}
}

// TestSnowflakeBindTokensMany pins a statement with many :N binds (#1043):
// each merges with its digits in one pass, the tokens after it keep their
// order and spans, and the slots freed at the end of the slice are zeroed.
func TestSnowflakeBindTokensMany(t *testing.T) {
	const n = 20000
	var b strings.Builder
	b.WriteString("SELECT a FROM t WHERE a IN (")
	for i := 1; i <= n; i++ {
		if i > 1 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, ":%d", i)
	}
	b.WriteString(") AND b = ?")
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.SetDialect(keywords.DialectSnowflake)
	toks, err := tkz.Tokenize([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	// SELECT a FROM t WHERE a IN ( + n binds + n-1 commas + ) AND b = ? EOF
	if want := 8 + 2*n - 1 + 6; len(toks) != want {
		t.Fatalf("got %d tokens, want %d", len(toks), want)
	}
	col := len("SELECT a FROM t WHERE a IN (") + 1
	for i := 1; i <= n; i++ {
		tw := toks[8+2*(i-1)]
		v := fmt.Sprintf(":%d", i)
		if tw.Token.Type != models.TokenTypePlaceholder || tw.Token.Value != v ||
			tw.Start.Column != col || tw.End.Column != col+len(v) {
			t.Fatalf("bind %d = %+v", i, tw)
		}
		col += len(v) + 1
	}
	if last := toks[len(toks)-2]; last.Token.Type != models.TokenTypePlaceholder || last.Token.Value != "?" {
		t.Errorf("trailing ? = %+v", last)
	}
	for i, tw := range toks[len(toks):cap(toks)] {
		if tw != (models.TokenWithSpan{}) {
			t.Fatalf("slot %d after len not zeroed: %+v", i, tw)
		}
	}
}

// BenchmarkSnowflakeManyBinds tokenizes IN (:1, ..., :N); the cost is
// linear in N.
func BenchmarkSnowflakeManyBinds(b *testing.B) {
	for _, n := range []int{1000, 10000} {
		var sb strings.Builder
		sb.WriteString("SELECT a FROM t WHERE a IN (")
		for i := 1; i <= n; i++ {
			if i > 1 {
				sb.WriteString(",")
			}
			fmt.Fprintf(&sb, ":%d", i)
		}
		sb.WriteString(")")
		sql := []byte(sb.String())
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				tkz := tokenizer.GetTokenizer()
				tkz.SetDialect(keywords.DialectSnowflake)
				if _, err := tkz.Tokenize(sql); err != nil {
					b.Fatal(err)
				}
				tokenizer.PutTokenizer(tkz)
			}
		})
	}
}

func describeTokens(toks []models.TokenWithSpan) string {
	var parts []string
	for _, tw := range toks {
		tok := tw.Token
		kind := "op"
		switch {
		case tok.Type == models.TokenTypeEOF:
			continue
		case tok.Type == models.TokenTypePlaceholder:
			kind = "ph"
		case tok.Type == models.TokenTypeNumber:
			kind = "num"
		case tok.Type == models.TokenTypeSingleQuotedString || tok.Type == models.TokenTypeString:
			kind = "str"
		case tok.Type == models.TokenTypeIdentifier || tok.Type == models.TokenTypeWord && tok.Word != nil && tok.Word.Keyword == nil:
			kind = "id"
		case isWord(tok.Value):
			kind = "kw"
		}
		parts = append(parts, fmt.Sprintf("%s:%s", kind, tok.Value))
	}
	return strings.Join(parts, "|")
}

func isWord(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}
