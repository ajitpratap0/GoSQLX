// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/tokscratch"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

func sourceTokens(t *testing.T, sql string) []models.TokenWithSpan {
	t.Helper()
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	toks, err := tokscratch.String(tkz, sql)
	if err != nil {
		t.Fatalf("tokenize %q: %v", sql, err)
	}
	// Copy: the tokenizer goes back to the pool.
	out := make([]models.TokenWithSpan, len(toks))
	copy(out, toks)
	for i := range out {
		out[i].Token.Value = string([]byte(out[i].Token.Value))
	}
	return out
}

func TestRestoreSourceCase(t *testing.T) {
	cases := []struct{ src, out, want string }{
		{"select Id from Users", "SELECT id FROM users", "SELECT Id FROM Users"},
		{"SELECT id FROM users", "SELECT id FROM users", "SELECT id FROM users"},
		{"SELECT a, A FROM t", "SELECT a, a FROM t", "SELECT a, A FROM t"},
		{"SELECT My_Fn(x) FROM t", "SELECT my_fn(x) FROM t", "SELECT My_Fn(x) FROM t"},
		// Non-ASCII names go through the full check.
		{"SELECT Ünit FROM t", "SELECT ünit FROM t", "SELECT Ünit FROM t"},
	}
	for _, c := range cases {
		got := RestoreSourceCase(c.out, sourceTokens(t, c.src), "generic")
		if got != c.want {
			t.Errorf("RestoreSourceCase(%q) from %q = %q, want %q", c.out, c.src, got, c.want)
		}
	}
}

// The short-list check must report a possible difference whenever the map
// check does, or a spelling would be left canonical.
func TestFewWordsAgreesWithMap(t *testing.T) {
	cases := []struct{ src, out string }{
		{"select Id from Users", "SELECT id FROM users"},
		{"SELECT id FROM users", "SELECT id FROM users"},
		{"SELECT a, A FROM t", "SELECT a, a FROM t"},
		{"SELECT x FROM t", "SELECT X FROM T"},
		{"SELECT I FROM t", "SELECT ı FROM t"}, // dotless i upper-cases to I
		{"SELECT k FROM t", "SELECT K FROM t"}, // Kelvin sign folds to k
		{"SELECT s FROM t", "SELECT ſ FROM t"}, // long s upper-cases to S
	}
	for _, c := range cases {
		src := sourceTokens(t, c.src)
		var few fewWords
		if !few.collect(src) {
			t.Fatalf("%q: expected a short word list", c.src)
		}
		words := sourceWords(src)
		if caseMayDiffer(c.out, words) && !few.mayDiffer(c.out) {
			t.Errorf("fewWords.mayDiffer(%q) from %q = false, but the map check reports a difference", c.out, c.src)
		}
	}
}

func TestRestoreSourceCaseNoAllocsWhenUnchanged(t *testing.T) {
	src := sourceTokens(t, "SELECT id, name FROM users WHERE age > 18")
	out := "SELECT id, name\nFROM users\nWHERE age > 18"
	allocs := testing.AllocsPerRun(100, func() {
		if got := RestoreSourceCase(out, src, "postgresql"); got != out {
			t.Fatalf("changed: %q", got)
		}
	})
	if allocs != 0 {
		t.Errorf("RestoreSourceCase allocated %.0f times for unchanged output, want 0", allocs)
	}
}

// Words that collide in the hash table or repeat in the source must still be
// found.
func TestFewWordsCollisionsAndRepeats(t *testing.T) {
	var names []string
	for i := 0; i < smallWordSet; i++ {
		names = append(names, string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	src := sourceTokens(t, "SELECT "+strings.Join(names, ", ")+", aa FROM t")
	var few fewWords
	if few.collect(src) {
		t.Fatal("expected the set to overflow with the table name")
	}
	src = sourceTokens(t, "SELECT "+strings.Join(names, ", ")+", aa")
	few = fewWords{}
	if !few.collect(src) || few.n != smallWordSet {
		t.Fatalf("collect: n = %d, want %d distinct spellings", few.n, smallWordSet)
	}
	for _, n := range names {
		if !few.mayDiffer("SELECT " + strings.ToUpper(n)) {
			t.Errorf("mayDiffer missed %q", n)
		}
	}
	if few.mayDiffer("SELECT aa, ba, zb FROM t") {
		t.Error("mayDiffer reported a difference for exact spellings")
	}
}

func BenchmarkRestoreSourceCaseUnchanged(b *testing.B) {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	sql := "SELECT o.id, o.total, c.name, c.email FROM orders o JOIN customers c ON c.id = o.customer_id WHERE o.status = 'paid' AND o.created_at > '2024-01-01' ORDER BY o.total DESC LIMIT 10"
	toks, err := tokscratch.String(tkz, sql)
	if err != nil {
		b.Fatal(err)
	}
	out := "SELECT o.id, o.total, c.name, c.email\nFROM orders o\nJOIN customers c ON c.id = o.customer_id\nWHERE o.status = 'paid' AND o.created_at > '2024-01-01'\nORDER BY o.total DESC\nLIMIT 10"
	b.ReportAllocs()
	for b.Loop() {
		if RestoreSourceCase(out, toks, "postgresql") != out {
			b.Fatal("changed")
		}
	}
}
