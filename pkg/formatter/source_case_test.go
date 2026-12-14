// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import (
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
func TestCaseMayDifferFewAgreesWithMap(t *testing.T) {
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
		var small [smallWordSet]string
		few, ok := fewSourceWords(src, small[:0])
		if !ok {
			t.Fatalf("%q: expected a short word list", c.src)
		}
		words := sourceWords(src)
		if caseMayDiffer(c.out, words) && !caseMayDifferFew(c.out, few) {
			t.Errorf("caseMayDifferFew(%q) from %q = false, but the map check reports a difference", c.out, c.src)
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
