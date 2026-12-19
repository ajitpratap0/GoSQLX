// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package recase

import "testing"

func TestVariants(t *testing.T) {
	const sql = "Select a, A, a, a FROM t -- Keep\nWHERE s = 'Mixed' AND \"Q\" = $tag$Body$tag$ /* Note */"
	want := map[string]string{
		"written":     sql,
		"lower":       "select a, a, a, a from t -- Keep\nwhere s = 'Mixed' and \"Q\" = $tag$Body$tag$ /* Note */",
		"upper":       "SELECT A, A, A, A FROM T -- Keep\nWHERE S = 'Mixed' AND \"Q\" = $tag$Body$tag$ /* Note */",
		"alternating": "SeLeCt A, A, A, A FrOm T -- Keep\nWhErE S = 'Mixed' AnD \"Q\" = $tag$Body$tag$ /* Note */",
		"occurrence":  "select a, A, A, a from t -- Keep\nwhere s = 'Mixed' and \"Q\" = $tag$Body$tag$ /* Note */",
	}
	if len(Variants) != len(want) {
		t.Fatalf("%d variants, want %d", len(Variants), len(want))
	}
	for _, v := range Variants {
		if got := Words(sql, "", v.Fold); got != want[v.Name] {
			t.Errorf("%s:\n got %q\nwant %q", v.Name, got, want[v.Name])
		}
	}
}

func TestOccurrenceCountsWordsIgnoringCase(t *testing.T) {
	got := Words("day DAY Day day", "", OccurrenceFold)
	if want := "day DAY Day day"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	got = Words("x.Day, DAY(d), INTERVAL '1' day", "", OccurrenceFold)
	if want := "x.day, DAY(d), interval '1' Day"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestMaskFold(t *testing.T) {
	got := Numbered("select a from t where b", "", MaskFold(0b10101))
	if want := "SELECT a FROM t WHERE b"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	// Word 64 uses bit 0 again.
	if got := Numbered("a", "", MaskFold(1<<0)); got != "A" {
		t.Fatalf("got %q", got)
	}
}

func TestUnterminatedQuotesAndComments(t *testing.T) {
	for _, sql := range []string{"select 'abc", "select /* abc", "select $x$ abc", "select [abc", "select a -- b"} {
		if got := Words(sql, "sqlserver", Variants[2].Fold); len(got) != len(sql) {
			t.Errorf("%q -> %q", sql, got)
		}
	}
	if got := Words("select $1, a$b", "", Variants[2].Fold); got != "SELECT $1, A$B" {
		t.Errorf("parameters and $ in names: %q", got)
	}
}

func TestBracketsFollowTheDialect(t *testing.T) {
	up := Variants[2].Fold
	for _, c := range []struct{ dialect, sql, want string }{
		// '[' opens a subscript or array constructor outside SQL Server and
		// SQLite, including the tokenizer's default dialect: its contents
		// are recased like any other text.
		{"postgresql", "select a[i], array[b, c] from t", "SELECT A[I], ARRAY[B, C] FROM T"},
		{"", "select a[i] from t", "SELECT A[I] FROM T"},
		{"snowflake", "select v[idx] from t", "SELECT V[IDX] FROM T"},
		// A bracketed name is kept as written.
		{"sqlserver", "select [a b] from t", "SELECT [a b] FROM T"},
		{"sqlite", "select [a b] from t", "SELECT [a b] FROM T"},
		// "]]" is an escaped ']' inside a SQL Server name...
		{"sqlserver", "select [a]]b c] from t", "SELECT [a]]b c] FROM T"},
		{"sqlserver", "select [x]]] from t", "SELECT [x]]] FROM T"},
		// ...but SQLite ends the name at the first ']'.
		{"sqlite", "select [a]b from t", "SELECT [a]B FROM T"},
	} {
		if got := Words(c.sql, c.dialect, up); got != c.want {
			t.Errorf("%q: %q -> %q, want %q", c.dialect, c.sql, got, c.want)
		}
		if got := Numbered(c.sql, c.dialect, func(_, _ int, ch byte) byte { return Upper(ch) }); got != c.want {
			t.Errorf("%q numbered: %q -> %q, want %q", c.dialect, c.sql, got, c.want)
		}
	}
}
