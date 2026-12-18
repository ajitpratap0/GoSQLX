// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import (
	"math/rand"
	"slices"
	"strings"
	"testing"
)

// refFieldsEqual is the definition fieldsEqual implements without
// allocating.
func refFieldsEqual(a, b string) bool {
	return slices.Equal(strings.Fields(a), strings.Fields(b))
}

func TestFieldsEqual(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"", "", true},
		{"", " \t\n", true},
		{"a", "", false},
		{"", "a", false},
		{"a b", "a b", true},
		{"a  b", " a\tb\n", true},
		{"BEGIN\n  SELECT 1;\nEND", "BEGIN SELECT 1; END", true},
		{"END;", "END\n;", false},
		{"ab", "a b", false},
		{"a b", "ab", false},
		{"a b c", "a b", false},
		{"a b", "a b c", false},
		{"a\vb\fc\rd", "a b c d", true},
		// NBSP (U+00A0), NEL (U+0085), U+2028 and U+3000 are spaces for
		// strings.Fields; U+200B (zero width space) is not.
		{"a\u00a0b", "a b", true},
		{"a\u0085b", "a b", true},
		{"a\u2028b\u2029c", "a b c", true},
		{"a\u3000b", "a b", true},
		{"a\u200bb", "a b", false},
		{"a\u200bb", "a\u200bb", true},
		// Mixed UTF-8 fields.
		{"N'é'  ünï\tcode", "N'é' ünï code", true},
		{"名前 = 'x'", "名前\n=\n'x'", true},
		{"名前", "名 前", false},
		// Invalid UTF-8 bytes are one-byte non-space runes.
		{"a\xffb", "a\xffb", true},
		{"a\xff b", "a\xff\tb", true},
		{"a\xffb", "a b", false},
		{"\xe2\x80", "\xe2\x80", true},
		{"\xe2\x80 x", "\xe2\x80x", false},
		{"\xc2\xa0", "", true}, // a lone NBSP
	}
	for _, tc := range cases {
		if ref := refFieldsEqual(tc.a, tc.b); ref != tc.want {
			t.Fatalf("case %q %q: want %v but strings.Fields says %v", tc.a, tc.b, tc.want, ref)
		}
		if got := fieldsEqual(tc.a, tc.b); got != tc.want {
			t.Errorf("fieldsEqual(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
		if got := fieldsEqual(tc.b, tc.a); got != tc.want {
			t.Errorf("fieldsEqual(%q, %q) = %v, want %v", tc.b, tc.a, got, tc.want)
		}
	}
}

// TestFieldsEqualRandom compares fieldsEqual with its definition on random
// strings built from spaces of every kind, multi-byte and invalid UTF-8.
func TestFieldsEqualRandom(t *testing.T) {
	pieces := []string{
		"a", "b", "SELECT", ";", "é", "名", " ", "\t", "\n", "\r", "\v", "\f",
		"\u00a0", "\u0085", "\u1680", "\u2000", "\u2028", "\u2029", "\u202f", "\u205f", "\u3000",
		"\u200b", "\ufeff", "\xff", "\xe2\x80", "\xc2",
	}
	r := rand.New(rand.NewSource(7))
	gen := func() string {
		var sb strings.Builder
		for n := r.Intn(8); n >= 0; n-- {
			sb.WriteString(pieces[r.Intn(len(pieces))])
		}
		return sb.String()
	}
	for range 200000 {
		a := gen()
		b := gen()
		if r.Intn(3) == 0 {
			// Same fields, other separators.
			b = strings.Join(strings.Fields(a), pieces[4+r.Intn(17)])
		}
		if got, want := fieldsEqual(a, b), refFieldsEqual(a, b); got != want {
			t.Fatalf("fieldsEqual(%q, %q) = %v, want %v", a, b, got, want)
		}
	}
}

func TestFieldsEqualAllocs(t *testing.T) {
	a := "BEGIN TRY\n  UPDATE dbo.Accounts SET Balance = Balance - 100;\nEND TRY\u00a0BEGIN CATCH\n  THROW;\nEND CATCH"
	b := strings.Join(strings.Fields(a), " ")
	if n := testing.AllocsPerRun(100, func() {
		if !fieldsEqual(a, b) {
			t.Fatal("not equal")
		}
	}); n != 0 {
		t.Errorf("fieldsEqual allocates %v times", n)
	}
}

func FuzzFieldsEqual(f *testing.F) {
	f.Add("BEGIN\n  SELECT 1;\nEND", "BEGIN SELECT 1; END")
	f.Add("a\u00a0b", "a b")
	f.Add("a\u2028b", "a\xffb")
	f.Add("END;", "END\n;")
	f.Fuzz(func(t *testing.T, a, b string) {
		if got, want := fieldsEqual(a, b), refFieldsEqual(a, b); got != want {
			t.Errorf("fieldsEqual(%q, %q) = %v, want %v", a, b, got, want)
		}
	})
}
