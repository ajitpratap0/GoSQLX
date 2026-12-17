// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/benchcorpus"
	"github.com/ajitpratap0/GoSQLX/internal/racedetect"
	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// sourceTokens tokenizes sql as formatting does, or reports false.
func sourceTokens(sql, dialect string) ([]models.TokenWithSpan, bool) {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.KeepExecutableComments(true)
	if dialect != "" {
		tkz.SetDialect(keywords.SQLDialect(dialect))
	}
	toks, err := tkz.TokenizeString(sql)
	return toks, err == nil
}

// xorshift is a deterministic generator for the case mutations below, so a
// failure reproduces exactly.
type xorshift uint64

// float returns the next value in [0, 1).
func (x *xorshift) float() float64 {
	v := uint64(*x)
	v ^= v << 13
	v ^= v >> 7
	v ^= v << 17
	*x = xorshift(v)
	return float64(v>>11) / (1 << 53)
}

// mutateCase flips the case of letters of s with probability p, and with
// probability q replaces an ASCII letter with a non-ASCII rune whose
// upper-case form is ASCII or that folds to an ASCII letter.
func mutateCase(r *xorshift, s string, p, q float64) string {
	var b strings.Builder
	for _, c := range s {
		switch {
		case c == 's' && r.float() < q:
			b.WriteRune('ſ') // upper-cases to 'S'
		case c == 'i' && r.float() < q:
			b.WriteRune('ı') // upper-cases to 'I'
		case c == 'k' && r.float() < q:
			b.WriteRune('\u212a') // Kelvin sign, folds to 'k'
		case 'a' <= c && c <= 'z' && r.float() < p:
			b.WriteRune(c - 'a' + 'A')
		case 'A' <= c && c <= 'Z' && r.float() < p:
			b.WriteRune(c - 'A' + 'a')
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}

// restoreOutputs returns rendered texts to restore for sql: the formatter's
// output, the source itself, and case-mutated forms of both.
func restoreOutputs(r *xorshift, sql, dialect string) []string {
	outs := []string{sql, mutateCase(r, sql, 0.1, 0), mutateCase(r, sql, 0.5, 0.05)}
	if f, err := formatter.New(formatter.Options{Dialect: dialect}).Format(sql); err == nil {
		outs = append(outs, f, strings.ToUpper(f), mutateCase(r, f, 0.5, 0.05))
	}
	return outs
}

// TestRestoreSourceCaseMatchesReference checks RestoreSourceCase against the
// implementation it replaced over the benchmark corpus statements in their
// dialect, with rendered, case-mutated and non-ASCII texts.
func TestRestoreSourceCaseMatchesReference(t *testing.T) {
	set, err := benchcorpus.Default()
	if err != nil {
		t.Fatalf("load corpus: %v", err)
	}
	r := xorshift(1052)
	// Every statement normally; every 8th under the race detector or -short,
	// which keep the package inside the race-suite time limit.
	stride := 1
	if testing.Short() || racedetect.Enabled {
		stride = 8
	}
	stmts := set.All()
	checked, changed := 0, 0
	for i := 0; i < len(stmts); i += stride {
		st := stmts[i]
		for _, dialect := range []string{st.Dialect} {
			src, ok := sourceTokens(st.SQL, dialect)
			if !ok {
				continue
			}
			for _, out := range restoreOutputs(&r, st.SQL, dialect) {
				want := formatter.RefRestoreSourceCase(out, src, dialect)
				got := formatter.RestoreSourceCase(out, src, dialect)
				checked++
				if want != out {
					changed++
				}
				if got != want {
					t.Fatalf("%s (%s):\nout  %q\ngot  %q\nwant %q", st.Key(), dialect, out, got, want)
				}
			}
		}
	}
	if changed == 0 {
		t.Fatalf("no case was restored in %d checks: the test does not reach the pairing", checked)
	}
	t.Logf("%d checks, %d restored", checked, changed)
}

// TestRestoreSourceCaseEdgeShapes pins cases the corpus may lack: one word
// spelled several ways, more spellings than the small set holds, non-ASCII
// spellings, Unicode upper-case forms that are ASCII, and delimited names.
func TestRestoreSourceCaseEdgeShapes(t *testing.T) {
	var many strings.Builder
	many.WriteString("SELECT ")
	for i := 0; i < formatter.SmallWordSet+5; i++ {
		if i > 0 {
			many.WriteString(", ")
		}
		many.WriteString("Col")
		many.WriteByte(byte('a' + i%26))
		many.WriteByte(byte('a' + i/26))
	}
	many.WriteString(" FROM T")
	cases := []struct{ src, out, dialect string }{
		{"SELECT a.Id FROM dbo.A a, dbo.B b WHERE a.Id = b.Id", "SELECT A.ID FROM DBO.A A, DBO.B B WHERE A.ID = B.ID", "sqlserver"},
		{"SELECT a.Id FROM dbo.A a, dbo.B b WHERE a.Id = b.Id", "SELECT a.Id FROM dbo.A a, dbo.B b WHERE a.Id = b.Id", "sqlserver"},
		{"SELECT Foo, foo, FOO FROM t", "SELECT foo, foo, foo, foo FROM T", "postgresql"},
		{"SELECT Straße FROM t", "SELECT STRASSE FROM T", "postgresql"},
		{"SELECT Säule, Name FROM t", "SELECT SÄULE, NAME FROM t", "postgresql"},
		{"SELECT Select1 FROM tſ", "SELECT ſelect1 FROM TS", "mysql"},
		{"SELECT Kind FROM t", "SELECT \u212aIND FROM t", "mysql"},
		{"SELECT \"Name\", Name FROM t", "SELECT \"NAME\", NAME FROM T", "postgresql"},
		{"SELECT [Order], Total FROM dbo.Orders", "SELECT [ORDER], TOTAL FROM DBO.ORDERS", "sqlserver"},
		{"SELECT 'Name' AS Name FROM t", "SELECT 'NAME' AS NAME FROM T", ""},
		{many.String(), strings.ToUpper(many.String()), "postgresql"},
		{"SELECT count(*) FROM t", "SELECT COUNT(*) FROM T", "nosuchdialect"},
	}
	for _, c := range cases {
		src, ok := sourceTokens(c.src, c.dialect)
		if !ok {
			t.Fatalf("tokenize %q", c.src)
		}
		want := formatter.RefRestoreSourceCase(c.out, src, c.dialect)
		if got := formatter.RestoreSourceCase(c.out, src, c.dialect); got != want {
			t.Errorf("%q -> %q:\n got %q\nwant %q", c.src, c.out, got, want)
		}
	}
}

// FuzzRestoreSourceCase compares RestoreSourceCase with the reference on
// arbitrary source and rendered texts.
func FuzzRestoreSourceCase(f *testing.F) {
	f.Add("SELECT a.Id FROM dbo.A a", "SELECT A.ID FROM DBO.A A", "sqlserver")
	f.Add("SELECT Foo, foo FROM t", "SELECT foo, FOO FROM T", "postgresql")
	f.Add("SELECT ſ, Kind FROM t", "SELECT S, \u212aIND FROM T", "mysql")
	f.Add("SELECT \"X\" FROM [Y]", "SELECT \"x\" FROM [y]", "sqlserver")
	f.Fuzz(func(t *testing.T, srcSQL, out, dialect string) {
		src, ok := sourceTokens(srcSQL, dialect)
		if !ok {
			return
		}
		want := formatter.RefRestoreSourceCase(out, src, dialect)
		if got := formatter.RestoreSourceCase(out, src, dialect); got != want {
			t.Fatalf("src %q out %q dialect %q:\n got %q\nwant %q", srcSQL, out, dialect, got, want)
		}
	})
}
