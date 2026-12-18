// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sync"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/tokscratch"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// collectAgrees requires fewWords.collect, which classifies tokens inline,
// to build the same set as the reference collect, which calls nameShape for
// every token.
func collectAgrees(t *testing.T, name string, src []models.TokenWithSpan) {
	t.Helper()
	var got fewWords
	var want refFewWords
	gok, wok := got.collect(src), want.collect(src)
	if gok != wok {
		t.Fatalf("%s: collect = %v, reference %v", name, gok, wok)
	}
	if !gok {
		return
	}
	if got.n != want.n || got.words != want.words || got.slots != want.slots {
		t.Fatalf("%s: collect built a different set: n %d, reference n %d", name, got.n, want.n)
	}
}

// TestCollectMatchesReference compares collect with the reference over the
// statements of every real-world corpus file in its dialect, each statement
// on its own and with the statements around it (which overflows the set),
// and over shapes the corpus may lack.
func TestCollectMatchesReference(t *testing.T) {
	root, err := os.OpenRoot(filepath.Join("..", "..", "testdata", "realworld"))
	if err != nil {
		t.Fatalf("open corpus: %v", err)
	}
	defer root.Close()
	files, err := fs.Glob(root.FS(), "*/*.sql")
	if err != nil || len(files) == 0 {
		t.Fatalf("no corpus: %v", err)
	}
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	statements, sets := 0, 0
	for _, f := range files {
		raw, err := root.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		tkz.Reset()
		tkz.KeepExecutableComments(true)
		if d, err := keywords.ResolveDialect(path.Dir(f)); err == nil && d != "" {
			tkz.SetDialect(d)
		}
		toks, err := tokscratch.String(tkz, string(raw))
		if err != nil {
			continue
		}
		collectAgrees(t, f, toks)
		start := 0
		for i := range toks {
			if toks[i].Token.Type != models.TokenTypeSemicolon && toks[i].Token.Type != models.TokenTypeEOF {
				continue
			}
			for _, w := range [][]models.TokenWithSpan{toks[start:i], toks[start : i+1], toks[max(0, start-1):i]} {
				collectAgrees(t, f, w)
				var few fewWords
				if few.collect(w) {
					sets++
				}
			}
			statements++
			start = i + 1
		}
	}
	shapes := []string{
		"SELECT t.select, select.t, a.b.c FROM s.from",
		"SELECT .5, 1.e3, x . y, ..z FROM t",
		"SELECT \"Name\", `Col`, [Id], 'Str', N'nat' FROM T",
		"SELECT Ünit, ünit FROM t",
		"SELECT $1, @v, #tmp, a$b FROM t",
		"SELECT count(*) FROM t WHERE x IS NULL",
	}
	for _, s := range shapes {
		for _, dialect := range []string{"", "postgresql", "mysql", "sqlserver", "snowflake"} {
			tkz.Reset()
			if dialect != "" {
				tkz.SetDialect(keywords.SQLDialect(dialect))
			}
			toks, err := tokscratch.String(tkz, s)
			if err != nil {
				continue
			}
			collectAgrees(t, s, toks)
			for i := range toks {
				collectAgrees(t, s, toks[i:])
				collectAgrees(t, s, toks[:i])
			}
		}
	}
	t.Logf("%d statements, %d small sets", statements, sets)
	if statements == 0 || sets == 0 {
		t.Fatalf("%d statements, %d small sets: the test does not reach collect", statements, sets)
	}
}

// TestRestoreSourceCasePooledClasses runs RestoreSourceCase through the word
// classes of the small set, which come from a pool, with inputs of different
// sizes one after another and from several goroutines, and requires the
// reference result every time: an entry left over from an earlier call must
// not change a later one.
func TestRestoreSourceCasePooledClasses(t *testing.T) {
	cases := []struct{ src, out string }{
		{"SELECT a, A FROM t", "SELECT a, a FROM t"},
		{"SELECT Foo, foo, FOO, Bar FROM T", "SELECT foo, foo, foo, bar FROM t"},
		{"SELECT x FROM t", "SELECT X FROM T"},
		{"SELECT Id, ID, id FROM Users u JOIN users U ON u.Id = U.id", "SELECT id, id, id FROM users u JOIN users u ON u.id = u.id"},
		{"SELECT a.Id FROM dbo.A a, dbo.B b WHERE a.Id = b.Id", "SELECT A.ID FROM DBO.A A, DBO.B B WHERE A.ID = B.ID"},
		{"SELECT One FROM t", "SELECT one FROM t"},
	}
	type prepared struct {
		src       []models.TokenWithSpan
		out, want string
	}
	var ps []prepared
	for _, c := range cases {
		src := sourceTokens(t, c.src)
		ps = append(ps, prepared{src: src, out: c.out, want: refRestoreSourceCase(c.out, src, "sqlserver")})
	}
	for round := 0; round < 3; round++ {
		for _, p := range ps {
			if got := RestoreSourceCase(p.out, p.src, "sqlserver"); got != p.want {
				t.Fatalf("RestoreSourceCase(%q) = %q, want %q", p.out, got, p.want)
			}
		}
	}
	var wg sync.WaitGroup
	errs := make(chan string, 8)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				p := ps[(g+i)%len(ps)]
				if got := RestoreSourceCase(p.out, p.src, "sqlserver"); got != p.want {
					errs <- got + " != " + p.want
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}

// BenchmarkRestoreSourceCaseRestore measures RestoreSourceCase when the
// source spells a name two ways, which takes the word classes and the
// re-tokenization of the output.
func BenchmarkRestoreSourceCaseRestore(b *testing.B) {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	sql := "SELECT c.Id, C.Name FROM Customers c JOIN customers C ON C.Id = c.ParentId WHERE c.Active = 1"
	toks, err := tokscratch.String(tkz, sql)
	if err != nil {
		b.Fatal(err)
	}
	out := "SELECT c.id, c.name\nFROM customers c\nINNER JOIN customers c ON c.id = c.parentid\nWHERE c.active = 1"
	want := refRestoreSourceCase(out, toks, "sqlserver")
	b.ReportAllocs()
	for b.Loop() {
		if RestoreSourceCase(out, toks, "sqlserver") != want {
			b.Fatal("differs from the reference")
		}
	}
}

// TestCollectLeavesNonASCII pins that collect leaves a non-ASCII word to the
// map path, whose keys are strings.ToUpper forms rather than ASCII folds.
func TestCollectLeavesNonASCII(t *testing.T) {
	for _, s := range []string{"SELECT ſ FROM t", "SELECT K FROM t", "SELECT Ünit FROM t"} {
		var few fewWords
		if few.collect(sourceTokens(t, s)) {
			t.Errorf("collect(%q) = true, want false for a non-ASCII word", s)
		}
	}
}
