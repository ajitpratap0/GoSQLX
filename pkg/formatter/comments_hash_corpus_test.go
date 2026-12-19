// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/benchcorpus"
	"github.com/ajitpratap0/GoSQLX/internal/racedetect"
	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// statementTokens tokenizes sql in dialect as formatting does, without the
// EOF token and with values copied out of the tokenizer.
func statementTokens(sql, dialect string) ([]models.TokenWithSpan, bool) {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.KeepExecutableComments(true)
	if d, err := keywords.ResolveDialect(dialect); err == nil && d != "" {
		tkz.SetDialect(d)
	}
	toks, err := tkz.TokenizeString(sql)
	if err != nil {
		return nil, false
	}
	out := make([]models.TokenWithSpan, 0, len(toks))
	for _, tok := range toks {
		if tok.Token.Type == models.TokenTypeEOF {
			continue
		}
		tok.Token.Value = strings.Clone(tok.Token.Value)
		out = append(out, tok)
	}
	return out, len(out) > 0
}

// TestInnerMatcherMatchesStringKeys compares the hashed token matching of
// inner-comment placement with the string-key matching it replaced, for
// every source token of the benchmark corpus statements in their dialect,
// against the formatted rendering, the rendering upper-cased, the source and
// case-mutated forms of the source (with non-ASCII runes whose upper-case
// form is ASCII, and the Kelvin sign, which only folds to one).
func TestInnerMatcherMatchesStringKeys(t *testing.T) {
	set, err := benchcorpus.Default()
	if err != nil {
		t.Fatalf("load corpus: %v", err)
	}
	stride := 1
	if testing.Short() || racedetect.Enabled {
		stride = 8
	}
	r := xorshift(1080)
	stmts := set.All()
	pairs, matched := 0, 0
	for i := 0; i < len(stmts); i += stride {
		st := stmts[i]
		src, ok := statementTokens(st.SQL, st.Dialect)
		if !ok {
			continue
		}
		outs := []string{st.SQL, mutateCase(&r, st.SQL, 0.3, 0.1)}
		if f, err := formatter.New(formatter.Options{Dialect: st.Dialect}).Format(st.SQL); err == nil {
			outs = append(outs, f, strings.ToUpper(f), mutateCase(&r, f, 0.5, 0.1))
		}
		for k, out := range outs {
			n, ok, err := formatter.InnerMatchDiff(src, out, st.Dialect)
			if err != nil {
				t.Fatalf("%s (%s) rendering %d:\n%s\n%v", st.Key(), st.Dialect, k, out, err)
			}
			if ok {
				pairs++
				matched += n
			}
		}
	}
	if pairs == 0 || matched == 0 {
		t.Fatalf("%d statement/rendering pairs with %d matched tokens: the test does not reach the matching", pairs, matched)
	}
	t.Logf("%d pairs, %d matched tokens", pairs, matched)
}

// TestFormatOutputDump writes FormatWithDialect output for every real-world
// corpus statement in each dialect, and for every real-world corpus file as a
// whole (the comment corpora), to $GOSQLX_FORMAT_DUMP/<dialect>.out. Run it
// on two versions and compare the files to show a change keeps the
// formatter's output byte for byte; with $GOSQLX_FORMAT_DUMP_BASE set to the
// other version's directory it compares itself.
func TestFormatOutputDump(t *testing.T) {
	dir := os.Getenv("GOSQLX_FORMAT_DUMP")
	if dir == "" {
		t.Skip("GOSQLX_FORMAT_DUMP unset")
	}
	set, err := benchcorpus.Default()
	if err != nil {
		t.Fatalf("load corpus: %v", err)
	}
	opts := gosqlx.DefaultFormatOptions()
	format := func(sb *strings.Builder, key, sql string, d keywords.SQLDialect) {
		out, err := gosqlx.FormatWithDialect(sql, opts, d)
		if err != nil {
			fmt.Fprintf(sb, "=== %s ERR %v\n", key, err)
		} else {
			fmt.Fprintf(sb, "=== %s\n%s\n", key, out)
		}
		// The Formatter API, upper case and compact.
		out, err = formatter.New(formatter.Options{Dialect: string(d), Uppercase: true, Compact: true}).Format(sql)
		if err != nil {
			fmt.Fprintf(sb, "=== %s formatter ERR %v\n", key, err)
		} else {
			fmt.Fprintf(sb, "=== %s formatter\n%s\n", key, out)
		}
	}
	dialects := map[string]bool{}
	for _, c := range benchcorpus.Corpora {
		if c.Kind == benchcorpus.KindRealWorld {
			dialects[c.Dialect] = true
		}
	}
	corpus, err := os.OpenRoot(filepath.Join("..", "..", "testdata", "realworld"))
	if err != nil {
		t.Fatal(err)
	}
	defer corpus.Close()
	files, err := fs.Glob(corpus.FS(), "*/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	var baseRoot *os.Root
	if base := os.Getenv("GOSQLX_FORMAT_DUMP_BASE"); base != "" {
		if baseRoot, err = os.OpenRoot(base); err != nil {
			t.Fatal(err)
		}
		defer baseRoot.Close()
	}
	for _, dialect := range benchcorpus.Dialects() {
		if !dialects[dialect] {
			continue
		}
		d := keywords.SQLDialect(dialect)
		var sb strings.Builder
		for _, st := range set.RealWorld(dialect) {
			format(&sb, st.Key(), st.SQL, d)
		}
		for _, f := range files {
			if path.Dir(f) != dialect {
				continue
			}
			raw, err := corpus.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			format(&sb, "../../testdata/realworld/"+f, string(raw), d)
		}
		name := filepath.Join(dir, dialect+".out")
		if err := os.WriteFile(name, []byte(sb.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		if baseRoot == nil {
			continue
		}
		want, err := baseRoot.ReadFile(dialect + ".out")
		if err != nil {
			t.Fatal(err)
		}
		if string(want) != sb.String() {
			t.Errorf("%s: output differs from the base dump", name)
		}
	}
}

// BenchmarkFormatInnerCommentsRW measures FormatWithDialect on real-world
// MySQL statements with comments inside them.
func BenchmarkFormatInnerCommentsRW(b *testing.B) {
	set, err := benchcorpus.Default()
	if err != nil {
		b.Fatalf("load corpus: %v", err)
	}
	keys := map[string]bool{
		"realworld/mysql/12_orm_misc.sql#9":      true,
		"realworld/mysql/91_hash_comments.sql#0": true,
	}
	opts := gosqlx.DefaultFormatOptions()
	n := 0
	for _, st := range set.RealWorld("mysql") {
		if !keys[st.Key()] {
			continue
		}
		n++
		sql := st.SQL
		if _, err := gosqlx.FormatWithDialect(sql, opts, keywords.DialectMySQL); err != nil {
			b.Fatalf("%s: %v", st.Key(), err)
		}
		b.Run(strings.TrimSuffix(filepath.Base(st.File), ".sql")+fmt.Sprintf("#%d", st.Index), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := gosqlx.FormatWithDialect(sql, opts, keywords.DialectMySQL); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
	if n != len(keys) {
		b.Fatalf("found %d of the %d statements", n, len(keys))
	}
}
