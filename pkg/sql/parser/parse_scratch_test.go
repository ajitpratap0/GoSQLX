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

// Differential tests for the lent-token path (parse_scratch.go): normalising
// a borrowed tokscratch slice in place must give exactly the stream
// preprocessTokensInto builds in tokenBuf, on the in-place path and on both
// fallbacks (too many compounds, too little spare capacity).

package parser

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/astjson"
	"github.com/ajitpratap0/GoSQLX/internal/emptyinput"
	"github.com/ajitpratap0/GoSQLX/internal/racedetect"
	"github.com/ajitpratap0/GoSQLX/internal/scratchparse"
	"github.com/ajitpratap0/GoSQLX/internal/tokclass"
	"github.com/ajitpratap0/GoSQLX/internal/tokscratch"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// withCap returns a copy of tokens in a fresh array with the given spare
// capacity past len; the spare capacity is zero, as in a tokscratch buffer.
func withCap(tokens []models.TokenWithSpan, spare int) []models.TokenWithSpan {
	out := make([]models.TokenWithSpan, len(tokens), len(tokens)+spare)
	copy(out, tokens)
	return out
}

// diffLent checks prepareLent on a copy of in (with the given spare
// capacity) against preprocessTokensInto. It reports whether the in-place
// path was taken.
func diffLent(t *testing.T, name string, in []models.TokenWithSpan, spare int) bool {
	t.Helper()
	want := preprocessTokensInto(nil, in)
	lent := withCap(in, spare)
	p := &Parser{}
	got, inPlace := p.prepareLent(lent)
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("%s (spare %d, in place %v): lent stream diverges from preprocessTokensInto\nwant %+v\n got %+v",
			name, spare, inPlace, want, got)
	}
	if inPlace {
		if len(got) > 0 && &got[0] != &lent[:1][0] {
			t.Fatalf("%s: in-place result does not share the lent array", name)
		}
		if len(p.tokenBuf) != 0 {
			t.Fatalf("%s: in-place path wrote tokenBuf", name)
		}
	} else if len(got) > 0 && &got[0] != &p.tokenBuf[0] {
		t.Fatalf("%s: fallback result is not tokenBuf", name)
	}
	if spareTail := lent[len(lent):cap(lent)]; !inPlace {
		for i := range spareTail {
			if spareTail[i] != (models.TokenWithSpan{}) {
				t.Fatalf("%s: fallback wrote the lent slice's spare capacity", name)
			}
		}
	}
	return inPlace
}

// TestPrepareLent_EveryTokenType mirrors TestPreprocessFastPath_EveryTokenType
// for the lent path: every token type with values, quotes and spans that
// exercise each normalisation rule and every compound, alone (a compound then
// has no spare capacity and takes the fallback) and with spare capacity, and
// between two other tokens so the in-place shift moves a tail.
// lentRaceStride thins the lent-path sweeps under -race, where the full
// sweeps took about 32 of the package's 56 race seconds locally and pushed
// the CI race shard against the 120s per-package timeout.
const lentRaceStride = 5

func TestPrepareLent_EveryTokenType(t *testing.T) {
	values := []string{
		"", "x", "select", "INSERT", "insert", "Update", "DELETE", "count", "SUM",
		"INNER JOIN", "cross join", "LEFT OUTER JOIN", "ORDER BY", "group by",
		"Grouping Sets", "AUTO_INCREMENT", "a-very-long-identifier-name", "'str'",
		"FULL OUTER JOIN", "right join", "Left Join", "OUTER JOIN",
	}
	spans := []struct{ s, e models.Location }{
		{models.Location{}, models.Location{}},
		{models.Location{Line: 1, Column: 1}, models.Location{Line: 1, Column: 7}},
		{models.Location{Line: 1, Column: 1}, models.Location{Line: 1, Column: 40}},
		{models.Location{Line: 1, Column: 1}, models.Location{Line: 2, Column: 3}},
	}
	before := models.TokenWithSpan{Token: models.Token{Type: models.TokenTypeKeyword, Value: "count"},
		Start: models.Location{Line: 1, Column: 1}, End: models.Location{Line: 1, Column: 6}}
	after := models.TokenWithSpan{Token: models.Token{Type: models.TokenTypeIdentifier, Value: "select"},
		Start: models.Location{Line: 3, Column: 1}, End: models.Location{Line: 3, Column: 7}}
	eof := models.TokenWithSpan{Token: models.Token{Type: models.TokenTypeEOF}}
	inPlace, fallback, n := 0, 0, 0
	for typ := range models.TokenType(600) {
		for _, v := range values {
			// Under -race, check every lentRaceStride-th (type, value) pair:
			// the stride is coprime with len(values), so every token type is
			// still covered, with a rotating value. The full sweep runs
			// without -race (scripts/race-sampled-full.sh).
			n++
			if !racedetect.Keep(n-1, lentRaceStride) {
				continue
			}
			for _, q := range []rune{0, '"', '`'} {
				for _, sp := range spans {
					tok := models.TokenWithSpan{
						Token: models.Token{Type: typ, Value: v, Quote: q},
						Start: sp.s, End: sp.e,
					}
					streams := [][]models.TokenWithSpan{
						{tok},
						{before, tok, after, eof},
						{tok, tok, after, tok, eof},
					}
					for _, in := range streams {
						for _, spare := range []int{0, 1, 2, 4, 8} {
							if diffLent(t, "stream", in, spare) {
								inPlace++
							} else {
								fallback++
							}
						}
					}
				}
			}
		}
	}
	if inPlace == 0 || fallback == 0 {
		t.Fatalf("in place %d, fallback %d: both paths must be covered", inPlace, fallback)
	}
}

// TestPrepareLent_CompoundLimitAndCapacity covers every compound at every
// count around maxLentCompounds and every capacity around the exact need,
// so the fallback starts at each possible compound.
func TestPrepareLent_CompoundLimitAndCapacity(t *testing.T) {
	var compounds []models.TokenWithSpan
	for typ := range models.TokenType(600) {
		tok := models.TokenWithSpan{Token: models.Token{Type: typ, Value: "x"},
			Start: models.Location{Line: 1, Column: 1}, End: models.Location{Line: 1, Column: 9}}
		if tokclass.CompoundParts(&tok) != nil {
			compounds = append(compounds, tok)
		}
	}
	for _, v := range []string{"INNER JOIN", "left outer join", "Grouping Sets", "ORDER BY"} {
		compounds = append(compounds, models.TokenWithSpan{Token: models.Token{Type: models.TokenTypeKeyword, Value: v},
			Start: models.Location{Line: 2, Column: 4}, End: models.Location{Line: 2, Column: 4 + len(v)}})
	}
	if len(compounds) < 9 {
		t.Fatalf("found only %d compound tokens", len(compounds))
	}
	plain := []models.TokenWithSpan{
		{Token: models.Token{Type: models.TokenTypeIdentifier, Value: "select"}},
		{Token: models.Token{Type: models.TokenTypeSum, Value: "SUM"}},
		{Token: models.Token{Type: models.TokenTypeNumber, Value: "1"}},
	}
	for _, c := range compounds {
		for count := maxLentCompounds - 2; count <= maxLentCompounds+2; count++ {
			var in []models.TokenWithSpan
			for i := range count {
				in = append(in, plain[i%len(plain)], c)
			}
			in = append(in, models.TokenWithSpan{Token: models.Token{Type: models.TokenTypeEOF}})
			extra := len(preprocessTokensInto(nil, in)) - len(in)
			for spare := max(extra-3, 0); spare <= extra+1; spare++ {
				got := diffLent(t, fmt.Sprintf("%v x%d", c.Token, count), in, spare)
				if want := count <= maxLentCompounds && spare >= extra; got != want {
					t.Fatalf("%v x%d spare %d (need %d): in place = %v, want %v", c.Token, count, spare, extra, got, want)
				}
			}
		}
	}
}

// corpusSQL returns the SQL fixtures under testdata, whole files and their
// ';'-separated pieces (which include truncated, invalid statements).
func corpusSQL(t *testing.T) []string {
	t.Helper()
	root := filepath.Join("..", "..", "..", "testdata")
	var out []string
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || filepath.Ext(p) != ".sql" {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		out = append(out, string(b))
		for _, piece := range strings.SplitAfter(string(b), ";") {
			if strings.TrimSpace(piece) != "" {
				out = append(out, piece)
			}
		}
		return nil
	})
	out = append(out,
		"SELECT COUNT(*), sum(x), Max(y) FROM t INNER JOIN u ON t.a=u.a LEFT OUTER JOIN v ON 1=1 GROUP BY a ORDER BY b",
		"SELECT `my col`, \"q\" FROM `t` CROSS JOIN u GROUP BY GROUPING SETS ((a),(b))",
		"INSERT INTO t (a) VALUES (1); UPDATE t SET a=2; DELETE FROM t",
		";", "; ;", "", "-- only a comment", "/*! SET x=1 */;",
	)
	if len(out) < 100 {
		t.Fatalf("only %d corpus inputs", len(out))
	}
	return out
}

// scratchTokens tokenizes sql through tokscratch with dialect d, as the
// lent-path callers do, and returns a copy keeping the scratch slice's
// capacity (so the in-place path sees the same headroom), or false on a
// tokenizer error.
func scratchTokens(sql string, d keywords.SQLDialect) ([]models.TokenWithSpan, []models.Comment, bool) {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	if d != "" {
		tkz.SetDialect(d)
	}
	toks, err := tokscratch.String(tkz, sql)
	if err != nil {
		return nil, nil, false
	}
	out := make([]models.TokenWithSpan, len(toks), cap(toks))
	copy(out, toks)
	// Deep-copy the Word metadata so nothing the tokenizer may recycle on
	// PutTokenizer is referenced by the returned tokens.
	for i := range out {
		if w := out[i].Token.Word; w != nil {
			wc := *w
			if w.Keyword != nil {
				kc := *w.Keyword
				wc.Keyword = &kc
			}
			out[i].Token.Word = &wc
		}
	}
	return out, append([]models.Comment(nil), tkz.Comments...), true
}

func corpusDialects() []keywords.SQLDialect {
	ds := []keywords.SQLDialect{""}
	for _, name := range keywords.DialectNames() {
		ds = append(ds, keywords.SQLDialect(name))
	}
	return ds
}

// treeSQL renders tree for comparison.
func treeSQL(tree *ast.AST) string {
	if tree == nil {
		return "<nil>"
	}
	return tree.SQL()
}

// sameTree compares the parsed content of two trees through their full JSON
// rendering (every exported field, positions included) and the statement
// metadata. reflect.DeepEqual is not usable: pooled nodes may come back from
// the pool with empty rather than nil slices, and the race detector makes
// sync.Pool drop items at random.
func sameTree(a, b *ast.AST) bool {
	if a == nil || b == nil {
		return a == b
	}
	ja, errA := astjson.Marshal(a)
	jb, errB := astjson.Marshal(b)
	return errA == nil && errB == nil && string(ja) == string(jb) &&
		reflect.DeepEqual(a.StatementStarts, b.StatementStarts) &&
		reflect.DeepEqual(a.StatementEnds, b.StatementEnds) &&
		reflect.DeepEqual(a.ExecuteSlash, b.ExecuteSlash) &&
		reflect.DeepEqual(a.ExecuteSlashPositions, b.ExecuteSlashPositions)
}

// TestParseLent_CorpusParity runs the corpus in every dialect through the
// lent path and the copy path (ParseFromModelTokens) and requires the same
// token stream, the same parse result or error text, the same empty-input
// answer from the tokens left behind, and a zero spare capacity afterwards.
func TestParseLent_CorpusParity(t *testing.T) {
	inputs := corpusSQL(t)
	compared, expanded, fallbacks, overLimit := 0, 0, 0, 0
	for di, d := range corpusDialects() {
		for i, sql := range inputs {
			// Under -race, a strided sample per dialect, offset by dialect so
			// every input is checked in some dialect; all of them run without
			// -race (scripts/race-sampled-full.sh).
			if !racedetect.Keep(i+di, lentRaceStride) {
				continue
			}
			toks, comments, ok := scratchTokens(sql, d)
			if !ok {
				continue
			}
			copyIn := append([]models.TokenWithSpan(nil), toks...)
			hasStmt := emptyinput.HasStatementTokens(toks, comments)

			ref := GetParser()
			lent := GetParser()
			if d != "" {
				ref.ApplyOptions(WithDialect(string(d)))
				lent.ApplyOptions(WithDialect(string(d)))
			}
			want := preprocessTokensInto(nil, toks)
			if len(want) > len(toks) {
				expanded++
			}
			if d != keywordsOracle {
				probe := &Parser{}
				probeIn := withCap(toks, cap(toks)-len(toks))
				if _, inPlace := probe.prepareLent(probeIn); !inPlace {
					if countCompounds(toks) > maxLentCompounds {
						overLimit++
					} else {
						fallbacks++
					}
				}
			}

			refTree, refErr := ref.ParseFromModelTokens(copyIn)
			gotTree, gotErr := lent.parseLent(toks)
			if fmt.Sprint(refErr) != fmt.Sprint(gotErr) {
				t.Fatalf("%s %q: error differs\ncopy: %v\nlent: %v", d, sql, refErr, gotErr)
			}
			if treeSQL(refTree) != treeSQL(gotTree) || !sameTree(refTree, gotTree) {
				t.Fatalf("%s %q: AST differs\ncopy: %s\nlent: %s", d, sql, treeSQL(refTree), treeSQL(gotTree))
			}
			if got := emptyinput.HasStatementTokens(toks, comments); got != hasStmt {
				t.Fatalf("%s %q: HasStatementTokens = %v after the lent parse, %v before", d, sql, got, hasStmt)
			}
			for i, tok := range toks[len(toks):cap(toks)] {
				if tok != (models.TokenWithSpan{}) {
					t.Fatalf("%s %q: spare capacity token %d not zeroed after parse", d, sql, i)
				}
			}
			ast.ReleaseAST(refTree)
			ast.ReleaseAST(gotTree)
			PutParser(ref)
			PutParser(lent)
			compared++
		}
	}
	if compared == 0 || expanded == 0 {
		t.Fatalf("compared %d inputs, %d with compounds", compared, expanded)
	}
	t.Logf("compared %d inputs (%d with compound expansion); copy fallback: %d over %d compounds, %d short of capacity",
		compared, expanded, overLimit, maxLentCompounds, fallbacks)
}

const keywordsOracle = keywords.DialectOracle

func countCompounds(tokens []models.TokenWithSpan) int {
	n := 0
	for i := range tokens {
		if tokclass.Gate(tokens[i].Token.Type) && tokclass.CompoundParts(&tokens[i]) != nil {
			n++
		}
	}
	return n
}

// TestParseLent_ConcurrentScratchIsolation runs the lent entry points from
// many goroutines at once; each checks that its tree names its own table and
// that its tokens were not overwritten by another goroutine's parse. Under
// -race any sharing of a tokenizer scratch buffer between goroutines is
// reported.
func TestParseLent_ConcurrentScratchIsolation(t *testing.T) {
	const goroutines, rounds = 16, 200
	var wg sync.WaitGroup
	errs := make(chan error, goroutines)
	for g := range goroutines {
		wg.Go(func() {
			for r := range rounds {
				table := fmt.Sprintf("t%d_%d", g, r)
				sql := fmt.Sprintf("SELECT a, COUNT(*) FROM %s INNER JOIN u ON %s.id = u.id GROUP BY a ORDER BY a", table, table)
				var (
					tree *ast.AST
					err  error
				)
				switch r % 3 {
				case 0:
					tree, err = ParseBytes([]byte(sql))
				case 1:
					tree, err = ParseWithDialect(sql, keywords.DialectPostgreSQL)
				default:
					if err = Validate(sql); err == nil {
						tree, err = ParseWithDialect(sql, keywords.DialectMySQL)
					}
				}
				if err != nil {
					errs <- fmt.Errorf("goroutine %d round %d: %w", g, r, err)
					return
				}
				sel, ok := tree.Statements[0].(*ast.SelectStatement)
				if !ok {
					errs <- fmt.Errorf("goroutine %d: got %T", g, tree.Statements[0])
					return
				}
				if got := sel.SQL(); !strings.Contains(got, table) {
					errs <- fmt.Errorf("goroutine %d round %d: tree %q lost table %s", g, r, got, table)
					ast.ReleaseAST(tree)
					return
				}
				ast.ReleaseAST(tree)
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// TestScratchparseBridge checks the registered bridge: it reaches the lent
// path for a *Parser and rejects anything else without panicking.
func TestScratchparseBridge(t *testing.T) {
	toks, _, ok := scratchTokens("SELECT a FROM t GROUP BY a", "")
	if !ok {
		t.Fatal("tokenize failed")
	}
	p := GetParser()
	defer PutParser(p)
	tree, err := scratchparse.Parse(p, toks)
	if err != nil {
		t.Fatal(err)
	}
	if got := tree.SQL(); got != "SELECT a FROM t GROUP BY a" {
		t.Fatalf("SQL() = %q", got)
	}
	ast.ReleaseAST(tree)
	for _, bad := range []any{nil, "parser", (*Parser)(nil)} {
		if _, err := scratchparse.Parse(bad, toks); err == nil {
			t.Errorf("Parse(%T) succeeded", bad)
		}
		if _, err := scratchparse.ParseContext(context.Background(), bad, toks); err == nil {
			t.Errorf("ParseContext(%T) succeeded", bad)
		}
	}
}
