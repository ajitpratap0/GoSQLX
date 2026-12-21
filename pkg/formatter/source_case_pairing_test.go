// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/parsehook"
	"github.com/ajitpratap0/GoSQLX/internal/tokscratch"
	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// Kinds of word change RestoreSourceCase makes in the renderer's output.
const (
	// changeCanonicalised: the renderer wrote the word in its upper-case
	// form, the class has as many output as source occurrences, and every
	// change is at such a word.
	changeCanonicalised = "canonicalised"
	// changeRecased: as changeCanonicalised, but some changed word is in a
	// case that is neither its upper-case form nor a source spelling.
	changeRecased = "recased"
	// changeReordered, changeAdded, changeDropped: pairing anomalies. A
	// changed word has a source spelling but not the one of the source
	// occurrence at its position in the class, or the class has more or
	// fewer output than source occurrences: the renderer wrote the class's
	// occurrences in another order, or added or dropped one, so the
	// positional pairing of RestoreSourceCase can hand a spelling to the
	// wrong occurrence.
	changeReordered = "reordered"
	changeAdded     = "added"
	changeDropped   = "dropped"
)

// isPairingChange reports whether kind is a pairing anomaly rather than a
// word the renderer canonicalised.
func isPairingChange(kind string) bool {
	return kind == changeReordered || kind == changeAdded || kind == changeDropped
}

// classChange is one class (a word, ignoring case) whose occurrences
// RestoreSourceCase changes in the renderer's output: how, and its first
// change.
type classChange struct {
	word, kind string
	from, to   string
}

// sourceCaseChanges returns every class whose occurrences RestoreSourceCase
// changes in out, the renderer's output for the source tokens src (before
// RestoreSourceCase), sorted by word.
func sourceCaseChanges(out string, src []models.TokenWithSpan, dialect string) []classChange {
	source, output := formatter.SourceCasePairs(out, src, dialect)
	var changes []classChange
	for word, outs := range output {
		srcs := source[word]
		spelled := map[string]bool{}
		for _, s := range srcs {
			spelled[s.Value] = true
		}
		var first *classChange
		recased, misplaced := false, false
		for i, o := range outs {
			if i >= len(srcs) {
				break
			}
			if o.Delimited || srcs[i].Value == o.Value {
				continue
			}
			switch {
			case o.Value == word:
				// The upper-case form: canonicalised unless the class
				// is misplaced too.
			case spelled[o.Value]:
				misplaced = true
			default:
				recased = true
			}
			if first == nil {
				first = &classChange{word: word, from: o.Value, to: srcs[i].Value}
			}
		}
		if first == nil {
			continue
		}
		switch {
		case misplaced || len(outs) != len(srcs):
			switch {
			case len(outs) > len(srcs):
				first.kind = changeAdded
			case len(outs) < len(srcs):
				first.kind = changeDropped
			default:
				first.kind = changeReordered
			}
		case recased:
			first.kind = changeRecased
		default:
			first.kind = changeCanonicalised
		}
		changes = append(changes, *first)
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].word < changes[j].word })
	return changes
}

// TestSourceCaseChangesClassifies pins how sourceCaseChanges tells a word
// the renderer canonicalised from a pairing anomaly (reordered, added or
// dropped occurrences), on hand-made renderer outputs.
func TestSourceCaseChangesClassifies(t *testing.T) {
	cases := []struct {
		src, out string
		want     []classChange
	}{
		{"select x from t", "select x from t", nil},
		{"select extract(day from d) from t", "select EXTRACT(DAY from d) from t", []classChange{
			{word: "DAY", kind: changeCanonicalised, from: "DAY", to: "day"},
			{word: "EXTRACT", kind: changeCanonicalised, from: "EXTRACT", to: "extract"},
		}},
		{"select Foo from t", "select fOO from t", []classChange{{word: "FOO", kind: changeRecased, from: "fOO", to: "Foo"}}},
		// The renderer swapped two spellings of one class.
		{"select x, X from t", "select X, x from t", []classChange{{word: "X", kind: changeReordered, from: "X", to: "x"}}},
		// The renderer wrote an occurrence the source lacks before the
		// source's, or left one out.
		{"select x from t", "select X, x from t", []classChange{{word: "X", kind: changeAdded, from: "X", to: "x"}}},
		{"select x, X, x from t", "select X, x from t", []classChange{{word: "X", kind: changeDropped, from: "X", to: "x"}}},
		// A delimited output word is never changed.
		{"select x from t", `select "X" from t`, nil},
		// Added at the end: the pairing changes nothing.
		{"select x from t", "select x, X from t", nil},
	}
	for _, c := range cases {
		src, ok := sourceTokensIn(c.src, "postgresql")
		if !ok {
			t.Fatalf("tokenize %q", c.src)
		}
		got := sourceCaseChanges(c.out, src, "postgresql")
		if fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%q -> %q:\n got %+v\nwant %+v", c.src, c.out, got, c.want)
		}
		if changed := formatter.RestoreSourceCase(c.out, src, "postgresql") != c.out; changed != (len(got) > 0) {
			t.Errorf("%q -> %q: RestoreSourceCase changes it: %v, classes found: %v", c.src, c.out, changed, got)
		}
	}
}

// pairingModes are the gosqlx format options the pairing sweep renders
// with: those of the oracle's library modes.
var pairingModes = []struct {
	name string
	opts gosqlx.FormatOptions
}{
	{"lib-default", gosqlx.DefaultFormatOptions()},
	{"lib-preserve", gosqlx.FormatOptions{IndentSize: 2}},
	{"lib-upper-semicolon", gosqlx.FormatOptions{IndentSize: 2, UppercaseKeywords: true, AddSemicolon: true}},
	{"lib-compact-upper", gosqlx.FormatOptions{UppercaseKeywords: true}},
	{"lib-compact-preserve-semicolon", gosqlx.FormatOptions{AddSemicolon: true}},
}

// rendered is a statement as gosqlx.FormatWithDialect renders it, before
// RestoreSourceCase: the renderer's output per pairingModes entry and the
// source tokens.
type rendered struct {
	outs []string // per pairingModes entry; "" when it does not render
	src  []models.TokenWithSpan
}

// renderBeforeRestore renders sql as gosqlx.FormatWithDialect does for a
// statement without comments (tokenize, parse in the dialect,
// formatter.FormatASTSource), stopping before RestoreSourceCase. It reports
// false for SQL with comments, which FormatWithDialect places with
// formatter.JoinASTWithComments instead, and for SQL that does not parse.
// The caller checks that RestoreSourceCase of each output is what
// FormatWithDialect returns, so this stays the format path.
func renderBeforeRestore(sql, dialect string) (rendered, bool) {
	d, err := keywords.ResolveDialect(dialect)
	if err != nil {
		return rendered{}, false
	}
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.KeepExecutableComments(true)
	if d != "" {
		tkz.SetDialect(d)
	}
	toks, err := tokscratch.String(tkz, sql)
	if err != nil || len(toks) == 0 || len(tkz.Comments) > 0 {
		return rendered{}, false
	}
	src := make([]models.TokenWithSpan, len(toks))
	copy(src, toks)
	for i := range src {
		src[i].Token.Value = strings.Clone(src[i].Token.Value)
	}
	var tree *ast.AST
	if d == keywords.DialectOracle {
		tree, err = parsehook.ParseTokensWithSource(src, sql, d)
	} else {
		p := parser.GetParser()
		defer parser.PutParser(p)
		if d != "" {
			p.ApplyOptions(parser.WithDialect(string(d)))
		}
		tree, err = p.ParseFromModelTokens(src)
	}
	if err != nil {
		return rendered{}, false
	}
	defer ast.ReleaseAST(tree)
	r := rendered{outs: make([]string, len(pairingModes)), src: src}
	for m, mode := range pairingModes {
		kwCase := ast.KeywordPreserve
		if mode.opts.UppercaseKeywords {
			kwCase = ast.KeywordUpper
		}
		out, err := formatter.FormatASTSource(tree, ast.FormatOptions{
			IndentStyle:      ast.IndentSpaces,
			IndentWidth:      mode.opts.IndentSize,
			KeywordCase:      kwCase,
			LineWidth:        mode.opts.SingleLineLimit,
			NewlinePerClause: mode.opts.IndentSize > 0,
			AddSemicolon:     mode.opts.AddSemicolon,
			Dialect:          string(d),
			SourceDialect:    string(d),
		}, sql, src)
		if err == nil {
			r.outs[m] = out
		}
	}
	return r, true
}

// TestFormat_SourceCasePairing renders every comment-free corpus input of
// the oracle (statements and whole files, five case variants, eleven
// dialects and none) in every library mode up to just before
// RestoreSourceCase, and requires that no class of words has a pairing
// anomaly: the renderer writes every case-significant word that the source
// spells more than one way in source order, and adds or drops none whose
// spelling RestoreSourceCase would then take from another occurrence. Such
// an anomaly is invisible in the final output (RestoreSourceCase hands out
// the source spellings in source order whatever the renderer did), so it is
// checked here. The full corpus has none; a new one fails here with the
// statement and the class.
//
// It also requires that RestoreSourceCase of the rendered output is what
// gosqlx.FormatWithDialect returns, so the render it checks is the one the
// format entry point runs.
func TestFormat_SourceCasePairing(t *testing.T) {
	if testing.Short() {
		t.Skip("corpus x case variant x dialect x mode sweep; runs in task test and task check")
	}
	files := sourceCaseCorpus(t)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	type result struct {
		checked   int
		anomalies []string
		drift     []string
	}
	results := make([]result, len(sourceCaseDialects))
	t.Run("dialects", func(t *testing.T) {
		for di, dialect := range sourceCaseDialects {
			label := dialect
			if label == "" {
				label = "none"
			}
			res := &results[di]
			t.Run(label, func(t *testing.T) {
				t.Parallel()
				for _, in := range oracleInputs(files, names, dialect, di) {
					r, ok := renderBeforeRestore(in.sql, dialect)
					if !ok {
						continue
					}
					for m, out := range r.outs {
						if out == "" {
							continue
						}
						want, err := gosqlx.FormatWithDialect(in.sql, pairingModes[m].opts, keywords.SQLDialect(dialect))
						if err != nil {
							continue
						}
						res.checked++
						if got := formatter.RestoreSourceCase(out, r.src, dialect); got != want {
							res.drift = append(res.drift, fmt.Sprintf("%s [%s/%s/%s]: %q\nrestored render:\n%s\nFormatWithDialect:\n%s",
								in.file, dialect, pairingModes[m].name, in.variant, in.sql, got, want))
							continue
						}
						for _, c := range sourceCaseChanges(out, r.src, dialect) {
							if isPairingChange(c.kind) {
								res.anomalies = append(res.anomalies, fmt.Sprintf("%s %s (%q -> %q) in %s [%s/%s/%s]\ninput:\n%s\nrender:\n%s",
									c.word, c.kind, c.from, c.to, in.file, dialect, pairingModes[m].name, in.variant, in.sql, out))
							}
						}
					}
				}
			})
		}
	})

	checked := 0
	var anomalies, drift []string
	for di, res := range results {
		if res.checked == 0 {
			t.Errorf("no statement rendered in dialect %q; the corpus walk or the -race sample is broken", sourceCaseDialects[di])
		}
		checked += res.checked
		anomalies = append(anomalies, res.anomalies...)
		drift = append(drift, res.drift...)
	}
	report := func(what string, list []string) {
		for k, s := range list {
			if k == 10 {
				t.Errorf("... and %d more %s", len(list)-k, what)
				return
			}
			t.Errorf("%s: %s", what, s)
		}
	}
	report("render differs from the FormatWithDialect path", drift)
	report("pairing anomaly", anomalies)
	t.Logf("%d comment-free statement/dialect/mode renders checked", checked)
}
