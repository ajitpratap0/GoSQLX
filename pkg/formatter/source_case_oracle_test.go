// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/racedetect"
	"github.com/ajitpratap0/GoSQLX/internal/recase"
	"github.com/ajitpratap0/GoSQLX/internal/tokscratch"
	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// sourceCaseMode is one formatter configuration the source-case oracle
// checks: a library entry point with its options.
type sourceCaseMode struct {
	name   string
	format func(sql, dialect string) (string, error)
}

// sourceCaseModes lists the format entry points that end with
// RestoreSourceCase (gosqlx.Format/FormatWithDialect and Formatter.Format)
// with every option that changes what the renderer writes: keyword case,
// layout and added semicolons.
func sourceCaseModes() []sourceCaseMode {
	lib := func(name string, opts gosqlx.FormatOptions) sourceCaseMode {
		return sourceCaseMode{name: name, format: func(sql, dialect string) (string, error) {
			return gosqlx.FormatWithDialect(sql, opts, keywords.SQLDialect(dialect))
		}}
	}
	fmtr := func(name string, opts formatter.Options) sourceCaseMode {
		return sourceCaseMode{name: name, format: func(sql, dialect string) (string, error) {
			o := opts
			o.Dialect = dialect
			return formatter.New(o).Format(sql)
		}}
	}
	return []sourceCaseMode{
		lib("lib-default", gosqlx.DefaultFormatOptions()),
		lib("lib-preserve", gosqlx.FormatOptions{IndentSize: 2}),
		lib("lib-upper-semicolon", gosqlx.FormatOptions{IndentSize: 2, UppercaseKeywords: true, AddSemicolon: true}),
		lib("lib-compact-upper", gosqlx.FormatOptions{UppercaseKeywords: true}),
		lib("lib-compact-preserve-semicolon", gosqlx.FormatOptions{AddSemicolon: true}),
		fmtr("formatter-readable", formatter.Options{}),
		fmtr("formatter-upper", formatter.Options{Uppercase: true, IndentSize: 4}),
		fmtr("formatter-compact-upper", formatter.Options{Uppercase: true, Compact: true}),
		fmtr("formatter-compact", formatter.Options{Compact: true}),
	}
}

// sourceCaseDialects are the dialects the oracle formats every corpus
// statement in; "" is the dialect-less Format.
var sourceCaseDialects = []string{
	"", "postgresql", "mysql", "mariadb", "sqlite", "sqlserver",
	"oracle", "snowflake", "bigquery", "redshift", "clickhouse",
}

// sourceCaseRaceStride is the file stride of the oracle under the race
// detector (see internal/racedetect).
const sourceCaseRaceStride = 8

// sourceTokensIn tokenizes sql as the format entry points do, so the oracle
// sees the source words they saw. The tokens are copies.
func sourceTokensIn(sql, dialect string) ([]models.TokenWithSpan, bool) {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.KeepExecutableComments(true)
	if d, err := keywords.ResolveDialect(dialect); err == nil && d != "" {
		tkz.SetDialect(d)
	}
	toks, err := tokscratch.String(tkz, sql)
	if err != nil {
		return nil, false
	}
	out := make([]models.TokenWithSpan, len(toks))
	copy(out, toks)
	for i := range out {
		out[i].Token.Value = strings.Clone(out[i].Token.Value)
	}
	return out, true
}

// oracleInput is one statement (or whole file) of the corpus in one case
// variant.
type oracleInput struct {
	file, variant, sql string
}

// oracleInputs returns the inputs of the oracle in dialect: every statement
// of every corpus file, and every file of more than one statement as a
// whole, in each case variant (variants equal to the statement as written
// are left out). Under -race every sourceCaseRaceStride-th file is kept,
// offset by the dialect index di.
func oracleInputs(files map[string]string, names []string, dialect string, di int) []oracleInput {
	var out []oracleInput
	for k, file := range names {
		if !racedetect.Keep(k+di, sourceCaseRaceStride) {
			continue
		}
		text := files[file]
		units := gosqlx.SplitStatements(text, dialect)
		if len(units) > 1 {
			units = append(units, text)
		}
		for _, u := range units {
			for _, v := range recase.Variants {
				sql := recase.Words(u, dialect, v.Fold)
				if v.Fold != nil && sql == u {
					continue
				}
				out = append(out, oracleInput{file: file, variant: v.Name, sql: sql})
			}
		}
	}
	return out
}

// spellingMismatch is a class of case-significant words of a formatted
// output that breaks the source-spelling rule: an occurrence whose spelling
// is not the one of the source occurrence it pairs with, or a class with
// another number of occurrences than the source.
type spellingMismatch struct {
	word     string // the class: the word in upper case
	index    int    // the occurrence of the class in the output, from 0; -1 for a count mismatch
	got, src string
	outN     int // occurrences of the class in the output and the source
	srcN     int
}

func (m spellingMismatch) String() string {
	if m.index < 0 {
		return fmt.Sprintf("%s occurs %d times in the output and %d times in the source, so the positional pairing of source spellings is ambiguous", m.word, m.outN, m.srcN)
	}
	return fmt.Sprintf("occurrence %d of %s is %q, the source spells it %q", m.index, m.word, m.got, m.src)
}

// renderedCountChanges lists the classes (upper-case words) the renderer may
// legitimately write a different number of times than the source does: it
// adds or drops occurrences of them, so sourceSpellingMismatch pairs only
// their common prefix. It is empty: on the whole corpus, in every dialect,
// case variant and mode, every class the source has occurs in the output as
// often as in the source. Add a word only with a test that pins which
// spelling each of its output occurrences gets.
var renderedCountChanges = map[string]bool{}

// sourceSpellingMismatch checks the formatted SQL out against the source
// tokens src as RestoreSourceCase documents its result: the n-th
// case-significant word of out takes the spelling of the n-th source word
// equal to it ignoring case, delimited words counting as occurrences on
// both sides and never changed. It pairs the words itself (from the word
// lists of formatter.SourceCasePairs) rather than through RestoreSourceCase.
//
// The pairing is positional, so it is only unambiguous when a class occurs
// as often in the output as in the source: a class the source has whose
// output count differs (an occurrence added or dropped) is a mismatch unless
// it is in renderedCountChanges, and then only its common prefix is paired.
// Every paired occurrence must have its source spelling. It returns the
// first mismatch, by class. ok is false when out does not tokenize.
//
// A renderer that writes a class's occurrences in another order than the
// source is invisible here (the spellings still come out in source order);
// TestFormat_SourceCasePairing checks that on the renderer's output.
func sourceSpellingMismatch(out string, src []models.TokenWithSpan, dialect string) (m spellingMismatch, found, ok bool) {
	source, output := formatter.SourceCasePairs(out, src, dialect)
	if output == nil {
		return spellingMismatch{}, false, false
	}
	classes := make([]string, 0, len(output)+len(source))
	for word := range output {
		classes = append(classes, word)
	}
	for word := range source {
		if _, inOut := output[word]; !inOut {
			classes = append(classes, word)
		}
	}
	sort.Strings(classes)
	for _, word := range classes {
		srcs, outs := source[word], output[word]
		if len(srcs) > 0 && len(outs) != len(srcs) && !renderedCountChanges[word] {
			return spellingMismatch{word: word, index: -1, outN: len(outs), srcN: len(srcs)}, true, true
		}
		for i, o := range outs {
			if i >= len(srcs) {
				break
			}
			if o.Delimited || o.Value == srcs[i].Value {
				continue
			}
			return spellingMismatch{word: word, index: i, got: o.Value, src: srcs[i].Value}, true, true
		}
	}
	return spellingMismatch{}, false, true
}

// oracleDialect is the state of the oracle for one dialect.
type oracleDialect struct {
	dialect  string
	inputs   []oracleInput
	checked  int      // formatted statement/mode pairs
	failures []string // pairs whose output breaks the source-spelling rule
}

// TestFormat_SourceCaseOracle formats every testdata/**/*.sql statement and
// whole file, in the five case variants of recase.Variants, in eleven
// dialects and the dialect-less Format, with every format mode, and checks
// that every class of case-significant words occurs as often in the output
// as in the source and that each occurrence has the spelling of the source
// occurrence it pairs with (see sourceSpellingMismatch). The pairing
// is computed here, independently of RestoreSourceCase's own lookup tables,
// so a change to how RestoreSourceCase collects, classifies or hands out the
// source spellings that alters any output on the corpus fails here.
//
// Under -race every sourceCaseRaceStride-th file is checked, offset by
// dialect (see internal/racedetect); the full sweep runs without -race.
func TestFormat_SourceCaseOracle(t *testing.T) {
	if testing.Short() {
		t.Skip("corpus x case variant x dialect x mode sweep; runs in task test and task check")
	}
	files := sourceCaseCorpus(t)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	modes := sourceCaseModes()

	states := make([]*oracleDialect, len(sourceCaseDialects))
	for di, dialect := range sourceCaseDialects {
		states[di] = &oracleDialect{dialect: dialect, inputs: oracleInputs(files, names, dialect, di)}
	}
	t.Run("dialects", func(t *testing.T) {
		for _, d := range states {
			label := d.dialect
			if label == "" {
				label = "none"
			}
			t.Run(label, func(t *testing.T) {
				t.Parallel()
				for _, in := range d.inputs {
					src, srcOK := sourceTokensIn(in.sql, d.dialect)
					for _, mode := range modes {
						out, err := mode.format(in.sql, d.dialect)
						if err != nil || !srcOK {
							continue
						}
						m, found, ok := sourceSpellingMismatch(out, src, d.dialect)
						if !ok {
							continue
						}
						d.checked++
						if found {
							d.failures = append(d.failures, fmt.Sprintf("%s [%s/%s/%s]: %s\ninput:\n%s\noutput:\n%s",
								in.file, d.dialect, mode.name, in.variant, m, in.sql, out))
						}
					}
				}
			})
		}
	})

	checked, inputs, failed := 0, 0, 0
	for _, d := range states {
		if d.checked == 0 {
			t.Errorf("no statement formatted in dialect %q; the corpus walk or the -race sample is broken", d.dialect)
		}
		checked += d.checked
		inputs += len(d.inputs)
		for _, f := range d.failures {
			if failed < 20 {
				t.Errorf("source-spelling rule broken: %s", f)
			}
			failed++
		}
	}
	if failed > 20 {
		t.Errorf("... and %d more source-spelling failures", failed-20)
	}
	t.Logf("%d inputs; %d formatted statement/dialect/mode triples checked", inputs, checked)
}
