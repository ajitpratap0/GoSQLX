// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"flag"
	"fmt"
	"hash/fnv"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/racedetect"
	"github.com/ajitpratap0/GoSQLX/internal/spellgate"
	"github.com/ajitpratap0/GoSQLX/internal/spellgate/recase"
	"github.com/ajitpratap0/GoSQLX/internal/tokscratch"
	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

var updateSourceCase = flag.Bool("update-source-case", false,
	"rewrite testdata/source_case/*.txt from the source-case oracle (full run, without -race)")

// sourceCaseDumpEnv names a file the oracle writes every word
// RestoreSourceCase changes to, one tab-separated line each, for audits.
const sourceCaseDumpEnv = "GOSQLX_SOURCE_CASE_DUMP"

// Files of the source-case ratchet, relative to this package.
const (
	canonicalisedWordsFile = "testdata/source_case/canonicalised_words.txt"
	pairingWordsFile       = "testdata/source_case/pairing_words.txt"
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
// detector: it formats every input three times (one per gate mode), so the
// sample is a third of the usual one-in-eight.
const sourceCaseRaceStride = 24

// sourceTokensIn tokenizes sql as the format entry points do, so
// RestoreSourceCase sees the source words they saw. The tokens are copies.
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

// formatHash identifies a format result: the output, or the error.
func formatHash(out string, err error) uint64 {
	h := fnv.New64a()
	if err != nil {
		_, _ = h.Write([]byte("\x00error\x00" + err.Error()))
	} else {
		_, _ = h.Write([]byte(out))
	}
	return h.Sum64()
}

// Kinds of word change RestoreSourceCase makes in render-only output.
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
	// occurrence at its position in the class: the renderer wrote the
	// class's occurrences in another order, or more or fewer of them.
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
// RestoreSourceCase changes in a render-only output: how, and its first
// change.
type classChange struct {
	word, kind string
	from, to   string
}

// sourceCaseChanges returns every class whose occurrences RestoreSourceCase
// changes in out, the render-only output for the source tokens src, sorted
// by word.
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

// wordFinding aggregates the changes of one word and kind.
type wordFinding struct {
	word, kind string
	count      int
	dialects   map[string]bool
	example    struct{ file, dialect, mode, variant, input, output, from, to string }
}

// t1Failure is a triple whose Normal output differs from its ForceRestore
// output.
type t1Failure struct {
	input oracleInput
	mode  int
	out   string
}

// oracleDialect is the state of the oracle for one dialect.
type oracleDialect struct {
	dialect string
	inputs  []oracleInput
	forced  []uint64 // formatHash of the ForceRestore result per input and mode
	checked int      // formatted triples
	changed int      // triples RestoreSourceCase changes render-only
	t1      []t1Failure
	words   map[[2]string]*wordFinding
	harness []string // triples whose change sourceCaseChanges misses
	dump    strings.Builder

	// The source tokens of inputs[srcAt], or srcOK false.
	srcAt int
	src   []models.TokenWithSpan
	srcOK bool
}

func (d *oracleDialect) record(c classChange, in oracleInput, mode, out string) {
	key := [2]string{c.word, c.kind}
	f := d.words[key]
	if f == nil {
		f = &wordFinding{word: c.word, kind: c.kind, dialects: map[string]bool{}}
		d.words[key] = f
	}
	f.count++
	f.dialects[d.dialect] = true
	if f.example.input == "" || len(in.sql) < len(f.example.input) {
		f.example.file, f.example.dialect, f.example.mode, f.example.variant = in.file, d.dialect, mode, in.variant
		f.example.input, f.example.output, f.example.from, f.example.to = in.sql, out, c.from, c.to
	}
}

// TestFormat_SourceCaseOracle checks the source-case gate of the format
// entry points (see internal/spellgate) over every testdata/**/*.sql
// statement and whole file, in the five case variants of recase.Variants,
// eleven dialects and the dialect-less Format, and every format mode:
//
//   - T1 (soundness): the output in Normal mode equals the output with
//     ForceRestore, the formatting of every release before the gate. A
//     certified statement skips RestoreSourceCase, so this fails when the
//     post-pass would have changed a certified output.
//   - T2 (ratchet): with SkipRestore, every word RestoreSourceCase would
//     change in the render-only output is recorded. Words the renderer wrote
//     in a canonical case must be exactly those of canonicalised_words.txt,
//     and classes whose source spellings the renderer pairs differently
//     (reordered, added or dropped occurrences) exactly those of
//     pairing_words.txt, so a new grammar site that canonicalises a word, or
//     a new pairing anomaly, fails here until it is listed.
//
// Rewrite the lists with -update-source-case. With GOSQLX_SOURCE_CASE_DUMP
// set to a path, every change is written there for audits.
//
// Under -race every sourceCaseRaceStride-th file is checked, offset by
// dialect (see internal/racedetect), and the lists are checked for words
// they lack only; the full sweep runs without -race.
func TestFormat_SourceCaseOracle(t *testing.T) {
	if testing.Short() {
		t.Skip("corpus x case variant x dialect x mode sweep; runs in task test and task check")
	}
	if *updateSourceCase && racedetect.Enabled {
		t.Fatal("-update-source-case needs the full sweep: run it without -race")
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
		states[di] = &oracleDialect{
			dialect: dialect,
			inputs:  oracleInputs(files, names, dialect, di),
			words:   map[[2]string]*wordFinding{},
			srcAt:   -1,
		}
	}
	dumping := os.Getenv(sourceCaseDumpEnv) != ""

	// Each phase sets the mode for the whole process and formats every
	// triple, the dialects in parallel; nothing else formats meanwhile, as
	// this test is not parallel.
	phase := func(name string, gate spellgate.Mode, each func(d *oracleDialect, i, m int, out string, err error)) {
		defer spellgate.Set(gate)()
		t.Run(name, func(t *testing.T) {
			for _, d := range states {
				label := d.dialect
				if label == "" {
					label = "none"
				}
				t.Run(label, func(t *testing.T) {
					t.Parallel()
					for i, in := range d.inputs {
						for m, mode := range modes {
							out, err := mode.format(in.sql, d.dialect)
							each(d, i, m, out, err)
						}
					}
				})
			}
		})
	}
	phase("force-restore", spellgate.ForceRestore, func(d *oracleDialect, i, m int, out string, err error) {
		if d.forced == nil {
			d.forced = make([]uint64, len(d.inputs)*len(modes))
		}
		d.forced[i*len(modes)+m] = formatHash(out, err)
	})
	phase("normal", spellgate.Normal, func(d *oracleDialect, i, m int, out string, err error) {
		if formatHash(out, err) != d.forced[i*len(modes)+m] {
			d.t1 = append(d.t1, t1Failure{input: d.inputs[i], mode: m, out: out})
		}
	})
	phase("render-only", spellgate.SkipRestore, func(d *oracleDialect, i, m int, out string, err error) {
		if err != nil {
			return
		}
		d.checked++
		if d.srcAt != i {
			d.srcAt = i
			d.src, d.srcOK = sourceTokensIn(d.inputs[i].sql, d.dialect)
		}
		if !d.srcOK {
			return
		}
		if formatter.RestoreSourceCase(out, d.src, d.dialect) == out {
			return
		}
		d.changed++
		in := d.inputs[i]
		changes := sourceCaseChanges(out, d.src, d.dialect)
		if len(changes) == 0 {
			d.harness = append(d.harness, fmt.Sprintf("%s [%s/%s/%s]: %q", in.file, d.dialect, modes[m].name, in.variant, in.sql))
		}
		for _, c := range changes {
			d.record(c, in, modes[m].name, out)
			if dumping {
				fmt.Fprintf(&d.dump, "%s\t%s\t%q -> %q\t%s\t%s\t%s\t%s\t%q\t%q\n",
					c.word, c.kind, c.from, c.to, d.dialect, modes[m].name, in.variant, in.file, in.sql, out)
			}
		}
	})

	// Merge the dialects.
	checked, changed, inputs := 0, 0, 0
	findings := map[[2]string]*wordFinding{}
	var t1 []t1Failure
	var t1Dialects []string
	var dump strings.Builder
	for di, d := range states {
		if d.checked == 0 {
			t.Errorf("no statement formatted in dialect %q; the corpus walk or the -race sample is broken", sourceCaseDialects[di])
		}
		checked += d.checked
		changed += d.changed
		inputs += len(d.inputs)
		for _, f := range d.t1 {
			t1 = append(t1, f)
			t1Dialects = append(t1Dialects, d.dialect)
		}
		for _, h := range d.harness {
			t.Errorf("RestoreSourceCase changes %s but sourceCaseChanges finds no changed class: the oracle no longer pairs as RestoreSourceCase does", h)
		}
		for key, f := range d.words {
			g := findings[key]
			if g == nil {
				findings[key] = f
				continue
			}
			g.count += f.count
			for dd := range f.dialects {
				g.dialects[dd] = true
			}
			if len(f.example.input) < len(g.example.input) {
				g.example = f.example
			}
		}
		dump.WriteString(d.dump.String())
	}
	if path := os.Getenv(sourceCaseDumpEnv); path != "" {
		if err := os.WriteFile(path, []byte(dump.String()), 0o600); err != nil {
			t.Errorf("writing %s: %v", sourceCaseDumpEnv, err)
		}
	}

	// T1.
	for k, f := range t1 {
		if k == 20 {
			t.Errorf("... and %d more T1 failures", len(t1)-k)
			break
		}
		restore := spellgate.Set(spellgate.ForceRestore)
		want, err := modes[f.mode].format(f.input.sql, t1Dialects[k])
		restore()
		t.Errorf("T1: certified output differs from RestoreSourceCase's: %s [%s/%s/%s]\ninput:\n%s\nnormal:\n%s\nforce-restore (err %v):\n%s",
			f.input.file, t1Dialects[k], modes[f.mode].name, f.input.variant, f.input.sql, f.out, err, want)
	}

	// T2.
	canonical, pairing := map[string]*wordFinding{}, map[string][]*wordFinding{}
	pairingKinds := map[string]map[string]bool{}
	for _, f := range findings {
		if isPairingChange(f.kind) {
			pairing[f.word] = append(pairing[f.word], f)
			if pairingKinds[f.word] == nil {
				pairingKinds[f.word] = map[string]bool{}
			}
			pairingKinds[f.word][f.kind] = true
			continue
		}
		if g := canonical[f.word]; g == nil || f.count > g.count {
			canonical[f.word] = f
		}
	}
	gotCanonical := make([]string, 0, len(canonical))
	for w := range canonical {
		gotCanonical = append(gotCanonical, w)
	}
	gotPairing := make([]string, 0, len(pairing))
	for w := range pairing {
		kinds := make([]string, 0, len(pairingKinds[w]))
		for k := range pairingKinds[w] {
			kinds = append(kinds, k)
		}
		sort.Strings(kinds)
		gotPairing = append(gotPairing, w+"\t"+strings.Join(kinds, ","))
	}
	sort.Strings(gotCanonical)
	sort.Strings(gotPairing)

	if *updateSourceCase {
		writeRatchetList(t, canonicalisedWordsFile, canonicalisedHeader, gotCanonical)
		writeRatchetList(t, pairingWordsFile, pairingHeader, gotPairing)
	}
	describe := func(f *wordFinding) string {
		e := f.example
		return fmt.Sprintf("%d change(s), %s %q -> %q; e.g. %s [%s/%s/%s]\ninput:\n%s\nrender-only output:\n%s",
			f.count, f.kind, e.from, e.to, e.file, e.dialect, e.mode, e.variant, e.input, e.output)
	}
	checkRatchet(t, canonicalisedWordsFile, gotCanonical, func(w string) string { return describe(canonical[w]) })
	checkRatchet(t, pairingWordsFile, gotPairing, func(line string) string {
		w, _, _ := strings.Cut(line, "\t")
		var b strings.Builder
		for _, f := range pairing[w] {
			b.WriteString("\n" + describe(f))
		}
		return b.String()
	})

	byKind := map[string]int{}
	for _, f := range findings {
		byKind[f.kind] += f.count
	}
	t.Logf("%d inputs; %d formatted statement/dialect/mode triples; RestoreSourceCase changes %d render-only; %d canonicalised words, %d pairing classes; class changes by kind: %v",
		inputs, checked, changed, len(gotCanonical), len(gotPairing), byKind)
}
