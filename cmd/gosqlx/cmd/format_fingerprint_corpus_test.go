// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/racedetect"
	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// fingerprintFormatMode is one formatter configuration the harness checks.
type fingerprintFormatMode struct {
	name   string
	format func(sql, dialect string) (string, error)
}

// fingerprintFormatModes lists every option combination the CLI format
// command exposes (layout, keyword case, indent width; --dialect is the
// statement's own dialect) plus the library entry point, which also offers
// keyword-case preservation.
func fingerprintFormatModes() []fingerprintFormatMode {
	cli := func(name string, opts CLIFormatterOptions) fingerprintFormatMode {
		return fingerprintFormatMode{name: name, format: func(sql, dialect string) (string, error) {
			o := opts
			o.Dialect = dialect
			return formatWith(sql, o)
		}}
	}
	lib := func(name string, opts gosqlx.FormatOptions) fingerprintFormatMode {
		return fingerprintFormatMode{name: name, format: func(sql, dialect string) (string, error) {
			return gosqlx.FormatWithDialect(sql, opts, keywords.SQLDialect(dialect))
		}}
	}
	return []fingerprintFormatMode{
		cli("cli-default", CLIFormatterOptions{IndentSize: 2, Uppercase: true}),
		cli("cli-compact", CLIFormatterOptions{IndentSize: 2, Uppercase: true, Compact: true}),
		cli("cli-lower-indent4", CLIFormatterOptions{IndentSize: 4}),
		cli("cli-compact-lower", CLIFormatterOptions{IndentSize: 2, Compact: true}),
		cli("cli-indent0", CLIFormatterOptions{IndentSize: 0, Uppercase: true}),
		cli("cli-indent8-lower", CLIFormatterOptions{IndentSize: 8}),
		lib("lib-preserve", gosqlx.FormatOptions{IndentSize: 2}),
		lib("lib-upper-semicolon", gosqlx.FormatOptions{IndentSize: 2, UppercaseKeywords: true, AddSemicolon: true}),
	}
}

// fingerprintCorpusDialects are the dialects every corpus statement is tried in.
var fingerprintCorpusDialects = []string{
	"generic", "postgresql", "mysql", "mariadb", "sqlite", "sqlserver",
	"oracle", "snowflake", "bigquery", "redshift", "clickhouse", "duckdb",
}

// fingerprintMismatch is one statement whose formatted output changes its
// fingerprint, fails to re-parse, or does not format idempotently.
type fingerprintMismatch struct {
	file, dialect, mode, kind, input, output string
}

// corpusStatements returns the testdata/**/*.sql files keyed by path relative
// to testdata, with CRLF line endings normalized.
func corpusSQLFiles(t testing.TB) map[string]string {
	t.Helper()
	root := filepath.Join("..", "..", "..", "testdata")
	files := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".sql") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(rel)] = strings.ReplaceAll(string(data), "\r\n", "\n")
		return nil
	})
	if err != nil {
		t.Fatalf("walking %s: %v", root, err)
	}
	return files
}

// parsesIn reports whether sql parses to at least one statement in dialect.
func parsesIn(sql, dialect string) bool {
	tree, err := gosqlx.ParseWithDialect(sql, keywords.SQLDialect(dialect))
	if err != nil || tree == nil {
		return false
	}
	defer ast.ReleaseAST(tree)
	return len(tree.Statements) > 0
}

// checkFingerprintPreserved formats sql in dialect with mode and reports how
// the output differs from the input's meaning-shape, or "" when it does not.
// The CLI's safety check refusing its own output ("formatter bug") is a
// failure; any other error (a construct the formatter cannot render) is not.
func checkFingerprintPreserved(sql, dialect string, mode fingerprintFormatMode) (kind, out string) {
	opts := fingerprint.Options{Dialect: keywords.SQLDialect(dialect)}
	want, err := fingerprint.FingerprintWithOptions(sql, opts)
	if err != nil {
		return "", ""
	}
	out, err = mode.format(sql, dialect)
	if err != nil {
		if strings.Contains(err.Error(), "formatter bug") {
			return "refused", err.Error()
		}
		return "", ""
	}
	if !parsesIn(out, dialect) {
		return "reparse", out
	}
	got, err := fingerprint.FingerprintWithOptions(out, opts)
	if err != nil {
		return "fingerprint-error", out
	}
	if got != want && !bigQueryHashComment(sql, dialect) {
		return "fingerprint", out
	}
	again, err := mode.format(out, dialect)
	if err != nil {
		return "reformat-error", out
	}
	if again != out {
		return "idempotence", out + "\n--- formatted again ---\n" + again
	}
	return "", out
}

// bigQueryHashComment reports a BigQuery statement with a '#' comment: a '#'
// outside string literals, quoted names and other comments. BigQuery reads
// '#' as the start of a comment and so do the parser and formatter, but
// default fingerprints keep the legacy BigQuery lexing they were stored with,
// in which '#' is an ordinary character and the comment text is part of the
// statement (see internal/tokhook). Switching fingerprints to the engine's
// lexing would change stored default fingerprints of every such statement, so
// the fingerprint of a statement with a '#' comment is not compared: it
// changes when formatting moves the comment, without the statement changing.
// Re-parsing and idempotence are still checked, and a '#' inside a string
// ('Brand#23') does not exempt the statement.
func bigQueryHashComment(sql, dialect string) bool {
	if dialect != "bigquery" {
		return false
	}
	for i := 0; i < len(sql); i++ {
		switch c := sql[i]; {
		case c == '#':
			return true
		case c == '\'' || c == '"' || c == '`':
			i = skipBigQueryQuoted(sql, i)
		case c == '-' && strings.HasPrefix(sql[i:], "--"):
			if j := strings.IndexByte(sql[i:], '\n'); j >= 0 {
				i += j
			} else {
				return false
			}
		case c == '/' && strings.HasPrefix(sql[i:], "/*"):
			if j := strings.Index(sql[i+2:], "*/"); j >= 0 {
				i += j + 3
			} else {
				return false
			}
		}
	}
	return false
}

// skipBigQueryQuoted returns the index of the closing delimiter of the string
// or quoted name opening at sql[i] (triple-quoted strings and backslash
// escapes included), or len(sql) when it is unterminated.
func skipBigQueryQuoted(sql string, i int) int {
	q := sql[i]
	delim := sql[i : i+1]
	if q != '`' && strings.HasPrefix(sql[i:], strings.Repeat(delim, 3)) {
		delim = strings.Repeat(delim, 3)
	}
	for j := i + len(delim); j < len(sql); j++ {
		if sql[j] == '\\' {
			j++
			continue
		}
		if strings.HasPrefix(sql[j:], delim) {
			return j + len(delim) - 1
		}
	}
	return len(sql)
}

// fingerprintRaceStride is the file stride of
// TestFormat_FingerprintPreservingOverCorpus under the race detector.
const fingerprintRaceStride = 8

// TestFormat_FingerprintPreservingOverCorpus checks that formatting never
// changes what a statement means: for every testdata/**/*.sql statement that
// parses in a dialect, fingerprint(format(q)) == fingerprint(q) in that
// dialect for every formatter option combination, the output re-parses, and
// formatting it again is a no-op. Whole files are checked the same way.
//
// Each dialect is a parallel subtest. Without the race detector (`task
// test`, and the CI Test (ubuntu-latest) job's "Race-sampled tests (full,
// no race)" step) every statement is checked. Under -race (task check, the CI
// race shards), whose 120s package limit the full sweep exceeds, each
// dialect checks every fingerprintRaceStride-th file (all of its
// statements), offset by dialect (see internal/racedetect). That run looks
// for data races, not for formatting gaps: it does not cover every file (a
// file that parses in one dialect only is checked there one time in
// fingerprintRaceStride), so it fails if any dialect checks no statement,
// and the full sweep without -race is what checks every statement. Sampling
// whole files, not statements within them, is what shrinks the sweep: most
// files hold only a few statements, and splitting a file costs as much as
// checking it.
func TestFormat_FingerprintPreservingOverCorpus(t *testing.T) {
	if testing.Short() {
		t.Skip("corpus x dialect x mode sweep; runs in task test and task check")
	}
	files := corpusSQLFiles(t)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	modes := fingerprintFormatModes()

	// Results are merged in dialect order after every subtest has finished,
	// so the report does not depend on scheduling.
	type dialectResult struct {
		checked    int
		mismatches []fingerprintMismatch
	}
	results := make([]dialectResult, len(fingerprintCorpusDialects))
	t.Run("dialects", func(t *testing.T) {
		for di, dialect := range fingerprintCorpusDialects {
			t.Run(dialect, func(t *testing.T) {
				t.Parallel()
				r := &results[di]
				for k, name := range names {
					if !racedetect.Keep(k+di, fingerprintRaceStride) {
						continue
					}
					text := files[name]
					units := gosqlx.SplitStatements(text, dialect)
					if len(units) > 1 && parsesIn(text, dialect) {
						units = append(units, text)
					}
					for _, unit := range units {
						if !parsesIn(unit, dialect) {
							continue
						}
						r.checked++
						for _, mode := range modes {
							if kind, out := checkFingerprintPreserved(unit, dialect, mode); kind != "" {
								r.mismatches = append(r.mismatches, fingerprintMismatch{name, dialect, mode.name, kind, unit, out})
							}
						}
					}
				}
			})
		}
	})
	var mismatches []fingerprintMismatch
	checked := 0
	for di, r := range results {
		if r.checked == 0 {
			t.Errorf("no %s statement checked; the corpus walk or the -race sample is broken", fingerprintCorpusDialects[di])
		}
		checked += r.checked
		mismatches = append(mismatches, r.mismatches...)
	}
	if checked == 0 {
		t.Fatal("no corpus statement parsed; the corpus walk is broken")
	}
	if report := os.Getenv("GOSQLX_FINGERPRINT_REPORT"); report != "" {
		writeFingerprintReport(t, report, mismatches)
	}
	// One error per root cause, with a count and the shortest example.
	groups := map[string][]fingerprintMismatch{}
	var causes []string
	for _, m := range mismatches {
		cause := fingerprintRootCause(m)
		if groups[cause] == nil {
			causes = append(causes, cause)
		}
		groups[cause] = append(groups[cause], m)
	}
	sort.Strings(causes)
	for _, cause := range causes {
		ms := groups[cause]
		ex := ms[0]
		for _, m := range ms[1:] {
			if len(m.input) < len(ex.input) {
				ex = m
			}
		}
		t.Errorf("%s: %d failure(s); e.g. %s [%s/%s]\ninput:\n%s\noutput:\n%s", cause, len(ms), ex.file, ex.dialect, ex.mode, ex.input, ex.output)
	}
	t.Logf("checked %d statement/dialect pairs x %d modes; %d failures in %d root causes", checked, len(modes), len(mismatches), len(causes))
}

// fingerprintRootCause names the cause of a mismatch: its kind and, for a
// fingerprint change, the first normalized token that differs on each side
// (literals are redacted, so failures with one cause share a key).
func fingerprintRootCause(m fingerprintMismatch) string {
	if m.kind != "fingerprint" {
		return m.kind
	}
	opts := fingerprint.Options{Dialect: keywords.SQLDialect(m.dialect)}
	in, _ := fingerprint.NormalizeWithOptions(m.input, opts)
	out, _ := fingerprint.NormalizeWithOptions(m.output, opts)
	a, b := strings.Fields(in), strings.Fields(out)
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	at := func(w []string) string {
		if i < len(w) {
			return w[i]
		}
		return "<end>"
	}
	return fmt.Sprintf("fingerprint %q -> %q", at(a), at(b))
}

// writeFingerprintReport writes every mismatch, deduplicated by input,
// dialect and kind, so root causes can be grouped by hand.
func writeFingerprintReport(t *testing.T, path string, ms []fingerprintMismatch) {
	t.Helper()
	var b strings.Builder
	seen := map[string]bool{}
	for _, m := range ms {
		key := m.dialect + "\x00" + m.kind + "\x00" + m.input + "\x00" + m.mode
		if seen[key] {
			continue
		}
		seen[key] = true
		opts := fingerprint.Options{Dialect: keywords.SQLDialect(m.dialect)}
		in, _ := fingerprint.NormalizeWithOptions(m.input, opts)
		out, _ := fingerprint.NormalizeWithOptions(m.output, opts)
		fmt.Fprintf(&b, "=== %s [%s/%s] %s\n%s\n--- output ---\n%s\n--- normalized input ---\n%s\n--- normalized output ---\n%s\n\n",
			m.file, m.dialect, m.mode, m.kind, m.input, m.output, in, out)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatalf("writing report: %v", err)
	}
}
