// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"sort"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/racedetect"
	"github.com/ajitpratap0/GoSQLX/internal/recase"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

// fuzzSourceCaseMaxLen bounds the SQL a FuzzFormatSourceCase input formats,
// so an iteration (eighteen format calls) stays fast.
const fuzzSourceCaseMaxLen = 4096

// fuzzSourceCaseSeedStride is the seed stride of FuzzFormatSourceCase with
// -short or the race detector.
const fuzzSourceCaseSeedStride = 8

// corpusDialect returns the index in sourceCaseDialects of the dialect a
// testdata path is written for, or 0 (no dialect).
func corpusDialect(path string) uint8 {
	for _, part := range strings.Split(path, "/") {
		if part == "mssql" {
			part = "sqlserver"
		}
		for i, d := range sourceCaseDialects {
			if d != "" && part == d {
				return uint8(i)
			}
		}
	}
	return 0
}

// FuzzFormatSourceCase formats SQL whose words are re-cased by a mask (word
// n upper-case when bit n%64 is set, lower-case otherwise) in every format
// mode and checks, for each output: that formatting did not panic; that every
// class of case-significant words occurs as often as in the source and each
// occurrence has the spelling of the source occurrence it pairs with
// (sourceSpellingMismatch, as TestFormat_SourceCaseOracle checks the
// corpus); and that the output formats again, in the same mode and dialect,
// to itself. The seeds are the testdata/**/*.sql statements in their
// dialect, lower- and upper-cased.
//
//	go test -run '^$' -fuzz FuzzFormatSourceCase ./pkg/formatter
func FuzzFormatSourceCase(f *testing.F) {
	files := sourceCaseCorpus(f)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	stride := 1
	if testing.Short() || racedetect.Enabled {
		stride = fuzzSourceCaseSeedStride
	}
	seeds := 0
	for _, name := range names {
		d := corpusDialect(name)
		for _, unit := range gosqlx.SplitStatements(files[name], sourceCaseDialects[d]) {
			if len(unit) > fuzzSourceCaseMaxLen {
				continue
			}
			if seeds%stride == 0 {
				f.Add(unit, uint64(0), d)
				f.Add(unit, ^uint64(0), d)
			}
			seeds++
		}
	}
	f.Add("SELECT EXTRACT(DAY FROM d), day FROM t WHERE x > INTERVAL '1' DAY", uint64(0b0101_0101), uint8(1))
	modes := sourceCaseModes()
	f.Fuzz(func(t *testing.T, sql string, mask uint64, dialect uint8) {
		if len(sql) > fuzzSourceCaseMaxLen {
			return
		}
		d := sourceCaseDialects[int(dialect)%len(sourceCaseDialects)]
		sql = recase.Numbered(sql, string(d), recase.MaskFold(mask))
		src, srcOK := sourceTokensIn(sql, d)
		for _, mode := range modes {
			out, err := mode.format(sql, d)
			if err != nil {
				continue
			}
			if srcOK {
				if m, found, _ := sourceSpellingMismatch(out, src, d); found {
					t.Fatalf("%s [%s]: source-spelling rule broken: %s\ninput:\n%s\noutput:\n%s", mode.name, d, m, sql, out)
				}
			}
			again, err := mode.format(out, d)
			if err != nil || again != out {
				t.Fatalf("%s [%s]: formatting the output again gives another result\ninput:\n%s\noutput:\n%s\nagain (err %v):\n%s",
					mode.name, d, sql, out, err, again)
			}
		}
	})
}
