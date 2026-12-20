// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"hash/fnv"
	"math/bits"
	"sort"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/racedetect"
	"github.com/ajitpratap0/GoSQLX/internal/spellgate"
	"github.com/ajitpratap0/GoSQLX/internal/spellgate/recase"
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

// mixedCaseMask returns a mask for sql with about three words in four upper
// case, fixed by the text: mostly upper-case input keeps the parse
// certified (a lower-case syntax word fails it), while the lower-case names
// it leaves pair with upper-case ones (FuzzFormatSourceCase).
func mixedCaseMask(sql string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(sql))
	m := h.Sum64()
	return m | bits.RotateLeft64(m, 29)
}

// sourceCaseDialectIndex returns the index of d in sourceCaseDialects.
func sourceCaseDialectIndex(d string) uint8 {
	for i, x := range sourceCaseDialects {
		if x == d {
			return uint8(i)
		}
	}
	return 0
}

// FuzzFormatSourceCase checks the source-case gate of the format entry
// points (internal/spellgate) on SQL whose words are re-cased by a mask
// (word n upper-case when bit n%64 is set, lower-case otherwise): in every
// format mode, the output in Normal mode equals the output with
// ForceRestore. A certified call skips RestoreSourceCase, so this fails
// when the post-pass would have changed a certified output (T1 of
// TestFormat_SourceCaseOracle). The seeds are the testdata/**/*.sql
// statements in their dialect, lower-, upper- and mixed-case
// (mixedCaseMask), and the TestFormat_SourceCaseOrder inputs.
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
				f.Add(unit, mixedCaseMask(unit), d)
			}
			seeds++
		}
	}
	f.Add("SELECT EXTRACT(DAY FROM d), day FROM t WHERE x > INTERVAL '1' DAY", uint64(0b0101_0101), uint8(1))
	for _, c := range sourceCaseOrderCases {
		for _, d := range c.dialects {
			f.Add(c.sql, ^uint64(0), sourceCaseDialectIndex(d))
			f.Add(c.sql, mixedCaseMask(c.sql), sourceCaseDialectIndex(d))
		}
	}
	modes := sourceCaseModes()
	f.Fuzz(func(t *testing.T, sql string, mask uint64, dialect uint8) {
		if len(sql) > fuzzSourceCaseMaxLen {
			return
		}
		d := sourceCaseDialects[int(dialect)%len(sourceCaseDialects)]
		sql = recase.Numbered(sql, string(d), recase.MaskFold(mask))
		for _, mode := range modes {
			want, wantErr := formatIn(spellgate.ForceRestore, mode, sql, d)
			got, err := formatIn(spellgate.Normal, mode, sql, d)
			if errString(err) != errString(wantErr) || got != want {
				t.Fatalf("%s [%s]: Normal and ForceRestore differ\ninput:\n%s\nnormal (err %v):\n%s\nforce-restore (err %v):\n%s",
					mode.name, d, sql, err, got, wantErr, want)
			}
		}
	})
}

// formatIn formats sql with mode while spellgate is in gate.
func formatIn(gate spellgate.Mode, mode sourceCaseMode, sql, dialect string) (string, error) {
	defer spellgate.Set(gate)()
	return mode.format(sql, dialect)
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
