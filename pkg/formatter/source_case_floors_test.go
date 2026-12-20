// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/benchcorpus"
	"github.com/ajitpratap0/GoSQLX/internal/spellgate"
	"github.com/ajitpratap0/GoSQLX/internal/spellgate/recase"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// sourceCaseFloors are the per-dialect fractions of real-world benchmark
// statements whose format certifies (skips RestoreSourceCase), as written
// and lower-cased. They may only go up: TestFormat_SourceCaseCertifiedFloors
// fails below them, and more than one point above them until they are
// raised. Only queries (SELECT, set operations) certify, so the statements
// of other kinds in the corpus bound these fractions.
var sourceCaseFloors = map[string]struct{ written, lower float64 }{
	"postgresql": {0.54, 0.46},
	"mysql":      {0.50, 0.40},
	"mariadb":    {0.53, 0.40},
	"sqlserver":  {0.57, 0.42},
	"oracle":     {0.58, 0.45},
	"sqlite":     {0.56, 0.52},
	"snowflake":  {0.58, 0.44},
	"clickhouse": {0.62, 0.50},
}

// TestFormat_SourceCaseCertifiedFloors measures, per real-world dialect, the
// fraction of the corpus statements (as BenchmarkFormatWithDialectRW and
// BenchmarkFormatWithDialectRWLower format them) whose format call is
// certified, and holds it to sourceCaseFloors.
func TestFormat_SourceCaseCertifiedFloors(t *testing.T) {
	set, err := benchcorpus.Default()
	if err != nil {
		t.Fatalf("load corpus: %v", err)
	}
	opts := gosqlx.DefaultFormatOptions()
	lower := recase.Variants[1]
	if lower.Name != "lower" {
		t.Fatalf("recase.Variants[1] is %q, want lower", lower.Name)
	}
	seen := map[string]bool{}
	for _, c := range benchcorpus.Corpora {
		if c.Kind != benchcorpus.KindRealWorld || seen[c.Dialect] {
			continue
		}
		seen[c.Dialect] = true
		dialect := c.Dialect
		floor, ok := sourceCaseFloors[dialect]
		if !ok {
			t.Errorf("no certified-fraction floor for real-world dialect %q", dialect)
			continue
		}
		d := keywords.SQLDialect(dialect)
		for _, v := range []struct {
			name  string
			fold  recase.Fold
			floor float64
		}{{"written", nil, floor.written}, {"lower", lower.Fold, floor.lower}} {
			var sqls []string
			for _, st := range set.RealWorld(dialect) {
				sql := recase.Words(st.SQL, dialect, v.fold)
				if parser.ValidateWithDialect(sql, d) == nil {
					sqls = append(sqls, sql)
				}
			}
			calls, certified := spellgate.CountCertified(func() {
				for _, sql := range sqls {
					_, _ = gosqlx.FormatWithDialect(sql, opts, d)
				}
			})
			if calls == 0 {
				t.Errorf("%s/%s: no format call reached the gate", dialect, v.name)
				continue
			}
			got := float64(certified) / float64(calls)
			switch {
			case got < v.floor:
				t.Errorf("%s/%s: %.1f%% of %d format calls certified, below the floor %.1f%%",
					dialect, v.name, 100*got, calls, 100*v.floor)
			case got > v.floor+0.01:
				t.Errorf("%s/%s: %.1f%% of %d format calls certified: raise the floor from %.1f%% in sourceCaseFloors",
					dialect, v.name, 100*got, calls, 100*v.floor)
			default:
				t.Logf("%s/%s: %.1f%% of %d format calls certified", dialect, v.name, 100*got, calls)
			}
		}
	}
}
