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

package metrics_test

import (
	"sync"
	"testing"
	"time"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/metrics"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// TestSnapshotParity_ConcurrentParses runs N goroutines x M parses through the
// real tokenizer, parser and AST pools with metrics enabled, then checks that
// the GetStats and GetPoolStats snapshots equal the expected totals exactly:
// every operation is counted once, whichever goroutine or stripe recorded it.
func TestSnapshotParity_ConcurrentParses(t *testing.T) {
	was := metrics.IsEnabled()
	metrics.Reset()
	metrics.ResetPoolStats()
	metrics.Enable()
	t.Cleanup(func() {
		if !was {
			metrics.Disable()
		}
		metrics.Reset()
		metrics.ResetPoolStats()
	})

	queries := []struct {
		sql      string
		tokenErr bool // fails in the tokenizer, before the parser is taken
	}{
		{sql: "SELECT 1"},
		{sql: "SELECT id, name FROM users WHERE active = true ORDER BY name LIMIT 10"},
		{sql: "SELECT 'unterminated", tokenErr: true},
	}

	const goroutines, per = 8, 300
	before := time.Now()
	var wg sync.WaitGroup
	for g := range goroutines {
		wg.Go(func() {
			for i := range per {
				q := queries[(g+i)%len(queries)]
				tree, err := gosqlx.Parse(q.sql)
				if (err != nil) != q.tokenErr {
					t.Errorf("Parse(%q) error = %v, want error %v", q.sql, err, q.tokenErr)
					return
				}
				if err == nil {
					ast.ReleaseAST(tree)
				}
			}
		})
	}
	wg.Wait()
	after := time.Now()

	var ops, tokenErrs, parsed, bytes int64
	minSize, maxSize := int64(-1), int64(0)
	for g := range goroutines {
		for i := range per {
			q := queries[(g+i)%len(queries)]
			n := int64(len(q.sql))
			ops++
			bytes += n
			if minSize == -1 || n < minSize {
				minSize = n
			}
			maxSize = max(maxSize, n)
			if q.tokenErr {
				tokenErrs++
			} else {
				parsed++
			}
		}
	}

	s := metrics.GetStats()
	check := func(name string, got, want int64) {
		t.Helper()
		if got != want {
			t.Errorf("%s = %d, want %d", name, got, want)
		}
	}
	check("TokenizeOperations", s.TokenizeOperations, ops)
	check("TokenizeErrors", s.TokenizeErrors, tokenErrs)
	check("TotalBytesProcessed", s.TotalBytesProcessed, bytes)
	check("MinQuerySize", s.MinQuerySize, minSize)
	check("MaxQuerySize", s.MaxQuerySize, maxSize)
	check("PoolGets", s.PoolGets, ops)
	check("PoolPuts", s.PoolPuts, ops)
	check("PoolBalance", s.PoolBalance, 0)
	if s.PoolMissRate != 0 {
		t.Errorf("PoolMissRate = %v, want 0", s.PoolMissRate)
	}
	var bucketed int64
	for _, n := range s.ErrorsByType {
		bucketed += n
	}
	check("sum(ErrorsByType)", bucketed, tokenErrs)
	if s.AverageTokenizeDuration <= 0 {
		t.Errorf("AverageTokenizeDuration = %v, want > 0", s.AverageTokenizeDuration)
	}
	if last := s.LastOperationTime; last.Before(before.Add(-time.Millisecond)) || last.After(after.Add(time.Millisecond)) {
		t.Errorf("LastOperationTime = %v, want within [%v, %v]", last, before, after)
	}

	ps := metrics.GetPoolStats()
	want := map[string]metrics.PoolStat{
		"tokenizer": {Gets: ops, Puts: ops},
		"parser":    {Gets: parsed, Puts: parsed},
		"ast":       {Gets: parsed, Puts: parsed},
	}
	for name, w := range want {
		if ps[name] != w {
			t.Errorf("GetPoolStats()[%q] = %+v, want %+v", name, ps[name], w)
		}
	}
}
