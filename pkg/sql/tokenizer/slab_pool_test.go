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

package tokenizer

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/tokscratch"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// largeScript returns a script of n statements, about 60 bytes and 14 tokens
// each, so n of a few hundred or more takes the shared-slab path.
func largeScript(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "SELECT id, name FROM users_%d WHERE status = 'active' AND x > %d;\n", i, i)
	}
	return b.String()
}

// drainSharedSlabs empties both shared pools, checking that every slab in
// them is empty and zero up to its capacity.
func drainSharedSlabs(t *testing.T) (toks, words int) {
	t.Helper()
	for cl := range sharedClasses {
		for {
			p, ok := sharedTokBufs[cl].Get().(*[]models.TokenWithSpan)
			if !ok {
				break
			}
			toks++
			if len(*p) != 0 {
				t.Fatalf("shared token slab has length %d, want 0", len(*p))
			}
			for i, tk := range (*p)[:cap(*p)] {
				if tk != (models.TokenWithSpan{}) {
					t.Fatalf("shared token slab[%d] = %v, want zero", i, tk)
				}
			}
		}
	}
	for cl := range sharedClasses {
		for {
			p, ok := sharedWordSlabs[cl].Get().(*[]models.Word)
			if !ok {
				break
			}
			words++
			if len(*p) != 0 {
				t.Fatalf("shared Word slab has length %d, want 0", len(*p))
			}
			for i, w := range (*p)[:cap(*p)] {
				if w != (models.Word{}) {
					t.Fatalf("shared Word slab[%d] = %v, want zero", i, w)
				}
			}
		}
	}
	return toks, words
}

// TestSharedSlab_ResetZeroesAndShares checks that a scratch call above the
// per-tokenizer caps borrows its token slice and Word slab, that Reset zeroes
// both completely before handing them to the shared pools, and that a slab
// taken from a pool after Reset is all zero.
func TestSharedSlab_ResetZeroesAndShares(t *testing.T) {
	drainSharedSlabs(t)
	sql := largeScript(600) // about 8400 tokens and 3600 words

	for _, wantErr := range []bool{false, true} {
		t.Run(fmt.Sprintf("error=%v", wantErr), func(t *testing.T) {
			in := sql
			if wantErr {
				in += "SELECT 'unterminated"
			}
			tkz, err := New()
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			_, err = tokscratch.String(tkz, in)
			if (err != nil) != wantErr {
				t.Fatalf("err = %v, wantErr %v", err, wantErr)
			}
			if c := cap(tkz.tokBuf); c <= maxRetainedTokBuf || c > maxSharedTokBuf {
				t.Fatalf("precondition: tokBuf cap %d outside the shared range", c)
			}
			if c := cap(tkz.wordSlab); c < tkz.wordSlabUsed || tkz.wordSlabUsed == 0 {
				t.Fatalf("precondition: wordSlab cap %d, used %d", c, tkz.wordSlabUsed)
			}
			buf := tkz.tokBuf[:cap(tkz.tokBuf)]
			slab := tkz.wordSlab[:cap(tkz.wordSlab)]

			tkz.Reset()
			if tkz.tokBuf != nil || tkz.wordSlab != nil || tkz.wordSlabUsed != 0 {
				t.Fatalf("Reset kept the shared slabs: tokBuf cap %d, wordSlab cap %d, used %d",
					cap(tkz.tokBuf), cap(tkz.wordSlab), tkz.wordSlabUsed)
			}
			for i := range buf {
				if buf[i] != (models.TokenWithSpan{}) {
					t.Fatalf("token slab[%d] = %v after Reset, want zero", i, buf[i])
				}
			}
			for i := range slab {
				if slab[i] != (models.Word{}) {
					t.Fatalf("Word slab[%d] = %v after Reset, want zero", i, slab[i])
				}
			}
			// sync.Pool may drop a Put (always under the race detector), so
			// only check what is there.
			drainSharedSlabs(t)
		})
	}
}

// TestSharedSlab_Reused checks that consecutive large scratch calls on
// different tokenizers match the public path and stop allocating the large
// token slice and Word slab (measured by allocations, not pointer identity,
// because sync.Pool may drop or swap any pooled entry).
func TestSharedSlab_Reused(t *testing.T) {
	if raceEnabled {
		t.Skip("sync.Pool drops Puts at random under the race detector")
	}
	drainSharedSlabs(t)
	sql := largeScript(600)
	pub := GetTokenizer()
	defer PutTokenizer(pub)
	want, err := pub.TokenizeString(sql)
	if err != nil {
		t.Fatalf("TokenizeString: %v", err)
	}
	want = projectAll(want)

	for i := range 3 {
		tkz := GetTokenizer()
		got, err := tokscratch.String(tkz, sql)
		if err != nil {
			t.Fatalf("scratch: %v", err)
		}
		if !reflect.DeepEqual(projectAll(got), want) {
			t.Fatalf("call %d: scratch tokens differ from TokenizeString", i)
		}
		PutTokenizer(tkz)
	}

	allocs := testing.AllocsPerRun(20, func() {
		tk := GetTokenizer()
		if _, err := tokscratch.String(tk, sql); err != nil {
			t.Fatalf("scratch: %v", err)
		}
		PutTokenizer(tk)
	})
	// The token slice (about 600 KiB) and Word slab are reused; what is
	// left is lineStarts, which exceeds the per-tokenizer retention cap.
	if allocs > 2 {
		t.Errorf("large scratch call: %.0f allocs, want at most 2", allocs)
	}
}

// projectAll is projectWords for comparing scratch and public results.
func projectAll(toks []models.TokenWithSpan) []models.TokenWithSpan {
	out := make([]models.TokenWithSpan, len(toks))
	copy(out, toks)
	for i := range out {
		if w := out[i].Token.Word; w != nil {
			cp := *w
			out[i].Token.Word = &cp
		}
	}
	return out
}

// TestSharedSlab_Concurrent runs large and small scratch calls of different
// sizes from many goroutines, so shared slabs move between tokenizers, and
// checks every result against the public path. Run with -race.
func TestSharedSlab_Concurrent(t *testing.T) {
	sizes := []int{350, 600, 900, 20, 1200}
	wants := make([][]models.TokenWithSpan, len(sizes))
	sqls := make([]string, len(sizes))
	for i, n := range sizes {
		sqls[i] = largeScript(n)
		tkz := GetTokenizer()
		w, err := tkz.TokenizeString(sqls[i])
		if err != nil {
			t.Fatalf("TokenizeString: %v", err)
		}
		wants[i] = projectAll(w)
		PutTokenizer(tkz)
	}
	workers, rounds := 8, 6
	if testing.Short() {
		rounds = 2
	}
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for g := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for r := range rounds {
				i := (g + r) % len(sqls)
				tkz := GetTokenizer()
				got, err := tokscratch.String(tkz, sqls[i])
				if err == nil && !reflect.DeepEqual(projectAll(got), wants[i]) {
					err = fmt.Errorf("worker %d round %d: scratch tokens differ for size %d", g, r, sizes[i])
				}
				PutTokenizer(tkz)
				if err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	drainSharedSlabs(t)
}

// TestSharedSlab_AlternatingSizes checks that scripts of two different large
// sizes, used alternately, are both served from the shared pools: neither size
// re-allocates its slabs on every call (each size has its own class).
func TestSharedSlab_AlternatingSizes(t *testing.T) {
	if raceEnabled {
		t.Skip("sync.Pool drops Puts at random under the race detector")
	}
	small, large := largeScript(400), largeScript(2500)
	run := func(sql string) {
		tk := GetTokenizer()
		if _, err := tokscratch.String(tk, sql); err != nil {
			t.Fatalf("scratch: %v", err)
		}
		PutTokenizer(tk)
	}
	run(small)
	run(large)
	allocs := testing.AllocsPerRun(20, func() { run(small); run(large) })
	// Each call keeps allocating its lineStarts (above the per-tokenizer
	// retention cap) but not the multi-megabyte slabs.
	if perCall := allocs / 2; perCall > 3 {
		t.Errorf("alternating large scripts: %.1f allocs per call, want slabs reused", perCall)
	}
}

func TestSharedClasses(t *testing.T) {
	for _, n := range []int{1, 2, 3, 4, 5, 1000, 1024, 1025, 65536} {
		if c := takeClass(n); 1<<c < n {
			t.Errorf("takeClass(%d) = %d: class minimum %d below n", n, c, 1<<c)
		}
		if c := putClass(n); 1<<c > n {
			t.Errorf("putClass(%d) = %d: class minimum %d above capacity", n, c, 1<<c)
		}
	}
	if takeClass(maxSharedTokBuf) >= sharedClasses || takeClass(maxSharedWordSlab) >= sharedClasses {
		t.Error("largest shared capacity falls outside the class table")
	}
}
