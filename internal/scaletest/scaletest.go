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

// Package scaletest holds helpers for tests that guard against super-linear
// (typically quadratic) running time without asserting an absolute wall-clock
// budget, plus a context whose cancellation point is a call count rather than
// a time. It is imported only from _test.go files.
package scaletest

import (
	"context"
	"runtime"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ajitpratap0/GoSQLX/internal/racedetect"
)

const (
	// samples is the number of interleaved small/large runs per attempt; the
	// fastest run of each size is kept, which discards scheduler stalls.
	samples = 7
	// minPairs is the least number of interleaved sample pairs behind any
	// verdict, even when the time budget is already spent. One pair has no
	// stall protection: a stall that slows only the small run shrinks the
	// ratio and lets super-linear growth pass, which hides real regressions.
	minPairs = 3
	// attempts is how many times a ratio may be re-measured. A genuine
	// super-linear regression exceeds the bound in every attempt; a load
	// spike has to hit all of them to cause a false failure.
	attempts = 5
	// minSample is the least wall time one timed sample should span. Faster
	// functions are repeated within the sample and the time divided by the
	// repeat count, so a coarse clock (Windows) cannot read a run as zero.
	minSample = 10 * time.Millisecond
	// maxSpan caps how long a sample of the small case is stretched to match
	// one of the large case (see matchSpan).
	maxSpan = 200 * time.Millisecond
	// maxReps caps the repeat count of very fast functions.
	maxReps = 1 << 14
)

// budget bounds the total time one AssertLinearGrowth call may spend. When a
// real regression makes the large case take seconds, retrying and sampling
// would run for minutes and hit the package timeout, losing the ratio
// diagnosis. Once the budget is spent the measurement stops after the current
// sample pair (but never before minPairs pairs), and an out-of-bound ratio
// fails at once instead of retrying.
// It is a variable so the helper's own tests can shrink it.
var budget = 15 * time.Second

// AssertLinearGrowth fails when run(large) is more than maxRatio times slower
// than run(small), where large is factor times the size of small. Choose
// maxRatio between the linear expectation (factor) and the quadratic one
// (factor squared), for example factor 4 and maxRatio 10.
//
// Under the race detector it runs small and large once each (so their code
// paths keep race coverage) and measures nothing: instrumentation changes the
// cost of every operation, so a timing ratio says nothing there, and the
// up-to-15s measurements crowd the race runs' 120s package limit. The
// non-race runs (task test, the CI Test (ubuntu-latest) job's "Race-sampled
// tests (full, no race)" step) measure it. AssertLinearBytes is deterministic
// and still runs under -race.
//
// The measurement is robust against a loaded machine: runs of the two sizes are interleaved so both see the same load, the
// fastest of several runs of each is kept, short functions are repeated until
// a sample spans minSample, and the whole comparison may be repeated, passing
// if any attempt is within bound. A time budget (see budget) makes a slow,
// clearly out-of-bound case fail fast instead of retrying. A runtime.GC precedes every sample but the
// collector stays enabled, so allocation-driven super-linear cost is
// measured. Time cannot separate every regression from noise, though: a
// quadratic that mostly copies memory is best guarded by AssertLinearBytes
// as well, which is deterministic. If the small case is still below the clock
// resolution the result is inconclusive and the test is skipped.
func AssertLinearGrowth(t testing.TB, name string, maxRatio float64, small, large func()) {
	t.Helper()
	if racedetect.Enabled {
		// Run each size once so the race detector still sees the code
		// paths the timing test drives; only the ratio is skipped.
		small()
		large()
		t.Logf("%s: timing ratio not measured under -race", name)
		return
	}
	assertLinearGrowth(t, name, maxRatio, small, large)
}

// assertLinearGrowth is AssertLinearGrowth without the race-detector gate,
// so the helper's own tests exercise it in every run.
func assertLinearGrowth(t testing.TB, name string, maxRatio float64, small, large func()) {
	t.Helper()
	smallReps, largeReps := calibrate(small), calibrate(large) // also warms caches and pools
	smallReps = matchSpan(small, smallReps, large, largeReps)
	start := time.Now()
	overBudget := func() bool { return time.Since(start) > budget }
	var last float64
	for attempt := range attempts {
		bestSmall, bestLarge := time.Duration(1<<63-1), time.Duration(1<<63-1)
		for i := range samples {
			if d := timeReps(small, smallReps); d < bestSmall {
				bestSmall = d
			}
			if d := timeReps(large, largeReps); d < bestLarge {
				bestLarge = d
			}
			if i+1 >= minPairs && overBudget() {
				break
			}
		}
		if bestSmall <= 0 {
			t.Skipf("%s: small case below clock resolution, ratio inconclusive", name)
			return
		}
		last = float64(bestLarge) / float64(bestSmall)
		t.Logf("%s: small %v, large %v, ratio %.2f (bound %.1f, attempt %d)", name, bestSmall, bestLarge, last, maxRatio, attempt+1)
		if last <= maxRatio {
			return
		}
		if overBudget() {
			t.Errorf("%s: larger input was %.1fx slower after %v (attempt %d, time budget %v spent), want at most %.1fx (super-linear growth)", name, last, time.Since(start).Round(time.Millisecond), attempt+1, budget, maxRatio)
			return
		}
	}
	t.Errorf("%s: larger input was %.1fx slower in all %d attempts, want at most %.1fx (super-linear growth)", name, last, attempts, maxRatio)
}

// calibrate runs fn once (warm-up) and returns how many repetitions make a
// sample span at least minSample.
func calibrate(fn func()) int {
	start := time.Now()
	fn()
	one := time.Since(start)
	if one >= minSample {
		return 1
	}
	if one <= 0 {
		return maxReps
	}
	reps := min(int(minSample/one)+1, maxReps)
	return reps
}

// matchSpan returns how many repetitions of small make its samples span about
// as long as those of large, up to maxSpan. A busy machine runs a short sample
// in one undisturbed slice and interrupts a long one, so samples of unequal
// length make the large case look slower than it is.
func matchSpan(small func(), smallReps int, large func(), largeReps int) int {
	one := timeReps(small, smallReps)
	if one <= 0 {
		return smallReps
	}
	span := min(timeReps(large, largeReps)*time.Duration(largeReps), maxSpan)
	return min(max(smallReps, int(span/one)), maxReps)
}

// timeReps returns the per-call time of reps calls of fn.
func timeReps(fn func(), reps int) time.Duration {
	runtime.GC()
	start := time.Now()
	for range reps {
		fn()
	}
	return time.Since(start) / time.Duration(reps)
}

// AssertLinearBytes fails when run(large) allocates more than maxRatio times
// the bytes of run(small). Allocated bytes are deterministic for a given
// input, so unlike AssertLinearGrowth this holds under the race detector and
// on a loaded machine, and it catches regressions that copy or rebuild
// subtrees (quadratic bytes with a linear allocation count, which
// testing.AllocsPerRun cannot see). Each size is measured several times and
// the median delta kept.
func AssertLinearBytes(t testing.TB, name string, maxRatio float64, small, large func()) {
	t.Helper()
	s, l := minAllocBytes(small), minAllocBytes(large)
	if s == 0 {
		s = 1
	}
	ratio := float64(l) / float64(s)
	t.Logf("%s: B/op small %d, large %d, ratio %.2f (bound %.1f)", name, s, l, ratio, maxRatio)
	if ratio > maxRatio {
		t.Errorf("%s: larger input allocated %.1fx more bytes, want at most %.1fx (super-linear growth)", name, ratio, maxRatio)
	}
}

func minAllocBytes(fn func()) uint64 {
	// The collector stays on: TotalAlloc counts every allocation either way,
	// sync.Pool contents survive one collection through the victim cache, and
	// the median of five runs absorbs the rest. Pausing it would let the
	// large input's garbage pile up (hundreds of MB under -race).
	runtime.GC()
	fn() // warm pools and lazily initialised tables
	var runs [5]uint64
	for i := range runs {
		var a, b runtime.MemStats
		runtime.ReadMemStats(&a)
		fn()
		runtime.ReadMemStats(&b)
		runs[i] = b.TotalAlloc - a.TotalAlloc
	}
	sort.Slice(runs[:], func(i, j int) bool { return runs[i] < runs[j] })
	return runs[len(runs)/2]
}

// TrippingContext is a context.Context whose Err reports nil for the first
// Allow calls and context.Canceled afterwards. Cancellation therefore happens
// at a fixed point in the callee's own progress instead of after a sleep, so
// tests of cancellation responsiveness need no wall-clock bound.
type TrippingContext struct {
	context.Context // supplies Done; closed when the allowance is first exceeded
	cancel          context.CancelFunc
	allow           int64
	polls           atomic.Int64
}

// NewTrippingContext returns a context that starts reporting cancellation
// once Err has been called allow times.
func NewTrippingContext(allow int) *TrippingContext {
	// WithCancel gives a non-nil Done channel, which callers use to decide
	// whether polling Err is worthwhile at all.
	ctx, cancel := context.WithCancel(context.Background())
	return &TrippingContext{Context: ctx, cancel: cancel, allow: int64(allow)}
}

// Err counts the call and reports cancellation once the allowance is spent.
func (c *TrippingContext) Err() error {
	if c.polls.Add(1) > c.allow {
		// Close Done too, so callees that select on Done() and callees that
		// poll Err() observe the same cancellation point.
		c.cancel()
		return context.Canceled
	}
	return nil
}

// Polls returns how many times Err has been called.
func (c *TrippingContext) Polls() int { return int(c.polls.Load()) }

// PollsAfterTrip returns how many Err calls reported cancellation, counting
// the first. A callee that honours cancellation promptly stops after 1.
func (c *TrippingContext) PollsAfterTrip() int {
	if n := c.polls.Load() - c.allow; n > 0 {
		return int(n)
	}
	return 0
}
