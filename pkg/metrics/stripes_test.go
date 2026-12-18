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

package metrics

import (
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"
)

// TestOpStripeLayout guards the layout the striping relies on: one stripe per
// cache line, the stripe array starting on a line boundary, and the read-mostly
// fields of Metrics kept off the lines of the rarely written counters. It uses
// reflect, which reports sizes and offsets without the unsafe package.
func TestOpStripeLayout(t *testing.T) {
	const line = uintptr(lineSize)
	if got := reflect.TypeFor[opStripe]().Size(); got != line {
		t.Fatalf("opStripe size = %d, want %d (one line)", got, line)
	}
	if addr := reflect.ValueOf(globalMetrics.ops).Pointer(); addr%line != 0 {
		t.Fatalf("stripe array at %#x is not %d-byte aligned", addr, line)
	}
	mt := reflect.TypeFor[Metrics]()
	field := func(name string) reflect.StructField {
		for f := range mt.Fields() {
			if f.Name == name {
				return f
			}
		}
		t.Fatalf("Metrics has no field %q", name)
		return reflect.StructField{}
	}
	offset := func(name string) uintptr { return field(name).Offset }
	if off := offset("ops"); off < line {
		t.Errorf("ops offset = %d, want at least %d bytes of leading padding", off, line)
	}
	hotEnd := offset("maxQuerySize") + 8
	if gap := offset("tokenizeErrors") - hotEnd; gap < line-8 {
		t.Errorf("hot group to cold group gap = %d, want at least %d", gap, line-8)
	}
	st := field("startTime")
	if trailing := mt.Size() - (st.Offset + st.Type.Size()); trailing < line {
		t.Errorf("trailing padding = %d, want at least %d", trailing, line)
	}
}

// TestLeaseStripeInRange checks that leased stripes always belong to the
// global stripe array, however many goroutines lease at once.
func TestLeaseStripeInRange(t *testing.T) {
	c := globalMetrics.ops
	base := reflect.ValueOf(c).Pointer()
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			st := leaseStripe()
			defer releaseStripe(st)
			s := reflect.ValueOf(st).Pointer()
			if s < base || s >= base+uintptr(opStripes)*uintptr(lineSize) || (s-base)%uintptr(lineSize) != 0 {
				t.Errorf("stripe %#x outside the array at %#x", s, base)
			}
		})
	}
	wg.Wait()
}

// TestLeaseStripeSpreadsConcurrentHolders holds many leases at once, as
// goroutines running in parallel do, and requires that they get distinct
// stripes (the pool's New assigns them round-robin), so concurrent goroutines
// do not pile onto one line.
func TestLeaseStripeSpreadsConcurrentHolders(t *testing.T) {
	const holders = opStripes
	leased := make([]*opStripe, holders)
	seen := make(map[*opStripe]bool, holders)
	for i := range leased {
		leased[i] = leaseStripe()
		seen[leased[i]] = true
	}
	for _, st := range leased {
		releaseStripe(st)
	}
	// Held simultaneously, no lease can come from another holder's slot, so
	// each is either freshly assigned (distinct) or a stripe cached by an
	// earlier test; allow for the latter but require real spread.
	if len(seen) < holders/2 {
		t.Errorf("%d simultaneous leases landed on only %d stripes", holders, len(seen))
	}
}

// TestLastOperationTimeFollowsMonotonicOrder simulates a wall-clock step
// backwards: the stripe holding the later operation (greater monotonic reading)
// has the earlier wall time. The reported latest operation must be that later
// one, not the numerically greatest wall-clock value.
func TestLastOperationTimeFollowsMonotonicOrder(t *testing.T) {
	var c opCounters
	const stale, stepped = int64(2_000_000_000), int64(1_000_000_000)
	c[3].lastTokenizeTime.Store(stale)
	c[3].lastTokenizeMono.Store(10)
	c[40].lastTokenizeTime.Store(stepped) // later operation, clock stepped back
	c[40].lastTokenizeMono.Store(20)
	c[7].lastParseTime.Store(stale)
	c[7].lastParseMono.Store(5)
	c[9].lastParseTime.Store(stepped)
	c[9].lastParseMono.Store(6)

	got := c.load()
	if got.lastTokenizeTime != stepped || got.lastParseTime != stepped {
		t.Errorf("latest = tokenize %d, parse %d, want both %d", got.lastTokenizeTime, got.lastParseTime, stepped)
	}
	c.reset()
	if got := c.load(); got.lastTokenizeTime != 0 || got.lastParseTime != 0 {
		t.Errorf("after reset latest = %+v, want zero", got)
	}
}

// TestStripedRecordExactTotals records from many goroutines with distinct
// durations, sizes and statement counts and checks that GetStats reports the
// exact sums, extremes and latest timestamp, as the unstriped counters did.
// The exact extremes also guard the compare-and-swap min/max updates: with a
// plain Load-then-Store, concurrent goroutines could overwrite a new extreme.
func TestStripedRecordExactTotals(t *testing.T) {
	Reset()
	Enable()
	t.Cleanup(func() {
		Disable()
		Reset()
	})

	const goroutines, per = 16, 400
	before := time.Now()
	var wg sync.WaitGroup
	for g := range goroutines {
		wg.Go(func() {
			for i := range per {
				size := 10 + g*per + i // distinct sizes: 10 .. 10+goroutines*per-1
				var err error
				if i%10 == 0 {
					err = errors.New("plain error")
				}
				RecordPoolGet(i%4 != 0)
				RecordTokenization(time.Duration(size), size, err)
				RecordParse(time.Duration(2*size), g+1, err)
				RecordPoolPut()
			}
		})
	}
	wg.Wait()
	after := time.Now()

	const ops = goroutines * per
	var wantBytes, wantStmts int64
	for g := range goroutines {
		for i := range per {
			wantBytes += int64(10 + g*per + i)
		}
		wantStmts += int64(per * (g + 1))
	}
	s := GetStats()
	check := func(name string, got, want int64) {
		t.Helper()
		CheckInt64(t, name, got, want)
	}
	check("TokenizeOperations", s.TokenizeOperations, ops)
	check("TokenizeErrors", s.TokenizeErrors, ops/10)
	check("ParseOperations", s.ParseOperations, ops)
	check("ParseErrors", s.ParseErrors, ops/10)
	check("StatementsCreated", s.StatementsCreated, wantStmts)
	check("TotalBytesProcessed", s.TotalBytesProcessed, wantBytes)
	check("AverageTokenizeDuration", int64(s.AverageTokenizeDuration), wantBytes/ops)
	check("AverageParseDuration", int64(s.AverageParseDuration), 2*wantBytes/ops)
	check("PoolGets", s.PoolGets, ops)
	check("PoolPuts", s.PoolPuts, ops)
	check("PoolBalance", s.PoolBalance, 0)
	check("MinQuerySize", s.MinQuerySize, 10)
	check("MaxQuerySize", s.MaxQuerySize, 10+ops-1)
	if s.PoolMissRate != 0.25 {
		t.Errorf("PoolMissRate = %v, want 0.25", s.PoolMissRate)
	}
	if s.ErrorsByType[string(errorBucketUnknown)] != ops/10 || s.ErrorsByType["parse:"+string(errorBucketUnknown)] != ops/10 {
		t.Errorf("ErrorsByType = %v, want %d in each unknown bucket", s.ErrorsByType, ops/10)
	}
	CheckLastOperation(t, s.LastOperationTime, before, after)

	Reset()
	s = GetStats()
	if s.TokenizeOperations != 0 || s.ParseOperations != 0 || s.PoolGets != 0 || s.PoolPuts != 0 ||
		s.TotalBytesProcessed != 0 || s.StatementsCreated != 0 || !s.LastOperationTime.IsZero() || s.MinQuerySize != -1 {
		t.Errorf("Reset left striped counters set: %+v", s)
	}
}

// TestQuerySizeExtremesConcurrent makes nearly every record a new minimum or
// maximum, from several goroutines at once, so that a lost min/max update would
// show. Each goroutine walks outward from the middle on interleaved values; the
// final extremes must be the global ones.
func TestQuerySizeExtremesConcurrent(t *testing.T) {
	Reset()
	Enable()
	t.Cleanup(func() {
		Disable()
		Reset()
	})

	const goroutines, per, mid = 8, 2000, 1 << 20
	var wg sync.WaitGroup
	for g := range goroutines {
		wg.Go(func() {
			for i := range per {
				step := i*goroutines + g + 1
				RecordTokenization(0, mid-step, nil)
				RecordTokenization(0, mid+step, nil)
			}
		})
	}
	wg.Wait()

	const reach = per * goroutines
	s := GetStats()
	if s.MinQuerySize != mid-reach || s.MaxQuerySize != mid+reach {
		t.Errorf("query size range = [%d, %d], want [%d, %d]", s.MinQuerySize, s.MaxQuerySize, mid-reach, mid+reach)
	}
}
