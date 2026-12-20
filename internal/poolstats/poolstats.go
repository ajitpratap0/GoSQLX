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

// Package poolstats holds the precreated, cache-line padded counters for the
// three standard pools (tokenizer, parser, ast). Counters count only while
// metrics are enabled. The typed API inlines at every call site, with no lock,
// map lookup or string hash. pkg/metrics exposes the counters through
// GetPoolStats and ResetPoolStats.
package poolstats

import (
	"sync/atomic"

	"github.com/ajitpratap0/GoSQLX/internal/alignedpool"
	"github.com/ajitpratap0/GoSQLX/internal/metricsgate"
)

// Counter is a Get/Put counter pair. Gets and puts happen at different points
// of an operation, so each count has a padded line of its own, and the
// leading padding keeps whatever the linker places before a Counter off the
// gets line: neither the three standard pools nor a pool's own gets and puts
// ever false-share. The padding unit is alignedpool.LineSize (128 bytes),
// which covers the 128-byte lines of Apple M-series cores and the
// adjacent-line prefetcher pairs on amd64.
type Counter struct {
	_    [alignedpool.LineSize]byte
	gets atomic.Int64
	_    [alignedpool.LineSize - 8]byte
	puts atomic.Int64
	_    [alignedpool.LineSize - 8]byte
}

// Get records one Get() only while metrics are enabled and returns the new total.
// It returns 0 without recording anything when metrics are disabled.
func (c *Counter) Get() int64 {
	if !metricsgate.Enabled() {
		return 0
	}
	return c.getSlow()
}

// getSlow is kept out of line so the locked add stays out of every inlined
// call site; only the enabled path pays the call and the locked add.
//
//go:noinline
func (c *Counter) getSlow() int64 { return c.gets.Add(1) }

// Put records one Put() only while metrics are enabled and returns the new total.
// It returns 0 without recording anything when metrics are disabled.
func (c *Counter) Put() int64 {
	if !metricsgate.Enabled() {
		return 0
	}
	return c.putSlow()
}

//go:noinline
func (c *Counter) putSlow() int64 { return c.puts.Add(1) }

// Load returns the current gets and puts.
func (c *Counter) Load() (gets, puts int64) { return c.gets.Load(), c.puts.Load() }

// Reset zeroes both counters in place.
func (c *Counter) Reset() {
	c.gets.Store(0)
	c.puts.Store(0)
}

// The standard pool counters. They are never replaced.
var (
	Tokenizer Counter
	Parser    Counter
	AST       Counter
)

// ByName returns the counter for a standard pool name, or nil.
func ByName(name string) *Counter {
	switch name {
	case "tokenizer":
		return &Tokenizer
	case "parser":
		return &Parser
	case "ast":
		return &AST
	}
	return nil
}
