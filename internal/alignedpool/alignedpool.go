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

// Package alignedpool allocates a sync.Pool on its own cache line.
//
// A package-level sync.Pool lands wherever the linker places it in the data
// section, so an unrelated change elsewhere in the binary can move a hot pool
// from a line boundary to a position where it straddles two lines (#956).
// New allocates the pool on the heap in a block exactly LineSize bytes long.
// The allocator places objects of that size class at multiples of their size
// from a page-aligned span base, so the pool starts on a LineSize boundary and
// nothing else shares its line, whatever the rest of the binary looks like.
// TestNewIsLineAligned guards that allocator property.
package alignedpool

import (
	"sync"
	"unsafe"
)

// LineSize is the alignment and footprint of each pool block. 128 bytes covers
// the 128-byte lines of Apple M-series cores and the adjacent-line prefetcher
// pairs on amd64, at a cost of under 100 bytes per pool.
const LineSize = 128

type block struct {
	pool sync.Pool
	_    [LineSize - unsafe.Sizeof(sync.Pool{})]byte
}

// New returns a sync.Pool with the given New function that starts on a
// LineSize boundary and has the rest of that line to itself. Use it for
// package-level pools on hot paths; it is called once per pool at init.
func New(newFn func() any) *sync.Pool {
	b := new(block)
	b.pool.New = newFn
	return &b.pool
}

// Aligned reports whether p starts on a LineSize boundary. Tests use it to
// guard the pools that callers expect New to have aligned.
func Aligned(p *sync.Pool) bool {
	return uintptr(unsafe.Pointer(p))%LineSize == 0
}
