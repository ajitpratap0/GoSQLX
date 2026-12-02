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

package alignedpool

import (
	"sync"
	"testing"
	"unsafe"
)

func TestBlockFillsOneLine(t *testing.T) {
	if got := unsafe.Sizeof(block{}); got != LineSize {
		t.Fatalf("block size = %d, want %d", got, LineSize)
	}
}

// TestNewIsLineAligned guards the allocator property New relies on: a
// LineSize-byte object starts on a LineSize boundary. Many allocations make a
// runtime change that breaks it fail here rather than silently in benchmarks.
func TestNewIsLineAligned(t *testing.T) {
	pools := make([]*sync.Pool, 0, 1000)
	for i := 0; i < cap(pools); i++ {
		p := New(func() any { return new(int) })
		if !Aligned(p) {
			t.Fatalf("pool %d at %p is not %d-byte aligned", i, p, LineSize)
		}
		pools = append(pools, p)
	}
	for i, p := range pools {
		v, ok := p.Get().(*int)
		if !ok || v == nil {
			t.Fatalf("pool %d: Get returned %T, want *int from New", i, v)
		}
		p.Put(v)
	}
}
