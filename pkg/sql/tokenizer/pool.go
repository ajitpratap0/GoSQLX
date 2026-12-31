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
	"bytes"
	"math/bits"
	"sync"

	"github.com/ajitpratap0/GoSQLX/internal/alignedpool"
	"github.com/ajitpratap0/GoSQLX/internal/poolstats"
	"github.com/ajitpratap0/GoSQLX/pkg/metrics"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	sqldialect "github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// maxRetainedLitBuf is the largest litBuf capacity Reset keeps. A pooled
// tokenizer that scanned a huge escaped literal drops the buffer instead of
// holding it for later callers.
const maxRetainedLitBuf = 64 << 10

// maxRetainedComments is the largest Comments capacity (in entries, 64 bytes
// each, so 64 KiB) Reset keeps. A pooled tokenizer that collected more
// comments drops the slice instead of holding it for later callers.
const maxRetainedComments = 1024

// maxRetainedLineStarts is the largest lineStarts capacity (in entries, 8
// bytes each on 64-bit platforms, so 64 KiB) Reset keeps. A pooled tokenizer
// that scanned an input with many lines drops the slice instead of holding it
// for later callers; load re-grows it for the next large input.
const maxRetainedLineStarts = 8 << 10

// maxRetainedTokBuf is the largest scratch token slice capacity (in tokens,
// about 288 KiB at 72 B per token) Reset keeps, matching the parser's
// maxPooledTokenBuf. A larger slice is dropped so one huge query does not pin
// memory in the tokenizer pool.
const maxRetainedTokBuf = 4096

// tokenizerPool provides object pooling for Tokenizer instances.
// This dramatically reduces allocations in high-throughput scenarios.
//
// Performance Impact:
//   - 60-80% reduction in allocations
//   - 95%+ pool hit rate in production workloads
//   - Zero-allocation instance reuse when pool is warm
var tokenizerPool = alignedpool.New(func() any {
	t, err := New()
	if err != nil {
		panic("gosqlx: failed to initialize tokenizer pool: " + err.Error())
	}
	return t
})

// GetTokenizer retrieves a Tokenizer instance from the pool.
//
// This is the recommended way to obtain a Tokenizer for production use.
// The returned tokenizer is reset and ready for use.
//
// Thread Safety: Safe for concurrent calls from multiple goroutines.
// Each call returns a separate instance.
//
// Memory Management: Always pair with PutTokenizer() using defer to ensure
// the instance is returned to the pool, even if errors occur.
//
// Metrics: Records pool get operations for monitoring pool efficiency.
//
// Example:
//
//	tkz := tokenizer.GetTokenizer()
//	defer tokenizer.PutTokenizer(tkz)  // MANDATORY - ensures pool return
//
//	tokens, err := tkz.Tokenize([]byte(sql))
//	if err != nil {
//	    return err  // defer ensures PutTokenizer is called
//	}
//	// Process tokens...
//
// Performance: 95%+ hit rate means most calls reuse existing instances
// rather than allocating new ones, providing significant performance benefits.
func GetTokenizer() *Tokenizer {
	t := tokenizerPool.Get().(*Tokenizer)

	// Record pool metrics
	metrics.RecordPoolGet(true) // Assume from pool (New() creates if empty)
	poolstats.Tokenizer.Get()

	return t
}

// PutTokenizer returns a Tokenizer instance to the pool for reuse.
//
// This must be called after you're done with a Tokenizer obtained from
// GetTokenizer() to enable instance reuse and prevent memory leaks.
//
// The tokenizer is automatically reset before being returned to the pool,
// clearing all state including input references, positions, and debug loggers.
//
// Thread Safety: Safe for concurrent calls from multiple goroutines.
//
// Best Practice: Always use with defer immediately after GetTokenizer():
//
//	tkz := tokenizer.GetTokenizer()
//	defer tokenizer.PutTokenizer(tkz)  // MANDATORY
//
// Nil Safety: Safely ignores nil tokenizers (no-op).
//
// Metrics: Records pool put operations for monitoring pool efficiency.
//
// State Reset:
//   - Input reference cleared (enables GC of SQL bytes)
//   - Position tracking reset to initial state
//   - Line tracking cleared; capacity preserved up to 8192 entries (64 KiB), a larger slice is dropped
//   - Debug logger cleared
//   - Dialect restored to the default (PostgreSQL) so a configured dialect
//     does not leak to the next caller
func PutTokenizer(t *Tokenizer) {
	if t != nil {
		t.Reset()

		// Restore the default dialect so a pooled tokenizer never leaks a
		// configured dialect to a later caller. This is done here (at the pool
		// boundary) rather than in Reset, which also runs at the start of every
		// Tokenize call where the configured dialect must persist. The dialect
		// is a plain field, so restoring it is a single assignment.
		t.dialect = keywords.DialectPostgreSQL
		t.postgresOperators = false
		t.strEscape = sqldialect.StringEscapeStrict
		t.legacyBigQuery = false
		// The logger is configuration like the dialect, so it is cleared here
		// for the same reason.
		t.traceToken = nil
		t.keepExecComments = false
		t.legacyLexing = false
		t.host = 0

		tokenizerPool.Put(t)

		// Record pool return
		metrics.RecordPoolPut()
		poolstats.Tokenizer.Put()
	}
}

// Reset clears a Tokenizer's state for reuse while preserving allocated memory.
//
// This method is called automatically by PutTokenizer() and generally should
// not be called directly by users. It's exposed for advanced use cases where
// you want to reuse a tokenizer instance without going through the pool.
//
// Memory Optimization:
//   - Clears input references (input, src and the current Word chunk), so a
//     pooled tokenizer does not keep the previous SQL alive
//   - Zeroes the used Comments entries and truncates the slice (capacity is
//     preserved up to 1024 entries; a larger slice is dropped). Comments is
//     therefore valid only until the next Tokenize, Reset or PutTokenizer;
//     copy it first if it must outlive those
//   - Resets position tracking to initial values
//   - Preserves lineStarts capacity up to 8192 entries (avoids reallocation); a larger slice is dropped
//
// State After Reset:
//   - pos: Line 1, Column 0, Index 0
//   - lineStarts: [0], capacity preserved up to 8192 entries, or a fresh 16-entry slice when it was larger
//   - input: nil, src: "" (ready for new input)
//   - Word chunk: nil (Words already returned stay valid; the chunk is never reused)
//   - litBuf (slow-path literal scratch): zeroed and truncated, or dropped
//     above 64 KiB
//   - Comments: length 0, previously used entries zeroed, or nil when its
//     capacity exceeded 1024 entries
//   - dialect: preserved (Reset also runs at the start of every
//     Tokenize call, so the configured dialect must persist; the pool restores
//     the default dialect in PutTokenizer instead)
//   - logger: preserved, like the dialect; PutTokenizer clears it
//   - position column cursor: invalidated
//
// Performance: By preserving slice capacity, subsequent Tokenize() calls
// avoid reallocation of lineStarts for similarly-sized inputs, up to the
// retention caps above.
func (t *Tokenizer) Reset() {
	// Clear input references to allow garbage collection. The Word chunk is
	// dropped, never truncated: its elements belong to tokens already
	// returned to callers.
	t.input = nil
	t.src = ""
	t.wordChunk = nil
	t.wordHint = 0

	// litBuf contents never escape (slow paths copy them out with String),
	// but truncating alone would leave the previous request's decoded
	// literal text in pooled memory. Zero the whole backing array (every
	// slow reader restarts at offset 0, so earlier literals of the same call
	// may lie beyond the current length); drop an oversized buffer. The
	// clear is free for tokenizers that never took a slow path (cap 0).
	if t.litBuf.Cap() > maxRetainedLitBuf {
		t.litBuf = bytes.Buffer{}
	} else {
		t.litBuf.Reset()
		b := t.litBuf.Bytes()
		clear(b[:cap(b)])
	}

	// Reset position tracking
	t.pos = NewPosition(1, 0)
	t.postgresSignsEnd = 0

	// Keep the lineStarts backing array for reuse up to maxRetainedLineStarts
	// entries; a larger one (an input with many lines) is dropped so the pool
	// does not hold it for later callers.
	if c := cap(t.lineStarts); c > 0 && c <= maxRetainedLineStarts {
		t.lineStarts = append(t.lineStarts[:0], 0)
	} else {
		t.lineStarts = make([]int, 1, 16) // Start with reasonable capacity
	}

	t.line = 0

	// Invalidate the toSQLPosition line hint: it is only valid for the
	// input and lineStarts it was built on.
	t.posCacheLine = 0
	t.curLi, t.curLS, t.nextLS = 0, 0, 0
	t.tokStart = models.Location{}
	t.inlLine, t.inlScan, t.inlCode = 0, 0, false

	// Don't reset the dialect or the logger here: Reset also runs at the start
	// of every Tokenize call, where both must persist across calls.
	// PutTokenizer restores them at the pool boundary.

	// Zero the used Comments (their Text is a substring of the previous
	// input, which would otherwise stay pinned by the pooled tokenizer) and
	// reset the length, preserving capacity. Elements beyond len are already
	// zero from earlier Resets. A slice grown past maxRetainedComments is
	// dropped instead, so a pooled tokenizer does not hold a large backing
	// array for later callers.
	if cap(t.Comments) > maxRetainedComments {
		t.Comments = nil
	} else {
		clear(t.Comments)
		t.Comments = t.Comments[:0]
	}
	t.emitted = 0

	// Executable comments, like Comments, hold substrings of the previous
	// input.
	clear(t.ExecutableComments)
	t.ExecutableComments = t.ExecutableComments[:0]
	t.inExec = false
	t.execStart = 0

	// Zero the scratch tokens and the Words handed out from the scratch slab
	// (their strings belong to the previous input) and keep the backing
	// arrays unless they have grown large. A large one that fits the shared
	// caps goes, zeroed, to the shared pool for the next large script on any
	// tokenizer; a larger one is dropped.
	switch c := cap(t.tokBuf); {
	case c <= maxRetainedTokBuf:
		clear(t.tokBuf)
		t.tokBuf = t.tokBuf[:0]
	case c <= maxSharedTokBuf:
		clear(t.tokBuf)
		putSharedTokBuf(t.tokBuf[:0])
		t.tokBuf = nil
	default:
		t.tokBuf = nil
	}
	clear(t.wordSlab[:t.wordSlabUsed])
	t.wordSlabUsed = 0
	if cap(t.wordSlab) > maxRetainedWordSlab {
		// useWordSlab only borrows slabs this large from sharedWordSlabs, and
		// never above maxSharedWordSlab.
		putSharedWordSlab(t.wordSlab[:0])
		t.wordSlab = nil
	}
}

// maxSharedTokBuf is the largest scratch token slice capacity (in tokens,
// about 4.5 MiB at 72 B per token) that Reset hands to sharedTokBufs instead
// of dropping. Scratch calls whose estimate exceeds maxRetainedTokBuf borrow
// from it, so a stream of scripts larger than about 25 KB reuses one buffer
// instead of allocating and zeroing a new multi-megabyte slice per call.
const maxSharedTokBuf = 64 << 10

// maxSharedWordSlab is the largest Word slab (in Words, 32 B each on 64-bit
// platforms, so 2 MiB) shared through sharedWordSlabs.
const maxSharedWordSlab = 64 << 10

// sharedClasses is the number of power-of-two size classes of the shared
// pools: class c holds slabs whose capacity is at least 1<<c and below 2<<c,
// and the largest shared capacity is 64<<10 (class 16).
const sharedClasses = 17

// sharedTokBufs and sharedWordSlabs hold the large scratch buffers that
// outgrew the per-tokenizer retention caps, as *[]T with length 0 and every
// element zero (the tokBuf and wordSlab invariants), so a slab taken from
// them never keeps a previous caller's SQL alive. They are sync.Pools, one per
// size class, so a request never pops a slab that is too small only to put it
// back (which would make alternating script sizes allocate on every call). The
// garbage collector empties them when idle, so they need no size bound.
var (
	sharedTokBufs   [sharedClasses]sync.Pool
	sharedWordSlabs [sharedClasses]sync.Pool
)

// putClass is the class a slab of capacity c is filed under: the largest class
// whose minimum capacity c still meets.
func putClass(c int) int { return bits.Len(uint(c)) - 1 }

// takeClass is the smallest class whose every slab has capacity of at least n.
func takeClass(n int) int { return bits.Len(uint(n - 1)) }

// putSharedTokBuf adds buf, which must have length 0, be all zero up to its
// capacity and fit maxSharedTokBuf, to sharedTokBufs.
func putSharedTokBuf(buf []models.TokenWithSpan) {
	if cap(buf) == 0 {
		return
	}
	sharedTokBufs[putClass(cap(buf))].Put(&buf)
}

// takeSharedTokBuf returns an empty, all-zero token slice with capacity of at
// least n for a scratch call, borrowed from sharedTokBufs when one of a large
// enough class is pooled and freshly allocated otherwise. n must exceed
// maxRetainedTokBuf.
func takeSharedTokBuf(n int) []models.TokenWithSpan {
	cl := takeClass(n)
	if cl >= sharedClasses {
		return make([]models.TokenWithSpan, 0, n)
	}
	if p, ok := sharedTokBufs[cl].Get().(*[]models.TokenWithSpan); ok {
		return (*p)[:0]
	}
	// Round up to the class size so the slab is reusable by every request of
	// its class.
	return make([]models.TokenWithSpan, 0, 1<<cl)
}

// putSharedWordSlab adds slab, which must have length 0, be all zero up to
// its capacity and fit maxSharedWordSlab, to sharedWordSlabs.
func putSharedWordSlab(slab []models.Word) {
	if cap(slab) == 0 {
		return
	}
	sharedWordSlabs[putClass(cap(slab))].Put(&slab)
}

// takeSharedWordSlab is takeSharedTokBuf for Word slabs. n must exceed
// maxRetainedWordSlab.
func takeSharedWordSlab(n int) []models.Word {
	cl := takeClass(n)
	if cl >= sharedClasses {
		return make([]models.Word, 0, n)
	}
	if p, ok := sharedWordSlabs[cl].Get().(*[]models.Word); ok {
		return (*p)[:0]
	}
	return make([]models.Word, 0, 1<<cl)
}
