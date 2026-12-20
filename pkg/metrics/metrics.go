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

// Package metrics provides production-grade performance monitoring and observability
// for GoSQLX operations. It enables real-time tracking of tokenization, parsing,
// and object pool performance with race-free atomic operations.
//
// # Overview
//
// The metrics package collects comprehensive runtime statistics including:
//   - Tokenization and parsing operation counts and timings
//   - Error rates and categorization by error type
//   - Object pool efficiency (AST, tokenizer, statement, expression pools)
//   - Query size distribution (min, max, average)
//   - Operations per second throughput
//   - Pool hit rates and memory efficiency
//
// All metric operations are thread-safe using atomic operations, making them
// suitable for high-concurrency production environments.
//
// # Basic Usage
//
// Enable metrics collection:
//
//	import "github.com/ajitpratap0/GoSQLX/pkg/metrics"
//
//	// Enable metrics tracking
//	metrics.Enable()
//	defer metrics.Disable()
//
//	// Perform operations (metrics automatically collected)
//	// ...
//
//	// Retrieve statistics
//	stats := metrics.GetStats()
//	fmt.Printf("Operations: %d\n", stats.TokenizeOperations)
//	fmt.Printf("Error rate: %.2f%%\n", stats.TokenizeErrorRate*100)
//	fmt.Printf("Avg duration: %v\n", stats.AverageTokenizeDuration)
//
// # Tokenization Metrics
//
// Track tokenizer performance:
//
//	import "time"
//
//	start := time.Now()
//	tokens, err := tokenizer.Tokenize(sqlBytes)
//	duration := time.Since(start)
//
//	metrics.RecordTokenization(duration, len(sqlBytes), err)
//
// # Parser Metrics
//
// Track parser performance:
//
//	start := time.Now()
//	ast, err := parser.Parse(tokens)
//	duration := time.Since(start)
//
//	statementCount := len(ast.Statements)
//	metrics.RecordParse(duration, statementCount, err)
//
// # Object Pool Metrics
//
// Track pool efficiency:
//
//	// Tokenizer pool
//	tkz := tokenizer.GetTokenizer()
//	metrics.RecordPoolGet(true) // true = from pool, false = new allocation
//	defer func() {
//	    tokenizer.PutTokenizer(tkz)
//	    metrics.RecordPoolPut()
//	}()
//
//	// AST pool
//	ast := ast.NewAST()
//	metrics.RecordASTPoolGet()
//	defer func() {
//	    ast.ReleaseAST(ast)
//	    metrics.RecordASTPoolPut()
//	}()
//
// # Retrieving Statistics
//
// Get comprehensive performance statistics:
//
//	stats := metrics.GetStats()
//
//	// Tokenization performance
//	fmt.Printf("Tokenize ops/sec: %.0f\n", stats.TokenizeOperationsPerSecond)
//	fmt.Printf("Avg tokenize time: %v\n", stats.AverageTokenizeDuration)
//	fmt.Printf("Tokenize error rate: %.2f%%\n", stats.TokenizeErrorRate*100)
//
//	// Parser performance
//	fmt.Printf("Parse ops/sec: %.0f\n", stats.ParseOperationsPerSecond)
//	fmt.Printf("Avg parse time: %v\n", stats.AverageParseDuration)
//	fmt.Printf("Statements created: %d\n", stats.StatementsCreated)
//
//	// Pool efficiency
//	fmt.Printf("Pool hit rate: %.1f%%\n", (1-stats.PoolMissRate)*100)
//	fmt.Printf("AST pool balance: %d\n", stats.ASTPoolBalance)
//
//	// Query size metrics
//	fmt.Printf("Query size range: %d - %d bytes\n", stats.MinQuerySize, stats.MaxQuerySize)
//	fmt.Printf("Avg query size: %.0f bytes\n", stats.AverageQuerySize)
//	fmt.Printf("Total processed: %d bytes\n", stats.TotalBytesProcessed)
//
// # Error Tracking
//
// View error breakdown by type:
//
//	stats := metrics.GetStats()
//	if len(stats.ErrorsByType) > 0 {
//	    fmt.Println("Errors by type:")
//	    for errorType, count := range stats.ErrorsByType {
//	        fmt.Printf("  %s: %d\n", errorType, count)
//	    }
//	}
//
// # Production Monitoring
//
// Integrate with monitoring systems:
//
//	import "time"
//
//	// Periodic stats reporting
//	ticker := time.NewTicker(30 * time.Second)
//	go func() {
//	    for range ticker.C {
//	        stats := metrics.GetStats()
//
//	        // Export to Prometheus, DataDog, etc.
//	        prometheusGauge.Set(stats.TokenizeOperationsPerSecond)
//	        prometheusGauge.Set(stats.PoolMissRate)
//	        prometheusCounter.Add(float64(stats.TokenizeOperations))
//
//	        // Alert on high error rates
//	        if stats.TokenizeErrorRate > 0.05 {
//	            log.Printf("WARNING: High tokenize error rate: %.2f%%",
//	                stats.TokenizeErrorRate*100)
//	        }
//
//	        // Monitor pool efficiency
//	        if stats.PoolMissRate > 0.2 {
//	            log.Printf("WARNING: Low pool hit rate: %.1f%%",
//	                (1-stats.PoolMissRate)*100)
//	        }
//	    }
//	}()
//
// # Pool Efficiency Monitoring
//
// Track all pool types:
//
//	stats := metrics.GetStats()
//
//	// Tokenizer pool
//	fmt.Printf("Tokenizer pool gets: %d, puts: %d, balance: %d\n",
//	    stats.PoolGets, stats.PoolPuts, stats.PoolBalance)
//	fmt.Printf("Tokenizer pool miss rate: %.1f%%\n", stats.PoolMissRate*100)
//
//	// AST pool
//	fmt.Printf("AST pool gets: %d, puts: %d, balance: %d\n",
//	    stats.ASTPoolGets, stats.ASTPoolPuts, stats.ASTPoolBalance)
//
//	// Statement pool
//	fmt.Printf("Statement pool gets: %d, puts: %d, balance: %d\n",
//	    stats.StmtPoolGets, stats.StmtPoolPuts, stats.StmtPoolBalance)
//
//	// Expression pool
//	fmt.Printf("Expression pool gets: %d, puts: %d, balance: %d\n",
//	    stats.ExprPoolGets, stats.ExprPoolPuts, stats.ExprPoolBalance)
//
// # Resetting Metrics
//
// Reset all metrics (useful for testing or service restart):
//
//	metrics.Reset()
//	fmt.Println("All metrics reset to zero")
//
// # Performance Impact
//
// The metrics package uses atomic operations for lock-free performance tracking.
// When disabled, all recording functions return immediately with minimal overhead.
// When enabled, the overhead per operation is typically < 100ns.
//
// # Thread Safety
//
// All functions in this package are safe for concurrent use from multiple
// goroutines. The package has been validated to be race-free under high
// concurrency (20,000+ concurrent operations tested).
//
// # JSON Serialization
//
// The Stats struct supports JSON marshaling for easy integration with
// monitoring and logging systems:
//
//	stats := metrics.GetStats()
//	jsonData, err := json.MarshalIndent(stats, "", "  ")
//	if err != nil {
//	    log.Fatal(err)
//	}
//	fmt.Println(string(jsonData))
//
// # Version
//
// This package is part of GoSQLX v1.6.0 and is production-ready for enterprise use.
package metrics

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/ajitpratap0/GoSQLX/internal/alignedpool"
	"github.com/ajitpratap0/GoSQLX/internal/metricsgate"
	sqlerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
)

// errorBucket is the fallback key used when an error has no structured
// ErrorCode. It ensures the cardinality of ErrorsByType is bounded and
// prevents unique err.Error() strings from inflating memory usage.
const errorBucketUnknown sqlerrors.ErrorCode = "E_UNKNOWN"

// knownErrorCodes is the fixed set of ErrorCode buckets tracked by the
// metrics package. Tracking by ErrorCode instead of err.Error() bounds the
// cardinality of the error map to a small, known set — closing a memory
// DoS vector where pathological inputs produced unique error strings.
//
// Any structured error whose Code is present in this slice goes into its
// own bucket; all other errors are aggregated into errorBucketUnknown.
var knownErrorCodes = []sqlerrors.ErrorCode{
	// E1xxx: Tokenizer errors
	sqlerrors.ErrCodeUnexpectedChar,
	sqlerrors.ErrCodeUnterminatedString,
	sqlerrors.ErrCodeInvalidNumber,
	sqlerrors.ErrCodeInvalidOperator,
	sqlerrors.ErrCodeInvalidIdentifier,
	sqlerrors.ErrCodeInputTooLarge,
	sqlerrors.ErrCodeTokenLimitReached,
	sqlerrors.ErrCodeTokenizerPanic,
	sqlerrors.ErrCodeUnterminatedBlockComment,

	// E2xxx: Parser syntax errors
	sqlerrors.ErrCodeUnexpectedToken,
	sqlerrors.ErrCodeExpectedToken,
	sqlerrors.ErrCodeMissingClause,
	sqlerrors.ErrCodeInvalidSyntax,
	sqlerrors.ErrCodeIncompleteStatement,
	sqlerrors.ErrCodeInvalidExpression,
	sqlerrors.ErrCodeRecursionDepthLimit,
	sqlerrors.ErrCodeUnsupportedDataType,
	sqlerrors.ErrCodeUnsupportedConstraint,
	sqlerrors.ErrCodeUnsupportedJoin,
	sqlerrors.ErrCodeInvalidCTE,
	sqlerrors.ErrCodeInvalidSetOperation,

	// E3xxx: Semantic errors
	sqlerrors.ErrCodeUndefinedTable,
	sqlerrors.ErrCodeUndefinedColumn,
	sqlerrors.ErrCodeTypeMismatch,
	sqlerrors.ErrCodeAmbiguousColumn,

	// E4xxx: Unsupported features
	sqlerrors.ErrCodeUnsupportedFeature,
	sqlerrors.ErrCodeUnsupportedDialect,
}

// errorCodeCounters holds per-bucket atomic counters for structured error
// codes. Buckets are fixed at init time from knownErrorCodes; a single
// additional bucket (errorBucketUnknown) captures any unstructured error
// (e.g. fmt.Errorf, stdlib errors). This design:
//   - Bounds memory growth to O(len(knownErrorCodes)+1) regardless of input
//   - Eliminates write-lock contention on hot error paths
//   - Removes the deep map copy from GetStats()
type errorCodeCounters struct {
	// tokenizeByCode and parseByCode are keyed by ErrorCode string. The
	// underlying map is allocated once at package init and never mutated
	// after that — values are *atomic.Int64 and updated lock-free.
	tokenizeByCode map[sqlerrors.ErrorCode]*atomic.Int64
	parseByCode    map[sqlerrors.ErrorCode]*atomic.Int64
}

// newErrorCodeCounters constructs the fixed bucket table. Called exactly
// once during package initialization.
func newErrorCodeCounters() *errorCodeCounters {
	tc := make(map[sqlerrors.ErrorCode]*atomic.Int64, len(knownErrorCodes)+1)
	pc := make(map[sqlerrors.ErrorCode]*atomic.Int64, len(knownErrorCodes)+1)
	for _, code := range knownErrorCodes {
		tc[code] = new(atomic.Int64)
		pc[code] = new(atomic.Int64)
	}
	tc[errorBucketUnknown] = new(atomic.Int64)
	pc[errorBucketUnknown] = new(atomic.Int64)
	return &errorCodeCounters{
		tokenizeByCode: tc,
		parseByCode:    pc,
	}
}

// recordTokenizeError increments the bucket for the given error. If the
// error is not a structured *sqlerrors.Error, it falls back to the
// errorBucketUnknown bucket. Lock-free.
func (c *errorCodeCounters) recordTokenizeError(err error) {
	code := sqlerrors.GetCode(err)
	if counter, ok := c.tokenizeByCode[code]; ok {
		counter.Add(1)
		return
	}
	c.tokenizeByCode[errorBucketUnknown].Add(1)
}

// recordParseError increments the bucket for the given error. See
// recordTokenizeError for details.
func (c *errorCodeCounters) recordParseError(err error) {
	code := sqlerrors.GetCode(err)
	if counter, ok := c.parseByCode[code]; ok {
		counter.Add(1)
		return
	}
	c.parseByCode[errorBucketUnknown].Add(1)
}

// snapshot returns a map[string]int64 of non-zero counters, preserving
// the legacy Stats.ErrorsByType shape. Parser errors are prefixed with
// "parse:" to match the historical key format.
func (c *errorCodeCounters) snapshot() map[string]int64 {
	// Pre-size for worst case: every bucket has a non-zero value.
	out := make(map[string]int64, 2*(len(knownErrorCodes)+1))
	for code, counter := range c.tokenizeByCode {
		if v := counter.Load(); v > 0 {
			out[string(code)] = v
		}
	}
	for code, counter := range c.parseByCode {
		if v := counter.Load(); v > 0 {
			out["parse:"+string(code)] = v
		}
	}
	return out
}

// reset zeros every bucket without reallocating the map.
func (c *errorCodeCounters) reset() {
	for _, counter := range c.tokenizeByCode {
		counter.Store(0)
	}
	for _, counter := range c.parseByCode {
		counter.Store(0)
	}
}

// lineSize is the padding unit that keeps independently written counters off
// each other's cache lines: 128 bytes covers the 128-byte lines of Apple
// M-series cores and the adjacent-line prefetcher pairs on amd64.
const lineSize = alignedpool.LineSize

// opStripeBits sets the number of opStripes (1<<opStripeBits). Sixty-four
// stripes give each P its own line up to 64 Ps, for 8 KiB of counters.
const (
	opStripeBits = 6
	opStripes    = 1 << opStripeBits
)

// opStripe holds one stripe of the counters that every tokenize, parse and
// tokenizer-pool operation updates. Each operation leases a stripe for the
// duration of its updates (see leaseStripe), so concurrent goroutines update
// different cache lines instead of all contending for one shared line. Readers
// sum the stripes (and take the latest timestamp), so every total is exact.
//
// The struct is exactly lineSize bytes, and opCounters is heap allocated in a
// size class that is a multiple of lineSize, so each stripe owns one line.
type opStripe struct {
	tokenizeOperations atomic.Int64 // tokenization operations
	tokenizeDuration   atomic.Int64 // tokenization time in nanoseconds
	totalQueryBytes    atomic.Int64 // bytes of SQL tokenized
	lastTokenizeTime   atomic.Int64 // latest tokenization timestamp (Unix ns)
	lastTokenizeMono   atomic.Int64 // its monotonic reading, which orders timestamps across stripes
	parseOperations    atomic.Int64 // parse operations
	parseDuration      atomic.Int64 // parse time in nanoseconds
	statementsCreated  atomic.Int64 // statements parsed
	lastParseTime      atomic.Int64 // latest parse timestamp (Unix ns)
	lastParseMono      atomic.Int64 // its monotonic reading, which orders timestamps across stripes
	poolGets           atomic.Int64 // tokenizer pool retrievals
	poolPuts           atomic.Int64 // tokenizer pool returns
	_                  [lineSize - 12*8]byte
}

// opTotals is the sum of all stripes. For the timestamps it is the wall-clock
// value of the most recently recorded operation, ordered by the monotonic
// clock, so a wall-clock step backwards (for example an NTP correction) does not
// leave an earlier operation reported as the latest.
type opTotals struct {
	tokenizeOperations, tokenizeDuration, totalQueryBytes, lastTokenizeTime int64
	parseOperations, parseDuration, statementsCreated, lastParseTime        int64
	poolGets, poolPuts                                                      int64
}

// opCounters is the striped set of per-operation counters.
type opCounters [opStripes]opStripe

// clockEpoch anchors the monotonic readings that order operation timestamps.
var clockEpoch = time.Now()

// stripeLeases hands stripes of globalMetrics.ops to goroutines. A sync.Pool
// keeps a per-P cache, so a goroutine running on a given P keeps getting the
// stripe that P last used, whose line stays in that core's cache, while
// goroutines on different Ps lease different stripes. New assigns stripes
// round-robin. Which stripe an operation lands in never changes a total, so a
// pool flush by the garbage collector, or two goroutines sharing a stripe once
// there are more Ps than stripes, only affects contention.
var (
	stripeLeases sync.Pool
	stripeNext   atomic.Uint64
)

func init() {
	stripeLeases.New = func() any {
		return &globalMetrics.ops[stripeNext.Add(1)%opStripes]
	}
}

// leaseStripe returns a stripe for the caller's updates. Pair it with
// releaseStripe once the updates are done.
func leaseStripe() *opStripe {
	s, _ := stripeLeases.Get().(*opStripe)
	return s
}

// releaseStripe returns a leased stripe for reuse.
func releaseStripe(s *opStripe) {
	stripeLeases.Put(s)
}

// stamp returns the current wall-clock time in Unix nanoseconds and its
// monotonic reading (always positive, so zero means "never recorded").
func stamp() (wall, mono int64) {
	now := time.Now()
	return now.UnixNano(), int64(now.Sub(clockEpoch)) + 1
}

// load sums the stripes. Like the single counters it replaces, it reads each
// value atomically but not the whole set as one snapshot.
func (c *opCounters) load() opTotals {
	var t opTotals
	var tokenizeMono, parseMono int64
	for i := range c {
		s := &c[i]
		t.tokenizeOperations += s.tokenizeOperations.Load()
		t.tokenizeDuration += s.tokenizeDuration.Load()
		t.totalQueryBytes += s.totalQueryBytes.Load()
		if m := s.lastTokenizeMono.Load(); m > tokenizeMono {
			tokenizeMono, t.lastTokenizeTime = m, s.lastTokenizeTime.Load()
		}
		t.parseOperations += s.parseOperations.Load()
		t.parseDuration += s.parseDuration.Load()
		t.statementsCreated += s.statementsCreated.Load()
		if m := s.lastParseMono.Load(); m > parseMono {
			parseMono, t.lastParseTime = m, s.lastParseTime.Load()
		}
		t.poolGets += s.poolGets.Load()
		t.poolPuts += s.poolPuts.Load()
	}
	return t
}

// reset zeroes every stripe in place.
func (c *opCounters) reset() {
	for i := range c {
		s := &c[i]
		s.tokenizeOperations.Store(0)
		s.tokenizeDuration.Store(0)
		s.totalQueryBytes.Store(0)
		s.lastTokenizeTime.Store(0)
		s.lastTokenizeMono.Store(0)
		s.parseOperations.Store(0)
		s.parseDuration.Store(0)
		s.statementsCreated.Store(0)
		s.lastParseTime.Store(0)
		s.lastParseMono.Store(0)
		s.poolGets.Store(0)
		s.poolPuts.Store(0)
	}
}

// Metrics collects runtime performance data for GoSQLX operations.
// It uses atomic operations for all counters to ensure thread-safe,
// race-free metric collection in high-concurrency environments.
//
// The counters that every operation updates live in per-goroutine stripes
// (ops). The others are grouped by how often they change and padded, so a
// rare write never invalidates a line that the hot path reads.
//
// This is the internal metrics structure. Use the global functions
// (Enable, Disable, RecordTokenization, etc.) to interact with metrics.
type Metrics struct {
	_ [lineSize]byte

	// Read on every operation; set once at package initialization.
	ops *opCounters

	// Query size extremes: read on every tokenization, written only when a
	// new extreme appears.
	minQuerySize atomic.Int64 // Minimum query size processed (-1 means not set yet)
	maxQuerySize atomic.Int64 // Maximum query size processed
	_            [lineSize - 8]byte

	// Error and pool-miss counters, written only on failures and misses.
	tokenizeErrors atomic.Int64 // Total tokenization errors
	parseErrors    atomic.Int64 // Total parse errors
	poolMisses     atomic.Int64 // Pool misses (had to create new)

	// AST, statement and expression pool metrics, written only by callers of
	// the corresponding Record*Pool* functions.
	astPoolGets  atomic.Int64 // AST pool retrievals
	astPoolPuts  atomic.Int64 // AST pool returns
	stmtPoolGets atomic.Int64 // Statement pool retrievals
	stmtPoolPuts atomic.Int64 // Statement pool returns
	exprPoolGets atomic.Int64 // Expression pool retrievals
	exprPoolPuts atomic.Int64 // Expression pool returns

	// Error tracking — buckets are keyed by ErrorCode (bounded cardinality)
	// to eliminate the memory-DoS vector present in prior map[string]int64
	// keyed by err.Error().
	errorCounters *errorCodeCounters

	// errorsMutex is retained only to serialize rare reset paths that
	// swap counter state together with other atomic fields. Hot error
	// recording paths do NOT take this lock.
	errorsMutex sync.RWMutex

	// Configuration - use atomic for thread safety
	startTime atomic.Value // time.Time stored atomically

	_ [lineSize]byte
}

// Global metrics instance
var globalMetrics = &Metrics{
	errorCounters: newErrorCodeCounters(),
}

func init() {
	// Allocated here rather than in the initializer above so it is a heap
	// object: its 8 KiB size class places it on a line boundary, which a
	// statically laid out variable does not guarantee.
	globalMetrics.ops = new(opCounters)
	globalMetrics.minQuerySize.Store(-1) // -1 means not set yet
	globalMetrics.startTime.Store(time.Now())
}

// Enable activates metrics collection globally.
// After calling Enable, all Record* functions will track operations.
// The start time is reset when metrics are enabled.
//
// This function is safe to call multiple times.
//
// Example:
//
//	metrics.Enable()
//	defer metrics.Disable()
//	// All operations are now tracked
func Enable() {
	globalMetrics.startTime.Store(time.Now())
	metricsgate.Set(true)
}

// Disable deactivates metrics collection globally.
// After calling Disable, all Record* functions become no-ops.
// Existing metrics data is preserved until Reset() is called.
//
// This function is safe to call multiple times.
//
// Example:
//
//	metrics.Disable()
//	// Metrics collection stopped but data preserved
//	stats := metrics.GetStats() // Still returns last collected stats
func Disable() {
	metricsgate.Set(false)
}

// IsEnabled returns whether metrics collection is currently active.
// Returns true if Enable() has been called, false otherwise.
//
// Example:
//
//	if metrics.IsEnabled() {
//	    fmt.Println("Metrics are being collected")
//	}
func IsEnabled() bool {
	return metricsgate.Enabled()
}

// RecordTokenization records a tokenization operation with duration, query size, and error.
// This function is a no-op if metrics are disabled.
//
// Call this after each tokenization operation to track performance metrics.
//
// Parameters:
//   - duration: Time taken to tokenize the SQL
//   - querySize: Size of the SQL query in bytes
//   - err: Error returned from tokenization, or nil if successful
//
// Example:
//
//	start := time.Now()
//	tokens, err := tokenizer.Tokenize(sqlBytes)
//	duration := time.Since(start)
//	metrics.RecordTokenization(duration, len(sqlBytes), err)
func RecordTokenization(duration time.Duration, querySize int, err error) {
	if !metricsgate.Enabled() {
		return
	}

	// Record operation and query size in the caller's stripe
	st := leaseStripe()
	st.tokenizeOperations.Add(1)
	st.tokenizeDuration.Add(int64(duration))
	wall, mono := stamp()
	st.lastTokenizeTime.Store(wall)
	st.lastTokenizeMono.Store(mono)
	st.totalQueryBytes.Add(int64(querySize))
	releaseStripe(st)

	// Update min/max query sizes. Each update is a compare-and-swap loop, so
	// a new extreme recorded by a concurrent goroutine is never overwritten by
	// a less extreme one. The CAS runs only when querySize is a new extreme,
	// so the common case stays a single Load per bound.
	size := int64(querySize)
	for cur := globalMetrics.minQuerySize.Load(); (cur == -1 || size < cur) &&
		!globalMetrics.minQuerySize.CompareAndSwap(cur, size); cur = globalMetrics.minQuerySize.Load() {
	}
	for cur := globalMetrics.maxQuerySize.Load(); size > cur &&
		!globalMetrics.maxQuerySize.CompareAndSwap(cur, size); cur = globalMetrics.maxQuerySize.Load() {
	}

	// Record errors — bucket by structured ErrorCode to bound memory.
	// Unique err.Error() strings previously grew the map without limit,
	// creating a memory-DoS vector for fuzz or pathological inputs.
	if err != nil {
		globalMetrics.tokenizeErrors.Add(1)
		globalMetrics.errorCounters.recordTokenizeError(err)
	}
}

// RecordPoolGet records a tokenizer pool retrieval operation.
// This function is a no-op if metrics are disabled.
//
// Call this each time a tokenizer is retrieved from the pool.
//
// Parameters:
//   - fromPool: true if the tokenizer came from the pool, false if newly allocated
//
// Example:
//
//	tkz := tokenizer.GetTokenizer()
//	metrics.RecordPoolGet(true) // Retrieved from pool
//	defer func() {
//	    tokenizer.PutTokenizer(tkz)
//	    metrics.RecordPoolPut()
//	}()
//
// The enabled check inlines at every call site, so with metrics disabled a
// tokenizer pool Get costs one load and no call; only the enabled path calls
// recordPoolGet to lease a stripe.
func RecordPoolGet(fromPool bool) {
	if !metricsgate.Enabled() {
		return
	}
	recordPoolGet(fromPool)
}

// recordPoolGet is RecordPoolGet's enabled path. The stripe lease puts it far
// over the compiler's inlining budget, so it stays a separate call and
// RecordPoolGet itself stays inlinable (TestPoolRecordersInline guards this).
func recordPoolGet(fromPool bool) {
	st := leaseStripe()
	st.poolGets.Add(1)
	releaseStripe(st)
	if !fromPool {
		globalMetrics.poolMisses.Add(1)
	}
}

// RecordPoolPut records a tokenizer pool return operation.
// This function is a no-op if metrics are disabled.
//
// Call this each time a tokenizer is returned to the pool.
//
// Example:
//
//	defer func() {
//	    tokenizer.PutTokenizer(tkz)
//	    metrics.RecordPoolPut()
//	}()
//
// Like RecordPoolGet, the enabled check inlines and the stripe lease is out
// of line in recordPoolPut.
func RecordPoolPut() {
	if !metricsgate.Enabled() {
		return
	}
	recordPoolPut()
}

// recordPoolPut is RecordPoolPut's enabled path, out of line for the same
// reason as recordPoolGet.
func recordPoolPut() {
	st := leaseStripe()
	st.poolPuts.Add(1)
	releaseStripe(st)
}

// RecordParse records a parse operation with duration, statement count, and error.
// This function is a no-op if metrics are disabled.
//
// Call this after each parse operation to track performance metrics.
//
// Parameters:
//   - duration: Time taken to parse the SQL
//   - statementCount: Number of statements successfully parsed
//   - err: Error returned from parsing, or nil if successful
//
// Example:
//
//	start := time.Now()
//	ast, err := parser.Parse(tokens)
//	duration := time.Since(start)
//	statementCount := len(ast.Statements)
//	metrics.RecordParse(duration, statementCount, err)
func RecordParse(duration time.Duration, statementCount int, err error) {
	if !metricsgate.Enabled() {
		return
	}

	// Record operation in the caller's stripe
	st := leaseStripe()
	st.parseOperations.Add(1)
	st.parseDuration.Add(int64(duration))
	wall, mono := stamp()
	st.lastParseTime.Store(wall)
	st.lastParseMono.Store(mono)
	st.statementsCreated.Add(int64(statementCount))
	releaseStripe(st)

	// Record errors — bucket by structured ErrorCode to bound memory.
	// See RecordTokenization for the DoS rationale.
	if err != nil {
		globalMetrics.parseErrors.Add(1)
		globalMetrics.errorCounters.recordParseError(err)
	}
}

// RecordASTPoolGet records an AST pool retrieval.
// This function is a no-op if metrics are disabled.
// Use this to track AST pool efficiency.
func RecordASTPoolGet() {
	if !metricsgate.Enabled() {
		return
	}
	globalMetrics.astPoolGets.Add(1)
}

// RecordASTPoolPut records an AST pool return.
// This function is a no-op if metrics are disabled.
// Use this to track AST pool efficiency.
func RecordASTPoolPut() {
	if !metricsgate.Enabled() {
		return
	}
	globalMetrics.astPoolPuts.Add(1)
}

// RecordStatementPoolGet records a statement pool retrieval.
// This function is a no-op if metrics are disabled.
// Use this to track statement pool efficiency.
func RecordStatementPoolGet() {
	if !metricsgate.Enabled() {
		return
	}
	globalMetrics.stmtPoolGets.Add(1)
}

// RecordStatementPoolPut records a statement pool return.
// This function is a no-op if metrics are disabled.
// Use this to track statement pool efficiency.
func RecordStatementPoolPut() {
	if !metricsgate.Enabled() {
		return
	}
	globalMetrics.stmtPoolPuts.Add(1)
}

// RecordExpressionPoolGet records an expression pool retrieval.
// This function is a no-op if metrics are disabled.
// Use this to track expression pool efficiency.
func RecordExpressionPoolGet() {
	if !metricsgate.Enabled() {
		return
	}
	globalMetrics.exprPoolGets.Add(1)
}

// RecordExpressionPoolPut records an expression pool return.
// This function is a no-op if metrics are disabled.
// Use this to track expression pool efficiency.
func RecordExpressionPoolPut() {
	if !metricsgate.Enabled() {
		return
	}
	globalMetrics.exprPoolPuts.Add(1)
}

// Stats represents a snapshot of current performance statistics.
// All fields are populated by GetStats() and provide comprehensive
// performance and efficiency data for GoSQLX operations.
//
// The struct supports JSON marshaling for easy integration with
// monitoring systems, logging, and dashboards.
type Stats struct {
	// Tokenization counts
	TokenizeOperations int64   `json:"tokenize_operations"`
	TokenizeErrors     int64   `json:"tokenize_errors"`
	TokenizeErrorRate  float64 `json:"tokenize_error_rate"`

	// Parser counts
	ParseOperations   int64   `json:"parse_operations"`
	ParseErrors       int64   `json:"parse_errors"`
	ParseErrorRate    float64 `json:"parse_error_rate"`
	StatementsCreated int64   `json:"statements_created"`

	// Tokenization performance metrics
	AverageTokenizeDuration     time.Duration `json:"average_tokenize_duration"`
	TokenizeOperationsPerSecond float64       `json:"tokenize_operations_per_second"`

	// Parser performance metrics
	AverageParseDuration     time.Duration `json:"average_parse_duration"`
	ParseOperationsPerSecond float64       `json:"parse_operations_per_second"`

	// Tokenizer pool metrics
	PoolGets     int64   `json:"pool_gets"`
	PoolPuts     int64   `json:"pool_puts"`
	PoolBalance  int64   `json:"pool_balance"`
	PoolMissRate float64 `json:"pool_miss_rate"`

	// AST pool metrics
	ASTPoolGets    int64 `json:"ast_pool_gets"`
	ASTPoolPuts    int64 `json:"ast_pool_puts"`
	ASTPoolBalance int64 `json:"ast_pool_balance"`

	// Statement pool metrics
	StmtPoolGets    int64 `json:"stmt_pool_gets"`
	StmtPoolPuts    int64 `json:"stmt_pool_puts"`
	StmtPoolBalance int64 `json:"stmt_pool_balance"`

	// Expression pool metrics
	ExprPoolGets    int64 `json:"expr_pool_gets"`
	ExprPoolPuts    int64 `json:"expr_pool_puts"`
	ExprPoolBalance int64 `json:"expr_pool_balance"`

	// Query size metrics
	MinQuerySize        int64   `json:"min_query_size"`
	MaxQuerySize        int64   `json:"max_query_size"`
	AverageQuerySize    float64 `json:"average_query_size"`
	TotalBytesProcessed int64   `json:"total_bytes_processed"`

	// Timing
	Uptime            time.Duration `json:"uptime"`
	LastOperationTime time.Time     `json:"last_operation_time"`

	// Error breakdown
	ErrorsByType map[string]int64 `json:"errors_by_type"`

	// Legacy field for backwards compatibility
	ErrorRate float64 `json:"error_rate"`
}

// GetStats returns a snapshot of current performance statistics.
// This function is safe to call concurrently and can be called whether
// metrics are enabled or disabled.
//
// When metrics are disabled, returns a Stats struct with zero values.
//
// The returned Stats struct contains comprehensive information including:
//   - Operation counts and timings (tokenization, parsing)
//   - Error rates and error breakdown by type
//   - Pool efficiency metrics (hit rates, balance)
//   - Query size statistics
//   - Operations per second throughput
//   - Uptime since metrics were enabled
//
// Example:
//
//	stats := metrics.GetStats()
//
//	// Display tokenization performance
//	fmt.Printf("Tokenize ops/sec: %.0f\n", stats.TokenizeOperationsPerSecond)
//	fmt.Printf("Avg tokenize time: %v\n", stats.AverageTokenizeDuration)
//	fmt.Printf("Error rate: %.2f%%\n", stats.TokenizeErrorRate*100)
//
//	// Display pool efficiency
//	fmt.Printf("Pool hit rate: %.1f%%\n", (1-stats.PoolMissRate)*100)
//	fmt.Printf("Pool balance: %d\n", stats.PoolBalance)
//
//	// Export to JSON
//	jsonData, _ := json.MarshalIndent(stats, "", "  ")
//	fmt.Println(string(jsonData))
func GetStats() Stats {
	if !metricsgate.Enabled() {
		return Stats{}
	}

	// Striped per-operation counters
	ops := globalMetrics.ops.load()

	// Tokenization metrics
	tokenizeOps := ops.tokenizeOperations
	tokenizeErrs := globalMetrics.tokenizeErrors.Load()
	tokenizeDur := ops.tokenizeDuration
	lastTokenizeTime := ops.lastTokenizeTime

	// Parser metrics
	parseOps := ops.parseOperations
	parseErrs := globalMetrics.parseErrors.Load()
	parseDur := ops.parseDuration
	lastParseTime := ops.lastParseTime
	stmtsCreated := ops.statementsCreated

	// Pool metrics
	poolGets := ops.poolGets
	poolPuts := ops.poolPuts
	poolMisses := globalMetrics.poolMisses.Load()

	// AST pool metrics
	astPoolGets := globalMetrics.astPoolGets.Load()
	astPoolPuts := globalMetrics.astPoolPuts.Load()
	stmtPoolGets := globalMetrics.stmtPoolGets.Load()
	stmtPoolPuts := globalMetrics.stmtPoolPuts.Load()
	exprPoolGets := globalMetrics.exprPoolGets.Load()
	exprPoolPuts := globalMetrics.exprPoolPuts.Load()

	// Query size metrics
	minSize := globalMetrics.minQuerySize.Load()
	maxSize := globalMetrics.maxQuerySize.Load()
	totalBytes := ops.totalQueryBytes

	// Load start time atomically
	startTime := globalMetrics.startTime.Load().(time.Time)

	stats := Stats{
		// Tokenization
		TokenizeOperations: tokenizeOps,
		TokenizeErrors:     tokenizeErrs,

		// Parser
		ParseOperations:   parseOps,
		ParseErrors:       parseErrs,
		StatementsCreated: stmtsCreated,

		// Tokenizer pool
		PoolGets:    poolGets,
		PoolPuts:    poolPuts,
		PoolBalance: poolGets - poolPuts,

		// AST pools
		ASTPoolGets:     astPoolGets,
		ASTPoolPuts:     astPoolPuts,
		ASTPoolBalance:  astPoolGets - astPoolPuts,
		StmtPoolGets:    stmtPoolGets,
		StmtPoolPuts:    stmtPoolPuts,
		StmtPoolBalance: stmtPoolGets - stmtPoolPuts,
		ExprPoolGets:    exprPoolGets,
		ExprPoolPuts:    exprPoolPuts,
		ExprPoolBalance: exprPoolGets - exprPoolPuts,

		// Query size
		MinQuerySize:        minSize,
		MaxQuerySize:        maxSize,
		TotalBytesProcessed: totalBytes,
		Uptime:              time.Since(startTime),
	}

	// Calculate tokenization rates and averages
	if tokenizeOps > 0 {
		stats.TokenizeErrorRate = float64(tokenizeErrs) / float64(tokenizeOps)
		stats.AverageTokenizeDuration = time.Duration(tokenizeDur / tokenizeOps)
		stats.AverageQuerySize = float64(totalBytes) / float64(tokenizeOps)

		// Operations per second
		uptime := time.Since(startTime).Seconds()
		if uptime > 0 {
			stats.TokenizeOperationsPerSecond = float64(tokenizeOps) / uptime
		}
	}

	// Calculate parse rates and averages
	if parseOps > 0 {
		stats.ParseErrorRate = float64(parseErrs) / float64(parseOps)
		stats.AverageParseDuration = time.Duration(parseDur / parseOps)

		// Operations per second
		uptime := time.Since(startTime).Seconds()
		if uptime > 0 {
			stats.ParseOperationsPerSecond = float64(parseOps) / uptime
		}
	}

	// Calculate pool miss rate
	if poolGets > 0 {
		stats.PoolMissRate = float64(poolMisses) / float64(poolGets)
	}

	// Legacy error rate (combined)
	totalOps := tokenizeOps + parseOps
	totalErrs := tokenizeErrs + parseErrs
	if totalOps > 0 {
		stats.ErrorRate = float64(totalErrs) / float64(totalOps)
	}

	// Determine last operation time (most recent of tokenize or parse)
	lastOpTime := max(lastParseTime, lastTokenizeTime)
	if lastOpTime > 0 {
		stats.LastOperationTime = time.Unix(0, lastOpTime)
	}

	// Snapshot error breakdown from the bounded-cardinality bucket table.
	// Unlike the prior map[string]int64 copy, this walks a fixed-size
	// counter table (no write lock on the hot path, no unbounded growth).
	stats.ErrorsByType = globalMetrics.errorCounters.snapshot()

	return stats
}

// Reset clears all metrics and resets counters to zero.
// This is useful for testing, benchmarking, or when restarting metric collection.
//
// The function resets:
//   - All operation counts (tokenization, parsing)
//   - All timing data
//   - Pool statistics
//   - Query size metrics
//   - Error counts and breakdown
//   - Start time (reset to current time)
//
// Note: This does not affect the enabled/disabled state. If metrics are enabled
// before Reset(), they remain enabled after.
//
// Example:
//
//	// Reset before benchmark
//	metrics.Reset()
//	metrics.Enable()
//
//	// Run operations
//	// ...
//
//	// Check clean metrics
//	stats := metrics.GetStats()
//	fmt.Printf("Operations: %d\n", stats.TokenizeOperations)
func Reset() {
	// Striped per-operation counters: tokenize and parse operations,
	// durations, timestamps, statements, bytes and tokenizer pool gets/puts
	globalMetrics.ops.reset()

	// Error and pool-miss counters
	globalMetrics.tokenizeErrors.Store(0)
	globalMetrics.parseErrors.Store(0)
	globalMetrics.poolMisses.Store(0)

	// AST pool metrics
	globalMetrics.astPoolGets.Store(0)
	globalMetrics.astPoolPuts.Store(0)
	globalMetrics.stmtPoolGets.Store(0)
	globalMetrics.stmtPoolPuts.Store(0)
	globalMetrics.exprPoolGets.Store(0)
	globalMetrics.exprPoolPuts.Store(0)

	// Query size metrics
	globalMetrics.minQuerySize.Store(-1)
	globalMetrics.maxQuerySize.Store(0)

	// Error tracking — zero the bucketed counters in place. The bucket
	// table itself is not reallocated; it was sized once at init.
	globalMetrics.errorsMutex.Lock()
	globalMetrics.errorCounters.reset()
	globalMetrics.errorsMutex.Unlock()

	globalMetrics.startTime.Store(time.Now())
}

// LogStats returns current statistics for logging purposes.
// This is a convenience function that simply calls GetStats().
//
// Deprecated: Use GetStats() directly instead.
//
// Example:
//
//	stats := metrics.LogStats()
//	log.Printf("Metrics: %+v", stats)
func LogStats() Stats {
	return GetStats()
}
