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
	"testing"
	"time"

	"github.com/ajitpratap0/GoSQLX/internal/poolstats"
	"github.com/ajitpratap0/GoSQLX/pkg/metrics"
)

// BenchmarkRecordPerParseParallel replays, from every core at once, the
// metrics and pool-counter updates one gosqlx.Parse makes with metrics
// enabled: tokenizer, parser and AST pool gets and puts, the tokenizer pool
// Record calls and one RecordTokenization. It isolates the cost of the shared
// counters from the parse itself.
func BenchmarkRecordPerParseParallel(b *testing.B) {
	was := metrics.IsEnabled()
	metrics.Reset()
	metrics.ResetPoolStats()
	metrics.Enable()
	b.Cleanup(func() {
		if !was {
			metrics.Disable()
		}
		metrics.Reset()
		metrics.ResetPoolStats()
	})
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			metrics.RecordPoolGet(true)
			poolstats.Tokenizer.Get()
			poolstats.Parser.Get()
			poolstats.AST.Get()
			metrics.RecordTokenization(time.Microsecond, 64, nil)
			poolstats.AST.Put()
			poolstats.Parser.Put()
			metrics.RecordPoolPut()
			poolstats.Tokenizer.Put()
		}
	})
}

// BenchmarkRecordMetricsOnlyParallel is BenchmarkRecordPerParseParallel
// without the internal pool counters: only the pkg/metrics Record calls.
func BenchmarkRecordMetricsOnlyParallel(b *testing.B) {
	was := metrics.IsEnabled()
	metrics.Reset()
	metrics.Enable()
	b.Cleanup(func() {
		if !was {
			metrics.Disable()
		}
		metrics.Reset()
	})
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			metrics.RecordPoolGet(true)
			metrics.RecordTokenization(time.Microsecond, 64, nil)
			metrics.RecordPoolPut()
		}
	})
}
