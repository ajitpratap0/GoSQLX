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
	"runtime/debug"
	"testing"
)

// TestDelimitedNamesDoNotCostExtraAllocations pins that prescan counts the
// words inside "..." and `...` names: SQL that quotes every name must tokenize
// with no more allocations than the same SQL with the quotes removed. Before,
// the Word-chunk estimate fell short for delimited names and the tokenizer
// paid a second chunk allocation.
func TestDelimitedNamesDoNotCostExtraAllocations(t *testing.T) {
	cases := []struct{ name, quoted, bare string }{
		{
			"double quotes",
			`SELECT "Id", "Name", "Email", "Age", "City" FROM "Users" WHERE "Age" > 21 AND "City" = 'X'`,
			`SELECT Id, Name, Email, Age, City FROM Users WHERE Age > 21 AND City = 'X'`,
		},
		{
			"digit-leading delimited names",
			`SELECT "2024_sales", "1st", "9x", "3y", "7z" FROM "2024_orders" WHERE "1st" > 21 AND "9x" = 'X'`,
			`SELECT sales_2024, first, x9, y3, z7 FROM orders_2024 WHERE first > 21 AND x9 = 'X'`,
		},
		{
			"backticks",
			"SELECT `a`, `b`, `c`, `d`, `e` FROM `t` WHERE `a` = 1 AND `b` = 2",
			"SELECT a, b, c, d, e FROM t WHERE a = 1 AND b = 2",
		},
	}
	// Measure Tokenize alone on one held tokenizer with the collector off: a
	// GC during the run empties the tokenizer pool, and the replacement
	// tokenizer's allocations then land on whichever case was running
	// (seen on loaded Windows runners).
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	tkz := GetTokenizer()
	defer PutTokenizer(tkz)
	allocs := func(sql string) float64 {
		in := []byte(sql)
		return testing.AllocsPerRun(50, func() {
			if _, err := tkz.Tokenize(in); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q, b := allocs(tc.quoted), allocs(tc.bare)
			if q > b {
				t.Errorf("quoted names cost %v allocs/op, bare names %v: prescan undercounts delimited words", q, b)
			}
		})
	}
}
