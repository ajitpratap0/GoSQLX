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

package performance

import (
	"strings"
	"testing"
)

// TestIsIndexBreakingFunctionMatchesToUpper pins isIndexBreakingFunction to
// the map lookup of strings.ToUpper(name) it replaces, including names that
// Unicode upper-casing folds onto ASCII keys (U+0131 to I, U+017F to S), the
// CAST entry that is present but false, and lengths around the stack buffer.
func TestIsIndexBreakingFunctionMatchesToUpper(t *testing.T) {
	names := []string{
		"", "x", "year", "YEAR", "Year", "yearx", "cast", "CAST", "date_trunc",
		"DATE_TRUNC", "to_char", "ıfnull", "ſubstr", "ſubſtr", "lowerı",
		"naïve", "\xff", "abs\x00", "count", "sum", strings.Repeat("a", 16),
		strings.Repeat("a", 17), "ceiling", "Ceil",
	}
	for k := range knownIndexBreakingFunctions {
		if len(k) > maxIndexBreakingNameLen || k != strings.ToUpper(k) {
			t.Errorf("key %q: want at most %d upper-case bytes", k, maxIndexBreakingNameLen)
		}
		names = append(names, k, strings.ToLower(k), k+"_", "_"+k)
	}
	for _, n := range names {
		if got, want := isIndexBreakingFunction(n), knownIndexBreakingFunctions[strings.ToUpper(n)]; got != want {
			t.Errorf("isIndexBreakingFunction(%q) = %v, want %v", n, got, want)
		}
	}
}

func FuzzIsIndexBreakingFunction(f *testing.F) {
	for k := range knownIndexBreakingFunctions {
		f.Add(strings.ToLower(k))
	}
	f.Add("ſubstr")
	f.Fuzz(func(t *testing.T, n string) {
		if got, want := isIndexBreakingFunction(n), knownIndexBreakingFunctions[strings.ToUpper(n)]; got != want {
			t.Errorf("isIndexBreakingFunction(%q) = %v, want %v", n, got, want)
		}
	})
}
