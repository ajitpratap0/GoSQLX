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

package formatter

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/scaletest"
)

func TestCaseMayDiffer(t *testing.T) {
	words := map[string][]string{"A": {"a", "a"}, "B": {"b", "B", "b"}, "ÉTÉ": {"été"}}
	for out, want := range map[string]bool{
		"a + a": false,
		"A + a": true,
		"b":     true, // spelled two ways in the source
		"été":   false,
		"ÉTÉ":   true,
		"other": false,
	} {
		if got := caseMayDiffer(out, words); got != want {
			t.Errorf("caseMayDiffer(%q) = %t, want %t", out, got, want)
		}
	}
}

// One name repeated n times in both texts took n*n compares: 50,000 conditions
// on one column formatted in 5 seconds.
func TestCaseMayDiffer_LinearGrowth(t *testing.T) {
	scan := func(n int) func() {
		out := strings.Repeat("status ", n)
		words := map[string][]string{"STATUS": strings.Fields(out)}
		return func() {
			if caseMayDiffer(out, words) {
				t.Error("caseMayDiffer = true, want false")
			}
		}
	}
	scaletest.AssertLinearGrowth(t, "caseMayDiffer", 10, scan(4000), scan(16000))
}
