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

package security

import (
	"strings"
	"testing"
)

// TestCommentViewsAllocsIndependentOfCommentCount guards the span arena: a
// comment-dense input with several distinct views must allocate per distinct
// view (one rendered string each) plus O(log n) arena growth, never per comment.
func TestCommentViewsAllocsIndependentOfCommentCount(t *testing.T) {
	build := func(n int) string {
		var b strings.Builder
		for range n {
			b.WriteString("SELECT 1 /* c */ -- x\n# h\n[a /* b */]\n")
		}
		return b.String()
	}
	small, large := build(50), build(2000)
	if got := len(commentViews(large)); got < 2 {
		t.Fatalf("input yields %d views; the guard needs several distinct views", got)
	}
	allocs := func(sql string) float64 {
		return testing.AllocsPerRun(5, func() { _ = commentViews(sql) })
	}
	a, b := allocs(small), allocs(large)
	// 40x more comments may add only slice-growth steps, not per-comment work.
	if b > a+12 {
		t.Fatalf("allocs grew with comment count: %v (50 blocks) -> %v (2000 blocks)", a, b)
	}
}
