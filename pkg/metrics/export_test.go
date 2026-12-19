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

package metrics

import (
	"testing"
	"time"
)

// CheckInt64 reports a test error when got differs from want. It is shared by
// the in-package and external test files so their stat assertions stay in one
// place.
func CheckInt64(t *testing.T, name string, got, want int64) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %d, want %d", name, got, want)
	}
}

// CheckLastOperation reports a test error when last lies outside
// [before, after]. The wall clock reading carries no monotonic part, so the
// window is widened by a millisecond at each edge.
func CheckLastOperation(t *testing.T, last, before, after time.Time) {
	t.Helper()
	if last.Before(before.Add(-time.Millisecond)) || last.After(after.Add(time.Millisecond)) {
		t.Errorf("LastOperationTime = %v, want within [%v, %v]", last, before, after)
	}
}
