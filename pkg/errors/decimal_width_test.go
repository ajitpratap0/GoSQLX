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

package errors

import (
	"math"
	"strconv"
	"testing"
)

func TestDecimalWidth(t *testing.T) {
	for _, n := range []int{0, 9, 10, 99, 100, 12345, -1, -10, math.MaxInt, math.MinInt} {
		if got, want := decimalWidth(n), len(strconv.Itoa(n)); got != want {
			t.Errorf("decimalWidth(%d) = %d, want %d", n, got, want)
		}
	}
}
