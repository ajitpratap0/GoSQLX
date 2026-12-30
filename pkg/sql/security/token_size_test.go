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
	"math"
	"testing"
	"unsafe"
)

// A long script holds hundreds of thousands of tokens, so their size decides
// most of what ScanSQL allocates for it.
func TestTokenStaysSmall(t *testing.T) {
	if n := unsafe.Sizeof(token{}); n > 12 {
		t.Errorf("token is %d bytes, want at most 12", n)
	}
	if got := offset(math.MaxInt); got != math.MaxInt32 {
		t.Errorf("offset(MaxInt) = %d, want it to saturate at MaxInt32", got)
	}
}
