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

package parser

import (
	"testing"
	"unsafe"
)

// TestParserSizeClass keeps Parser in the 352-byte allocation size class:
// NewParser allocates one per call, so growing past it costs every fresh
// parse 128 more bytes (the next class is 480). Put a rarely used field
// behind a lazily allocated pointer (as tsqlNest is) instead of inline.
func TestParserSizeClass(t *testing.T) {
	if got := unsafe.Sizeof(Parser{}); got > 352 {
		t.Fatalf("unsafe.Sizeof(Parser{}) = %d, want <= 352", got)
	}
}
