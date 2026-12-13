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
	"testing"
	"unsafe"
)

// TestTokenizerSize keeps Tokenizer in the 416-byte allocation size class
// (400 bytes in v1.18): every tokenizer the pool creates is one allocation of
// this size, and the next class is 448. Pack new one-byte fields next to
// strEscape, or put rarely used state behind a lazily allocated pointer,
// instead of growing the struct.
func TestTokenizerSize(t *testing.T) {
	if got := unsafe.Sizeof(Tokenizer{}); got > 416 {
		t.Fatalf("unsafe.Sizeof(Tokenizer{}) = %d, want <= 416", got)
	}
}
