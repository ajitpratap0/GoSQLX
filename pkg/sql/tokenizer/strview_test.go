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
	"strings"
	"testing"
	"unsafe"
)

// TestStringBytesAliasesSource pins the zero-copy contract of stringBytes: the
// returned slice must share the string's backing memory (no copy) and cover
// exactly len(s) bytes.
func TestStringBytesAliasesSource(t *testing.T) {
	s := strings.Repeat("SELECT a FROM t; ", 4)
	b := stringBytes(s)
	if len(b) != len(s) || cap(b) != len(s) {
		t.Fatalf("len/cap = %d/%d, want %d/%d", len(b), cap(b), len(s), len(s))
	}
	if unsafe.SliceData(b) != unsafe.StringData(s) {
		t.Fatal("stringBytes copied its input; want a view of the same memory")
	}
	if string(b) != s {
		t.Fatalf("stringBytes = %q, want %q", b, s)
	}
	if got := stringBytes(""); got != nil {
		t.Fatalf("stringBytes(\"\") = %v, want nil", got)
	}
	if allocs := testing.AllocsPerRun(100, func() { _ = stringBytes(s) }); allocs != 0 {
		t.Fatalf("stringBytes allocated %.0f times per call, want 0", allocs)
	}
}
