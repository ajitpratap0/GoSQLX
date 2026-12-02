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

	"github.com/ajitpratap0/GoSQLX/internal/alignedpool"
)

// tokenizerPool is on the Parse hot path; its cache-line placement must not depend on
// where the linker happens to put it (#956).
func TestTokenizerPoolIsLineAligned(t *testing.T) {
	if !alignedpool.Aligned(tokenizerPool) {
		t.Fatalf("tokenizerPool at %p is not %d-byte aligned", tokenizerPool, alignedpool.LineSize)
	}
}
