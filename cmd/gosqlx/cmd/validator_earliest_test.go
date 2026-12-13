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

package cmd

import (
	"strings"
	"testing"
)

// The CLI reports the earliest error in a file: a syntax error in a complete
// statement wins over a later lexical error.
func TestCheckSQLEarliestError(t *testing.T) {
	v := &Validator{}
	tests := []struct {
		sql, want, wantNot string
	}{
		{"SELECT 1;\nSELECT FROM t;\nSELECT 'x\n", "line 2", "tokenization failed"},
		{"SELECT 1 +;\nSELECT 'x", "line 1", "tokenization failed"},
		{"SELECT 1;\nSELECT 'x", "tokenization failed", "parsing failed"},
	}
	for _, tt := range tests {
		_, _, err := v.checkSQL(tt.sql, 0, 0)
		if err == nil {
			t.Fatalf("%q: expected an error", tt.sql)
		}
		if !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), tt.wantNot) {
			t.Errorf("%q: got %v, want %q and not %q", tt.sql, err, tt.want, tt.wantNot)
		}
	}
}
