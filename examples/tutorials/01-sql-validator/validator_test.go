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

package main

import "testing"

// The tutorial README shows testdata/valid.sql passing and testdata/invalid.sql
// failing with a parse error; the fixtures must keep doing so.
func TestTestdataFixtures(t *testing.T) {
	tests := []struct {
		file      string
		wantValid bool
	}{
		{"testdata/valid.sql", true},
		{"testdata/invalid.sql", false},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			got := ValidateFile(tt.file)
			if got.Valid != tt.wantValid {
				t.Fatalf("ValidateFile(%s).Valid = %v, want %v (err: %v)", tt.file, got.Valid, tt.wantValid, got.Error)
			}
		})
	}
}
