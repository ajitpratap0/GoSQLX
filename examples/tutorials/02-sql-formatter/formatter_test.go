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

import (
	"os"
	"strings"
	"testing"
)

// Formatting testdata/input.sql with the default config must produce
// testdata/expected.sql (leading commas indented with the column list).
func TestFormatMatchesExpected(t *testing.T) {
	input, err := os.ReadFile("testdata/input.sql")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/expected.sql")
	if err != nil {
		t.Fatal(err)
	}
	got, err := NewFormatter(DefaultConfig()).Format(string(input))
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("formatted output differs from testdata/expected.sql\n got:\n%s\nwant:\n%s", got, want)
	}
}

func TestFormatTrailingCommaStyle(t *testing.T) {
	cfg := DefaultConfig()
	cfg.CommaStyle = "trailing"
	got, err := NewFormatter(cfg).Format("select id,name from users")
	if err != nil {
		t.Fatal(err)
	}
	want := "SELECT\n    id,\n    name\nFROM users\n"
	if !strings.HasPrefix(got, want) {
		t.Errorf("got:\n%q\nwant prefix:\n%q", got, want)
	}
}
