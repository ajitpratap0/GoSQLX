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

package transpiler

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestBigQueryStringsTranspile pins the meaning of BigQuery string forms
// when written for another dialect: "..." is a string (not a column), a raw
// string keeps its characters, and a bytes literal is refused rather than
// written as a different type.
func TestBigQueryStringsTranspile(t *testing.T) {
	tests := []struct {
		name  string
		sql   string
		to    keywords.SQLDialect
		want  string
		fails string // substring of the expected error; "" when it must succeed
	}{
		{"double quoted is a string", `SELECT * FROM t WHERE x = "abc"`, keywords.DialectPostgreSQL, `SELECT * FROM t WHERE x = 'abc'`, ""},
		{"double quoted with quote", `SELECT "it's"`, keywords.DialectPostgreSQL, `SELECT 'it''s'`, ""},
		{"raw string to postgres", `SELECT r'a\d'`, keywords.DialectPostgreSQL, `SELECT 'a\d'`, ""},
		{"raw string to mysql re-escapes", `SELECT r'a\d'`, keywords.DialectMySQL, `SELECT 'a\\d'`, ""},
		{"raw string to bigquery stays raw", `SELECT r'a\d'`, keywords.DialectBigQuery, `SELECT r'a\d'`, ""},
		{"bytes refused", `SELECT b'abc'`, keywords.DialectPostgreSQL, "", "bytes literal"},
		{"raw bytes refused", `SELECT rb'abc'`, keywords.DialectMySQL, "", "bytes literal"},
		{"bytes to bigquery", `SELECT b'abc'`, keywords.DialectBigQuery, `SELECT b'abc'`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Transpile(tt.sql, keywords.DialectBigQuery, tt.to)
			if tt.fails != "" {
				if err == nil || !strings.Contains(err.Error(), tt.fails) {
					t.Fatalf("Transpile = %q, %v; want an error containing %q", got, err, tt.fails)
				}
				return
			}
			if err != nil {
				t.Fatalf("Transpile: %v", err)
			}
			if got != tt.want {
				t.Errorf("Transpile = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestMySQLBitStringIsNotBigQueryBytes guards the prefix check: MySQL's B'101'
// bit string keeps transpiling.
func TestMySQLBitStringIsNotBigQueryBytes(t *testing.T) {
	if _, err := Transpile(`SELECT b'101'`, keywords.DialectMySQL, keywords.DialectPostgreSQL); err != nil {
		t.Fatalf("MySQL bit string transpile failed: %v", err)
	}
}
