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

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestStringEscapeBigQuery pins the escapes BigQuery decodes beyond the
// ClickHouse-style set: \uhhhh, \Uhhhhhhhh, three-digit octal and \xhh /
// \Xhh up to 0xff. Decoding
// them keeps the value, so the formatter writes the character instead of
// doubling the backslash. ClickHouse does not know them and keeps the
// backslash.
func TestStringEscapeBigQuery(t *testing.T) {
	tests := []struct {
		name    string
		dialect keywords.SQLDialect
		sql     string
		want    string
		wantErr bool
	}{
		{"bigquery unicode", keywords.DialectBigQuery, `SELECT 'é'`, "é", false},
		{"bigquery long unicode", keywords.DialectBigQuery, `SELECT '\U0001F600'`, "😀", false},
		{"bigquery octal", keywords.DialectBigQuery, `SELECT '\101'`, "A", false},
		{"bigquery short unicode kept", keywords.DialectBigQuery, `SELECT '\u00'`, `\u00`, false},
		{"bigquery short octal kept", keywords.DialectBigQuery, `SELECT '\12'`, `\12`, false},
		// Forms that cannot be written back are not decoded and are never
		// rejected: they read as they did before \u and \ooo were decoded.
		{"bigquery surrogate kept", keywords.DialectBigQuery, `SELECT '\ud800'`, `\ud800`, false},
		{"bigquery nul unicode kept", keywords.DialectBigQuery, `SELECT '\u0000'`, `\u0000`, false},
		// \ooo and \xhh name one character U+0000..U+00FF in a string
		// (GoogleSQL lexical structure), NUL included.
		{"bigquery high octal decoded", keywords.DialectBigQuery, `SELECT '\377'`, "\u00ff", false},
		{"bigquery octal nul", keywords.DialectBigQuery, `SELECT '\000'`, "\x00", false},
		{"bigquery high hex decoded", keywords.DialectBigQuery, `SELECT '\xe9'`, "é", false},
		{"bigquery upper hex", keywords.DialectBigQuery, `SELECT '\X41'`, "A", false},
		{"bigquery octal above 0xff kept", keywords.DialectBigQuery, `SELECT '\777'`, `\777`, false},
		{"bigquery keeps escaped backslash", keywords.DialectBigQuery, `SELECT 'a\\u00e9'`, "a\\u00e9", false},
		{"bigquery unknown escape kept", keywords.DialectBigQuery, `SELECT 'a\.b'`, `a\.b`, false},
		{"bigquery hex still decoded", keywords.DialectBigQuery, `SELECT '\x41'`, "A", false},
		{"clickhouse unicode is not an escape", keywords.DialectClickHouse, `SELECT 'é'`, `é`, false},
		{"clickhouse octal is not an escape", keywords.DialectClickHouse, `SELECT '\101'`, `\101`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tkz, err := NewWithDialect(tt.dialect)
			if err != nil {
				t.Fatal(err)
			}
			tok, err := firstString(t, tkz, tt.sql)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("tokenize(%q) = %q, want an error", tt.sql, tok.Value)
				}
				return
			}
			if err != nil {
				t.Fatalf("tokenize(%q): %v", tt.sql, err)
			}
			if tok.Value != tt.want {
				t.Errorf("tokenize(%q) value = %q, want %q", tt.sql, tok.Value, tt.want)
			}
		})
	}
}
