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

package gosqlx

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

// TestSplitStatements_DollarBodiesSnowflakeRedshift checks that $$ ... $$
// procedure bodies are not cut at their inner semicolons for the dialects
// that use them besides PostgreSQL.
func TestSplitStatements_DollarBodiesSnowflakeRedshift(t *testing.T) {
	const proc = "CREATE PROCEDURE p() RETURNS INT LANGUAGE SQL AS $$ BEGIN INSERT INTO t VALUES (1); RETURN 1; END; $$"
	for _, d := range []string{"snowflake", "Snowflake", "redshift"} {
		t.Run(d, func(t *testing.T) {
			got := SplitStatements(proc+"; SELECT 2;", d)
			want := []string{proc, " SELECT 2"}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("SplitStatements(%q) = %q, want %q", d, got, want)
			}
		})
	}
	// Dialects without dollar quoting are unchanged.
	if got := SplitStatements("SELECT $$a; b$$", "mysql"); len(got) != 2 {
		t.Fatalf("mysql must not treat $$ as a quote, got %q", got)
	}
}

// TestParseReaderMultiple_SnowflakeDollarBody checks that a Snowflake $$ body
// with inner semicolons reaches the parser as one statement.
func TestParseReaderMultiple_SnowflakeDollarBody(t *testing.T) {
	const script = "CREATE PROCEDURE p() RETURNS INT LANGUAGE SQL AS $$ BEGIN INSERT INTO t VALUES (1); RETURN 1; END; $$;\nSELECT 2;"
	trees, err := ParseReaderMultiple(context.Background(), strings.NewReader(script), WithDialect("snowflake"))
	if err != nil {
		t.Fatalf("ParseReaderMultiple: %v", err)
	}
	if len(trees) != 2 {
		t.Fatalf("got %d trees, want 2", len(trees))
	}
}

// Snowflake and Redshift have only bare $$ quoting; '$' may appear inside
// identifiers and $tag$ is not a quote opener.
func TestSplitStatements_SnowflakeDollarInIdentifiers(t *testing.T) {
	for _, d := range []string{"snowflake", "redshift"} {
		for sql, want := range map[string]int{
			"SELECT a$b$c FROM t; SELECT 2":       2,
			"SELECT $a$ x ; $a$ FROM t; SELECT 2": 3,
		} {
			if got := SplitStatements(sql, d); len(got) != want {
				t.Errorf("%s: SplitStatements(%q) = %q, want %d statements", d, sql, got, want)
			}
		}
	}
}
