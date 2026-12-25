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
	"path/filepath"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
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

func TestFormatTrailingLowerTabs(t *testing.T) {
	cfg := FormatterConfig{KeywordCase: "lower", IndentSpaces: 0, CommaStyle: "trailing"}
	got, err := NewFormatter(cfg).Format("SELECT id,name FROM users")
	if err != nil {
		t.Fatal(err)
	}
	if want := "select\n\tid,\n\tname\nfrom users;\n"; got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

// Formatting must never drop part of a statement, including the statements
// and clauses the custom layout does not handle.
func TestFormatKeepsMeaning(t *testing.T) {
	for _, sql := range []string{
		"SELECT u.id, COUNT(*) AS n FROM users u LEFT JOIN orders o ON o.user_id = u.id WHERE a = 1 AND (b = 2 OR c = 3) GROUP BY u.id HAVING COUNT(*) > 1 ORDER BY n DESC, u.id LIMIT 10",
		"SELECT DISTINCT a FROM t1 JOIN t2 USING (id)",
		"WITH c AS (SELECT 1 AS x) SELECT x FROM c ORDER BY x NULLS LAST OFFSET 5",
		"SELECT ROW_NUMBER() OVER (PARTITION BY a ORDER BY b) FROM (SELECT * FROM t) s",
		"SELECT \"Mixed Case\" FROM \"My Table\"",
		"SELECT 1 UNION ALL SELECT 2",
		"INSERT INTO t (a, b) VALUES (1, 'x'), (2, 'y')",
		"UPDATE t SET a = 1, b = b + 1 WHERE id = 3",
		"DELETE FROM t WHERE id = 3",
		"SELECT 1; SELECT 2",
	} {
		for _, cfg := range []FormatterConfig{DefaultConfig(), {KeywordCase: "lower", IndentSpaces: 2, CommaStyle: "trailing"}} {
			got, err := NewFormatter(cfg).Format(sql)
			if err != nil {
				t.Errorf("%s: %v", sql, err)
				continue
			}
			before, err := gosqlx.Parse(sql)
			if err != nil {
				t.Fatal(err)
			}
			after, err := gosqlx.Parse(got)
			if err != nil {
				t.Errorf("output does not parse: %v\n%s", err, got)
				continue
			}
			if !strings.EqualFold(before.SQL(), after.SQL()) {
				t.Errorf("meaning changed\n in: %s\nout: %s", before.SQL(), after.SQL())
			}
		}
	}
}

func TestFormatKeepsComments(t *testing.T) {
	got, err := NewFormatter(DefaultConfig()).Format("-- active users\nSELECT id FROM users")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "-- active users") {
		t.Errorf("comment dropped:\n%s", got)
	}
}

func TestLoadConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if got, err := LoadConfig(path); err != nil || got != DefaultConfig() {
		t.Errorf("missing file: got %+v, %v", got, err)
	}
	if err := os.WriteFile(path, []byte(`{"comma_style": "trailing"}`), 0600); err != nil {
		t.Fatal(err)
	}
	want := DefaultConfig()
	want.CommaStyle = "trailing"
	if got, err := LoadConfig(path); err != nil || got != want {
		t.Errorf("partial file: got %+v, %v; want %+v", got, err, want)
	}
	if err := os.WriteFile(path, []byte(`{"keyword_case": "title"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Error("unknown keyword_case accepted")
	}
}
