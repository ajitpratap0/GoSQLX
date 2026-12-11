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

package cmdutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsValidSQLFileExtension(t *testing.T) {
	tests := []struct {
		ext  string
		want bool
	}{
		{".sql", true},
		{".txt", true},
		{"", false},
		{".go", false},
		{".csv", false},
		{".SQL", false}, // case-sensitive
	}
	for _, tt := range tests {
		if got := IsValidSQLFileExtension(tt.ext); got != tt.want {
			t.Errorf("IsValidSQLFileExtension(%q) = %v, want %v", tt.ext, got, tt.want)
		}
	}
}

func TestExpandDirectory(t *testing.T) {
	dir := t.TempDir()

	// Create test files
	os.WriteFile(filepath.Join(dir, "a.sql"), []byte("SELECT 1"), 0644)
	os.WriteFile(filepath.Join(dir, "b.txt"), []byte("SELECT 2"), 0644)
	os.WriteFile(filepath.Join(dir, "c.go"), []byte("package x"), 0644)
	os.Mkdir(filepath.Join(dir, "subdir"), 0755)

	files, err := ExpandDirectory(dir)
	if err != nil {
		t.Fatalf("ExpandDirectory() error: %v", err)
	}

	// Should find .sql and .txt but not .go or subdir
	if len(files) != 2 {
		t.Errorf("ExpandDirectory() returned %d files, want 2: %v", len(files), files)
	}
}

func TestExpandDirectory_NotExist(t *testing.T) {
	_, err := ExpandDirectory("/nonexistent/path")
	if err == nil {
		t.Error("ExpandDirectory() expected error for nonexistent path")
	}
}

func TestLooksLikeSQL(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{"SELECT * FROM t", true},
		{"INSERT INTO t VALUES (1)", true},
		{"hello world", false},
		{"", false},
		{"CREATE TABLE t (id INT)", true},
	}
	for _, tt := range tests {
		if got := LooksLikeSQL(tt.input); got != tt.want {
			t.Errorf("LooksLikeSQL(%q) = %v, want %v", tt.input, got, tt.want)
		}
	}
}

func TestDetectAndReadInputSQLWithSlashes(t *testing.T) {
	for _, sql := range []string{"SELECT 1 UNION/**/SELECT 2", "SELECT 4 / 2", "SELECT '/tmp/query.sql'"} {
		result, err := DetectAndReadInput(sql)
		if err != nil {
			t.Fatalf("DetectAndReadInput(%q): %v", sql, err)
		}
		if result.Type != InputTypeSQL || string(result.Content) != sql {
			t.Fatalf("unexpected input: %+v", result)
		}
	}
	// An existing file remains a file even when its name looks like SQL.
	path := filepath.Join(t.TempDir(), "SELECT query.sql")
	if err := os.WriteFile(path, []byte("SELECT 7"), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := DetectAndReadInput(path)
	if err != nil {
		t.Fatal(err)
	}
	if result.Type != InputTypeFile || string(result.Content) != "SELECT 7" {
		t.Fatalf("unexpected file input: %+v", result)
	}
	if _, err := DetectAndReadInput(filepath.Join(t.TempDir(), "missing.sql")); err == nil {
		t.Fatal("missing file should fail")
	}
}

func TestLooksLikeSQLAnyStatement(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{"COMMIT;", true},
		{"commit", true},
		{"BEGIN", true},
		{"BEGIN; SELECT 1; COMMIT", true},
		{"GRANT SELECT ON t TO ROLE r;", true},
		{"CALL p(1, 'x')", true},
		{"DO $$ BEGIN END $$", true},
		{"COPY t FROM STDIN", true},
		{"SET search_path = a", true},
		{"VALUES (1), (2)", true},
		{"TABLE t", true},
		{"SAVEPOINT s", true},
		{"FETCH NEXT FROM c", true},
		{"SYSTEM FLUSH LOGS", true},
		{"OPTIMIZE TABLE t", true},
		{"VACUUM t", true},
		{"USE db", true},
		{"EXECUTE IMMEDIATE 'select 1'", true},
		{"(SELECT 1) UNION (SELECT 2)", true},
		{"((SELECT 1))", true},
		{"-- c\nSELECT 1", true},
		{"/* c */ SELECT 1", true},
		{"/* a */ -- b\n (SELECT 1)", true},
		{"SELEC * FROM t", true},
		{"selct 1", true},
		{"SELECT", true},
		{"VACUUM", true},
		// not SQL
		{"backup", false},
		{"set/x.sql", false},
		{"select.sql", false},
		{"missing/dir/x.sql", false},
		{"hello world", false},
		{"just some random text that is not SQL", false},
		{"-- only a comment", false},
		{"/* unterminated", false},
		{"(", false},
		{"", false},
		{"x.sql", false},
	}
	for _, tt := range tests {
		if got := LooksLikeSQL(tt.input); got != tt.want {
			t.Errorf("LooksLikeSQL(%q) = %v, want %v", tt.input, got, tt.want)
		}
	}
}

func TestDetectAndReadInputPathErrors(t *testing.T) {
	if _, err := DetectAndReadInput("missing/dir/x.sql"); err == nil || !strings.Contains(err.Error(), "invalid file path") {
		t.Errorf("missing/dir/x.sql: err = %v, want invalid file path", err)
	}
	if _, err := DetectAndReadInput("plainword"); err == nil || !strings.Contains(err.Error(), "does not appear to be valid SQL") {
		t.Errorf("plainword: err = %v, want not-SQL error", err)
	}
	if res, err := DetectAndReadInput("COMMIT;"); err != nil || res.Type != InputTypeSQL {
		t.Errorf("COMMIT;: res = %+v err = %v", res, err)
	}
}
