// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package validate

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadInputFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, size int) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(strings.Repeat("x", size)), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	small, atDefault, aboveDefault := write("small.sql", 10), write("at.sql", MaxFileSize), write("above.sql", MaxFileSize+1)

	tests := []struct {
		name    string
		path    string
		maxSize int64
		want    int // bytes read, or -1 for an error
	}{
		{"below the limit", small, 11, 10},
		{"at the limit", small, 10, 10},
		{"above the limit", small, 9, -1},
		{"zero means the default", atDefault, 0, MaxFileSize},
		{"zero is not unlimited", aboveDefault, 0, -1},
		{"negative is not unlimited", aboveDefault, -1, -1},
		{"a higher setting does not raise the limit", aboveDefault, MaxFileSize + 1, -1},
		{"largest limit", small, math.MaxInt64, 10},
		{"other checks still apply", write("small.exe", 1), 10, -1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ReadInputFile(tt.path, tt.maxSize)
			if (err != nil) != (tt.want < 0) || (err == nil && len(got) != tt.want) {
				t.Fatalf("got %d bytes, error %v; want %d", len(got), err, tt.want)
			}
		})
	}
}

// endless is a file that keeps growing while it is read.
type endless struct{ read int64 }

func (e *endless) Read(p []byte) (int, error) {
	e.read += int64(len(p))
	return len(p), nil
}

func TestReadLimitStopsAtTheLimit(t *testing.T) {
	const limit = 1000
	r := &endless{}
	if _, err := readLimit(r, limit); err == nil || !strings.Contains(err.Error(), "file too large") {
		t.Fatalf("got %v, want a file too large error", err)
	}
	if r.read != limit+1 {
		t.Errorf("read %d bytes, want %d", r.read, limit+1)
	}
}

func TestReadFileLimitRejectsDirectory(t *testing.T) {
	if _, err := ReadFileLimit(t.TempDir(), 0); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("got %v, want a not a regular file error", err)
	}
}
