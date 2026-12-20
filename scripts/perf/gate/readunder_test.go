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
	"testing"
	"testing/fstest"
)

// readUnderErr reads name (slash-separated, relative) inside dir through an
// os.Root, so a test can never read outside the temporary directory it made.
func readUnderErr(dir, name string) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.ReadFile(name)
}

// readUnder is readUnderErr for files a test expects to exist.
func readUnder(t *testing.T, dir, name string) []byte {
	t.Helper()
	b, err := readUnderErr(dir, name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return b
}

// putFile writes content at rel (slash-separated) under dir, creating the
// parent directories, by copying a one-file in-memory tree with os.CopyFS.
// CopyFS creates directories and files with the default modes (0777/0666,
// less the umask) and keeps only the executable bit of mode, so fixtures get
// no hand-picked permission bits; executable marks a stub script runnable. An
// existing file at rel is replaced.
func putFile(t *testing.T, dir, rel, content string, executable bool) {
	t.Helper()
	if root, err := os.OpenRoot(dir); err == nil {
		_ = root.Remove(rel) // CopyFS refuses to overwrite
		root.Close()
	}
	f := &fstest.MapFile{Data: []byte(content)}
	if executable {
		f.Mode = 0o100
	}
	if err := os.CopyFS(dir, fstest.MapFS{rel: f}); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
}
