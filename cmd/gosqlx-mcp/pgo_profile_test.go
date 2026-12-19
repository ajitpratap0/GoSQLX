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
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// The PGO profile that `go build` applies (-pgo=auto) to the two shipped
// binaries. scripts/perf/pgo-refresh.sh writes both copies.
var pgoProfiles = []string{
	filepath.Join("..", "gosqlx", "default.pgo"),
	"default.pgo",
}

// maxPGOProfileBytes bounds the committed profile: the merged gated-suite
// profile is a few hundred kilobytes, and a much larger one means the recipe
// changed (for example a profile with labels or many more benchmarks).
const maxPGOProfileBytes = 2 << 20

// TestPGOProfileCopiesIdentical requires cmd/gosqlx/default.pgo and
// cmd/gosqlx-mcp/default.pgo to be identical regular files. Each main package
// needs its own copy, and it must be a real file rather than a symlink because
// module zips drop symlinks, so `go install ...@version` would build without
// PGO. A refresh that updates one copy only would ship two different builds.
func TestPGOProfileCopiesIdentical(t *testing.T) {
	var first []byte
	for i, path := range pgoProfiles {
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatalf("PGO profile missing (regenerate with `task pgo:refresh`): %v", err)
		}
		if !fi.Mode().IsRegular() {
			t.Fatalf("%s is %v, want a regular file (module zips drop symlinks)", path, fi.Mode().Type())
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = b
			continue
		}
		if !bytes.Equal(first, b) {
			t.Errorf("%s and %s differ; copy one over the other (scripts/perf/pgo-refresh.sh writes both)", pgoProfiles[0], path)
		}
	}
}

// TestPGOProfileContent checks that the committed profile is a gzipped pprof
// protobuf of sane size that carries no absolute developer, runner or
// toolchain paths (the refresh builds with -trimpath).
func TestPGOProfileContent(t *testing.T) {
	b, err := os.ReadFile(pgoProfiles[0])
	if err != nil {
		t.Fatalf("PGO profile missing (regenerate with `task pgo:refresh`): %v", err)
	}
	if len(b) > maxPGOProfileBytes {
		t.Errorf("profile is %d bytes, want at most %d", len(b), maxPGOProfileBytes)
	}
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("profile is not gzip-compressed pprof output: %v", err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("decompressing profile: %v", err)
	}
	if len(raw) == 0 {
		t.Fatal("profile is empty")
	}
	for _, needle := range []string{"/Users/", "/home/", "/Volumes/", `C:\`} {
		if n := bytes.Count(raw, []byte(needle)); n > 0 {
			t.Errorf("profile contains %d occurrences of %q; build the profiled test binaries with -trimpath", n, needle)
		}
	}
	// The profile must name GoSQLX code, or it optimises nothing of ours.
	if !bytes.Contains(raw, []byte("github.com/ajitpratap0/GoSQLX/pkg/sql/parser.")) {
		t.Error("profile has no samples in pkg/sql/parser")
	}
}
