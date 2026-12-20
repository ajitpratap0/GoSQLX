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

package metrics

import (
	"os/exec"
	"strings"
	"testing"
)

// TestPoolRecordersInline guards the metrics-disabled cost of every tokenizer
// pool Get and Put: RecordPoolGet and RecordPoolPut (and the internal pool
// counters next to them) must stay inlinable, so with metrics off a call site
// costs one load and a branch, not a function call. Their enabled paths are
// out of line for exactly this reason; anything added to the inline wrappers
// that pushes them past the compiler's inlining budget fails here.
func TestPoolRecordersInline(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the package with -gcflags=-m")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go command not found")
	}
	// A constant command and constant arguments: nothing here comes from input.
	cmd := exec.Command("go", "build", "-gcflags=-m", ".", "../../internal/poolstats")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go build -gcflags=-m: %v\n%s", err, out)
	}
	inlinable := make(map[string]bool)
	for line := range strings.Lines(string(out)) {
		if _, fn, ok := strings.Cut(strings.TrimSpace(line), ": can inline "); ok {
			inlinable[fn] = true
		}
	}
	for _, fn := range []string{"RecordPoolGet", "RecordPoolPut", "IsEnabled", "(*Counter).Get", "(*Counter).Put"} {
		if !inlinable[fn] {
			t.Errorf("%s is no longer inlinable", fn)
		}
	}
}
