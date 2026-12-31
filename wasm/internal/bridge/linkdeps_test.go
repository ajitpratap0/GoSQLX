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

package bridge

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestWASMBuildOmitsJSONEngine keeps the encoding/json engine (about 380 KB
// of gzipped WASM on Go 1.27) out of the playground binary. It comes back if
// anything in the WASM graph calls MarshalJSON through an interface (which
// keeps ast.LiteralValue's methods), calls encoding/json directly, or logs
// through log/slog (whose default handler uses encoding/json).
//
// A cold WASM build can exceed the per-package race-test timeout, so the test
// runs only when GOSQLX_WASM_LINK_CHECK=1; CI's Build job sets it:
//
//	GOSQLX_WASM_LINK_CHECK=1 go test -run TestWASMBuildOmitsJSONEngine ./wasm/internal/bridge
func TestWASMBuildOmitsJSONEngine(t *testing.T) {
	if os.Getenv("GOSQLX_WASM_LINK_CHECK") != "1" {
		t.Skip("set GOSQLX_WASM_LINK_CHECK=1 to build the WASM and check its links")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatal("go command not found")
	}
	for _, tags := range []string{"", "gosqlx_npm"} {
		t.Run("tags="+tags, func(t *testing.T) { checkWASMLinks(t, goBin, tags) })
	}
}

func checkWASMLinks(t *testing.T, goBin, tags string) {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(goBin, "build", "-trimpath", "-tags", tags, "-ldflags=-dumpdep", "-o", filepath.Join(t.TempDir(), "out.wasm"), "./wasm") // #nosec G204 -- fixed arguments
	cmd.Dir = root
	// Clear inherited flags: -race, -cover or build tags would change or break
	// the js/wasm build this test is meant to inspect.
	cmd.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm", "CGO_ENABLED=0", "GOFLAGS=", "GOEXPERIMENT=", "GOWORK=off")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		t.Fatalf("build WASM: %v\n%s", err, out.Bytes())
	}

	edges, sawEntry := 0, false
	for line := range strings.SplitSeq(out.String(), "\n") {
		from, to, ok := strings.Cut(line, " -> ")
		if !ok {
			continue
		}
		edges++
		from = strings.TrimSuffix(from, " <UsedInIface>")
		to = strings.TrimSuffix(to, " <UsedInIface>")
		if to == "github.com/ajitpratap0/GoSQLX/wasm/internal/bridge.ParseJSON" {
			sawEntry = true
		}
		if strings.HasPrefix(from, "encoding/json") || strings.HasPrefix(from, "type:") {
			continue // edges inside the package or from type data
		}
		if bannedLink(to) {
			t.Errorf("WASM links %s (from %s)", to, from)
		}
	}
	// Guard against a silent pass if the linker's dump format changes.
	if edges < 1000 || !sawEntry {
		t.Fatalf("dependency dump looks wrong: %d edges, bridge.ParseJSON reached: %v", edges, sawEntry)
	}
}

// bannedLink reports whether a link target means the JSON engine (or a path
// into it) is in the binary. The package's init, its error types and their
// methods are small and reachable through errors.As, so they are allowed.
func bannedLink(to string) bool {
	switch to {
	case "log/slog.(*Logger).logAttrs",
		"github.com/ajitpratap0/GoSQLX/pkg/sql/ast.LiteralValue.MarshalJSON",
		"github.com/ajitpratap0/GoSQLX/pkg/sql/ast.(*LiteralValue).MarshalJSON",
		"github.com/ajitpratap0/GoSQLX/pkg/sql/ast.(*LiteralValue).UnmarshalJSON":
		return true
	}
	rest, ok := strings.CutPrefix(to, "encoding/json")
	if !ok {
		return false
	}
	_, name, _ := strings.Cut(rest, ".")
	return !strings.HasPrefix(name, ".") && // compiler-generated symbols such as encoding/json..inittask
		!isFuncData(name) &&
		!strings.Contains(name, "Error") &&
		!strings.HasPrefix(name, "init") &&
		!strings.HasPrefix(name, "transform")
}

// isFuncData reports whether name is a function's metadata blob (stack
// objects, open-coded defers, argument info) rather than code. The linker
// deduplicates these read-only blobs by content, so an unrelated function
// whose metadata is byte-identical points at a symbol named after an
// encoding/json function without linking that function.
func isFuncData(name string) bool {
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		switch suffix := name[i+1:]; {
		case suffix == "stkobj", suffix == "opendefer", suffix == "argliveinfo", suffix == "wrapinfo",
			strings.HasPrefix(suffix, "arginfo"):
			return true
		}
	}
	return false
}
