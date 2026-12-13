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

package config

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestDecode_UnknownKeysAreReportedNotRejected(t *testing.T) {
	cases := []struct {
		name    string
		yml     string
		unknown []string
		check   func(*Config) bool
	}{
		{
			name:    "top-level dialect",
			yml:     "dialect: postgresql\nformat:\n  indent: 4\n",
			unknown: []string{"dialect (line 1)"},
			check:   func(c *Config) bool { return c.Format.Indent == 4 && c.Validation.Dialect == "" },
		},
		{
			name:    "misspelled section",
			yml:     "validation:\n  dialect: klingon\n",
			unknown: []string{"validation (line 1)"},
			check:   func(c *Config) bool { return c.Validation.Dialect == "" },
		},
		{
			name:    "nested keys",
			yml:     "format:\n  indnet: 4\n  indent: 3\nvalidate:\n  security:\n    max_size: 1\n",
			unknown: []string{"format.indnet (line 2)", "validate.security.max_size (line 6)"},
			check:   func(c *Config) bool { return c.Format.Indent == 3 },
		},
		{
			// The merge key is applied by yaml.v3, so it is not unknown; the
			// anchor-only top-level key is.
			name:    "merge key",
			yml:     "base: &b\n  indent: 6\nformat:\n  <<: *b\n",
			unknown: []string{"base (line 1)"},
			check:   func(c *Config) bool { return c.Format.Indent == 6 },
		},
		{
			name:    "typo inside merged anchor",
			yml:     "base: &b\n  indnt: 4\nformat:\n  <<: *b\n",
			unknown: []string{"base (line 1)", "format.indnt (line 2)"},
			check:   func(c *Config) bool { return c.Format.Indent == 2 },
		},
		{
			name:  "known keys only",
			yml:   "validate:\n  dialect: mysql\n",
			check: func(c *Config) bool { return c.Validation.Dialect == "mysql" },
		},
		{
			name:  "empty",
			yml:   "",
			check: func(c *Config) bool { return c.Format.Indent == 2 },
		},
		{
			name:  "comments only",
			yml:   "# nothing here\n",
			check: func(c *Config) bool { return c.Format.Indent == 2 },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, unknown, err := decode([]byte(tc.yml))
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if !slices.Equal(unknown, tc.unknown) {
				t.Errorf("unknown = %q, want %q", unknown, tc.unknown)
			}
			if !tc.check(cfg) {
				t.Errorf("decoded config %+v does not match", cfg)
			}
		})
	}
}

func TestDecode_MalformedAndMistypedAreErrors(t *testing.T) {
	for name, yml := range map[string]string{
		"syntax":         "format: [\n",
		"wrong type":     "format:\n  indent: four\n",
		"section scalar": "format: 4\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := decode([]byte(yml)); err == nil {
				t.Fatal("want an error")
			}
		})
	}
}

func TestCollectUnknownKeys_ContainerShapes(t *testing.T) {
	// Config has no pointer, slice or map fields today; these types check
	// that a struct reached through any of them is still checked.
	type item struct {
		Name string `yaml:"name"`
	}
	type shapes struct {
		Ptr    *item           `yaml:"ptr"`
		PtrPtr **item          `yaml:"ptrptr"`
		List   []item          `yaml:"list"`
		Ptrs   []*item         `yaml:"ptrs"`
		Arr    [1]item         `yaml:"arr"`
		ByName map[string]item `yaml:"by_name"`
		Nested map[string][]*item
		Plain  map[string]int `yaml:"plain"`
	}
	cases := []struct {
		name, yml string
		unknown   []string
	}{
		{"pointer", "ptr:\n  name: a\n  nmae: b\n", []string{"ptr.nmae (line 3)"}},
		{"pointer to pointer", "ptrptr:\n  bad: 1\n", []string{"ptrptr.bad (line 2)"}},
		{"null pointer", "ptr: null\n", nil},
		{"slice", "list:\n  - name: a\n  - nmae: b\n", []string{"list[1].nmae (line 3)"}},
		{"slice of pointers", "ptrs:\n  - bad: 1\n", []string{"ptrs[0].bad (line 2)"}},
		{"array", "arr:\n  - bad: 1\n", []string{"arr[0].bad (line 2)"}},
		{"map", "by_name:\n  x:\n    name: a\n  y:\n    bad: 1\n", []string{"by_name.y.bad (line 5)"}},
		{"map of slices of pointers", "nested:\n  k:\n    - bad: 1\n", []string{"nested.k[0].bad (line 3)"}},
		{"map keys are data", "plain:\n  anything: 1\n", nil},
		{"alias", "base: &b\n  bad: 1\nptr: *b\n", []string{"base (line 1)", "ptr.bad (line 2)"}},
		{"merge key is not unknown", "base: &b\n  name: a\nptr:\n  <<: *b\n", []string{"base (line 1)"}},
		{"typo inside merged anchor", "base: &b\n  nmae: a\nptr:\n  <<: *b\n  name: c\n", []string{"base (line 1)", "ptr.nmae (line 2)"}},
		{"merge sequence", "a: &a\n  name: x\nb: &b\n  bad: 1\nptr:\n  <<: [*a, *b]\n", []string{"a (line 1)", "b (line 3)", "ptr.bad (line 4)"}},
		{"inline merged mapping", "list:\n  - <<: {nmae: x}\n", []string{"list[0].nmae (line 2)"}},
		{"merge into map", "m: &m\n  k:\n    bad: 1\nby_name:\n  <<: *m\n", []string{"m (line 1)", "by_name.k.bad (line 3)"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var root yaml.Node
			if err := yaml.Unmarshal([]byte(tc.yml), &root); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			got := collectUnknownKeys(root.Content[0], reflect.TypeOf(shapes{}), "", nil)
			if !slices.Equal(got, tc.unknown) {
				t.Errorf("unknown = %q, want %q", got, tc.unknown)
			}
		})
	}
}

func writeConfig(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadWith_SharedWarningsReportEachFileOnce(t *testing.T) {
	var buf bytes.Buffer
	warn := NewWarnings(&buf)
	a := writeConfig(t, ".gosqlx.yml", "dialect: postgresql\nvalidate:\n  dialect: mysql\n")
	b := writeConfig(t, ".gosqlx.yml", "extra: 1\n")
	for range 2 {
		for _, path := range []string{a, b} {
			if _, err := LoadWith(path, warn); err != nil {
				t.Fatalf("LoadWith(%s): %v", path, err)
			}
		}
	}
	got := buf.String()
	if strings.Count(got, "warning:") != 2 ||
		!strings.Contains(got, a+": unknown configuration key dialect (line 1)") ||
		!strings.Contains(got, b+": unknown configuration key extra (line 1)") {
		t.Errorf("warnings = %q, want one per file", got)
	}
}

func TestLoadWith_SeparateWarningsShareNothing(t *testing.T) {
	// A long-lived process (an editor integration, an embedder) that loads
	// the same file again with a new Warnings is told again: there is no
	// process-wide record of what was reported.
	path := writeConfig(t, ".gosqlx.yml", "dialect: postgresql\n")
	for i := range 3 {
		var buf bytes.Buffer
		if _, err := LoadWith(path, NewWarnings(&buf)); err != nil {
			t.Fatalf("LoadWith: %v", err)
		}
		if strings.Count(buf.String(), "warning:") != 1 {
			t.Errorf("load %d: warnings = %q, want one", i, buf.String())
		}
	}
}

func TestLoadWith_NilWarningsDiscards(t *testing.T) {
	path := writeConfig(t, "c.yml", "dialect: postgresql\n")
	if _, err := LoadWith(path, nil); err != nil {
		t.Fatalf("LoadWith: %v", err)
	}
	if _, err := LoadWith(path, NewWarnings(nil)); err != nil {
		t.Fatalf("LoadWith: %v", err)
	}
}

func TestLoadWith_ConcurrentLoadsAreRaceFree(t *testing.T) {
	var buf safeBuffer
	warn := NewWarnings(&buf)
	path := writeConfig(t, ".gosqlx.yml", "dialect: postgresql\n")
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := LoadWith(path, warn); err != nil {
				t.Errorf("LoadWith: %v", err)
			}
			// Independent Warnings may run alongside the shared one.
			if _, err := LoadWith(path, NewWarnings(io.Discard)); err != nil {
				t.Errorf("LoadWith: %v", err)
			}
		}()
	}
	wg.Wait()
	if got := buf.String(); strings.Count(got, "warning:") != 1 {
		t.Errorf("warnings = %q, want exactly one", got)
	}
}

type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestLoad_InvalidValueOfKnownKeyIsStillAnError(t *testing.T) {
	path := writeConfig(t, "c.yml", "extra: 1\nvalidate:\n  dialect: klingon\n")
	if _, err := LoadWith(path, nil); err == nil || !strings.Contains(err.Error(), "invalid configuration") {
		t.Fatalf("err = %v, want an invalid configuration error", err)
	}
}
