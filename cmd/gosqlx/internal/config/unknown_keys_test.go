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
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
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

func TestLoad_UnknownKeyWarnsOncePerFile(t *testing.T) {
	var buf bytes.Buffer
	SetWarningOutput(&buf)
	t.Cleanup(func() { SetWarningOutput(nil) })

	path := filepath.Join(t.TempDir(), ".gosqlx.yml")
	if err := os.WriteFile(path, []byte("dialect: postgresql\nvalidate:\n  dialect: mysql\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		cfg, err := Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.Validation.Dialect != "mysql" {
			t.Errorf("dialect = %q, want mysql", cfg.Validation.Dialect)
		}
	}
	got := buf.String()
	if strings.Count(got, "warning:") != 1 || !strings.Contains(got, path) || !strings.Contains(got, "dialect (line 1)") {
		t.Errorf("warnings = %q, want one warning naming %s and the key", got, path)
	}
}

func TestLoad_InvalidValueOfKnownKeyIsStillAnError(t *testing.T) {
	SetWarningOutput(&bytes.Buffer{})
	t.Cleanup(func() { SetWarningOutput(nil) })
	path := filepath.Join(t.TempDir(), "c.yml")
	if err := os.WriteFile(path, []byte("extra: 1\nvalidate:\n  dialect: klingon\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "invalid configuration") {
		t.Fatalf("err = %v, want an invalid configuration error", err)
	}
}
