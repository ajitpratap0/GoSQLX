// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const sizeTestSQL = "SELECT id FROM users;\n"

// chdirWithConfig moves to a new directory with q.sql, sub/q.sql and, unless
// config is empty, a .gosqlx.yml.
func chdirWithConfig(t *testing.T, config string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	t.Setenv("GITHUB_STEP_SUMMARY", "")
	t.Chdir(dir)
	files := map[string]string{"q.sql": sizeTestSQL, filepath.Join("sub", "q.sql"): sizeTestSQL}
	if config != "" {
		files[".gosqlx.yml"] = config
	}
	sub, err := os.MkdirTemp(".", "sub") // private to the owner
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(sub, "sub"); err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func sizeConfig(limit string) string {
	return fmt.Sprintf("validate:\n  security:\n    max_file_size: %s\n", limit)
}

// fileCommands lists every command that reads a SQL file named on the command line.
var fileCommands = [][]string{
	{"validate", "q.sql"},
	{"validate", "-r", "sub"},
	{"format", "q.sql"},
	{"parse", "q.sql"},
	{"analyze", "q.sql"},
	{"lint", "q.sql"},
	{"lint", "-r", "sub"},
	{"lint", "--security", "q.sql"},
	{"highlight", "q.sql"},
	{"transpile", "q.sql"},
	{"optimize", "q.sql"},
	{"action", "--files", "q.sql"},
}

func TestCLI_MaxFileSize(t *testing.T) {
	size := len(sizeTestSQL)
	tests := []struct {
		name, config string
		wantErr      bool
	}{
		{"no configuration", "", false},
		{"file below the limit", sizeConfig(strconv.Itoa(size + 1)), false},
		{"file at the limit", sizeConfig(strconv.Itoa(size)), false},
		{"file above the limit", sizeConfig(strconv.Itoa(size - 1)), true},
		{"zero is the default", sizeConfig("0"), false},
		{"empty value is the default", sizeConfig(""), false},
		{"largest value", sizeConfig("9223372036854775807"), false},
		{"negative", sizeConfig("-1"), true},
		{"not a number", sizeConfig("big"), true},
	}
	for _, tt := range tests {
		for _, args := range fileCommands {
			t.Run(tt.name+"/"+strings.Join(args, " "), func(t *testing.T) {
				chdirWithConfig(t, tt.config)
				res := runCLI(t, nil, args...)
				if (res.err != nil) != tt.wantErr {
					t.Fatalf("err = %v, wantErr %v\nstdout: %s\nstderr: %s", res.err, tt.wantErr, res.stdout, res.stderr)
				}
				// action writes to os.Stdout, which runCLI does not capture.
				if tt.name == "file above the limit" && args[0] != "action" {
					all := res.stdout + res.stderr + res.err.Error()
					if want := fmt.Sprintf("file too large: %d bytes (max %d bytes)", size, size-1); !strings.Contains(all, want) {
						t.Fatalf("output does not contain %q:\n%s", want, all)
					}
				}
			})
		}
	}
}

// The setting can only lower the limit: 10MB is the most the tokenizer accepts.
func TestCLI_MaxFileSizeAboveDefault(t *testing.T) {
	big := strings.Repeat(" ", MaxFileSize) + sizeTestSQL
	for _, config := range []string{"", sizeConfig("20971520")} {
		chdirWithConfig(t, config)
		if err := os.WriteFile("q.sql", []byte(big), 0o600); err != nil {
			t.Fatal(err)
		}
		res := runCLI(t, nil, "validate", "q.sql")
		if !strings.Contains(res.stderr, "(max 10485760 bytes)") {
			t.Errorf("config %q: want a file too large error, got %.300s", config, res.stderr)
		}
	}
}

// The setting bounds files. Inline SQL and stdin keep their own 10MB limit.
func TestCLI_MaxFileSizeNotForInlineOrStdin(t *testing.T) {
	for _, name := range []string{"validate", "format", "parse", "analyze", "lint", "highlight", "transpile", "optimize"} {
		t.Run(name, func(t *testing.T) {
			chdirWithConfig(t, sizeConfig("5"))
			if res := runCLI(t, nil, name, "SELECT id FROM users"); res.err != nil {
				t.Errorf("inline: %v\n%s", res.err, res.stderr)
			}
			if res := runCLI(t, new(sizeTestSQL), name, "-"); res.err != nil {
				t.Errorf("stdin: %v\n%s", res.err, res.stderr)
			}
		})
	}
}

// Commands that write must leave a file above the limit alone.
func TestCLI_MaxFileSizeKeepsFile(t *testing.T) {
	const sql = "select id  from users;   \n"
	for _, args := range [][]string{{"format", "-i", "q.sql"}, {"lint", "--auto-fix", "q.sql"}} {
		chdirWithConfig(t, sizeConfig("5"))
		if err := os.WriteFile("q.sql", []byte(sql), 0o600); err != nil {
			t.Fatal(err)
		}
		if res := runCLI(t, nil, args...); res.err == nil {
			t.Errorf("%v: no error", args)
		}
		if got, _ := os.ReadFile("q.sql"); string(got) != sql {
			t.Errorf("%v changed the file to %q", args, got)
		}
	}
}

func TestWatchUsesMaxFileSize(t *testing.T) {
	chdirWithConfig(t, sizeConfig("5"))
	resetCLIFlags()
	fw, err := newWatcherFromCommand(watchCmd)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fw.Close() }()
	if v, f := fw.opts.ValidatorOpts.MaxFileSize, fw.opts.FormatterOpts.MaxFileSize; v != 5 || f != 5 {
		t.Errorf("limits = %d (validate), %d (format), want 5", v, f)
	}
}

func TestActionConfigMaxFileSize(t *testing.T) {
	chdirWithConfig(t, "")
	if err := os.WriteFile("ci.yml", []byte(sizeConfig("5")), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOSQLX_CONFIG", "")
	if res := runCLI(t, nil, "action", "--files", "q.sql", "--config", "ci.yml"); res.err == nil {
		t.Error("the limit in --config was not applied")
	}
}
