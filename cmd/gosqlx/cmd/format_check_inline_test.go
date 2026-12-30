// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// --check gives inline SQL the verdict it gives the same text in a file.
func TestFormatCheckInlineSQL(t *testing.T) {
	t.Chdir(t.TempDir())
	check, inPlace := formatCheck, formatInPlace
	t.Cleanup(func() { formatCheck, formatInPlace = check, inPlace })
	formatCheck, formatInPlace = true, false

	run := func(sql string) (string, error) {
		cmd := &cobra.Command{}
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		return out.String(), formatInlineSQL(cmd, sql)
	}
	out, err := run("select  1")
	if err == nil || !IsSilentError(err) {
		t.Fatalf("unformatted SQL: out=%q err=%v, want a silent failure", out, err)
	}
	for _, sql := range []string{"SELECT 1", "SELECT 1\n"} {
		if out, err := run(sql); err != nil || out != "" {
			t.Errorf("formatted SQL %q: out=%q err=%v", sql, out, err)
		}
	}

	formatCheck, formatInPlace = false, true
	if _, err := run("select 1"); err == nil || !strings.Contains(err.Error(), "-i") {
		t.Errorf("-i with inline SQL: err=%v, want it to be rejected", err)
	}
}

// Output of format, newline included, passes --check on stdin.
func TestNeedsFormatting(t *testing.T) {
	for _, tc := range []struct {
		original, formatted string
		want                bool
	}{
		{"SELECT 1\n", "SELECT 1", false},
		{"SELECT 1", "SELECT 1", false},
		{"select 1\n", "SELECT 1", true},
		{"SELECT 1\n\n", "SELECT 1", true},
	} {
		if got := needsFormatting(tc.original, tc.formatted); got != tc.want {
			t.Errorf("needsFormatting(%q, %q) = %t, want %t", tc.original, tc.formatted, got, tc.want)
		}
	}
}

// validate expands a directory to its *.sql files, as format and lint do.
func TestValidateDirectory(t *testing.T) {
	dir := t.TempDir()
	for name, sql := range map[string]string{"a.sql": "SELECT 1", "b.SQL": "SELECT 2", "c.txt": "not sql"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(sql), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	result, err := NewValidator(&out, &out, ValidatorOptions{ShowStats: true}).Validate([]string{dir + "/"})
	if err != nil || result.ValidFiles != 2 || result.InvalidFiles != 0 {
		t.Fatalf("result=%+v err=%v\n%s", result, err, out.String())
	}
}

// watch takes the dialect and format style from .gosqlx.yml.
func TestWatchUsesConfiguredStyleAndDialect(t *testing.T) {
	t.Chdir(t.TempDir())
	config := "format:\n  uppercase_keywords: false\n  indent: 4\nvalidate:\n  dialect: mssql\n"
	if err := os.WriteFile(".gosqlx.yml", []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	fw, err := newWatcherFromCommand(watchCmd)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fw.Close() })
	f := fw.opts.FormatterOpts
	if f.Uppercase || f.IndentSize != 4 || f.Dialect != "sqlserver" || fw.opts.ValidatorOpts.Dialect != "sqlserver" {
		t.Errorf("formatter=%+v validator=%+v", f, fw.opts.ValidatorOpts)
	}
}
