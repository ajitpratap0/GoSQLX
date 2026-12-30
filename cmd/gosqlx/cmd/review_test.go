// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/review"
)

func reviewFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	f := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(f), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return f
}

func runReview(t *testing.T, args ...string) (string, error) {
	t.Helper()
	oldFormat, oldOutput := format, outputFile
	format, outputFile = "json", ""
	defer func() { format, outputFile = oldFormat, oldOutput }()
	c := newReviewCmd()
	c.SilenceUsage = true
	c.SilenceErrors = true
	out := new(bytes.Buffer)
	c.SetOut(out)
	c.SetArgs(args)
	err := c.Execute()
	return out.String(), err
}

func TestReviewRolloutCLI(t *testing.T) {
	dir := t.TempDir()
	b := reviewFile(t, dir, "old.sql", "CREATE TABLE orders(id INT, total INT)")
	h := reviewFile(t, dir, "new.sql", "CREATE TABLE orders(id INT, amount INT)")
	path := filepath.Join(dir, "queries")
	q := reviewFile(t, path, "sub/b.sql", "SELECT total FROM orders")
	reviewFile(t, path, "a.sql", "SELECT id FROM orders; DELETE FROM orders")
	manifest, err := runReview(t, "workload", q)
	if err != nil || strings.Contains(manifest, "orders") {
		t.Fatalf("%s %v", manifest, err)
	}
	m := reviewFile(t, dir, "counts.json", manifest)
	args := []string{"rollout", "--base-schema", b, "--head-schema", h, "--workload", m, path}
	out, err := runReview(t, args...)
	var r review.Report
	if err != nil || json.Unmarshal([]byte(out), &r) != nil || r.Breaks != 1 || r.Incomplete != 1 || len(r.Queries) != 3 || r.Queries[0].File != "sub/b.sql" || r.Queries[0].Usage.Count != 1 {
		t.Fatalf("%s %v", out, err)
	}
	for _, flag := range []string{"--fail-on-break", "--strict"} {
		if result, e := runReview(t, append(args, flag)...); e == nil || result != out {
			t.Fatalf("gate lost the report: %v %s", e, result)
		}
	}
	for _, body := range []string{manifest + " {}", strings.Replace(manifest, "{", `{"sql":"oops",`, 1)} {
		reviewFile(t, dir, "counts.json", body)
		if _, e := runReview(t, args...); e == nil {
			t.Errorf("accepted malformed manifest")
		}
	}
}

func TestReviewToolsCLI(t *testing.T) {
	dir := t.TempDir()
	schema := reviewFile(t, dir, "schema.sql", "CREATE TABLE orders(id INT PRIMARY KEY, total INT NOT NULL, status TEXT NOT NULL); CREATE TABLE items(id INT PRIMARY KEY, order_id INT NOT NULL)")
	query := reviewFile(t, dir, "q.sql", "SELECT SUM(o.total) FROM orders o JOIN items i ON o.id=i.order_id")
	before := reviewFile(t, dir, "before.sql", "SELECT id FROM orders WHERE status='paid'")
	after := reviewFile(t, dir, "after.sql", "SELECT id FROM orders WHERE status='void'")
	const script = "SELECT total FROM orders;  -- keep\nSELECT total FROM orders;\n"
	file := reviewFile(t, dir, "rename.sql", script)
	src := reviewFile(t, dir, "app.go", `package a
 import "database/sql"
 func fetch(db *sql.DB){ var i int; db.QueryRow("SELECT id, total FROM orders").Scan(&i) }`)
	for _, tt := range []struct {
		cmd, want string
		args      []string
	}{
		{"scan", "arity", []string{src}},
		{"metric", "risk", []string{"--grain", "o.id", query}},
		{"witness", "after_rows", []string{before, after}},
		{"rename", "amount AS total", []string{"--table", "orders", "--from", "total", "--to", "amount", file}},
	} {
		out, err := runReview(t, append([]string{tt.cmd, "--schema", schema}, tt.args...)...)
		if err != nil || !json.Valid([]byte(out)) || !strings.Contains(out, tt.want) {
			t.Errorf("%s: %v %s", tt.cmd, err, out)
		}
		if tt.cmd == "rename" && strings.Count(out, tt.want) != 2 {
			t.Errorf("missing edit: %s", out)
		}
	}
	if data, err := os.ReadFile(file); err != nil || string(data) != script {
		t.Fatal("source modified", err)
	}
}

func TestReviewWitnessInconclusive(t *testing.T) {
	dir := t.TempDir()
	schema := reviewFile(t, dir, "schema.sql", "CREATE TABLE orders(id INT, n INT)")
	before := reviewFile(t, dir, "before.sql", "SELECT id FROM orders WHERE n > 4")
	after := reviewFile(t, dir, "after.sql", "SELECT id FROM orders WHERE n >= 5")
	out, err := runReview(t, "witness", "--schema", schema, before, after)
	if err == nil || !strings.Contains(err.Error(), "no difference found") || out != "" {
		t.Fatalf("inconclusive witness must return an error without a result, got %q and %v", out, err)
	}
}

func TestReviewRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	q := reviewFile(t, dir, "q.sql", "SELECT 1")
	if err := os.Symlink(q, filepath.Join(dir, "alias.sql")); err != nil {
		t.Skip(err)
	}
	if _, err := runReview(t, "workload", dir); err == nil {
		t.Fatal("followed symlink")
	}
}

func TestReviewStrictAndPreviewRefusal(t *testing.T) {
	dir := t.TempDir()
	schema := reviewFile(t, dir, "schema.sql", "CREATE TABLE t(id INT, amount INT)")
	for _, q := range []string{"SELECT missing FROM t", "SELECT * FROM t"} {
		query := reviewFile(t, dir, "q.sql", q)
		args := []string{"rollout", "--base-schema", schema, "--head-schema", schema, query}
		if _, err := runReview(t, append(args, "--fail-on-break")...); err != nil {
			t.Errorf("unexpected new break: %v", err)
		}
		if _, err := runReview(t, append(args, "--strict")...); err == nil {
			t.Errorf("expected strict failure for %s", q)
		}
	}
	query := reviewFile(t, dir, "q.sql", "SELECT amount FROM t; DELETE FROM t")
	out, err := runReview(t, "rename", "--schema", schema, "--table", "t", "--from", "amount", "--to", "price", query)
	if err != nil || !strings.Contains(out, "incomplete") || strings.Contains(out, "preview") {
		t.Fatalf("partial rename: %s %v", out, err)
	}
}

func TestReviewOutputFileSafety(t *testing.T) {
	dir := t.TempDir()
	original := reviewFile(t, dir, "source.sql", "SELECT 1")
	other := reviewFile(t, dir, "config.yml", "must be kept")
	old := outputFile
	t.Cleanup(func() { outputFile = old })
	cmd := newReviewCmd()
	cmd.SetArgs([]string{"workload", original})
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true
	for _, dst := range []string{original, filepath.Join(dir, "report-link.json")} {
		if dst != original {
			if err := os.Symlink(other, dst); err != nil {
				t.Logf("no symlinks: %v", err)
				continue
			}
		}
		outputFile = dst
		if err := cmd.Execute(); err == nil {
			t.Error("expected refusal to use", dst)
		}
	}
	if data, err := os.ReadFile(other); err != nil || string(data) != "must be kept" {
		t.Errorf("unrelated file changed: %q, %v", data, err)
	}
	outputFile = reviewFile(t, dir, "report.json", "existing unrelated data in previous report")
	if err := os.Chmod(outputFile, 0644); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(outputFile)
	if err != nil || !json.Valid(got) {
		t.Fatalf("invalid report %v %q", err, got)
	}
	info, err := os.Stat(outputFile)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		t.Errorf("report readable outside owner: %v", info.Mode())
	}
}
