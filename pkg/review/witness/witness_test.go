// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package witness

import (
	"go/parser"
	"go/token"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/schema"
)

const (
	paid   = "SELECT id FROM orders WHERE status='paid'"
	voided = "select id from orders where status = 'void';"
	inner  = "SELECT o.id, r.code FROM orders o INNER JOIN receipts r ON r.order_id=o.id"
	left   = "SELECT o.id, r.code FROM orders o LEFT JOIN receipts r ON r.order_id=o.id"
)

func TestGenerate(t *testing.T) {
	s, err := schema.LoadFromDDL("CREATE TABLE orders (id INTEGER, status TEXT); CREATE TABLE receipts (order_id INTEGER, code TEXT)")
	if err != nil {
		t.Fatal(err)
	}
	cat := schema.NewCatalog()
	cat.AddSchema(s)
	for _, tc := range []struct {
		before, after string
		old, newRows  [][]any
	}{
		{paid, voided, [][]any{{int64(1)}}, [][]any{{int64(2)}}},
		{inner, left, [][]any{{int64(1), "ok"}}, [][]any{{int64(1), "ok"}, {int64(2), nil}}},
		{"SELECT id FROM orders WHERE id > 10", "SELECT id FROM orders WHERE id >= 10", [][]any{}, [][]any{{int64(10)}}},
	} {
		c, err := Generate(tc.before, tc.after, cat)
		if err != nil {
			t.Fatalf("%s: %v", tc.before, err)
		}
		if !reflect.DeepEqual(c.BeforeRows, tc.old) || !reflect.DeepEqual(c.AfterRows, tc.newRows) {
			t.Fatalf("unexpected rows %v -> %v", c.BeforeRows, c.AfterRows)
		}
		again, err := Generate(tc.before, tc.after, nil)
		if err != nil || !reflect.DeepEqual(c, again) {
			t.Fatalf("inconsistent fixture: %v", err)
		}
		file := filepath.Join(t.TempDir(), "regression_test.go")
		if err := os.WriteFile(file, []byte(c.TestGo), 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), "go", "test", "-timeout", "60s", "-mod=readonly", file)
		cmd.Env = append(os.Environ(), "GOPROXY=off")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("generated test: %v\n%s", err, out)
		}
	}
	if _, err := Generate(paid, voided, schema.NewCatalog()); err == nil {
		t.Fatal("accepted absent table")
	}
}

func TestRunnerPackageClause(t *testing.T) {
	source := "// package witness\n" + strings.ReplaceAll(runner, "\r\n", "\n")
	for _, tc := range []struct{ name, newline string }{
		{"LF", "\n"}, {"CRLF", "\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src, err := (Case{}).testSource(strings.ReplaceAll(source, "\n", tc.newline), true)
			if err != nil {
				t.Fatal(err)
			}
			file, err := parser.ParseFile(token.NewFileSet(), "regression_test.go", src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			if file.Name.Name != "witness_test" {
				t.Fatalf("unexpected generated package %q", file.Name.Name)
			}
		})
	}
}

func TestTextBoundary(t *testing.T) {
	c, err := Generate("SELECT id FROM t WHERE state > 'a'", "SELECT id FROM t WHERE state >= 'b'", nil)
	if err != nil || len(c.BeforeRows) != 1 || len(c.AfterRows) != 0 {
		t.Fatalf("expected an intermediate value: %v", err)
	}
}

func TestBag(t *testing.T) {
	a, b := []any{int64(1), nil}, []any{int64(1), "nil"}
	got := bag([][]any{a, b, a})
	if !maps.Equal(got, bag([][]any{b, a, a})) || maps.Equal(got, bag([][]any{b, b, a})) {
		t.Fatal("expected order-independent multiplicities")
	}
}

func TestRefuse(t *testing.T) {
	for _, pair := range [][2]string{
		{"SELECT current_time FROM orders WHERE n=2", "SELECT current_time FROM orders WHERE n=3"},
		{"SELECT id FROM sqlite_master WHERE n=2", "SELECT id FROM sqlite_master WHERE n=3"},
		{paid, paid}, {paid, voided + " DROP TABLE orders"}, {paid, voided + " -- comment"},
		{paid, paid + " OR 1=1"}, {paid, paid + " LIMIT 0"}, {paid, paid + "/*x*/"},
		{paid, "SELECT id FROM orders WHERE status = ?"},
		{paid, "SELECT id FROM orders WHERE status = 'a''b'"},
		{paid, strings.Replace(voided, "void", "a;DELETE", 1)},
		{paid, strings.Replace(voided, "void", strings.Repeat("x", 5000), 1)},
		{paid, strings.Replace(voided, "orders", "other", 1)},
		{paid, strings.Replace(voided, "id ", "status ", 1)},
		{paid, strings.Replace(voided, "'void'", "123", 1)},
		{"SELECT id FROM t WHERE n > 4", "SELECT id FROM t WHERE n >= 5"},
		{"SELECT a.id, b.code FROM a INNER JOIN b ON b.a_id=a.id", "SELECT a.id, b.code FROM a LEFT JOIN b ON b.a_id=a.id"},
		{inner, strings.Replace(left, "r.order_id", "o.id", 1)},
		{inner, strings.Replace(left, "r.code", "x.code", 1)},
		{inner, left + " WHERE r.code IS NOT NULL"}, {left, inner},
	} {
		c, err := Generate(pair[0], pair[1], nil)
		if err == nil || !reflect.DeepEqual(c, Case{}) {
			t.Fatalf("accepted %q -> %q", pair[0], pair[1])
		}
	}
}

func TestStrictCatalogAndScanProof(t *testing.T) {
	cat, err := schema.LoadCatalogFromDDL("CREATE TABLE app.users(id INT); CREATE TABLE audit.orders(id INT,status TEXT)")
	if err != nil {
		t.Fatal(err)
	}
	cat.DefaultSchema = "app"
	if _, err := Generate(paid, voided, cat); err == nil {
		t.Fatal("fell back to audit.orders")
	}
	c, err := Generate(inner, left, nil)
	if err != nil || !strings.Contains(c.TestGo, "sql.NullString") || !strings.Contains(c.TestGo, "TestScanNull") {
		t.Fatal("expected an executable scan proof", err)
	}
}

func TestSameSizeDifferentRows(t *testing.T) {
	c, err := Generate(paid, voided, nil)
	if err != nil || len(c.BeforeRows) != 1 || len(c.AfterRows) != 1 || reflect.DeepEqual(c.BeforeRows, c.AfterRows) {
		t.Fatalf("need a different order in each result: %v -> %v %v", c.BeforeRows, c.AfterRows, err)
	}
}
