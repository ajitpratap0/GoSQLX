// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// parameterQueries are formatted without a change except for whitespace. An
// empty dialect stands for every dialect.
var parameterQueries = []struct {
	dialect keywords.SQLDialect
	sql     string
}{
	{"", "SELECT * FROM t WHERE id = :id AND a = ? AND b = %s AND c = %(name)s"},
	{"", "SELECT * FROM t WHERE id IN (:a, :b) AND x IN (%s, %s) AND y BETWEEN ? AND ?"},
	{"", "SELECT * FROM t WHERE id IN %s"},
	{"", "SELECT * FROM t WHERE id IN :ids AND b NOT IN %(x)s"},
	{"", "INSERT INTO t (a, b) VALUES (:a, %s), (?, %(b)s)"},
	{"", "INSERT INTO t (a, b) VALUES %s"},
	{"", "UPDATE t SET a = :a, b = %s, c = ? WHERE id = %(id)s"},
	{"", "DELETE FROM t WHERE id = :id"},
	{"", "SELECT a % b, a %% 2, x % 5 FROM t"},
	{"", "SELECT a %% b * c, (a + b) %% c, a - b %% c, a %% (b * c) FROM t"},
	{"", "SELECT f(:a, %s, ?), COALESCE(%(x)s, 1) FROM t"},
	{"", "SELECT * FROM t WHERE a = -%s AND b = :b + 1 AND c < ? * 2"},
	{"", "SELECT CASE WHEN a = :a THEN %s ELSE ? END FROM t"},
	{"", "SELECT %s AS a, :x AS b FROM t"},
	{"", "SELECT * FROM t WHERE a > /* c */ %s -- done"},
	{"", "SELECT * FROM t WHERE '%s' = a AND b = ':id'"},
	{"", "SELECT * FROM t WHERE a = :1 AND b = ?2"},
	{"postgresql", "SELECT * FROM t WHERE data ? 'k' AND data ?| ARRAY['a'] AND b = ?"},
	{"postgresql", "SELECT a[1:2], a[:n], ARRAY[:n, %s] FROM t WHERE a = $1"},
	{"postgresql", "SELECT :x::int, %s::text, CAST(%(d)s AS date) FROM t"},
	{"postgresql", "SELECT now() - INTERVAL %s, now() + INTERVAL :i"},
	{"postgresql", "SELECT * FROM t WHERE d > DATE %s AND x < TIMESTAMP %(until)s AND y = TIME :at"},
	{"mysql", "SELECT * FROM t WHERE d > DATE %s"},
	{"oracle", "SELECT * FROM t WHERE d > DATE :since"},
	{"bigquery", "SELECT * FROM t WHERE d > DATETIME %(since)s"},
	{"postgresql", "SELECT * FROM t ORDER BY id LIMIT %(lim)s OFFSET :off"},
	{"postgresql", "SELECT * FROM t WHERE (a, b) IN %s"},
	{"mysql", "SELECT * FROM t LIMIT %s, %s"},
	{"snowflake", "SELECT v:a.b, v:c::int FROM t WHERE x = :id AND y = %s"},
	{"clickhouse", "SELECT a ? b : c FROM t WHERE x = :id"},
	{"sqlserver", "SELECT TOP (:n) * FROM t WHERE a = @p AND b = ?"},
	{"sqlserver", "SELECT * FROM t ORDER BY id OFFSET :o ROWS FETCH NEXT :n ROWS ONLY"},
}

func TestFormatKeepsParameters(t *testing.T) {
	squash := func(s string) string { return strings.Join(strings.Fields(s), "") }
	for _, tt := range parameterQueries {
		dialects := []keywords.SQLDialect{tt.dialect}
		if tt.dialect == "" {
			dialects = keywords.AllDialects()
		}
		for _, d := range dialects {
			for _, indent := range []int{0, 2} {
				opts := FormatOptions{IndentSize: indent, UppercaseKeywords: true, Parameters: true}
				out, err := FormatWithDialect(tt.sql, opts, d)
				if err != nil {
					t.Errorf("%s: %q: %v", d, tt.sql, err)
					continue
				}
				if squash(out) != squash(tt.sql) {
					t.Errorf("%s: %q formatted as %q", d, tt.sql, out)
				}
				again, err := FormatWithDialect(out, opts, d)
				if err != nil || again != out {
					t.Errorf("%s: %q is not stable: %q, %v", d, out, again, err)
				}
			}
		}
	}
}

func TestParametersOffByDefault(t *testing.T) {
	for _, sql := range []string{
		"SELECT * FROM t WHERE id = :id",
		"SELECT * FROM t WHERE id = %s",
		"SELECT * FROM t WHERE id = %(id)s",
	} {
		if _, err := FormatWithDialect(sql, DefaultFormatOptions(), "postgresql"); !errors.Is(err, ErrSyntax) {
			t.Errorf("Format(%q) = %v, want ErrSyntax", sql, err)
		}
		if _, err := ParseTree(context.Background(), sql, WithDialect("postgresql")); !errors.Is(err, ErrSyntax) {
			t.Errorf("ParseTree(%q) = %v, want ErrSyntax", sql, err)
		}
	}
	// A bind of the dialect itself is one value, not a list.
	if _, err := ParseWithDialect("SELECT * FROM t WHERE id IN :ids", "oracle"); err == nil {
		t.Error("Oracle accepts IN :ids without parameters")
	}
}

func TestParseTreeWithParameters(t *testing.T) {
	const sql = "SELECT a FROM t WHERE a = %(a)s AND b = :b"
	tree, err := ParseTree(context.Background(), sql, WithDialect("mysql"), WithParameters())
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Release()
	var got []string
	tree.Walk(func(n ast.Node) bool {
		if lit, ok := n.(*ast.LiteralValue); ok && lit.Type == "placeholder" {
			got = append(got, lit.Value.(string))
		}
		return true
	})
	if s := strings.Join(got, " "); s != "%(a)s :b" {
		t.Errorf("placeholders %q", s)
	}
	if out := FormatTree(tree, WithIndent(0)); out != sql {
		t.Errorf("FormatTree = %q", out)
	}
}

func TestLintWithParameters(t *testing.T) {
	const sql = "SELECT id FROM users WHERE name LIKE %(name)s AND id = :id LIMIT 5"
	for _, d := range []string{"", "mysql", "postgresql"} {
		if _, err := LintWithOptions(sql, WithDialect(d)); err == nil {
			t.Errorf("%q: no error without WithParameters", d)
		}
		res, err := LintWithOptions(sql, WithDialect(d), WithParameters())
		if err != nil {
			t.Fatalf("%q: %v", d, err)
		}
		for _, v := range res.Violations {
			if v.Rule == "L018" {
				t.Errorf("%q: the parameter %%(name)s is reported as a wildcard: %s", d, v.Message)
			}
		}
	}
	if _, err := LintWithOptions(sql, WithDialect("nope"), WithParameters()); !errors.Is(err, ErrUnsupportedDialect) {
		t.Errorf("unknown dialect: %v", err)
	}
}
