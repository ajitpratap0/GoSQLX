// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestBaselineCoversCases needs no database, so a case added without its
// baseline fails in the normal test run.
func TestBaselineCoversCases(t *testing.T) {
	cases, err := loadCases("cases")
	if err != nil {
		t.Fatal(err)
	}
	base, err := readBaseline("baseline.tsv")
	if err != nil {
		t.Fatal(err)
	}
	if err := base.covers(cases); err != nil {
		t.Error(err)
	}
	dir := t.TempDir()
	var results []result
	for _, c := range cases {
		r := result{testCase: c, cells: make([]cell, len(targets))}
		for i, o := range base[c.key()] {
			r.cells[i].outcome = o
		}
		results = append(results, r)
	}
	if err := writeBaseline(filepath.Join(dir, "baseline.tsv"), results); err != nil {
		t.Fatal(err)
	}
	want, _ := os.ReadFile("baseline.tsv")
	if got, _ := fs.ReadFile(os.DirFS(dir), "baseline.tsv"); string(got) != string(want) {
		t.Error("baseline.tsv is not in the order that -update writes; run task engines:update")
	}
}

func TestCoversReportsBothSides(t *testing.T) {
	err := baseline{"mysql\tSELECT 1": nil, "mysql\tSELECT 2": {same}}.covers([]testCase{{source: "mysql", sql: "SELECT 3"}})
	if err == nil || !strings.Contains(err.Error(), "not in baseline.tsv: mysql: SELECT 3") ||
		!strings.Contains(err.Error(), "without a case: mysql: SELECT 2") {
		t.Errorf("got %v", err)
	}
}

func TestLoadCases(t *testing.T) {
	for _, tc := range []struct{ name, file, text, want string }{
		{"valid", "oracle.txt", "-- note\nDELETE FROM t\n= DELETE FROM t\n? SELECT 1\n", ""},
		{"no expected query", "oracle.txt", "SELECT 1\n", "needs an expected query"},
		{"check without statement", "mysql.txt", "? SELECT 1\n", "mysql.txt:1: no statement above"},
		{"duplicate", "mysql.txt", "SELECT 1\nSELECT 1\n", "mysql.txt:2: this statement is already"},
		{"tab", "mysql.txt", "SELECT\t1\n", "can't contain a tab"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, tc.file), []byte(tc.text), 0o600); err != nil {
				t.Fatal(err)
			}
			cases, err := loadCases(dir)
			if tc.want == "" {
				if err != nil || len(cases) != 1 || cases[0].check != "SELECT 1" || cases[0].expect != "DELETE FROM t" {
					t.Fatalf("got %+v, %v", cases, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestEqualRows(t *testing.T) {
	r := func(lines ...string) rows {
		var out rows
		for _, l := range lines {
			out.cells = append(out.cells, strings.Split(l, "|"))
		}
		return out
	}
	for _, tc := range []struct {
		name          string
		a, b          rows
		ordered, want bool
	}{
		{"booleans and dates", r("t|2026-01-31|\\N"), r("1|2026-01-31 00:00:00.000|NULL"), true, true},
		{"scale of a quotient", r("0.3333"), r("0.3333333333"), true, true},
		{"integer and decimal", r("3"), r("3.0000"), true, true},
		{"truncated quotient", r("3"), r("3.5"), true, false},
		{"large integers", r("12345678"), r("12345679"), true, false},
		{"null and empty", r("NULL"), r(""), true, false},
		{"letter case", r("Ada"), r("ada"), true, false},
		{"order matters", r("1", "2"), r("2", "1"), true, false},
		{"order does not matter", r("0.3333|b", "10|a", "9|c"), r("9|c", "10|a", "0.33333|b"), false, true},
		{"missing row", r("1", "2"), r("1"), false, false},
		{"missing column", r("1|2"), r("1"), false, false},
	} {
		if got := equalRows(tc.a, tc.b, tc.ordered); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestHasOrderBy(t *testing.T) {
	for sql, want := range map[string]bool{
		"SELECT a FROM t ORDER BY a":                           true,
		"SELECT a FROM (SELECT 1) order  by a":                 true,
		"SELECT SUM(a) OVER (ORDER BY b) FROM t":               false,
		"SELECT a FROM (SELECT a FROM t ORDER BY a LIMIT 1) x": false,
		"SELECT ' ORDER BY ' FROM t":                           false,
	} {
		if got := hasOrderBy(sql); got != want {
			t.Errorf("%s: got %v", sql, got)
		}
	}
}

// fakeEngine answers with the rows recorded for a statement.
type fakeEngine map[string]rows

func (f fakeEngine) run(_ context.Context, jobs []job) ([]rows, error) {
	out := make([]rows, len(jobs))
	for i, j := range jobs {
		r, ok := f[j.sql]
		if !ok {
			r = rows{err: "unknown statement"}
		}
		out[i] = r
	}
	return out, nil
}

func fakeEngines(target rows) map[string]engine {
	return map[string]engine{
		"postgresql": fakeEngine{"translated": target}, "mysql": fakeEngine{"SELECT a": {cells: [][]string{{"1"}}}},
		"mariadb": fakeEngine{}, "sqlite": fakeEngine{}, "clickhouse": fakeEngine{},
	}
}

func TestCheckAndCompare(t *testing.T) {
	c := testCase{source: "mysql", sql: "SELECT a"}
	translate := func(_ string, _, to keywords.SQLDialect) (string, error) {
		if to == keywords.DialectMariaDB {
			return "", errors.New("can't translate")
		}
		return "translated", nil
	}
	accepted := baseline{c.key(): {same, none, refused, failed, failed}}
	for _, tc := range []struct {
		name   string
		target rows
		want   outcome
	}{
		{"same rows", rows{cells: [][]string{{"1"}}}, same},
		{"other rows", rows{cells: [][]string{{"2"}}}, different},
		{"rejected", rows{err: "syntax error"}, failed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			results, err := check(t.Context(), fakeEngines(tc.target), []testCase{c}, translate)
			if err != nil {
				t.Fatal(err)
			}
			var got []outcome
			for _, c := range results[0].cells {
				got = append(got, c.outcome)
			}
			if want := []outcome{tc.want, none, refused, failed, failed}; !slices.Equal(got, want) {
				t.Fatalf("got %v, want %v", got, want)
			}
			worse, better := accepted.compare(results)
			if len(better) != 0 || (len(worse) == 1) != (tc.want != same) {
				t.Errorf("%d worse, %d better", len(worse), len(better))
			}
			if tc.want == different && !strings.Contains(markdown(results, worse, better), "### mysql to postgresql: different, was same") {
				t.Error("the report does not name the change")
			}
		})
	}
	t.Run("better", func(t *testing.T) {
		results, err := check(t.Context(), fakeEngines(rows{cells: [][]string{{"1"}}}), []testCase{c}, translate)
		if err != nil {
			t.Fatal(err)
		}
		worse, better := baseline{c.key(): {different, none, refused, failed, failed}}.compare(results)
		if len(worse) != 0 || len(better) != 1 {
			t.Errorf("%d worse, %d better", len(worse), len(better))
		}
	})
	t.Run("the source rejects its own statement", func(t *testing.T) {
		_, err := check(t.Context(), fakeEngines(rows{}), []testCase{{source: "mysql", sql: "SELECT b"}}, translate)
		if err == nil || !strings.Contains(err.Error(), "mysql case fails on mysql itself: SELECT b") {
			t.Errorf("got %v", err)
		}
	})
}

func TestSplitSession(t *testing.T) {
	c := &container{errors: regexp.MustCompile(`^ERROR`)}
	got, err := c.split("@@enginecheck 0\n1\t\n\n@@enginecheck 1\nERROR: bad\nLINE 1\n@@enginecheck 2\n", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !slices.EqualFunc(got[0].cells, [][]string{{"1", ""}, {""}}, slices.Equal) || got[1].err != "ERROR: bad LINE 1" {
		t.Errorf("got %+v", got)
	}

	// Statement 1 swallows the mark of statement 2: its rows and all that
	// follows can't be trusted, so the session ends there.
	got, err = c.split("@@enginecheck 0\n1\n@@enginecheck 1\n@@enginecheck 3\nx\n@@enginecheck 4\n", 4)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].err != "" || got[1].err == "" {
		t.Errorf("got %+v", got)
	}

	if _, err := c.split("ERROR: no space left\n@@enginecheck 0\n", 1); err == nil {
		t.Error("a failed setup was accepted")
	}
}

func TestSQLiteEngine(t *testing.T) {
	const read = "SELECT id, name FROM users WHERE id > 4 ORDER BY id"
	got, err := sqlite{}.run(t.Context(), []job{
		{sql: "SELECT id, dept, created_at, salary FROM users WHERE id = 5"},
		{sql: "INSERT INTO users (id, name) VALUES (6, 'new')", check: read},
		{sql: "SELECT nope"},
		{sql: read},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{
		"1 rows: 5, NULL, 2026-01-31 08:15:30, NULL",
		"2 rows: 5, Eve_1 | 6, new",
		"error: SQL logic error: no such column: nope (1)",
		"1 rows: 5, Eve_1",
	} {
		if got[i].String() != want {
			t.Errorf("job %d: got %s, want %s", i, got[i], want)
		}
	}
}

func TestUpdateNeedsAllSources(t *testing.T) {
	if err := run(t.Context(), []string{"-update", "-from", "mysql"}, os.Stdout, os.Stderr); err == nil {
		t.Error("-update with -from was accepted")
	}
}
