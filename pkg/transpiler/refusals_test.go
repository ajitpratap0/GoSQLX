// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// TestTranspileReportsEveryRefusal checks that the error names all the
// constructs the target cannot express, in source order, and nothing else.
func TestTranspileReportsEveryRefusal(t *testing.T) {
	ch := keywords.DialectClickHouse
	tests := []struct {
		name     string
		from, to keywords.SQLDialect
		in       string
		want     []string // "statement line:column construct"
	}{
		{"one statement", cmMySQL, cmPostgres,
			"SELECT DATE_FORMAT(a, '%Y'), FIND_IN_SET('z', a),\n FIND_IN_SET('x', b), IFNULL(c, 0) FROM t",
			[]string{"1 1:30 FIND_IN_SET", "1 2:2 FIND_IN_SET"}},
		{"population aggregates", cmMySQL, cmPostgres,
			"SELECT STDDEV (a), `VARIANCE`(b), FIND_IN_SET('x', c) FROM t; SELECT 1; SELECT STD (d) FROM u",
			[]string{"1 1:8 STDDEV", "1 1:20 VARIANCE", "1 1:35 FIND_IN_SET", "3 1:80 STD"}},
		{"names that differ in letter case", cmPostgres, keywords.DialectBigQuery,
			`SELECT -x AS "X" FROM t ORDER BY x; SELECT 1; SELECT "Id", id FROM t`,
			[]string{"1 1:34 names that differ only in letter case (X and x)", "3 1:60 names that differ only in letter case (Id and id)"}},
		{"several statements", ch, cmMySQL,
			"SELECT x FROM t FINAL; SELECT 1; SELECT y FROM u FINAL",
			[]string{"1 1:1 ClickHouse FINAL", "3 1:34 ClickHouse FINAL"}},
		{"different stages", cmMySQL, cmPostgres,
			"INSERT INTO t (a) VALUES (1) ON DUPLICATE KEY UPDATE a = 2; SELECT @v; SELECT MATCH(a) AGAINST ('x') FROM t",
			[]string{"1 1:1 ON DUPLICATE KEY UPDATE", "2 1:68 MySQL user variable @v", "3 1:79 MATCH"}},
		{"one position", ch, cmPostgres,
			"SELECT a FROM t FINAL PREWHERE b = 1 SETTINGS max_threads = 1",
			[]string{"1 1:1 ClickHouse PREWHERE", "1 1:1 ClickHouse SETTINGS", "1 1:1 ClickHouse FINAL"}},
		{"predicates", cmPostgres, cmMySQL,
			"SELECT 1 FROM t WHERE a BETWEEN SYMMETRIC 1 AND 2 AND (b, c) OVERLAPS (d, e)",
			[]string{"1 0:0 BETWEEN SYMMETRIC", "1 0:0 OVERLAPS"}},
		{"rows that would differ", cmPostgres, cmMySQL,
			"UPDATE t SET a = b, b = a; SELECT 1; UPDATE u SET c = d, d = c",
			[]string{"1", "3"}},
		{"calls that would differ", cmPostgres, keywords.DialectMariaDB,
			"SELECT REGEXP_REPLACE(a, 'x', 'y') FROM t; SELECT 1; SELECT REGEXP_REPLACE(b, 'x', 'y') FROM u",
			[]string{"1", "3"}},
		{"rows and a check", cmPostgres, cmMySQL,
			"UPDATE t SET a = b, b = a WHERE c BETWEEN SYMMETRIC 1 AND 2",
			[]string{"1", "1"}},
		{"forms the target lacks", cmPostgres, cmMySQL,
			"TRUNCATE a, b; SELECT 1; SELECT x[1:2] FROM t",
			[]string{"1", "3"}},
		{"an action refused as a whole is listed once", cmMySQL, cmPostgres,
			"ALTER TABLE t DISABLE KEYS; SELECT 1; ALTER TABLE t DISABLE KEYS",
			[]string{"1 1:15 MySQL ALTER TABLE DISABLE KEYS", "3 1:53 MySQL ALTER TABLE DISABLE KEYS"}},
		{"found by the target's parser", cmSQLServer, cmMySQL,
			"SELECT a FROM t CROSS APPLY f(t.x) g; SELECT 1; SELECT b FROM u CROSS APPLY f(u.x) g",
			[]string{"1 0:0 expected JOIN after CROSS", "3 0:0 expected JOIN after CROSS"}},
		{"target's parser and a check", cmSQLServer, cmMySQL,
			"SELECT a FROM t CROSS APPLY f(t.x) g; SELECT TRY_CONVERT(INT, a) FROM t",
			[]string{"1 0:0 expected JOIN after CROSS", "2 1:46 SQL Server TRY_CONVERT"}},
		{"GO lines are not statements", cmSQLServer, cmMySQL,
			"SELECT 1\nGO\nSELECT TRY_CONVERT(INT, a) FROM t\nGO\n",
			[]string{"0 0:0 SQL Server GO", "2 3:8 SQL Server TRY_CONVERT"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := transpiler.Transpile(tt.in, tt.from, tt.to)
			var all *transpiler.UnsupportedConstructsError
			if !errors.As(err, &all) {
				t.Fatalf("got %q, %v; want an UnsupportedConstructsError", out, err)
			}
			if out != "" || all.Target != tt.to {
				t.Errorf("output %q, target %s", out, all.Target)
			}
			if len(all.Errors) != len(tt.want) {
				t.Fatalf("got %d constructs, want %d: %v", len(all.Errors), len(tt.want), err)
			}
			for i, e := range all.Errors {
				got := fmt.Sprintf("%d %d:%d %s", e.Statement, e.Pos.Line, e.Pos.Column, e.Construct)
				if !strings.HasPrefix(got, tt.want[i]) {
					t.Errorf("construct %d: got %q, want %q", i, got, tt.want[i])
				}
				if !strings.Contains(err.Error(), e.Error()) {
					t.Errorf("the text leaves out %q", e.Error())
				}
			}
			var first *transpiler.UnsupportedConstructError
			if !errors.As(err, &first) || first != all.Errors[0] {
				t.Errorf("errors.As finds %v, want the first construct", first)
			}
		})
	}
}

// TestTranspileOneRefusal checks that a single construct keeps its own error,
// also when two stages find it.
func TestTranspileOneRefusal(t *testing.T) {
	_, err := transpiler.Transpile("SELECT 1; SELECT x FROM t FINAL", keywords.DialectClickHouse, cmPostgres)
	var all *transpiler.UnsupportedConstructsError
	if errors.As(err, &all) {
		t.Fatalf("one construct reported as several: %v", err)
	}
	const want = "rewrite: ClickHouse FINAL is not supported in postgresql and has no safe equivalent (line 1, column 11)"
	if err == nil || err.Error() != want {
		t.Errorf("got  %v\nwant %s", err, want)
	}
}

// TestTranspileRefusalText checks the text of the error and its limit.
func TestTranspileRefusalText(t *testing.T) {
	_, err := transpiler.Transpile("SELECT LEN(a), NEWID() FROM t", cmSQLServer, cmOracle)
	const want = "rewrite: 2 constructs cannot be translated to oracle:\n" +
		"  - LEN() (sqlserver function) is not supported in oracle and has no safe equivalent (line 1, column 8)\n" +
		"  - NEWID() (sqlserver function) is not supported in oracle and has no safe equivalent (line 1, column 16)"
	if err == nil || err.Error() != want {
		t.Errorf("got  %v\nwant %s", err, want)
	}
	_, err = transpiler.Transpile(strings.Repeat("SELECT NEWID();\n", 25), cmSQLServer, cmOracle)
	if err == nil {
		t.Fatal("no error")
	}
	if n := strings.Count(err.Error(), "\n"); n != 21 || !strings.HasSuffix(err.Error(), "\n  - and 5 more") {
		t.Errorf("%d lines after the first: %v", n, err)
	}
}
