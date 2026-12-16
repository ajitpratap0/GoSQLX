// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// formatFingerprintCases are source spellings that formatting used to
// rewrite (found by the #1049 parity run): each one changed the statement's fingerprint, and some
// changed what the statement does. Formatting in the statement's own dialect
// must write them back as written.
var formatFingerprintCases = []struct {
	name, dialect, sql string
}{
	{"postfix cast", "postgresql", "SELECT a::int FROM t"},
	{"LIMIT offset, count", "mysql", "SELECT a FROM t LIMIT 5, 10"},
	{"OFFSET before LIMIT", "postgresql", "SELECT a FROM t OFFSET 5 LIMIT 10"},
	{"string alias", "mysql", "SELECT a 'x' FROM t"},
	{"keyword alias without AS", "generic", "SELECT a target FROM t"},
	{"table alias with AS", "postgresql", "SELECT * FROM t AS target"},
	{"MERGE aliases with AS", "sqlserver", "MERGE INTO t AS target USING s AS source ON target.id = source.id WHEN MATCHED THEN UPDATE SET v = source.v;"},
	{"DISTINCTROW", "mysql", "SELECT DISTINCTROW a FROM t"},
	{"UNIQUE", "oracle", "SELECT UNIQUE a FROM t"},
	{"&& operator", "mysql", "SELECT a FROM t WHERE a && b"},
	{"postfix ISNULL", "postgresql", "SELECT a FROM t WHERE a ISNULL"},
	{"postfix NOTNULL", "postgresql", "SELECT a FROM t WHERE a NOTNULL"},
	{"bare MAXVALUE bound", "mysql", "CREATE TABLE t (id INT) PARTITION BY RANGE (id) (PARTITION p0 VALUES LESS THAN MAXVALUE)"},
	{"statements without semicolons", "sqlserver", "SELECT 1\nSELECT 2"},
	{"T-SQL body without semicolons", "sqlserver", "BEGIN TRY\n  SELECT 1 / 0\nEND TRY\nBEGIN CATCH\n  ROLLBACK TRANSACTION\n  THROW\nEND CATCH"},
	{"parenthesized join", "postgresql", "SELECT * FROM (a JOIN b ON a.id = b.id) JOIN c ON c.id = a.id"},
	{"constraint before column", "postgresql", "CREATE TABLE t (CONSTRAINT pk PRIMARY KEY (id), id INT)"},
	{"ON UPDATE before ON DELETE", "postgresql", "CREATE TABLE t (a INT REFERENCES p (id) ON UPDATE CASCADE ON DELETE SET NULL)"},
	{"parenthesized last operand", "postgresql", "SELECT a FROM t UNION (SELECT a FROM u) ORDER BY a"},
	{"parenthesized set operation with ORDER BY", "postgresql", "(SELECT a FROM t UNION SELECT b FROM u) ORDER BY 1"},
	{"parenthesized set operation with LIMIT", "mysql", "(SELECT a FROM t UNION SELECT b FROM u) LIMIT 1"},
	{"parenthesized operands grouped with ORDER BY", "postgresql", "((SELECT a FROM t) UNION (SELECT b FROM u)) ORDER BY 1 LIMIT 2"},
	{"parenthesized set operation as left operand", "postgresql", "(SELECT a FROM t UNION SELECT b FROM u) INTERSECT SELECT c FROM v ORDER BY 1"},
	{"parenthesized set operation in parentheses", "postgresql", "((SELECT a FROM t UNION SELECT b FROM u)) ORDER BY 1"},
	{"set operation tail inside parentheses", "postgresql", "((SELECT a FROM t UNION SELECT b FROM u) ORDER BY 1)"},
	{"WITH before parenthesized set operation", "postgresql", "WITH c AS (SELECT 1 AS a) (SELECT a FROM c UNION SELECT a FROM c) ORDER BY 1"},
	{"WITH inside parenthesized set operation", "postgresql", "(WITH c AS (SELECT 1 AS a) SELECT a FROM c UNION SELECT a FROM c) ORDER BY 1"},
	{"parenthesized SELECT", "postgresql", "(SELECT a FROM t)"},
	{"parenthesized SELECT with ORDER BY", "mysql", "(SELECT a FROM t) ORDER BY a LIMIT 3"},
	{"WITH before parenthesized SELECT", "postgresql", "WITH c AS (SELECT 1 AS a) (SELECT a FROM c) ORDER BY 1"},
	{"doubly parenthesized derived table", "postgresql", "SELECT * FROM ((SELECT a FROM t)) x"},
	{"parenthesized INSERT source", "postgresql", "INSERT INTO t (a) (SELECT a FROM u)"},
	{"adjacent strings", "mysql", "SELECT 'a' 'b'"},
	{"adjacent strings on lines", "postgresql", "SELECT 'a'\n'b'"},
	{"DELETE without FROM", "oracle", "DELETE t WHERE a = 1"},
	{"empty INSERT column list", "mysql", "INSERT INTO t () VALUES ()"},
	{"REPLACE without INTO", "mysql", "REPLACE t (a) VALUES (1)"},
	{"strictness after join kind", "clickhouse", "SELECT * FROM a LEFT SEMI JOIN b ON a.x = b.x"},
	{"NOT ILIKE ALL", "snowflake", "SELECT a FROM t WHERE a NOT ILIKE ALL ('%x%', '%y%')"},
	{"reserved word column", "clickhouse", "CREATE TABLE t (id UInt64, HASH UInt64) ENGINE = MergeTree ORDER BY id"},
	{"CHECK without parentheses", "clickhouse", "CREATE TABLE t (a UInt8, CONSTRAINT c CHECK a > 0) ENGINE = MergeTree ORDER BY a"},
	{"computed column without parentheses", "sqlserver", "CREATE TABLE t (a INT, d AS a * 2 PERSISTED)"},
	{"CONNECT BY before START WITH", "oracle", "SELECT id FROM e CONNECT BY PRIOR id = mgr START WITH id = 1"},
	{"sequence options with =", "mariadb", "CREATE SEQUENCE s START = 1 INCREMENT = 2"},
	{"bare FROM VALUES", "snowflake", "SELECT * FROM VALUES (1, 'a') v (id, name)"},
	{"system variable scope", "sqlserver", "SELECT @@global.max_connections"},
	{"variant path", "snowflake", "SELECT t.v:a[0]:b, t.p:LIST FROM t"},
	{"table hints without WITH", "sqlserver", "SELECT * FROM dbo.Orders (NOLOCK)"},
}

// TestFormat_KeepsFingerprint checks that formatting each case keeps its
// fingerprint, re-parses, and is idempotent, for preserved and upper-case
// keywords with and without added semicolons.
func TestFormat_KeepsFingerprint(t *testing.T) {
	optionSets := map[string]gosqlx.FormatOptions{
		"preserve":        {IndentSize: 2},
		"upper-semicolon": {IndentSize: 2, UppercaseKeywords: true, AddSemicolon: true},
		"compact":         {IndentSize: 0, UppercaseKeywords: true},
	}
	for _, tc := range formatFingerprintCases {
		for optName, opts := range optionSets {
			t.Run(tc.name+"/"+optName, func(t *testing.T) {
				d := keywords.SQLDialect(tc.dialect)
				fpOpts := fingerprint.Options{Dialect: d}
				want, err := fingerprint.FingerprintWithOptions(tc.sql, fpOpts)
				if err != nil {
					t.Fatalf("fingerprint of input: %v", err)
				}
				out, err := gosqlx.FormatWithDialect(tc.sql, opts, d)
				if err != nil {
					t.Fatalf("format: %v", err)
				}
				tree, err := gosqlx.ParseWithDialect(out, d)
				if err != nil {
					t.Fatalf("output does not re-parse: %v\n%s", err, out)
				}
				ast.ReleaseAST(tree)
				got, err := fingerprint.FingerprintWithOptions(out, fpOpts)
				if err != nil {
					t.Fatalf("fingerprint of output: %v", err)
				}
				if got != want {
					in, _ := fingerprint.NormalizeWithOptions(tc.sql, fpOpts)
					norm, _ := fingerprint.NormalizeWithOptions(out, fpOpts)
					t.Fatalf("fingerprint changed\ninput:  %s\noutput: %s\nformatted:\n%s", in, norm, out)
				}
				again, err := gosqlx.FormatWithDialect(out, opts, d)
				if err != nil || again != out {
					t.Fatalf("not idempotent (err %v)\nfirst:\n%s\nsecond:\n%s", err, out, again)
				}
			})
		}
	}
}

// TestFormat_NoSemicolonAddedBetweenOpenStatements pins that AddSemicolon
// does not terminate a statement the source left open. In T-SQL that can
// change the script: ROLLBACK TRANSACTION followed by THROW on the next line
// reads THROW as the transaction name, while ROLLBACK TRANSACTION; THROW
// re-raises the error (checked on SQL Server 2022).
func TestFormat_NoSemicolonAddedBetweenOpenStatements(t *testing.T) {
	in := "BEGIN TRY\n  SELECT 1 / 0\nEND TRY\nBEGIN CATCH\n  ROLLBACK TRANSACTION\n  THROW\nEND CATCH"
	out, err := gosqlx.FormatWithDialect(in, gosqlx.FormatOptions{IndentSize: 2, AddSemicolon: true}, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("format: %v", err)
	}
	if strings.Contains(out, "TRANSACTION;") {
		t.Fatalf("a semicolon was added after ROLLBACK TRANSACTION:\n%s", out)
	}
	out, err = gosqlx.FormatWithDialect("SELECT 1\nSELECT 2", gosqlx.FormatOptions{IndentSize: 2, AddSemicolon: true}, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("format: %v", err)
	}
	if strings.Contains(out, "1;") {
		t.Fatalf("a semicolon was added after an open statement:\n%s", out)
	}
}

// TestFormat_SQLServerMergeKeepsTerminator pins that a SQL Server MERGE gets
// its ";" even where the source left it out before another statement or
// before END. SQL Server rejects a MERGE that no ";" ends (error 10713,
// checked on the UAT engine), so keeping the source's omission would keep the
// script invalid. Other statements still keep the source's separators.
func TestFormat_SQLServerMergeKeepsTerminator(t *testing.T) {
	const merge = "MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN UPDATE SET a = 1"
	cases := []struct {
		name, sql, want string
	}{
		{"before another statement", merge + "\nSELECT 2", "a = 1;\nSELECT 2"},
		{"before another statement in a block", "BEGIN\n  " + merge + "\n  SELECT 2\nEND", "a = 1;"},
		{"before END", "BEGIN\n  " + merge + "\nEND", "a = 1;"},
		{"in TRY and CATCH", "BEGIN TRY\n  " + merge + "\nEND TRY\nBEGIN CATCH\n  " + merge + "\nEND CATCH", "a = 1;"},
	}
	optionSets := map[string]gosqlx.FormatOptions{
		"plain":     {IndentSize: 2},
		"semicolon": {IndentSize: 2, AddSemicolon: true},
	}
	for _, tc := range cases {
		for optName, opts := range optionSets {
			t.Run(tc.name+"/"+optName, func(t *testing.T) {
				out, err := gosqlx.FormatWithDialect(tc.sql, opts, keywords.DialectSQLServer)
				if err != nil {
					t.Fatalf("format: %v", err)
				}
				if !strings.Contains(out, tc.want) {
					t.Fatalf("MERGE lost its ';' (want %q):\n%s", tc.want, out)
				}
				if strings.Count(out, "a = 1;") != strings.Count(tc.sql, merge) {
					t.Fatalf("every MERGE needs its ';':\n%s", out)
				}
				tree, err := gosqlx.ParseWithDialect(out, keywords.DialectSQLServer)
				if err != nil {
					t.Fatalf("output does not re-parse: %v\n%s", err, out)
				}
				ast.ReleaseAST(tree)
			})
		}
	}
	// A statement other than MERGE still keeps the source's missing ';'.
	out, err := gosqlx.FormatWithDialect(merge+"\nSELECT 2\nSELECT 3", gosqlx.FormatOptions{IndentSize: 2}, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("format: %v", err)
	}
	if strings.Contains(out, "2;") {
		t.Fatalf("a ';' was added after SELECT 2:\n%s", out)
	}
}
