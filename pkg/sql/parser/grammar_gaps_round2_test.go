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

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestGrammarGapsRound2Rendering pins what SQL() writes for the #1048
// round-2 forms: BigQuery DDL clauses in BigQuery's order, bytes literals
// with their bytes, and procedural units kept as written.
func TestGrammarGapsRound2Rendering(t *testing.T) {
	bq, mar, ora := keywords.DialectBigQuery, keywords.DialectMariaDB, keywords.DialectOracle
	cases := []struct {
		d       keywords.SQLDialect
		in, out string
	}{
		{bq, `CREATE TABLE d.t (a INT64 OPTIONS(description='x'), ts TIMESTAMP) PARTITION BY DATE(ts) CLUSTER BY a, ts OPTIONS(description='d')`,
			`CREATE TABLE d.t (a INT64 OPTIONS (description = 'x'), ts TIMESTAMP) PARTITION BY DATE(ts) CLUSTER BY a, ts OPTIONS (description = 'd')`},
		{bq, `CREATE TABLE d.t2 PARTITION BY a CLUSTER BY a OPTIONS() AS SELECT 1 AS a`,
			`CREATE TABLE d.t2 PARTITION BY a CLUSTER BY a OPTIONS () AS SELECT 1 AS a`},
		{bq, `CREATE TABLE d.t (a ARRAY<INT64>, b STRUCT<c INT64, d ARRAY<STRING>>)`,
			`CREATE TABLE d.t (a ARRAY<INT64>, b STRUCT<c INT64, d ARRAY<STRING>>)`},
		{bq, `CREATE VIEW d.v OPTIONS(description = 'v') AS SELECT 1 AS a`,
			`CREATE VIEW d.v OPTIONS (description = 'v') AS SELECT 1 AS a`},
		{bq, `ALTER TABLE d.t SET OPTIONS(description = 'y')`, `ALTER TABLE d.t SET OPTIONS(description = 'y')`},
		// Snowflake's parenthesized CLUSTER BY and MySQL's PARTITION BY
		// methods keep their old reading under bigquery.
		{bq, `CREATE TABLE t (a INT) CLUSTER BY (a)`, `CREATE TABLE t (a INT) CLUSTER BY (a)`},
		{bq, `CREATE TABLE t (a INT) PARTITION BY HASH(a) PARTITIONS 4`, `CREATE TABLE t (a INT) PARTITION BY HASH (a) PARTITIONS 4`},
		{bq, `SELECT b'\xff', B"\x00\xfe\X41", b'\377\101é', rb'\xff', br'a\''`,
			`SELECT b'\xff', b'\x00\xfeA', b'\xffAé', rb'\xff', br'a\''`},
		{bq, `SELECT '\xe9', '\351', '\000'`, `SELECT 'é', 'é', '\000'`},
		{bq, "IF x > 1 THEN SELECT 'it\\'s'; END IF", "IF x > 1 THEN SELECT 'it\\'s'; END IF"},
		{bq, `outer_loop: LOOP LEAVE outer_loop; END LOOP outer_loop`, `outer_loop: LOOP LEAVE outer_loop; END LOOP outer_loop`},
		{mar, `FOR i IN 1..3 DO SELECT i; END FOR`, `FOR i IN 1..3 DO SELECT i; END FOR`},
		{mar, `CREATE FUNCTION f(a IN INT) RETURN INT AS BEGIN RETURN a; END`, `CREATE FUNCTION f(a IN INT) RETURN INT AS BEGIN RETURN a; END`},
		{ora, `<<outer>> BEGIN NULL; END outer`, `<<outer>> BEGIN NULL; END outer`},
	}
	for _, tc := range cases {
		t.Run(string(tc.d)+"/"+tc.in, func(t *testing.T) {
			if got := renderSQL(t, tc.in, tc.d); got != tc.out {
				t.Fatalf("SQL()\n got  %s\n want %s", got, tc.out)
			}
		})
	}
}

// TestGrammarGapsRound2Kinds pins the statement kind each procedural unit is
// kept as, which the transpiler refusal and the unchecked-code report use.
func TestGrammarGapsRound2Kinds(t *testing.T) {
	cases := []struct {
		d          keywords.SQLDialect
		sql        string
		kind       string
		structured bool
	}{
		{keywords.DialectBigQuery, `BEGIN SELECT 1; END`, "BEGIN", true},
		{keywords.DialectBigQuery, `lbl: WHILE TRUE DO LEAVE lbl; END WHILE lbl`, "WHILE", true},
		{keywords.DialectBigQuery, `REPEAT SELECT 1; UNTIL TRUE END REPEAT`, "REPEAT", true},
		{keywords.DialectBigQuery, `RAISE USING MESSAGE = 'x'`, "RAISE", false},
		{keywords.DialectBigQuery, `RETURN`, "RETURN", false},
		{keywords.DialectMariaDB, `LOOP SELECT 1; END LOOP`, "LOOP", false},
		{keywords.DialectMariaDB, `CASE WHEN 1 THEN SELECT 1; END CASE`, "CASE", false},
		{keywords.DialectMariaDB, `CREATE PACKAGE BODY pkg AS FUNCTION f RETURN INT AS BEGIN RETURN 1; END; END`, "CREATE PACKAGE BODY", false},
		{keywords.DialectOracle, `<<a>> DECLARE x NUMBER; BEGIN NULL; END a`, "DECLARE", false},
	}
	for _, tc := range cases {
		t.Run(tc.sql, func(t *testing.T) {
			tree, err := gosqlx.ParseWithDialect(tc.sql, tc.d)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			if len(tree.Statements) != 1 {
				t.Fatalf("got %d statements", len(tree.Statements))
			}
			stmt := tree.Statements[0]
			if tc.structured {
				block, ok := stmt.(*ast.ProcedureStatement)
				if !ok || !block.BigQuery || len(block.Parts) == 0 || block.Text != "" {
					t.Fatalf("want structured GoogleSQL block, got %#v", stmt)
				}
			} else if _, ok := stmt.(*ast.UtilityStatement); !ok {
				t.Fatalf("got %T", stmt)
			}
			if kind := stmt.TokenLiteral(); kind != tc.kind {
				t.Errorf("kind %q, want %q", kind, tc.kind)
			}
			if got := len(tree.UncheckedStatements()); got != 0 {
				t.Errorf("unchecked %d, want 0", got)
			}
		})
	}
}

// TestGrammarGapsRound2BeginWithoutEnd keeps the parse earlier releases gave
// to BEGIN followed by a statement and no END in MariaDB and BigQuery: a
// transaction start and then the statement. An unclosed block whose rest is
// not a statement stays an error.
func TestGrammarGapsRound2BeginWithoutEnd(t *testing.T) {
	for _, d := range []keywords.SQLDialect{keywords.DialectMariaDB, keywords.DialectBigQuery} {
		t.Run(string(d), func(t *testing.T) {
			tree, err := gosqlx.ParseWithDialect("BEGIN\n  SELECT COUNT(*) INTO v FROM orders WHERE status = 'OPEN'", d)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			if len(tree.Statements) != 2 {
				t.Fatalf("got %d statements, want 2", len(tree.Statements))
			}
			if _, ok := tree.Statements[0].(*ast.UtilityStatement); ok {
				t.Errorf("BEGIN without END was kept as a block")
			}
			if _, err := gosqlx.ParseWithDialect("BEGIN SELECT 1; SELECT 2;", d); err == nil {
				t.Errorf("unclosed block with two statements was accepted")
			}
		})
	}
}

// TestGrammarGapsRound2MariaDBBodies pins the check of the statements inside
// a MariaDB block or top-level compound statement. The parser does not know
// the session's sql_mode, so a body is accepted when sql_mode=DEFAULT or
// sql_mode=ORACLE accepts it, and rejected when neither does. Each case was
// run on live MariaDB 11.8 in both modes: valid means it parsed in at least
// one (it ran, or failed only on a missing procedure, variable or label).
func TestGrammarGapsRound2MariaDBBodies(t *testing.T) {
	cases := []struct {
		sql   string
		valid bool
	}{
		// Neither mode (engine 1064, or 1313/1314 for statements a stored
		// program cannot hold).
		{`WHILE 1 DO this is not sql; END WHILE`, false},
		{`IF 1 THEN FOOBAR baz; END IF`, false},
		{`LOOP SELECT 1; LEAVE; END LOOP`, false},
		{`LOOP ITERATE; END LOOP`, false},
		{`WHILE 0 DO FOOBAR; END WHILE`, false},     // DO loop: DEFAULT, bare call: ORACLE
		{`FOR i IN 1..2 DO FOOBAR; END FOR`, false}, // likewise
		{`BEGIN NOT ATOMIC this is junk; END`, false},
		{`BEGIN NOT ATOMIC DECLARE x INT; this is junk; END`, false},
		{`BEGIN NOT ATOMIC DECLARE CONTINUE HANDLER FOR SQLEXCEPTION BEGIN junk junk; END; SELECT 1; END`, false},
		{`BEGIN FOR r IN 1..2 DO SELECT 1; END FOR; END`, false},
		{`DECLARE x INT; BEGIN junk junk; END`, false},
		{`DECLARE x INT; junk junk; END`, false},
		{`IF 1 THEN @a := 1; END IF`, false},
		{`IF 1 THEN RETURN 1; END IF`, false},
		{`IF 1 THEN GOTO; END IF`, false},
		{`IF 1 THEN HELP 'x'; END IF`, false},
		{`IF 1 THEN USE mysql; END IF`, false},
		{`IF 1 THEN TABLE t; END IF`, false},
		{`IF 1 THEN END IF`, false},
		{`LOOP END LOOP`, false},
		// sql_mode=DEFAULT.
		{`BEGIN NOT ATOMIC SELECT 1; END`, true},
		{`BEGIN NOT ATOMIC END`, true},
		{`BEGIN NOT ATOMIC DECLARE x INT; DECLARE CONTINUE HANDLER FOR SQLEXCEPTION BEGIN END; SET x = 1; END`, true},
		{`BEGIN NOT ATOMIC lbl: LOOP LEAVE lbl; END LOOP lbl; END`, true},
		{`IF 1 THEN lbl : LOOP LEAVE lbl; END LOOP lbl; END IF`, true},
		{`IF 0 THEN SELECT 1; ELSEIF 1 THEN SELECT 2; ELSE SELECT 3; END IF`, true},
		{`CASE 1 WHEN 1 THEN SELECT 1; WHEN 2 THEN SELECT 2; ELSE SELECT 3; END CASE`, true},
		{`WHILE 0 DO SELECT CASE WHEN 1 THEN 2 ELSE 3 END; END WHILE`, true},
		{`REPEAT SELECT 1; UNTIL 1 END REPEAT`, true},
		{`FOR i IN 1..2 DO SELECT i; END FOR`, true},
		{`IF 1 THEN (SELECT 1); EXPLAIN SELECT 1; DO 1; GET DIAGNOSTICS @n = NUMBER; XA RECOVER; END IF`, true},
		// sql_mode=ORACLE.
		{`BEGIN NOT ATOMIC FOOBAR; END`, true},
		{`LOOP SELECT 1; FOOBAR; END LOOP`, true},
		{`IF 1 THEN FOOBAR(1); pk.p; x := 1; NULL; END IF`, true},
		{`IF 1 THEN SELECT 1; ELSIF 0 THEN RETURN; END IF`, true},
		{`LOOP EXIT WHEN 1; END LOOP`, true},
		{`WHILE 0 LOOP SELECT 1; END LOOP`, true},
		{`IF 1 THEN <<l>> LOOP EXIT l; END LOOP l; END IF`, true},
		{`IF 1 THEN DECLARE x INT; BEGIN NULL; END; END IF`, true},
		{`BEGIN SELECT 1; EXCEPTION WHEN OTHERS THEN SELECT 2; END`, true},
		{`DECLARE CURSOR c IS SELECT 1 FROM dual; BEGIN FOR r IN c LOOP NULL; END LOOP; END`, true},
	}
	for _, tc := range cases {
		t.Run(tc.sql, func(t *testing.T) {
			tree, err := gosqlx.ParseWithDialect(tc.sql, keywords.DialectMariaDB)
			if err == nil {
				defer ast.ReleaseAST(tree)
			}
			if got := err == nil; got != tc.valid {
				t.Fatalf("valid %v, want %v (err %v)", got, tc.valid, err)
			}
		})
	}
}
