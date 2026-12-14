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
			`SELECT b'\xff', b'\x00\xfeA', b'\xffAé', rb'\xff', rb'a\''`},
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
		d         keywords.SQLDialect
		sql       string
		kind      string
		unchecked bool
	}{
		{keywords.DialectBigQuery, `BEGIN SELECT 1; END`, "BEGIN", true},
		{keywords.DialectBigQuery, `lbl: WHILE TRUE DO LEAVE lbl; END WHILE lbl`, "WHILE", true},
		{keywords.DialectBigQuery, `REPEAT SELECT 1; UNTIL TRUE END REPEAT`, "REPEAT", true},
		{keywords.DialectBigQuery, `RAISE USING MESSAGE = 'x'`, "RAISE", false},
		{keywords.DialectBigQuery, `RETURN`, "RETURN", false},
		{keywords.DialectMariaDB, `LOOP SELECT 1; END LOOP`, "LOOP", true},
		{keywords.DialectMariaDB, `CASE WHEN 1 THEN SELECT 1; END CASE`, "CASE", true},
		{keywords.DialectMariaDB, `CREATE PACKAGE BODY pkg AS FUNCTION f RETURN INT AS BEGIN RETURN 1; END; END`, "CREATE PACKAGE BODY", true},
		{keywords.DialectOracle, `<<a>> DECLARE x NUMBER; BEGIN NULL; END a`, "DECLARE", true},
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
			u, ok := tree.Statements[0].(*ast.UtilityStatement)
			if !ok {
				t.Fatalf("got %T", tree.Statements[0])
			}
			if u.Kind != tc.kind {
				t.Errorf("kind %q, want %q", u.Kind, tc.kind)
			}
			if got := len(tree.UncheckedStatements()) == 1; got != tc.unchecked {
				t.Errorf("unchecked %v, want %v", got, tc.unchecked)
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
