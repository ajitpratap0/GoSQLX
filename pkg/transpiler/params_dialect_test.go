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

package transpiler

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// TestParamProceduralUnits checks that a procedural unit kept as written
// (Oracle trigger with :NEW.col, a T-SQL procedure's @p, a MySQL routine's
// @v) is refused as a whole by the procedural-body rule for every target of
// another procedural family, BigQuery and Redshift included, instead of
// being copied or refused at one of its placeholders. PostgreSQL and
// Redshift share PL/pgSQL; MySQL and MariaDB share their routines; generic
// names no procedural language and keeps the unit as written.
func TestParamProceduralUnits(t *testing.T) {
	const trigger = "CREATE OR REPLACE TRIGGER trg BEFORE INSERT ON orders FOR EACH ROW BEGIN IF :NEW.id IS NULL THEN :NEW.id := 1; END IF; END"
	const proc = "CREATE PROCEDURE p @a INT AS BEGIN SELECT @a; END"
	const routine = "CREATE PROCEDURE p() BEGIN SET @v = 1; END"
	const plpgsql = "CREATE OR REPLACE PROCEDURE p() LANGUAGE plpgsql AS $$ BEGIN INSERT INTO t VALUES (1); END; $$"
	const bqScript = "CREATE PROCEDURE ds.p() BEGIN SELECT 1; END"
	refused := []struct {
		from, to keywords.SQLDialect
		sql      string
	}{
		{ora, bq, trigger}, {ora, rs, trigger}, {ora, pg, trigger}, {ora, my, trigger}, {ora, ms, trigger},
		{ms, bq, proc}, {ms, rs, proc},
		{my, bq, routine}, {my, rs, routine},
		{pg, bq, plpgsql}, {rs, bq, plpgsql},
		{bq, rs, bqScript}, {bq, pg, bqScript},
	}
	for _, tc := range refused {
		out, uc := transpileOutcome(t, tc.sql+";", tc.from, tc.to)
		if uc == nil || !strings.Contains(uc.Error(), "procedural body kept as written") || uc.Pos.Line != 1 || uc.Pos.Column != 1 {
			t.Errorf("%s->%s %q = (%q, %v), want the procedural-body refusal at the unit", tc.from, tc.to, tc.sql, out, uc)
		}
	}
	kept := []struct {
		from, to keywords.SQLDialect
		sql      string
	}{
		{ora, gen, trigger}, {ms, gen, proc}, {my, mar, routine},
		{pg, rs, plpgsql}, {rs, pg, plpgsql},
	}
	for _, tc := range kept {
		out, uc := transpileOutcome(t, tc.sql+";", tc.from, tc.to)
		if uc != nil || out != tc.sql {
			t.Errorf("%s->%s %q = (%q, %v), want it kept", tc.from, tc.to, tc.sql, out, uc)
		}
	}
	// The unit is refused before any parameter of a later statement.
	_, uc := transpileOutcome(t, trigger+";\nSELECT :x FROM dual", ora, rs)
	if uc == nil || !strings.Contains(uc.Error(), "CREATE TRIGGER (procedural body kept as written)") || uc.Pos.Line != 1 {
		t.Errorf("oracle->redshift trigger then :x: %v, want the trigger refusal", uc)
	}
}

// TestParamNotAParameter guards forms that only look like parameters: SQL
// Server money ($5), a PostgreSQL ? operator, an Oracle database link.
func TestParamNotAParameter(t *testing.T) {
	// SQL Server money keeps its own refusal (retargetOperators).
	if _, uc := transpileOutcome(t, "SELECT $5.00 FROM t", ms, pg); uc == nil || !strings.Contains(uc.Error(), "money literal $5.00") {
		t.Errorf("sqlserver money: %v, want the money refusal", uc)
	}
	if _, uc := transpileOutcome(t, "SELECT a ? 'k' FROM t", pg, my); uc == nil || !strings.Contains(uc.Error(), "operator ?") {
		t.Errorf("pg ? operator: %v, want the operator refusal", uc)
	}
	if out, uc := transpileOutcome(t, "SELECT * FROM t@remote", ora, ora); uc != nil || !strings.Contains(out, "@remote") {
		t.Errorf("oracle db link: (%q, %v)", out, uc)
	}
}

// TestParamParseAcceptanceUnchanged pins what each dialect's parser accepts
// for the parameter forms. #1043 changes transpile, and adds Snowflake ? and
// :N (qmark and numeric binding); nothing accepted before is rejected.
func TestParamParseAcceptanceUnchanged(t *testing.T) {
	forms := []string{"?", "?1", "$1", ":a", ":1", "$a", "@a", "@@version", "{a:UInt8}"}
	// accepted[dialect] lists the forms the parser accepts in
	// "SELECT * FROM t WHERE a = <form>", recorded before #1043.
	accepted := map[keywords.SQLDialect]string{
		pg:  "$1 $a @a @@version", // @@ is a PostgreSQL prefix operator
		rs:  "$1 $a @a @@version",
		my:  "? $1 $a @a @@version",
		mar: "? $1 $a @a @@version",
		sl:  "? ?1 $1 :a :1 $a @a @@version",
		ora: "$1 :a :1 $a @a @@version",
		bq:  "? $1 $a @a @@version",
		ms:  "$1 $a @a @@version",
		ch:  "$1 $a @a @@version {a:UInt8}",
		sf:  "? $1 :1 $a @a @@version {a:UInt8}", // ? and :N since #1043 (bind parameters)
		gen: "$1 $a @a @@version",
	}
	for d, list := range accepted {
		want := map[string]bool{}
		for _, f := range strings.Fields(list) {
			want[f] = true
		}
		for _, f := range forms {
			tree, err := parser.ParseWithDialect("SELECT * FROM t WHERE a = "+f, d)
			if err == nil {
				ast.ReleaseAST(tree)
			}
			if got := err == nil; got != want[f] {
				t.Errorf("%s: %q accepted = %v, want %v (%v)", d, f, got, want[f], err)
			}
		}
	}
}

// TestBindNameRules pins the name checks: Oracle refuses reserved words
// (ORA-01745, checked against V$RESERVED_WORDS on Oracle 23ai) and names
// that do not start with a letter; BigQuery takes an identifier (a letter or
// _ first) or a reserved keyword.
func TestBindNameRules(t *testing.T) {
	for name, want := range map[string]bool{
		"name": true, "a1_b": true, "1": true, "01": true, "a$b": true, "a#b": true, "Skip": true,
		// Unicode letters and digits, checked with DBMS_SQL.PARSE on Oracle
		// 23ai (AL32UTF8): letters (also Nl, such as Ⅻ) start a name;
		// digits of any script and combining marks may follow.
		"ÄB": true, "größe": true, "é": true, "naïve": true, "nai\u0308ve": true, "日本": true,
		"Ⅻa": true, "aⅫ": true, "a١": true, "ªb": true, "ä_$#": true,
		"": false, "_x": false, "1a": false, "select": false, "To": false, "rowid": false, "a-b": false,
		"a€": false, "€a": false, "a²": false, "١a": false, "١": false, "\u0308a": false,
		// At most 128 bytes (ORA-00972 beyond), counted in UTF-8.
		strings.Repeat("a", 128): true, strings.Repeat("a", 129): false,
		strings.Repeat("ä", 64): true, strings.Repeat("ä", 64) + "a": false,
	} {
		if got := oracleBindName(name); got != want {
			t.Errorf("oracleBindName(%q) = %v, want %v", name, got, want)
		}
	}
	for name, want := range map[string]bool{
		"name": true, "_x": true, "a1": true, "select": true, "From": true,
		"": false, "1": false, "1a": false, "a$b": false, "a#b": false, "é": false,
	} {
		if got := bigQueryParamName(name); got != want {
			t.Errorf("bigQueryParamName(%q) = %v, want %v", name, got, want)
		}
	}
}

// TestParamSnowflakeBinds pins Snowflake ? (qmark) and :N (numeric) binding
// (#1043): the Snowflake connectors bind both on the server, ? by position
// and :N as parameter N, which may repeat ("Use numeric binding to bind the
// same value more than once", docs.snowflake.com, Python connector, Binding
// data). A target gets ? when the output uses parameters 1..n once each in
// order, else :N. Staged-file columns ($1) and stages (@stage) stay
// Snowflake-only.
func TestParamSnowflakeBinds(t *testing.T) {
	cases := []struct {
		from, to  keywords.SQLDialect
		sql, want string
	}{
		{sf, pg, "SELECT ?, :2 FROM t", "!mixes ? and :n parameters"},
		{sf, pg, "SELECT * FROM t WHERE a = :0", "!Snowflake parameters start at :1"},
		{sf, pg, "SELECT * FROM t WHERE a = :1 AND b = :3", "!parameter 2 is never used"},
		{sf, pg, "INSERT INTO t VALUES (:1, SUBSTRING(:1, :2, :3))", "INSERT INTO t VALUES ($1, SUBSTRING($1, $2, $3))"},
		{sf, pg, "SELECT CASE WHEN ? THEN ? ELSE ? END FROM t", "SELECT CASE WHEN $1 THEN $2 ELSE $3 END FROM t"},
		{sf, pg, "SELECT $1 FROM @st", "!Snowflake staged-file column $1 has no equivalent in postgresql"},
		{sf, my, "SELECT * FROM t LIMIT ? OFFSET ?", "SELECT * FROM t LIMIT ? OFFSET ?"},
		{pg, sf, "SELECT * FROM t WHERE a = $1; SELECT $2, $1", "SELECT * FROM t WHERE a = ?;\nSELECT :2, :1"},
		{pg, sf, "SELECT * FROM t WHERE a = $1 AND b = $3", "!parameter 2 is never used"},
		{my, sf, "SELECT * FROM t WHERE a IN (?, ?) ORDER BY a LIMIT ?", "SELECT * FROM t WHERE a IN (?, ?) ORDER BY a NULLS FIRST LIMIT ?"},
		{sl, sf, "SELECT * FROM t WHERE a = ?2 OR b = ?2 OR c = ?1", "SELECT * FROM t WHERE a = :2 OR b = :2 OR c = :1"},
		{sl, sf, "SELECT * FROM t WHERE a = $0", "!SQLite parameter $0 cannot be carried to snowflake, which numbers parameters from 1"},
		{ora, sf, "SELECT * FROM t WHERE a = :x", "!snowflake binds only positional ? and :n parameters"},
		{ms, sf, "SELECT * FROM t WHERE a = @p", "!SQL Server variable @p has no equivalent in snowflake"},
		// A ? after an operand is not a parameter: it stays the ? operator,
		// refused for Snowflake as on main.
		{sf, pg, "SELECT a ? b, ? FROM t", "SELECT a ? b, $1 FROM t"},
		{sf, sf, "SELECT f(?) FROM t WHERE a = :1", "SELECT f(?) FROM t WHERE a = :1"},
		// Binds after FROM, FOR, IN, ESCAPE, FETCH NEXT and inside TRIM.
		{sf, pg, "SELECT * FROM t WHERE a IS DISTINCT FROM ? AND b IS NOT DISTINCT FROM ?",
			"SELECT * FROM t WHERE a IS DISTINCT FROM $1 AND b IS NOT DISTINCT FROM $2"},
		{sf, pg, "SELECT * FROM t WHERE x LIKE ? ESCAPE ?", "SELECT * FROM t WHERE x LIKE $1 ESCAPE $2"},
		{sf, pg, "SELECT SUBSTRING(x FROM :1 FOR :2), POSITION('a' IN :3), TRIM(BOTH :4 FROM x), EXTRACT(YEAR FROM :5) FROM t",
			"SELECT SUBSTRING(x FROM $1 FOR $2), POSITION('a' IN $3), TRIM(BOTH $4 FROM x), EXTRACT(YEAR FROM $5) FROM t"},
		{sf, pg, "SELECT a FROM t ORDER BY a OFFSET ? ROWS FETCH NEXT ? ROWS ONLY",
			"SELECT a FROM t ORDER BY a OFFSET $1 ROWS FETCH NEXT $2 ROWS ONLY"},
		// Snowflake documents :1..:n; :01 is not read as parameter 1 by guess.
		{sf, pg, "SELECT * FROM t WHERE a = :01", "!Snowflake parameter :01 has a leading zero, which Snowflake numeric binding does not define"},
		{sf, my, "SELECT * FROM t WHERE a = :1 OR b = :02", "!Snowflake parameter :02 has a leading zero"},
		{sf, gen, "SELECT * FROM t WHERE a = :01", "SELECT * FROM t WHERE a = :01"},
	}
	for _, tc := range cases {
		out, uc := transpileOutcome(t, tc.sql, tc.from, tc.to)
		if refusal, isRefusal := strings.CutPrefix(tc.want, "!"); isRefusal {
			if uc == nil || uc.Output || !strings.Contains(uc.Error(), refusal) || uc.Pos.Line == 0 {
				t.Errorf("%s->%s %q = (%q, %v), want a rewrite refusal containing %q", tc.from, tc.to, tc.sql, out, uc, refusal)
			}
			continue
		}
		if uc != nil || out != tc.want {
			t.Errorf("%s->%s %q = (%q, %v), want %q", tc.from, tc.to, tc.sql, out, uc, tc.want)
		}
	}
}

// TestParamRefusalsOnlyAcrossDialects pins the scope of the parameter
// refusals (#1043): transpiling to the same dialect, or from generic, keeps
// the parameters as written, and a generic target refuses only parameter 0.
func TestParamRefusalsOnlyAcrossDialects(t *testing.T) {
	kept := []struct {
		sql      string
		from, to keywords.SQLDialect
	}{
		{"SELECT :01", sf, sf},
		{"SELECT ?, :1", sf, sf},
		{"SELECT :0", sf, sf},
		{"SELECT $0", pg, pg},
		{"SELECT $0", rs, rs},
		{"SELECT ?0", sl, sl},
		{"SELECT ?, ?3", sl, sl},
		{"SELECT @v", my, my},
		{"SELECT $0", gen, gen},
		{"SELECT $0", gen, pg},
		{"SELECT $1", gen, ms},
		{"SELECT @v", gen, pg},
		{"SELECT :01", sf, gen},
		{"SELECT ?, :1", sf, gen},
		{"SELECT @v", my, gen},
	}
	for _, tc := range kept {
		got, err := Transpile(tc.sql, tc.from, tc.to)
		if err != nil {
			t.Errorf("Transpile(%q, %s -> %s) error: %v", tc.sql, tc.from, tc.to, err)
			continue
		}
		if got != tc.sql {
			t.Errorf("Transpile(%q, %s -> %s) = %q, want it kept", tc.sql, tc.from, tc.to, got)
		}
	}
	refused := []struct {
		sql      string
		from, to keywords.SQLDialect
	}{
		{"SELECT :01", sf, pg},
		{"SELECT ?, :1", sf, pg},
		{"SELECT :0", sf, gen},
		{"SELECT $0", pg, gen},
		{"SELECT $0", pg, rs},
		{"SELECT ?0", sl, gen},
	}
	for _, tc := range refused {
		var uc *UnsupportedConstructError
		if _, err := Transpile(tc.sql, tc.from, tc.to); !errors.As(err, &uc) {
			t.Errorf("Transpile(%q, %s -> %s) = %v, want an UnsupportedConstructError", tc.sql, tc.from, tc.to, err)
		}
	}
}

// TestParamOracleNames checks SQLite names sent to Oracle against the name
// rules Oracle 23ai applies (AL32UTF8): non-ASCII letters are carried, as
// v1.18.2 did, and a name over 128 bytes is refused (ORA-00972) instead of
// written.
func TestParamOracleNames(t *testing.T) {
	long := strings.Repeat("a", 129)
	cases := []struct{ sql, want string }{
		{"SELECT * FROM t WHERE a = :ÄB AND b = :größe", "SELECT * FROM t WHERE a = :ÄB AND b = :größe"},
		{"SELECT * FROM t WHERE a = $naïve AND b = @日本", "SELECT * FROM t WHERE a = :naïve AND b = :日本"},
		{"SELECT :" + long[:128], "SELECT :" + long[:128] + " FROM DUAL"},
		{"SELECT :" + long, "!does not accept it as a bind variable name longer than 128 bytes"},
		{"SELECT @" + long, "!which oracle does not accept as a bind variable name longer than 128 bytes"},
	}
	for _, tc := range cases {
		out, uc := transpileOutcome(t, tc.sql, sl, ora)
		if refusal, isRefusal := strings.CutPrefix(tc.want, "!"); isRefusal {
			if uc == nil || !strings.Contains(uc.Error(), refusal) || uc.Pos.Line == 0 || uc.Output {
				t.Errorf("%q = (%q, %v), want a rewrite refusal containing %q", tc.sql, out, uc, refusal)
			}
			continue
		}
		if uc != nil || out != tc.want {
			t.Errorf("%q = (%q, %v), want %q", tc.sql, out, uc, tc.want)
		}
	}
}

// TestParamPrefilter checks the byte prefilter is a superset test: every
// parameter form passes it, and only casts (::) and := are skipped.
func TestParamPrefilter(t *testing.T) {
	for _, tc := range []struct {
		sql, set string
		want     bool
	}{
		{"SELECT x::int", "?:$@", false},
		{"BEGIN x := 1; END", ":", false},
		{"SELECT x::int, :1", "?:$@", true},
		{"SELECT x:::a", "?:$@", true},
		{"SELECT x:=:a", ":", true},
		{"SELECT v:a", "?:$@", true},
		{"SELECT $::a", "?:$@", true},
		{"SELECT :1", ":", true},
		{"SELECT a", "?:$@", false},
		{"SELECT a:", ":", true},
	} {
		if got := mayHaveParam(tc.sql, tc.set); got != tc.want {
			t.Errorf("mayHaveParam(%q, %q) = %v, want %v", tc.sql, tc.set, got, tc.want)
		}
	}
	// The stage finds the same parameters with and without the prefilter.
	for _, sql := range []string{"SELECT x::int FROM t WHERE a = :1", "SELECT x::int FROM t"} {
		a, b := newParamStage(sql, sf, pg, true), newParamStage(sql, sf, pg, false)
		if (a == nil) != (b == nil) || (a != nil && len(a.toks) != len(b.toks)) {
			t.Errorf("%q: prefiltered stage %v differs from unfiltered %v", sql, a, b)
		}
	}
}
