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
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestParamErrorPosition checks a refusal points at the parameter itself,
// not at the enclosing statement.
func TestParamErrorPosition(t *testing.T) {
	_, uc := transpileOutcome(t, "SELECT a,\n  b FROM t WHERE c = ? AND d = @v", my, pg)
	if uc == nil {
		t.Fatal("want a refusal")
	}
	if uc.Pos.Line != 2 || uc.Pos.Column != 32 {
		t.Errorf("Pos = %+v, want line 2 column 32 (@v)", uc.Pos)
	}
}

// TestParamNumberingPerStatement checks each statement numbers its own
// parameters, as each is prepared on its own.
func TestParamNumberingPerStatement(t *testing.T) {
	out, uc := transpileOutcome(t, "SELECT ? FROM t; SELECT ?, ? FROM u", sl, pg)
	if uc != nil {
		t.Fatal(uc)
	}
	if want := "SELECT $1 FROM t;\nSELECT $1, $2 FROM u"; out != want {
		t.Errorf("got %q, want %q", out, want)
	}
}

// TestParamOpaquePositions covers variables the tree keeps as names or text
// (SET @x, DECLARE @x, a table variable): they are found in the source
// tokens and refused like any other use.
func TestParamOpaquePositions(t *testing.T) {
	cases := []struct {
		from keywords.SQLDialect
		sql  string
		to   keywords.SQLDialect
		want string
	}{
		{my, "SET @x = 1", pg, "MySQL user variable @x has no equivalent in postgresql"},
		{my, "SET @x = 1", bq, "MySQL user variable @x has no equivalent in bigquery"},
		{ms, "SET @x = 1", my, "SQL Server variable @x has no equivalent in mysql"},
		{ms, "SELECT * FROM @t", pg, "SQL Server variable @t has no equivalent in postgresql"},
	}
	for _, tc := range cases {
		out, uc := transpileOutcome(t, tc.sql, tc.from, tc.to)
		if uc == nil {
			t.Errorf("%s->%s %q = %q, want a refusal", tc.from, tc.to, tc.sql, out)
			continue
		}
		if !strings.Contains(uc.Error(), tc.want) {
			t.Errorf("%s->%s %q: error %q, want %q", tc.from, tc.to, tc.sql, uc, tc.want)
		}
	}
	// MySQL and MariaDB share user variables.
	if out, uc := transpileOutcome(t, "SET @x = 1", my, mar); uc != nil || out != "SET @x = 1" {
		t.Errorf("mysql->mariadb SET @x = 1: (%q, %v)", out, uc)
	}
}

// TestParamSameDialectLimitOrder pins that reformatting MySQL, MariaDB or
// SQLite LIMIT ?, ? keeps the comma form: LIMIT ? OFFSET ? would bind the
// count first.
func TestParamSameDialectLimitOrder(t *testing.T) {
	for _, d := range []keywords.SQLDialect{my, mar, sl} {
		out, uc := transpileOutcome(t, "SELECT * FROM t LIMIT ?, ?", d, d)
		if uc != nil {
			t.Fatal(uc)
		}
		if want := "SELECT * FROM t LIMIT ?, ?"; out != want {
			t.Errorf("%s: got %q, want %q", d, out, want)
		}
		out, _ = transpileOutcome(t, "SELECT * FROM t LIMIT 10 OFFSET ?", d, d)
		if want := "SELECT * FROM t LIMIT 10 OFFSET ?"; out != want {
			t.Errorf("%s: got %q, want %q", d, out, want)
		}
	}
}

// TestParamOracleNumbered pins SQLite parameters named by a number ($1, :1,
// @1) sent to Oracle: Oracle binds :n by position, so they get the rule of
// ? and PostgreSQL $n (each once, in order, in the output too). Live on
// Oracle 23ai, EXECUTE IMMEDIATE '... :1 OR 2 = :1' USING 1 fails with
// ORA-01008, and OFFSET :2 ROWS FETCH FIRST :1 ROWS binds the values swapped.
func TestParamOracleNumbered(t *testing.T) {
	cases := []struct{ sql, want string }{
		{"SELECT * FROM t WHERE a = $1 AND b = $2", "SELECT * FROM t WHERE a = :1 AND b = :2"},
		{"SELECT * FROM t WHERE a = :1 AND b = :2", "SELECT * FROM t WHERE a = :1 AND b = :2"},
		{"SELECT * FROM t WHERE a = $1 OR b = $1", "!$1 is used more than once"},
		{"SELECT $1, $1, $2", "!$1 is used more than once"},
		{"SELECT * FROM t LIMIT $1 OFFSET $2", "!would bind the parameters in a different order"},
		{"SELECT $2, $1", "!SQLite numbers $2 as parameter 1 (by first use), but oracle reads it as parameter 2"},
		{"SELECT :1, $1", "!SQLite numbers $1 as parameter 2"},
		{"SELECT $1, :a", "!mixes numbered and named parameters ($1 and :a)"},
		{"SELECT :01", "!has a leading zero"},
		{"SELECT $0", "!which numbers parameters from 1"},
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

// TestParamZeroNumber checks $0, ?0 and Snowflake :0, which no engine binds
// (PostgreSQL: "there is no parameter $0"; SQLite: "variable number must be
// between ?1 and ?500000"), are refused for every other target, generic
// included, with the number they must start at.
func TestParamZeroNumber(t *testing.T) {
	cases := []struct {
		from, to keywords.SQLDialect
		sql      string
		want     string
	}{
		{pg, my, "SELECT * FROM t WHERE a = $0", "PostgreSQL parameter $0 is not valid: PostgreSQL parameters start at $1"},
		{pg, ora, "SELECT * FROM t WHERE a = $0", "PostgreSQL parameters start at $1"},
		{pg, rs, "SELECT * FROM t WHERE a = $0", "PostgreSQL parameters start at $1"},
		{pg, gen, "SELECT * FROM t WHERE a = $1 OR b = $0", "PostgreSQL parameters start at $1"},
		{rs, pg, "SELECT * FROM t WHERE a = $00", "Redshift parameters start at $1"},
		{sl, my, "SELECT * FROM t WHERE a = ?0", "SQLite parameter ?0 is not valid: SQLite parameters start at ?1"},
		{sl, gen, "SELECT * FROM t WHERE a = ?0", "SQLite parameters start at ?1"},
		{sf, pg, "SELECT * FROM t WHERE a = :0", "Snowflake parameters start at :1"},
		{sl, pg, "SELECT * FROM t WHERE a = $0", "SQLite parameter $0 cannot be carried to postgresql, which numbers parameters from 1"},
	}
	for _, tc := range cases {
		out, uc := transpileOutcome(t, tc.sql, tc.from, tc.to)
		if uc == nil || !strings.Contains(uc.Error(), tc.want) {
			t.Errorf("%s->%s %q = (%q, %v), want %q", tc.from, tc.to, tc.sql, out, uc, tc.want)
		}
	}
	// Same-dialect runs reformat without checking parameters.
	if out, uc := transpileOutcome(t, "SELECT * FROM t WHERE a = $0", pg, pg); uc != nil || out != "SELECT * FROM t WHERE a = $0" {
		t.Errorf("pg->pg $0 = (%q, %v)", out, uc)
	}
}

// TestParamGenericTargetOrder checks a generic target keeps parameters as
// written and still keeps ? parameters in their source order: MySQL and
// SQLite LIMIT ?, ? stays in the comma form instead of LIMIT ? OFFSET ?,
// which binds the two values the other way round.
func TestParamGenericTargetOrder(t *testing.T) {
	for _, from := range []keywords.SQLDialect{my, mar, sl} {
		out, uc := transpileOutcome(t, "SELECT * FROM t LIMIT ?, ?", from, gen)
		if uc != nil || out != "SELECT * FROM t LIMIT ?, ?" {
			t.Errorf("%s->generic LIMIT ?, ? = (%q, %v)", from, out, uc)
		}
		// Literal values have no binding order: the OFFSET form is kept.
		out, uc = transpileOutcome(t, "SELECT * FROM t LIMIT 5, 10", from, gen)
		if uc != nil || out != "SELECT * FROM t LIMIT 10 OFFSET 5" {
			t.Errorf("%s->generic LIMIT 5, 10 = (%q, %v)", from, out, uc)
		}
	}
	if out, uc := transpileOutcome(t, "SELECT * FROM t LIMIT ?2, ?1", sl, gen); uc != nil || out != "SELECT * FROM t LIMIT ?2, ?1" {
		t.Errorf("sqlite->generic LIMIT ?2, ?1 = (%q, %v)", out, uc)
	}
}

// TestParamOracleNumberedSource checks Oracle :1..:n sent to the targets
// that bind only by position: the output order is still checked (OFFSET
// before FETCH becomes MySQL LIMIT offset, count, which binds the offset
// first), and a leading zero or :0 is refused.
func TestParamOracleNumberedSource(t *testing.T) {
	const page = "SELECT * FROM t ORDER BY a OFFSET :1 ROWS FETCH NEXT :2 ROWS ONLY"
	cases := []struct {
		to        keywords.SQLDialect
		sql, want string
	}{
		{pg, page, "SELECT * FROM t ORDER BY a OFFSET $1 ROWS FETCH NEXT $2 ROWS ONLY"},
		{my, page, "SELECT * FROM t ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a LIMIT ?, ?"},
		{bq, page, "SELECT * FROM t ORDER BY a NULLS LAST OFFSET ? ROWS FETCH NEXT ? ROWS ONLY"},
		{sf, page, "SELECT * FROM t ORDER BY a OFFSET ? ROWS FETCH NEXT ? ROWS ONLY"},
		{pg, "SELECT :01 FROM dual", "!:01 has a leading zero"},
		{pg, "SELECT :0 FROM dual", "!:0 is not bind variable 1"},
		{ms, "SELECT :1 FROM dual", "!SQL Server binds only named @parameters"},
	}
	for _, tc := range cases {
		out, uc := transpileOutcome(t, tc.sql, ora, tc.to)
		if refusal, isRefusal := strings.CutPrefix(tc.want, "!"); isRefusal {
			if uc == nil || !strings.Contains(uc.Error(), refusal) || uc.Pos.Line == 0 {
				t.Errorf("%s: %q = (%q, %v), want a refusal containing %q", tc.to, tc.sql, out, uc, refusal)
			}
			continue
		}
		if uc != nil || out != tc.want {
			t.Errorf("%s: %q = (%q, %v), want %q", tc.to, tc.sql, out, uc, tc.want)
		}
	}
}

// TestParamCopiedByRewrite checks a parameter that a rewrite writes twice:
// MySQL has no NULLS FIRST/LAST, so the sort key a + $1 is written twice
// (CASE WHEN a + ? IS NULL ..., a + ?) and a positional target would need
// the value twice. The refusal names the repetition, not the order.
func TestParamCopiedByRewrite(t *testing.T) {
	for _, to := range []keywords.SQLDialect{my, mar} {
		out, uc := transpileOutcome(t, "SELECT a FROM t ORDER BY a + $1", pg, to)
		const want = "writes the parameter more than once"
		if uc == nil || !strings.Contains(uc.Error(), want) || uc.Pos.Line == 0 {
			t.Errorf("%s: (%q, %v), want a refusal containing %q", to, out, uc, want)
		}
	}
}
