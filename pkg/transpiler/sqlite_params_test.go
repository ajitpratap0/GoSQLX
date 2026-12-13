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

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// sqliteParamTemplates place a SQLite parameter (written as %P) in the
// positions a bind parameter usually takes.
var sqliteParamTemplates = []string{
	`SELECT * FROM t WHERE a = %P`,
	`SELECT * FROM t WHERE a IN (1, %P)`,
	`SELECT COALESCE(%P, 0) FROM t`,
	`INSERT INTO t (a) VALUES (%P)`,
	`UPDATE t SET a = %P WHERE b = 1`,
	`DELETE FROM t WHERE a = %P`,
	`SELECT * FROM t WHERE a = 1 LIMIT %P`,
}

// paramTargets are the targets of the SQLite parameter matrix: every dialect
// with a support table plus the unchecked ones.
var paramTargets = []keywords.SQLDialect{
	pg, my, mar, ms, ora, sl, sf, ch, gen, keywords.DialectBigQuery, keywords.DialectRedshift,
}

func transpileOutcome(t *testing.T, sql string, from, to keywords.SQLDialect) (string, *UnsupportedConstructError) {
	t.Helper()
	got, err := Transpile(sql, from, to)
	if err == nil {
		return got, nil
	}
	var uc *UnsupportedConstructError
	if !errors.As(err, &uc) {
		t.Fatalf("Transpile(%q, %s->%s): error %v is not an *UnsupportedConstructError", sql, from, to, err)
	}
	if got != "" {
		t.Errorf("Transpile(%q, %s->%s) = %q with error, want empty", sql, from, to, got)
	}
	return "", uc
}

// TestSQLiteNamedParamsMatchColon pins issue #1043: SQLite's three named
// parameter forms :name, $name and @name are carried to every target the
// same way. Where :name is kept (Oracle), $name and @name become :name;
// where :name is refused, they are refused the same way. They are never
// copied to a target that reads @name as a variable (SQL Server, MySQL,
// MariaDB) or $name as something else (PostgreSQL, Snowflake).
func TestSQLiteNamedParamsMatchColon(t *testing.T) {
	for _, tmpl := range sqliteParamTemplates {
		for _, to := range paramTargets {
			colonSQL := strings.ReplaceAll(tmpl, "%P", ":name")
			colonOut, colonErr := transpileOutcome(t, colonSQL, sl, to)
			for _, prefix := range []string{"$", "@"} {
				sql := strings.ReplaceAll(tmpl, "%P", prefix+"name")
				t.Run(string(to)+"/"+sql, func(t *testing.T) {
					out, uc := transpileOutcome(t, sql, sl, to)
					if (uc == nil) != (colonErr == nil) {
						t.Fatalf("%s->%s: %q gives (%q, %v) but :name gives (%q, %v)", sl, to, sql, out, uc, colonOut, colonErr)
					}
					if uc != nil {
						if uc.Output != colonErr.Output {
							t.Errorf("Output = %v, :name refusal has Output = %v", uc.Output, colonErr.Output)
						}
						if uc.Target != to {
							t.Errorf("Target = %q, want %q", uc.Target, to)
						}
						want := colonErr.Error()
						if !colonErr.Output {
							// Same sentence, naming the form that was written.
							want = strings.ReplaceAll(want, "named :parameter", "named "+prefix+"parameter")
						}
						if uc.Error() != want {
							t.Errorf("error = %q\nwant    %q", uc.Error(), want)
						}
						if uc.Hint != colonErr.Hint {
							t.Errorf("Hint = %q, :name hint is %q", uc.Hint, colonErr.Hint)
						}
						return
					}
					switch {
					case to == sl || !hazardKnown(to):
						// Same dialect or an unchecked target: copied as written,
						// as :name is.
						if want := strings.ReplaceAll(colonOut, ":name", prefix+"name"); out != want {
							t.Errorf("got %q, want %q", out, want)
						}
					default:
						if out != colonOut {
							t.Errorf("got %q, want the :name translation %q", out, colonOut)
						}
					}
				})
			}
		}
	}
}

// TestSQLiteNamedParamsRefusedTargets spells out the refusals: the targets
// that read @name or $name as something other than a bind parameter.
func TestSQLiteNamedParamsRefusedTargets(t *testing.T) {
	for _, to := range []keywords.SQLDialect{pg, my, mar, ms, ch, sf} {
		for _, p := range []string{":v", "$v", "@v"} {
			sql := "SELECT * FROM t WHERE a = " + p
			out, uc := transpileOutcome(t, sql, sl, to)
			if uc == nil {
				t.Errorf("Transpile(%q, sqlite->%s) = %q, want a refusal", sql, to, out)
			}
		}
	}
}

// TestSQLiteNamedParamsToOracle covers the rename to :name: SQLite reads
// :a, $a and @a as three different parameters, so a statement that mixes
// them cannot be renamed without merging them and is refused.
func TestSQLiteNamedParamsToOracle(t *testing.T) {
	ok := []struct{ sql, want string }{
		{`SELECT $a, @b, :c FROM t`, `SELECT :a, :b, :c FROM t`},
		{`SELECT $a, $a FROM t`, `SELECT :a, :a FROM t`},
		{`SELECT * FROM t WHERE x = @a OR y = @a`, `SELECT * FROM t WHERE x = :a OR y = :a`},
		{`SELECT * FROM t WHERE x = ? AND y = $a`, ``},
	}
	for _, tc := range ok {
		out, uc := transpileOutcome(t, tc.sql, sl, ora)
		if tc.want == "" {
			// ? is refused by the Oracle parser, as it was before #1043.
			if uc == nil {
				t.Errorf("Transpile(%q, sqlite->oracle) = %q, want a refusal", tc.sql, out)
			}
			continue
		}
		if uc != nil {
			t.Errorf("Transpile(%q, sqlite->oracle) error: %v", tc.sql, uc)
			continue
		}
		if out != tc.want {
			t.Errorf("Transpile(%q, sqlite->oracle) = %q, want %q", tc.sql, out, tc.want)
		}
	}
	for _, sql := range []string{
		`SELECT :a, $a FROM t`,
		`SELECT @a, $a FROM t`,
		`SELECT $a FROM t WHERE x = :a`,
		`SELECT $a, $A FROM t`,
		`SELECT @id FROM t WHERE x = :ID`,
	} {
		out, uc := transpileOutcome(t, sql, sl, ora)
		if uc == nil {
			t.Errorf("Transpile(%q, sqlite->oracle) = %q, want a refusal", sql, out)
			continue
		}
		if !strings.Contains(uc.Error(), "different parameters") {
			t.Errorf("Transpile(%q, sqlite->oracle) error %q does not explain the merge", sql, uc)
		}
	}
}

// TestNonSQLiteParamsUnchanged guards the other sources: a SQL Server or
// MySQL @variable and a PostgreSQL $1 are not SQLite parameters, so the
// SQLite rename must never turn them into :name, and their handling stays
// as it was before #1043.
func TestNonSQLiteParamsUnchanged(t *testing.T) {
	cases := []struct {
		from  keywords.SQLDialect
		token string
	}{
		{ms, "@v"}, {my, "@v"}, {mar, "@v"}, {pg, "$1"}, {ora, "$v"}, {gen, "@v"},
	}
	for _, tc := range cases {
		for _, to := range paramTargets {
			sql := "SELECT * FROM t WHERE a = " + tc.token
			out, uc := transpileOutcome(t, sql, tc.from, to)
			if uc != nil {
				// A refusal is decided elsewhere (money $1 in SQL Server, the
				// target parser); the rename never adds one.
				if strings.Contains(uc.Error(), "parameter placeholder") {
					t.Errorf("%s->%s %q: refused as a SQLite parameter: %v", tc.from, to, sql, uc)
				}
				continue
			}
			if !strings.Contains(out, tc.token) || strings.Contains(out, ":"+tc.token[1:]) {
				t.Errorf("%s->%s %q = %q, want %s kept as written", tc.from, to, sql, out, tc.token)
			}
		}
	}
}

// TestSQLiteParamsOracleBindNames covers the rename's check of the new name:
// Oracle refuses a reserved word (ORA-01745) or a name that does not start
// with a letter (ORA-00911) as a bind variable, so such a $name or @name is
// refused instead of being renamed into SQL Oracle rejects. Checked against
// Oracle 23ai with DBMS_SQL.PARSE.
func TestSQLiteParamsOracleBindNames(t *testing.T) {
	ok := []struct{ sql, want string }{
		{`SELECT * FROM t WHERE a = $1`, `SELECT * FROM t WHERE a = :1`},
		{`SELECT * FROM t WHERE a = @a1_b`, `SELECT * FROM t WHERE a = :a1_b`},
		{`SELECT * FROM t ORDER BY a OFFSET @Skip ROWS FETCH FIRST $Take ROWS ONLY`, ``},
		{`SELECT * FROM t WHERE a = $user_id`, `SELECT * FROM t WHERE a = :user_id`},
		// :name is copied as before, even when Oracle refuses the name.
		{`SELECT * FROM t WHERE a = :From`, `SELECT * FROM t WHERE a = :From`},
	}
	for _, tc := range ok {
		out, uc := transpileOutcome(t, tc.sql, sl, ora)
		if uc != nil {
			t.Errorf("Transpile(%q, sqlite->oracle) error: %v", tc.sql, uc)
			continue
		}
		if tc.want != "" && out != tc.want {
			t.Errorf("Transpile(%q, sqlite->oracle) = %q, want %q", tc.sql, out, tc.want)
		}
	}
	for _, p := range []string{"$select", "@From", "$To", "@level", "$USER", "@_x", "$rowid"} {
		sql := "SELECT * FROM t WHERE a = " + p
		out, uc := transpileOutcome(t, sql, sl, ora)
		if uc == nil {
			t.Errorf("Transpile(%q, sqlite->oracle) = %q, want a refusal", sql, out)
			continue
		}
		if !strings.Contains(uc.Error(), "bind variable name") || !strings.Contains(uc.Error(), p) {
			t.Errorf("Transpile(%q, sqlite->oracle) error %q does not name the parameter", sql, uc)
		}
	}
	for name, want := range map[string]bool{
		"name": true, "a1_b": true, "1": true, "01": true, "a$b": true, "a#b": true, "Skip": true,
		"": false, "_x": false, "1a": false, "select": false, "To": false, "rowid": false, "é": false, "a-b": false,
	} {
		if got := oracleBindName(name); got != want {
			t.Errorf("oracleBindName(%q) = %v, want %v", name, got, want)
		}
	}
}

// TestSQLiteDollarNumberRefused pins that a SQLite $1 is a named parameter
// like $name: SQLite numbers it by first use, not by its digits, so it is not
// PostgreSQL's positional $1. It is refused where $name is and becomes :1
// for Oracle.
func TestSQLiteDollarNumberRefused(t *testing.T) {
	for _, to := range []keywords.SQLDialect{pg, my, mar, ms, ch} {
		sql := "SELECT * FROM t WHERE a = $1"
		out, uc := transpileOutcome(t, sql, sl, to)
		if uc == nil {
			t.Errorf("Transpile(%q, sqlite->%s) = %q, want a refusal", sql, to, out)
			continue
		}
		if !strings.Contains(uc.Error(), "named $parameter placeholder") {
			t.Errorf("Transpile(%q, sqlite->%s) error %q, want the named parameter refusal", sql, to, uc)
		}
	}
}

// TestSQLiteParamsMergeReason checks the merge refusal names the shared
// target spelling, for Oracle and Snowflake alike.
func TestSQLiteParamsMergeReason(t *testing.T) {
	for _, to := range []keywords.SQLDialect{ora, sf} {
		_, uc := transpileOutcome(t, `SELECT * FROM t WHERE a = $a AND b = $A`, sl, to)
		if uc == nil {
			t.Fatalf("sqlite->%s: want a refusal", to)
		}
		want := "SQLite parameters $a and $A are different parameters, but both would become :A for " + string(to)
		if !strings.Contains(uc.Error(), want) {
			t.Errorf("sqlite->%s: error %q, want it to contain %q", to, uc, want)
		}
	}
}
