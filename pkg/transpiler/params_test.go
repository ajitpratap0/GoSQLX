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

const (
	bq = keywords.DialectBigQuery
	rs = keywords.DialectRedshift
)

// allParamTargets are every target dialect, checked or not.
var allParamTargets = []keywords.SQLDialect{pg, rs, my, mar, sl, ora, bq, ms, ch, sf, gen}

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

// paramCell is one (source SQL, target) cell of the parameter matrix. want
// is the output, or "!" followed by a substring of the refusal. A refusal
// must come from the rewrite stage (Output false), never from re-parsing the
// output, and must point at the parameter.
type paramCell struct {
	from keywords.SQLDialect
	sql  string
	want map[keywords.SQLDialect]string
}

// refusedNoBind is the refusal for the targets that bind none of the source
// forms: SQL Server (named @p declared by the caller) and ClickHouse (typed
// {name:Type}).
var refusedNoBind = map[keywords.SQLDialect]string{
	ms: "!SQL Server binds only named @parameters",
	ch: "!ClickHouse binds only typed {name:Type} parameters",
}

func cells(from keywords.SQLDialect, sql string, want map[keywords.SQLDialect]string) paramCell {
	full := map[keywords.SQLDialect]string{}
	for to, w := range refusedNoBind {
		full[to] = w
	}
	for to, w := range want {
		full[to] = w
	}
	return paramCell{from: from, sql: sql, want: full}
}

// TestParamMatrix pins the bind parameter and variable translation of every
// source form to every target (#1043). Each cell was checked against the live
// engines where one exists (see docs/CLI_GUIDE.md).
func TestParamMatrix(t *testing.T) {
	const w = "SELECT * FROM t WHERE "
	matrix := []paramCell{
		// SQLite ? : the next parameter number. PostgreSQL and Redshift get
		// $n in source order, Oracle :n; the ? targets keep it.
		cells(sl, w+"a = ? AND b = ?", map[keywords.SQLDialect]string{
			pg: w + "a = $1 AND b = $2", rs: w + "a = $1 AND b = $2", my: w + "a = ? AND b = ?",
			mar: w + "a = ? AND b = ?", ora: w + "a = :1 AND b = :2", bq: w + "a = ? AND b = ?",
			gen: w + "a = ? AND b = ?",
			sf:  w + "a = ? AND b = ?",
		}),
		// SQLite ?NNN binds parameter NNN: $NNN in PostgreSQL. The ? and
		// Oracle targets bind by position, so ?2 before ?1 is refused.
		cells(sl, w+"a = ?2 AND b = ?1", map[keywords.SQLDialect]string{
			pg: w + "a = $2 AND b = $1", rs: w + "a = $2 AND b = $1",
			my: "!?2 is used before ?1", mar: "!?2 is used before ?1", ora: "!?2 is used before ?1", bq: "!?2 is used before ?1",
			gen: w + "a = ?2 AND b = ?1",
			sf:  w + "a = :2 AND b = :1",
		}),
		cells(sl, w+"a = ?1 AND b = ?2", map[keywords.SQLDialect]string{
			pg: w + "a = $1 AND b = $2", rs: w + "a = $1 AND b = $2", my: w + "a = ? AND b = ?",
			mar: w + "a = ? AND b = ?", ora: w + "a = :1 AND b = :2", bq: w + "a = ? AND b = ?",
			gen: w + "a = ?1 AND b = ?2",
			sf:  w + "a = ? AND b = ?",
		}),
		// ? after ?3 is parameter 4; parameter 2 is never used, which
		// PostgreSQL cannot prepare and the ? targets cannot express.
		cells(sl, w+"a = ? AND b = ?3", map[keywords.SQLDialect]string{
			pg: "!parameter 2 is never used", rs: "!parameter 2 is never used",
			my: "!parameter 2 is never used", mar: "!parameter 2 is never used",
			ora: "!parameter 2 is never used", bq: "!parameter 2 is never used",
			gen: w + "a = ? AND b = ?3",
			sf:  "!parameter 2 is never used",
		}),
		// SQLite $1..$n are named parameters numbered by first use. They
		// match PostgreSQL's $n only when first used in order 1..n. Oracle
		// binds :n by position, so each must also be used once, in order.
		cells(sl, w+"a = $1 AND b = $2", map[keywords.SQLDialect]string{
			pg: w + "a = $1 AND b = $2", rs: w + "a = $1 AND b = $2",
			my: "!mysql binds only positional ? parameters", mar: "!mariadb binds only positional ? parameters",
			ora: w + "a = :1 AND b = :2", bq: "!which bigquery does not accept as a parameter name",
			gen: w + "a = $1 AND b = $2",
			sf:  w + "a = ? AND b = ?",
		}),
		cells(sl, w+"a = $1 AND b = $2 OR c = $1", map[keywords.SQLDialect]string{
			pg: w + "a = $1 AND b = $2 OR c = $1", rs: w + "a = $1 AND b = $2 OR c = $1",
			my: "!mysql binds only positional ? parameters", mar: "!mariadb binds only positional ? parameters",
			ora: "!$1 is used more than once", bq: "!which bigquery does not accept as a parameter name",
			gen: w + "a = $1 AND b = $2 OR c = $1",
			sf:  w + "a = :1 AND b = :2 OR c = :1",
		}),
		cells(sl, w+"a = $2 AND b = $1", map[keywords.SQLDialect]string{
			pg: "!SQLite numbers $2 as parameter 1", rs: "!SQLite numbers $2 as parameter 1",
			my: "!mysql binds only positional ? parameters", mar: "!mariadb binds only positional ? parameters",
			ora: "!SQLite numbers $2 as parameter 1 (by first use), but oracle reads it as parameter 2", bq: "!which bigquery does not accept as a parameter name",
			gen: w + "a = $2 AND b = $1",
			sf:  "!SQLite numbers $2 as parameter 1 (by first use), but snowflake reads it as parameter 2",
		}),
		cells(sl, w+"a = $1 AND b = $3", map[keywords.SQLDialect]string{
			pg: "!SQLite numbers $3 as parameter 2", rs: "!SQLite numbers $3 as parameter 2",
			my: "!mysql binds only positional ? parameters", mar: "!mariadb binds only positional ? parameters",
			ora: "!SQLite numbers $3 as parameter 2", bq: "!which bigquery does not accept as a parameter name",
			gen: w + "a = $1 AND b = $3",
			sf:  "!SQLite numbers $3 as parameter 2",
		}),
		cells(sl, w+"a = $1 AND b = ?", map[keywords.SQLDialect]string{
			pg: "!mixes positional and named parameters", rs: "!mixes positional and named parameters",
			my: "!mixes positional and named parameters", mar: "!mixes positional and named parameters",
			ora: "!mixes positional and named parameters", bq: "!mixes positional and named parameters",
			gen: w + "a = $1 AND b = ?",
			sf:  "!mixes positional and named parameters",
		}),
		// SQLite named parameters: :name for Oracle, @name for BigQuery.
		cells(sl, w+"a = :a AND b = $b AND c = @c", map[keywords.SQLDialect]string{
			pg: "!postgresql binds only positional $n parameters", rs: "!redshift binds only positional $n parameters",
			my: "!mysql binds only positional ? parameters", mar: "!mariadb binds only positional ? parameters",
			ora: w + "a = :a AND b = :b AND c = :c", bq: w + "a = @a AND b = @b AND c = @c",
			gen: w + "a = :a AND b = $b AND c = @c",
			sf:  "!snowflake binds only positional ? and :n parameters",
		}),
		// SQLite names are case-sensitive and keep their prefix: :a and :A
		// (or :a and $a) are two parameters. Oracle and BigQuery fold case.
		cells(sl, w+"a = :a AND b = :A", map[keywords.SQLDialect]string{
			pg: "!postgresql binds only positional $n parameters", rs: "!redshift binds only positional $n parameters",
			my: "!mysql binds only positional ? parameters", mar: "!mariadb binds only positional ? parameters",
			ora: "!SQLite parameters :a and :A are different parameters, but both would become :A in oracle",
			bq:  "!SQLite parameters :a and :A are different parameters, but both would become @A in bigquery",
			gen: w + "a = :a AND b = :A",
			sf:  "!snowflake binds only positional ? and :n parameters",
		}),
		cells(sl, w+"a = :a AND b = $a", map[keywords.SQLDialect]string{
			pg: "!postgresql binds only positional $n parameters", rs: "!redshift binds only positional $n parameters",
			my: "!mysql binds only positional ? parameters", mar: "!mariadb binds only positional ? parameters",
			ora: "!SQLite parameters :a and $a are different parameters, but both would become :a in oracle",
			bq:  "!SQLite parameters :a and $a are different parameters, but both would become @a in bigquery",
			gen: w + "a = :a AND b = $a",
			sf:  "!snowflake binds only positional ? and :n parameters",
		}),
		// Oracle refuses a reserved word as a bind name (ORA-01745), also
		// for a plain :name; BigQuery accepts it.
		cells(sl, w+"a = :From", map[keywords.SQLDialect]string{
			pg: "!postgresql binds only positional $n parameters", rs: "!redshift binds only positional $n parameters",
			my: "!mysql binds only positional ? parameters", mar: "!mariadb binds only positional ? parameters",
			ora: "!SQLite parameter :From is not valid in oracle, which does not accept it as a bind variable name", bq: w + "a = @From",
			gen: w + "a = :From",
			sf:  "!snowflake binds only positional ? and :n parameters",
		}),
		cells(sl, w+"a = @_x", map[keywords.SQLDialect]string{
			pg: "!postgresql binds only positional $n parameters", rs: "!redshift binds only positional $n parameters",
			my: "!mysql binds only positional ? parameters", mar: "!mariadb binds only positional ? parameters",
			ora: "!which oracle does not accept as a bind variable name", bq: w + "a = @_x",
			gen: w + "a = @_x",
			sf:  "!snowflake binds only positional ? and :n parameters",
		}),
		cells(sl, w+"a = :a AND b = ?", map[keywords.SQLDialect]string{
			pg: "!mixes positional and named parameters", rs: "!mixes positional and named parameters",
			my: "!mixes positional and named parameters", mar: "!mixes positional and named parameters",
			ora: "!mixes positional and named parameters", bq: "!mixes positional and named parameters",
			gen: w + "a = :a AND b = ?",
			sf:  "!mixes positional and named parameters",
		}),

		// MySQL ?: $n for PostgreSQL and Redshift, :n for Oracle.
		cells(my, w+"a = ? AND b = ?", map[keywords.SQLDialect]string{
			pg: w + "a = $1 AND b = $2", rs: w + "a = $1 AND b = $2", mar: w + "a = ? AND b = ?",
			sl: w + "a = ? AND b = ?", ora: w + "a = :1 AND b = :2", bq: w + "a = ? AND b = ?",
			gen: w + "a = ? AND b = ?",
			sf:  w + "a = ? AND b = ?",
		}),
		// LIMIT offset, count binds the offset first. PostgreSQL numbers
		// them; MariaDB, SQLite and generic (parameters kept as written) keep
		// the comma form; Oracle writes OFFSET first; BigQuery has only
		// LIMIT count OFFSET offset, which would swap the two ? parameters.
		cells(my, "SELECT * FROM t ORDER BY a LIMIT ?, ?", map[keywords.SQLDialect]string{
			pg:  "SELECT * FROM t ORDER BY a NULLS FIRST LIMIT $2 OFFSET $1",
			rs:  "SELECT * FROM t ORDER BY a NULLS FIRST LIMIT $2 OFFSET $1",
			mar: "SELECT * FROM t ORDER BY a LIMIT ?, ?",
			sl:  "SELECT * FROM t ORDER BY a LIMIT ?, ?",
			ora: "SELECT * FROM t ORDER BY a NULLS FIRST OFFSET :1 ROWS FETCH FIRST :2 ROWS ONLY",
			bq:  "!would bind the ? parameters in a different order",
			gen: "SELECT * FROM t ORDER BY a LIMIT ?, ?",
			sf:  "SELECT * FROM t ORDER BY a NULLS FIRST LIMIT :2 OFFSET :1",
		}),
		// MySQL user variables and system variables: MariaDB shares them;
		// elsewhere @v is an operator, a bind parameter or invalid.
		cells(my, w+"a = @v", map[keywords.SQLDialect]string{
			pg: "!MySQL user variable @v has no equivalent in postgresql", rs: "!MySQL user variable @v has no equivalent in redshift",
			mar: w + "a = @v", sl: "!MySQL user variable @v has no equivalent in sqlite",
			ora: "!MySQL user variable @v has no equivalent in oracle", bq: "!MySQL user variable @v has no equivalent in bigquery",
			ms: "!MySQL user variable @v has no equivalent in sqlserver", ch: "!MySQL user variable @v has no equivalent in clickhouse",
			sf: "!MySQL user variable @v has no equivalent in snowflake", gen: w + "a = @v",
		}),
		cells(my, "SELECT @@session.sql_mode FROM t", map[keywords.SQLDialect]string{
			pg: "!MySQL system variable @@session.sql_mode has no equivalent in postgresql", rs: "!has no equivalent in redshift",
			mar: "SELECT @@session.sql_mode FROM t", sl: "!has no equivalent in sqlite", ora: "!has no equivalent in oracle",
			bq: "!has no equivalent in bigquery", ms: "!has no equivalent in sqlserver", ch: "!has no equivalent in clickhouse",
			sf: "!has no equivalent in snowflake", gen: "SELECT @@session.sql_mode FROM t",
		}),
		cells(mar, w+"a = @v AND b = ?", map[keywords.SQLDialect]string{
			pg: "!MariaDB user variable @v has no equivalent in postgresql", rs: "!has no equivalent in redshift",
			my: w + "a = @v AND b = ?", sl: "!has no equivalent in sqlite", ora: "!has no equivalent in oracle",
			bq: "!has no equivalent in bigquery", ms: "!has no equivalent in sqlserver", ch: "!has no equivalent in clickhouse",
			sf: "!has no equivalent in snowflake", gen: w + "a = @v AND b = ?",
		}),

		// PostgreSQL $n: ? where each $n is used once in order 1..n, ?NNN
		// for SQLite, :n for Oracle; Redshift binds $n the same way.
		cells(pg, w+"a = $1 AND b = $2", map[keywords.SQLDialect]string{
			rs: w + "a = $1 AND b = $2", my: w + "a = ? AND b = ?", mar: w + "a = ? AND b = ?",
			sl: w + "a = ? AND b = ?", ora: w + "a = :1 AND b = :2", bq: w + "a = ? AND b = ?",
			gen: w + "a = $1 AND b = $2",
			sf:  w + "a = ? AND b = ?",
		}),
		cells(pg, w+"a = $2 AND b = $1", map[keywords.SQLDialect]string{
			rs: w + "a = $2 AND b = $1", my: "!$2 is used before $1", mar: "!$2 is used before $1",
			sl: w + "a = ?2 AND b = ?1", ora: "!$2 is used before $1", bq: "!$2 is used before $1",
			gen: w + "a = $2 AND b = $1",
			sf:  w + "a = :2 AND b = :1",
		}),
		cells(pg, w+"a = $1 OR b = $1", map[keywords.SQLDialect]string{
			rs: w + "a = $1 OR b = $1", my: "!$1 is used more than once", mar: "!$1 is used more than once",
			sl: w + "a = ?1 OR b = ?1", ora: "!$1 is used more than once", bq: "!$1 is used more than once",
			gen: w + "a = $1 OR b = $1",
			sf:  w + "a = :1 OR b = :1",
		}),
		// LIMIT $1 OFFSET $2 keeps its order for the ? targets; Oracle writes
		// OFFSET first, which would bind them the other way round.
		cells(pg, "SELECT * FROM t ORDER BY a LIMIT $1 OFFSET $2", map[keywords.SQLDialect]string{
			rs: "SELECT * FROM t ORDER BY a LIMIT $1 OFFSET $2", my: "SELECT * FROM t ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a LIMIT ? OFFSET ?",
			mar: "SELECT * FROM t ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a LIMIT ? OFFSET ?", sl: "SELECT * FROM t ORDER BY a NULLS LAST LIMIT ? OFFSET ?",
			ora: "!would bind the parameters in a different order", bq: "SELECT * FROM t ORDER BY a NULLS LAST LIMIT ? OFFSET ?",
			gen: "SELECT * FROM t ORDER BY a LIMIT $1 OFFSET $2",
			sf:  "SELECT * FROM t ORDER BY a LIMIT ? OFFSET ?",
		}),
		cells(rs, w+"a = $1 AND b = $2", map[keywords.SQLDialect]string{
			pg: w + "a = $1 AND b = $2", my: w + "a = ? AND b = ?", mar: w + "a = ? AND b = ?",
			sl: w + "a = ? AND b = ?", ora: w + "a = :1 AND b = :2", bq: w + "a = ? AND b = ?",
			gen: w + "a = $1 AND b = $2",
			sf:  w + "a = ? AND b = ?",
		}),

		// SQL Server @v is a declared variable or a parameter the caller
		// declares; no other engine reads it that way.
		cells(ms, w+"a = @v", map[keywords.SQLDialect]string{
			pg: "!SQL Server variable @v has no equivalent in postgresql", rs: "!has no equivalent in redshift",
			my: "!SQL Server variable @v has no equivalent in mysql", mar: "!has no equivalent in mariadb",
			sl: "!has no equivalent in sqlite", ora: "!has no equivalent in oracle", bq: "!has no equivalent in bigquery",
			ch: "!has no equivalent in clickhouse", sf: "!has no equivalent in snowflake", gen: w + "a = @v",
		}),
		cells(ms, "SELECT @@ROWCOUNT FROM t", map[keywords.SQLDialect]string{
			pg: "!SQL Server system variable @@ROWCOUNT has no equivalent in postgresql", rs: "!has no equivalent in redshift",
			my: "!has no equivalent in mysql", mar: "!has no equivalent in mariadb", sl: "!has no equivalent in sqlite",
			ora: "!has no equivalent in oracle", bq: "!has no equivalent in bigquery", ch: "!has no equivalent in clickhouse",
			sf: "!has no equivalent in snowflake", gen: "SELECT @@ROWCOUNT FROM t",
		}),

		// Oracle :name binds by name; Oracle folds unquoted names, so :a and
		// :A are one parameter, written with its first spelling.
		cells(ora, w+"a = :a AND b = :A", map[keywords.SQLDialect]string{
			pg: "!postgresql binds only positional $n parameters", rs: "!redshift binds only positional $n parameters",
			my: "!mysql binds only positional ? parameters", mar: "!mariadb binds only positional ? parameters",
			sl: w + "a = :a AND b = :a", bq: w + "a = @a AND b = @a", gen: w + "a = :a AND b = :A",
			sf: "!snowflake binds only positional ? and :n parameters",
		}),
		// Oracle :1..:n, each once and in order, bind the same by name and
		// by position: positional parameters for the positional targets.
		cells(ora, w+"a = :1 AND b = :2", map[keywords.SQLDialect]string{
			pg: w + "a = $1 AND b = $2", rs: w + "a = $1 AND b = $2",
			my: w + "a = ? AND b = ?", mar: w + "a = ? AND b = ?",
			sl: w + "a = :1 AND b = :2", bq: w + "a = ? AND b = ?", gen: w + "a = :1 AND b = :2",
			sf: w + "a = ? AND b = ?",
		}),
		cells(ora, w+"a = :2 AND b = :1", map[keywords.SQLDialect]string{
			pg: "!:2 is not bind variable 1", rs: "!:2 is not bind variable 1",
			my: "!:2 is not bind variable 1", mar: "!:2 is not bind variable 1",
			sl: w + "a = :2 AND b = :1", bq: "!:2 is not bind variable 1", gen: w + "a = :2 AND b = :1",
			sf: "!:2 is not bind variable 1",
		}),
		cells(ora, w+"a = :1 OR b = :1", map[keywords.SQLDialect]string{
			pg: "!:1 is used more than once", rs: "!:1 is used more than once",
			my: "!:1 is used more than once", mar: "!:1 is used more than once",
			sl: w + "a = :1 OR b = :1", bq: "!:1 is used more than once", gen: w + "a = :1 OR b = :1",
			sf: "!:1 is used more than once",
		}),
		cells(ora, w+"a = :1 AND b = :b", map[keywords.SQLDialect]string{
			pg: "!mixes numbered and named bind variables (:1 and :b)", rs: "!mixes numbered and named bind variables",
			my: "!mixes numbered and named bind variables", mar: "!mixes numbered and named bind variables",
			sl: w + "a = :1 AND b = :b", bq: "!mixes numbered and named bind variables", gen: w + "a = :1 AND b = :b",
			sf: "!mixes numbered and named bind variables",
		}),

		// BigQuery @name and ?.
		cells(bq, w+"a = @a AND b = @A", map[keywords.SQLDialect]string{
			pg: "!postgresql binds only positional $n parameters", rs: "!redshift binds only positional $n parameters",
			my: "!mysql binds only positional ? parameters", mar: "!mariadb binds only positional ? parameters",
			sl: w + "a = @a AND b = @a", ora: w + "a = :a AND b = :a", gen: w + "a = @a AND b = @A",
			sf: "!snowflake binds only positional ? and :n parameters",
		}),
		cells(bq, w+"a = ? AND b = ?", map[keywords.SQLDialect]string{
			pg: w + "a = $1 AND b = $2", rs: w + "a = $1 AND b = $2", my: w + "a = ? AND b = ?",
			mar: w + "a = ? AND b = ?", sl: w + "a = ? AND b = ?", ora: w + "a = :1 AND b = :2",
			gen: w + "a = ? AND b = ?",
			sf:  w + "a = ? AND b = ?",
		}),

		// Snowflake ? and :N are bind parameters (qmark and numeric binding):
		// ? is the next parameter, :N parameter N.
		cells(sf, w+"a = ? AND b = ?", map[keywords.SQLDialect]string{
			pg: w + "a = $1 AND b = $2", rs: w + "a = $1 AND b = $2", my: w + "a = ? AND b = ?",
			mar: w + "a = ? AND b = ?", sl: w + "a = ? AND b = ?", ora: w + "a = :1 AND b = :2",
			bq: w + "a = ? AND b = ?", gen: w + "a = ? AND b = ?",
		}),
		cells(sf, w+"a = :2 AND b = :1", map[keywords.SQLDialect]string{
			pg: w + "a = $2 AND b = $1", rs: w + "a = $2 AND b = $1", my: "!:2 is used before :1",
			mar: "!:2 is used before :1", sl: w + "a = ?2 AND b = ?1", ora: "!:2 is used before :1",
			bq: "!:2 is used before :1", gen: w + "a = :2 AND b = :1",
		}),
		cells(sf, w+"a = :1 OR b = :1", map[keywords.SQLDialect]string{
			pg: w + "a = $1 OR b = $1", rs: w + "a = $1 OR b = $1", my: "!:1 is used more than once",
			mar: "!:1 is used more than once", sl: w + "a = ?1 OR b = ?1", ora: "!:1 is used more than once",
			bq: "!:1 is used more than once", gen: w + "a = :1 OR b = :1",
		}),
		cells(sf, w+"a = ? AND b = :1", map[keywords.SQLDialect]string{
			pg: "!mixes ? and :n parameters", rs: "!mixes ? and :n parameters", my: "!mixes ? and :n parameters",
			mar: "!mixes ? and :n parameters", sl: "!mixes ? and :n parameters", ora: "!mixes ? and :n parameters",
			bq: "!mixes ? and :n parameters", gen: w + "a = ? AND b = :1",
		}),
		// Snowflake $v is a session variable and $1 a staged-file column;
		// ClickHouse {v:T} is a typed server parameter.
		cells(sf, w+"a = $v", map[keywords.SQLDialect]string{
			pg: "!Snowflake variable $v has no equivalent in postgresql", rs: "!has no equivalent in redshift",
			my: "!has no equivalent in mysql", mar: "!has no equivalent in mariadb", sl: "!has no equivalent in sqlite",
			ora: "!has no equivalent in oracle", bq: "!has no equivalent in bigquery", ms: "!has no equivalent in sqlserver",
			ch: "!has no equivalent in clickhouse", gen: w + "a = $v",
		}),
		cells(ch, w+"a = {v:UInt8}", map[keywords.SQLDialect]string{
			pg: "!ClickHouse parameter {v:UInt8} has no equivalent in postgresql", rs: "!has no equivalent in redshift",
			my: "!has no equivalent in mysql", mar: "!has no equivalent in mariadb", sl: "!has no equivalent in sqlite",
			ora: "!has no equivalent in oracle", bq: "!has no equivalent in bigquery", ms: "!has no equivalent in sqlserver",
			sf: "!has no equivalent in snowflake", gen: w + "a = {v:UInt8}",
		}),
	}
	for _, c := range matrix {
		for _, to := range allParamTargets {
			if to == c.from {
				continue
			}
			want, ok := c.want[to]
			if !ok {
				t.Errorf("%s %q: no expectation for target %s", c.from, c.sql, to)
				continue
			}
			t.Run(string(c.from)+">"+string(to)+"/"+c.sql, func(t *testing.T) {
				out, uc := transpileOutcome(t, c.sql, c.from, to)
				if refusal, isRefusal := strings.CutPrefix(want, "!"); isRefusal {
					if uc == nil {
						t.Fatalf("got %q, want a refusal containing %q", out, refusal)
					}
					if uc.Output {
						t.Errorf("refused by the output check (%v), want the rewrite stage", uc)
					}
					if !strings.Contains(uc.Error(), refusal) {
						t.Errorf("error %q, want it to contain %q", uc.Error(), refusal)
					}
					if uc.Pos.Line == 0 {
						t.Errorf("error %q has no position", uc.Error())
					}
					if uc.Target != to {
						t.Errorf("Target = %q, want %q", uc.Target, to)
					}
					return
				}
				if uc != nil {
					t.Fatalf("error %v, want %q", uc, want)
				}
				if out != want {
					t.Errorf("got  %q\nwant %q", out, want)
				}
			})
		}
	}
}
