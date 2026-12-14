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
			pg:  "SELECT * FROM t ORDER BY a LIMIT $2 OFFSET $1",
			rs:  "SELECT * FROM t ORDER BY a LIMIT $2 OFFSET $1",
			mar: "SELECT * FROM t ORDER BY a LIMIT ?, ?",
			sl:  "SELECT * FROM t ORDER BY a LIMIT ?, ?",
			ora: "SELECT * FROM t ORDER BY a OFFSET :1 ROWS FETCH FIRST :2 ROWS ONLY",
			bq:  "!would bind the ? parameters in a different order",
			gen: "SELECT * FROM t ORDER BY a LIMIT ?, ?",
			sf:  "SELECT * FROM t ORDER BY a LIMIT :2 OFFSET :1",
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
			rs: "SELECT * FROM t ORDER BY a LIMIT $1 OFFSET $2", my: "SELECT * FROM t ORDER BY a LIMIT ? OFFSET ?",
			mar: "SELECT * FROM t ORDER BY a LIMIT ? OFFSET ?", sl: "SELECT * FROM t ORDER BY a LIMIT ? OFFSET ?",
			ora: "!would bind the parameters in a different order", bq: "SELECT * FROM t ORDER BY a LIMIT ? OFFSET ?",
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
		pg:  "$1 $a @a",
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
		{my, sf, "SELECT * FROM t WHERE a IN (?, ?) ORDER BY a LIMIT ?", "SELECT * FROM t WHERE a IN (?, ?) ORDER BY a LIMIT ?"},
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
		{my, page, "SELECT * FROM t ORDER BY a LIMIT ?, ?"},
		{bq, page, "SELECT * FROM t ORDER BY a OFFSET ? ROWS FETCH NEXT ? ROWS ONLY"},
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
