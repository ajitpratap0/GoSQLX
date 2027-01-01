// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// Check both entry points. Only FormatAST has an explicit lower-case mode.
func checkNameFormat(t *testing.T, d keywords.SQLDialect, sql, upper, lower string) {
	t.Helper()
	tree, err := parser.ParseWithDialect(sql, d)
	if err != nil {
		t.Fatalf("%s: %s: %v", d, sql, err)
	}
	defer ast.ReleaseAST(tree)
	for _, compact := range []bool{false, true} {
		style := ast.ReadableStyle()
		if compact {
			style = ast.CompactStyle()
		}
		style.Dialect = string(d)
		check := func(api, got, want string) {
			t.Helper()
			if !compact {
				got = strings.ReplaceAll(strings.TrimSuffix(got, ";"), "\n", " ")
			}
			if got != want {
				t.Errorf("%s %s compact=%t: %s: got %q, want %q", d, api, compact, sql, got, want)
			}
		}
		got, err := formatter.New(formatter.Options{Dialect: string(d), Uppercase: true, Compact: compact}).Format(sql)
		if err != nil {
			t.Fatalf("%s: %s: %v", d, sql, err)
		}
		check("Format", got, upper)
		check("FormatAST", formatter.FormatAST(tree, style), upper)
		style.KeywordCase = ast.KeywordLower
		check("FormatAST lower", formatter.FormatAST(tree, style), lower)
	}
}

func TestBareKeywordAfterQuotedQualifier(t *testing.T) {
	for _, d := range keywords.AllDialects() {
		quote := `"`
		if d == keywords.DialectMySQL || d == keywords.DialectMariaDB || d == keywords.DialectBigQuery {
			quote = "`"
		}
		// Words accepted after a dot that the renderer would otherwise quote.
		words := "Column Databases Default Filter First Index Key Last Matched Next Partition Rows Share Source Table Tables Target Temporary View"
		if d == keywords.DialectMySQL || d == keywords.DialectMariaDB || d == keywords.DialectDuckDB {
			words += " Current End Row"
		}
		if d == keywords.DialectDuckDB {
			// DuckDB accepts even reserved words after a dot.
			words += " Add All Alter And Array As Asc Autoincrement Between By Cascade Case Cast Check Collate Concurrently Constraint Create Cross Cube" +
				" Delete Desc Describe Distinct Drop Else Except Exclude Exists Explain False Fetch Following For Foreign From Full Group Grouping Groups" +
				" Hash Having If Ilike In Inner Insert Intersect Interval Into Is Join Lateral Left Less Like Limit List Locked Materialized Maxvalue Merge" +
				" Natural Not Nowait Null Nulls Of Offset On Only Or Order Outer Over Percent Preceding Prewhere Primary Range Recursive References Refresh" +
				" Rename Replace Restrict Right Rollup Select Set Sets Show Skip Tablespace Than Then Ties To True Truncate Unbounded Union Unique Update Using Values When Where With Within"
		}
		for word := range strings.FieldsSeq(words) {
			q := quote + "Mi q" + quote + "."
			cols := q + word + ", " + q + quote + word + quote
			sql := "SELECT " + cols + " FROM t"
			checkNameFormat(t, d, sql, sql, "select "+cols+" from t")
		}
	}
}

func TestBareKeywordInQualifiedExpressions(t *testing.T) {
	lower := strings.NewReplacer("SELECT", "select", "FROM", "from", "WHERE", "where", "INNER JOIN", "inner join", "ON", "on", "UPDATE", "update", "SET", "set", "DELETE", "delete")
	for _, sql := range []string{
		`SELECT "Q".Key FROM "Q"`,
		`SELECT "Mi q".First FROM "Mi q"`,
		`SELECT db."Q".Key, "Q".First.x, "Q".t.Key FROM t`,
		`SELECT x FROM t WHERE "Q".Key = 1`,
		`SELECT x FROM t INNER JOIN u ON "Q".Key = u.id`,
		`UPDATE t SET x = "Q".Key`,
		`DELETE FROM t WHERE "Q".Key = 1`,
	} {
		checkNameFormat(t, keywords.DialectPostgreSQL, sql, sql, lower.Replace(sql))
	}
}

func TestSnowflakeStagePathAlias(t *testing.T) {
	for _, alias := range []string{"s", "AS s", "s QUALIFY x = 1", "s FETCH FIRST 1 ROW ONLY", "s SAMPLE (10)", "s PIVOT (sum(a) FOR b IN (1))"} {
		sql := "SELECT $1 FROM @stage/incoming/ " + alias
		for _, input := range []string{sql, "COPY INTO t FROM (" + sql + ")"} {
			want := strings.Replace(input, "/ AS s", "/ s", 1)
			checkNameFormat(t, keywords.DialectSnowflake, input, want, strings.ToLower(want))
		}
	}
}

func TestClickHouseTableAliasAS(t *testing.T) {
	for _, name := range []string{"any", "asof", "semi", "anti", "global", "local", "paste", "format", "parallel", "similar", "all"} {
		for _, quote := range []string{`"`, "`"} {
			alias := quote + name + quote
			sql := "SELECT count() FROM t AS " + alias + " LEFT JOIN u USING (id)"
			want := sql
			if name != "all" && name != "any" {
				want = strings.Replace(sql, alias, name, 1)
			}
			checkNameFormat(t, keywords.DialectClickHouse, sql, want, strings.ToLower(want))
		}
	}
	const sample = "SELECT count() FROM t AS sample"
	checkNameFormat(t, keywords.DialectClickHouse, sample, sample, strings.ToLower(sample))
}

func TestClickHouseQuantifierColumns(t *testing.T) {
	for _, args := range []string{"sum(distinct)", "sum(all)", "f(distinct, x)", "f(all, x)", "f(x, DiStInCt, All)", "quantile(0.5)(distinct)"} {
		t.Run(args, func(t *testing.T) {
			sql := "SELECT " + args + " FROM t"
			checkNameFormat(t, keywords.DialectClickHouse, sql, sql, "select "+args+" from t")
		})
	}
	// A following operand, including unary +, still makes DISTINCT a
	// quantifier. SELECT's own ALL also keeps its existing interpretation.
	checkNameFormat(t, keywords.DialectClickHouse,
		"SELECT all - used, sum(distinct), sum(distinct x), sum(distinct + 1) FROM t",
		"SELECT -used, sum(distinct), sum(DISTINCT x), sum(DISTINCT +1) FROM t",
		"select -used, sum(distinct), sum(distinct x), sum(distinct +1) from t")
}
