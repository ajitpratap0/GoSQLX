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
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

func TestClickHouseRenderAliases(t *testing.T) {
	for _, alias := range []string{`"any"`, "`any`", "settings", "window"} {
		want := "SELECT count() FROM t AS " + alias + " LEFT JOIN u USING (id)"
		checkNameFormat(t, keywords.DialectClickHouse, want, want, strings.ToLower(want))
		if alias[0] != '"' && alias[0] != '`' {
			continue
		}
		checkNameFormat(t, keywords.DialectClickHouse, strings.Replace(want, " AS ", " ", 1), want, strings.ToLower(want))
	}
	const ddl = `CREATE TABLE t (check UInt8 DEFAULT "any", "any" UInt8)`
	got, err := formatter.New(formatter.Options{Dialect: "clickhouse", Uppercase: true, Compact: true}).Format(ddl)
	if err != nil || got != ddl {
		t.Errorf("column any: %q, %v", got, err)
	}
}

func TestClickHouseKeywordAliasesReparse(t *testing.T) {
	words := map[string]bool{}
	for _, d := range keywords.AllDialects() {
		for _, list := range [][]keywords.Keyword{keywords.RESERVED_FOR_TABLE_ALIAS, keywords.ADDITIONAL_KEYWORDS, keywords.DialectKeywords(d)} {
			for _, kw := range list {
				words[strings.ToLower(kw.Word)] = true
			}
		}
	}
	for name := range strings.FieldsSeq("any all asof semi anti global local paste sample format parallel similar settings window final") {
		words[name] = true
	}
	f := formatter.New(formatter.Options{Dialect: "clickhouse", Uppercase: true, Compact: true})
	for name := range words {
		sql := `SELECT count() FROM t AS "` + name + `" LEFT JOIN u USING (id)`
		got, err := f.Format(sql)
		if err != nil {
			t.Errorf("%s: %v", sql, err)
			continue
		}
		tree, err := parser.ParseWithDialect(got, keywords.DialectClickHouse)
		if err != nil {
			t.Errorf("%s: %v", got, err)
			continue
		}
		if a := tree.Statements[0].(*ast.SelectStatement).From[0].Alias; a != name {
			t.Errorf("%s: alias %q became %q", got, name, a)
		}
		ast.ReleaseAST(tree)
	}
}

func TestClickHouseNameTranslations(t *testing.T) {
	const ch, pg = keywords.DialectClickHouse, keywords.DialectPostgreSQL
	for _, tc := range []struct {
		from, to  keywords.SQLDialect
		sql, want string
	}{
		{pg, ch, `SELECT * FROM t AS "anti"`, "SELECT * FROM t AS anti"},
		{pg, ch, `SELECT "inf", "nan"`, `SELECT "inf", "nan"`},
		{keywords.DialectMySQL, ch, "SELECT `any`(x) FROM t", "SELECT any(x) FROM t"},
		{ch, keywords.DialectBigQuery, "SELECT * REPLACE (b AS a) EXCEPT (c) FROM t3", "SELECT * EXCEPT (c) REPLACE (b AS a) FROM t3"},
	} {
		if got, err := transpiler.Transpile(tc.sql, tc.from, tc.to); err != nil || got != tc.want {
			t.Errorf("%s to %s: got %q, %v, want %q", tc.sql, tc.to, got, err, tc.want)
		}
	}
	for to, alias := range map[keywords.SQLDialect]string{
		pg: `"any"`, keywords.DialectOracle: `"any"`, keywords.DialectSQLServer: "[any]",
		keywords.DialectBigQuery: "`any`", keywords.DialectRedshift: `"any"`, keywords.DialectSnowflake: `"any"`,
	} {
		if got, err := transpiler.Transpile(`SELECT * FROM t AS "any"`, ch, to); err != nil || got != "SELECT * FROM t "+alias {
			t.Errorf("to %s: %q, %v", to, got, err)
		}
	}
}

func TestMiddleKeywordAndStageRoundTrip(t *testing.T) {
	const want = `SELECT public.First.id FROM public."first"`
	for _, sql := range []string{`SELECT "public".First.id FROM public."first"`, want} {
		checkNameFormat(t, keywords.DialectPostgreSQL, sql, want, `select public.First.id from public."first"`)
	}
	const minus = "SELECT $1 FROM @stage/in/ s MINUS SELECT 1"
	for _, sql := range []string{minus, strings.Replace(minus, "/ s", "/ AS s", 1)} {
		checkNameFormat(t, keywords.DialectSnowflake, sql, minus, strings.ToLower(minus))
	}
}

func TestClickHouseSpecialFormFormat(t *testing.T) {
	const sql = "SELECT trim(distinct), position(all), substring(x, distinct) FROM t"
	checkNameFormat(t, keywords.DialectClickHouse, sql, sql, strings.ToLower(sql))
}
