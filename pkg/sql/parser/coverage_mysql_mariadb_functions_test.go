// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"context"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestCoverageMySQLMariaDBFunctionsTree(t *testing.T) {
	const sql = `SELECT CHAR(77,121 USING utf8mb4), CONVERT(a,CHAR(3) CHARSET latin1), COUNT(DISTINCT a,b), AVG(DISTINCT ALL a), SUM(ALL a), N'a' 'b' "c" FROM t`
	for _, d := range []string{"mysql", "mariadb"} {
		t.Run(d, func(t *testing.T) {
			tree, err := gosqlx.ParseTree(context.Background(), sql, gosqlx.WithDialect(d), gosqlx.WithStrict())
			if err != nil {
				t.Fatal(err)
			}
			defer tree.Release()
			cols := tree.Raw().Statements[0].(*ast.SelectStatement).Columns
			char := cols[0].(*ast.FunctionCall)
			if len(char.Arguments) != 2 || len(char.Extras.Tail) != 1 {
				t.Fatalf("CHAR call = %+v", char)
			}
			using := char.Extras.Tail[0].(*ast.KeywordArgument)
			if using.Keyword != "USING" || using.Value.(*ast.Identifier).Name != "utf8mb4" {
				t.Fatalf("CHAR USING = %+v", using)
			}
			typ := cols[1].(*ast.FunctionCall).Arguments[1].(*ast.CharacterSetType)
			if typ.Width != "3" || typ.Keyword != "CHARSET" || typ.Charset.Name != "latin1" {
				t.Fatalf("CONVERT type = %+v", typ)
			}
			count, avg, sum := cols[2].(*ast.FunctionCall), cols[3].(*ast.FunctionCall), cols[4].(*ast.FunctionCall)
			if !count.Distinct || len(count.Arguments) != 2 || !avg.Distinct || !avg.Extras.All || sum.Distinct || !sum.Extras.All {
				t.Fatalf("aggregate quantifiers = %+v, %+v, %+v", count, avg, sum)
			}
			str := cols[5].(*ast.LiteralValue)
			x := str.DialectExtras()
			if str.Value != "abc" || x.Prefix != "N" || len(x.Pieces.Texts) != 3 || !x.Pieces.DoubleQuoted[2] {
				t.Fatalf("national string = %+v, %+v", str, x)
			}
		})
	}
}

func TestCoverageMySQLMariaDBFunctionRejection(t *testing.T) {
	for _, sql := range []string{
		"SELECT CHAR(1 USING latin1)",
		"SELECT CONVERT(a, CHAR(3) CHARSET latin1)",
		"SELECT AVG(DISTINCT ALL a)",
		`SELECT N'a' 'b' "c"`,
	} {
		coverageRejects(t, keywords.DialectPostgreSQL, sql)
	}
	coverageRejects(t, keywords.DialectMySQL, "SELECT SUM(DISTINCT ALL a,b)")
	coverageRejects(t, keywords.DialectMySQL, "SELECT CHAR(1 USING)")
}
