// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestCoveragePostgreSQLIntervalAndCollationTree(t *testing.T) {
	tree := parseCoveragePostgres(t, `SELECT COLLATION FOR (a COLLATE "C"), INTERVAL '1.234' SECOND(2), v::interval day to minute, CAST(v AS interval second(3)) FROM t`)
	s := tree.Statements[0].(*ast.SelectStatement)
	c := s.Columns[0].(*ast.CollationForExpression)
	if c.Expr.(*ast.CollateExpression).Collation != "C" || len(c.Children()) != 1 {
		t.Fatalf("collation = %#v", c)
	}
	i := s.Columns[1].(*ast.IntervalExpression)
	if i.Value != "1.234" || i.Qualifier != "SECOND" || i.Precision != "2" {
		t.Fatalf("interval = %#v", i)
	}
	cast := s.Columns[2].(*ast.CastExpression)
	if !cast.DoubleColon || cast.Interval == nil || cast.Interval.From != ast.IntervalDay || cast.Interval.To != ast.IntervalMinute || len(cast.Children()) != 2 {
		t.Fatalf("interval cast = %#v", cast)
	}
	cast = s.Columns[3].(*ast.CastExpression)
	if cast.DoubleColon || cast.Interval == nil || cast.Interval.From != ast.IntervalSecond || cast.Interval.Precision != "3" {
		t.Fatalf("second-precision cast = %#v", cast)
	}
}

func TestCoveragePostgreSQLIntervalAndCollationDialects(t *testing.T) {
	for _, d := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectSQLite, keywords.DialectSQLServer} {
		for _, sql := range []string{"SELECT COLLATION FOR ('a')", "SELECT interval '1.234' second(2)", "SELECT CAST(v AS interval day to minute) FROM t"} {
			if err := ValidateWithDialect(sql, d); err == nil {
				t.Errorf("%s accepted %s", d, sql)
			}
		}
	}
}
