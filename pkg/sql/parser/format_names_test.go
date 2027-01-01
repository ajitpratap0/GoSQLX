// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"strings"
	"testing"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

func TestClickHouseWildcardStages(t *testing.T) {
	for _, tc := range []struct {
		modifiers string
		nested    bool
	}{
		{"REPLACE (b AS a) EXCEPT (c)", false},
		{"REPLACE (b AS a) EXCEPT c", false},
		{"REPLACE (b AS a) REPLACE (c AS d)", false},
		{"REPLACE (b AS a) REPLACE (cast(c AS Int32) AS d, a AS e)", false},
		{"EXCEPT STRICT (a) EXCEPT STRICT (b)", false},
		{"EXCEPT ('x') EXCEPT (a)", false},
		{"APPLY f APPLY g", false},
		{"REPLACE (b AS a) EXCEPT (c, a)", true},
		{"REPLACE (b AS a) EXCEPT a", true},
		{"REPLACE (b AS a) EXCEPT (t.a)", true},
		{"REPLACE (b AS a) EXCEPT ('a')", true},
		{"REPLACE (b AS a) REPLACE (c AS d, a AS a)", true},
		{"REPLACE (b AS a) REPLACE STRICT (c AS d)", true},
		{"EXCEPT STRICT (a) EXCEPT (b)", true},
		{"EXCEPT STRICT ('x') EXCEPT (b)", true},
		{"EXCEPT (a) EXCEPT STRICT ('x')", true},
		{"APPLY (sum) REPLACE (1 AS a)", true},
		{"APPLY f EXCEPT (a)", true},
		{"EXCEPT (a) LIKE 'x%'", true},
	} {
		sql := "SELECT * " + tc.modifiers + " FROM t3"
		tree := parseWith(t, sql, keywords.DialectClickHouse)
		star := tree.Statements[0].(*ast.SelectStatement).Columns[0].(*ast.StarExpression)
		if _, nested := star.Star.(*ast.StarExpression); nested != tc.nested {
			t.Errorf("%s: nested=%t, want %t", sql, nested, tc.nested)
		}
	}
	for _, tail := range []string{"REPLACE (", "REPLACE (f("} {
		if _, err := parser.ParseWithDialect("SELECT * REPLACE (1 AS a) "+tail, keywords.DialectClickHouse); err == nil {
			t.Errorf("accepted incomplete %s", tail)
		}
	}
}

func TestClickHouseCheckColumns(t *testing.T) {
	for _, tc := range []struct{ def, typ, constraint string }{
		{"DEFAULT 1", "", "DEFAULT"},
		{"ALIAS -a", "", "ALIAS"},
		{"ALIAS a", "", "ALIAS"},
		{"MATERIALIZED a", "", "MATERIALIZED"},
		{"EPHEMERAL a", "", "EPHEMERAL"},
		{"EPHEMERAL", "", "EPHEMERAL"},
		{"UInt32", "UInt32", ""},
		{"UInt32 NOT NULL", "UInt32", "NOT NULL"},
		{"UInt32 CODEC(Delta, ZSTD(1))", "UInt32 CODEC(Delta, ZSTD(1))", ""},
		{"UInt32 COMMENT 'hello'", "UInt32", "COMMENT"},
		{"UInt32 TTL a", "UInt32", "TTL"},
		{"UInt32 ALIAS a", "UInt32", "ALIAS"},
		{"UInt32 MATERIALIZED a", "UInt32", "MATERIALIZED"},
		{"Array(Nullable(UInt32)) ALIAS [a]", "Array(Nullable(UInt32))", "ALIAS"},
	} {
		tree := parseWith(t, "CREATE TABLE t (a UInt32, check "+tc.def+")", keywords.DialectClickHouse)
		ct := tree.Statements[0].(*ast.CreateTableStatement)
		if len(ct.Columns) != 2 || len(ct.Constraints) != 0 {
			t.Errorf("check %s: got %d columns, %d table constraints", tc.def, len(ct.Columns), len(ct.Constraints))
			continue
		}
		col := ct.Columns[1]
		if col.Name != "check" || col.Type != tc.typ {
			t.Errorf("check %s: got %q %q", tc.def, col.Name, col.Type)
		}
		if tc.constraint == "" {
			if len(col.Constraints) != 0 {
				t.Errorf("check %s: unexpected constraints %+v", tc.def, col.Constraints)
			}
			continue
		}
		if len(col.Constraints) != 1 || col.Constraints[0].Type != tc.constraint {
			t.Errorf("check %s: got %+v", tc.def, col.Constraints)
			continue
		}
		if tc.constraint == "DEFAULT" {
			if n, ok := col.Constraints[0].Default.(*ast.LiteralValue); !ok || n.Value != "1" {
				t.Errorf("default = %#v", col.Constraints[0].Default)
			}
		}
	}
}

func TestClickHouseCheckConstraints(t *testing.T) {
	// A bare CHECK f(a) is a column with a parameterized type.
	tree := parseWith(t, "CREATE TABLE t (a UInt32, CHECK f(a))", keywords.DialectClickHouse)
	ct := tree.Statements[0].(*ast.CreateTableStatement)
	if len(ct.Columns) != 2 || ct.Columns[1].Name != "CHECK" || ct.Columns[1].Type != "f(a)" || len(ct.Constraints) != 0 {
		t.Errorf("CHECK f(a): %+v", ct)
	}
	// Keep accepting the comparison as on bb26b4fd.

	for _, def := range []string{"CHECK (a > 0)", "CHECK a > 0", "CHECK UInt32 NOT IN (1, 2)", "CHECK f(a) > 0", "CONSTRAINT c CHECK f(a)"} {
		tree := parseWith(t, "CREATE TABLE t (a UInt32, "+def+")", keywords.DialectClickHouse)
		ct := tree.Statements[0].(*ast.CreateTableStatement)
		if len(ct.Columns) != 1 || len(ct.Constraints) != 1 || ct.Constraints[0].Type != "CHECK" || ct.Constraints[0].Check == nil {
			t.Errorf("%s: got %+v", def, ct)
			continue
		}
		check := ct.Constraints[0].Check
		switch def {
		case "CHECK UInt32 NOT IN (1, 2)":
			if in, ok := check.(*ast.InExpression); !ok || !in.Not || len(in.List) != 2 {
				t.Errorf("NOT IN: %#v", check)
			}
		case "CONSTRAINT c CHECK f(a)":
			if fn, ok := check.(*ast.FunctionCall); !ok || fn.Name != "f" || len(fn.Arguments) != 1 {
				t.Errorf("CHECK call: %#v", check)
			}
		}
	}
	if tree, err := parser.ParseWithDialect("CREATE TABLE t (check Array(Int8", keywords.DialectClickHouse); err == nil || tree != nil {
		t.Errorf("unclosed type: tree=%v, err=%v", tree, err)
	}
}

func TestSnowflakeStageAliasBoundary(t *testing.T) {
	for _, tc := range []struct{ tail, path, alias string }{
		{"s", "", "s"}, {"AS s", "", "s"},
		{"s MINUS SELECT 1", "", "s"}, {"AS s MINUS SELECT 1", "", "s"},
		{"s FOR UPDATE", "", "s"}, {"s CONNECT BY x = 1", "", "s"},
		{"s START WITH x = 1 CONNECT BY x = y", "", "s"},
		{"s (a, b)", "", "s"}, {"s QUALIFY x = 1", "", "s"},
		{"dir (FILE_FORMAT => foo)", "dir", ""},
		{"dir/path s", "dir/path", "s"}, {"2024/data s", "2024/data", "s"},
	} {
		tree := parseWith(t, "SELECT $1 FROM @stage/in/ "+tc.tail, keywords.DialectSnowflake)
		stmt := tree.Statements[0]
		if strings.Contains(tc.tail, "MINUS") {
			op := stmt.(*ast.SetOperation)
			if op.Operator != "EXCEPT" || !op.Minus {
				t.Errorf("operator=%s, Minus=%t", op.Operator, op.Minus)
			}
			stmt = op.Left
		}
		ref := stmt.(*ast.SelectStatement).From[0]
		if !ref.Stage || ref.Name != "@stage/in/"+tc.path || ref.Alias != tc.alias {
			t.Errorf("%s: stage=%t name=%q alias=%q", tc.tail, ref.Stage, ref.Name, ref.Alias)
		}
	}
}

func TestClickHouseStarStageLimit(t *testing.T) {
	const replace = " REPLACE (1 AS a)"
	sql := "SELECT *" + strings.Repeat(replace, parser.MaxRecursionDepth+1)
	tree := parseWith(t, sql, keywords.DialectClickHouse)
	node := tree.Statements[0].(*ast.SelectStatement).Columns[0]
	for i := 0; i <= parser.MaxRecursionDepth; i++ {
		star, ok := node.(*ast.StarExpression)
		if !ok || len(star.Replace) != 1 || star.Replace[0].Alias != "a" {
			t.Fatalf("stage %d: %#v", i, node)
		}
		node = star.Star
	}
	if id, ok := node.(*ast.Identifier); !ok || id.Name != "*" {
		t.Fatalf("base wildcard: %#v", node)
	}
	if got, err := parser.ParseWithDialect(sql+replace, keywords.DialectClickHouse); got != nil || !goerrors.IsCode(err, goerrors.ErrCodeRecursionDepthLimit) {
		t.Errorf("past limit: tree=%v, err=%v", got, err)
	}
}

func TestClickHouseSpecialFormColumns(t *testing.T) {
	for fn := range strings.FieldsSeq("trim parse treat substr overlay convert listagg position substring try_parse column_get column_add column_create") {
		for _, args := range []string{"distinct", "all", "distinct, all", "x, distinct"} {
			sql := "SELECT " + fn + "(" + args + ") FROM t"
			tree := parseWith(t, sql, keywords.DialectClickHouse)
			call := firstFunction(t, tree)
			if call.Distinct || len(call.Arguments) != strings.Count(args, ",")+1 {
				t.Errorf("%s: got %s", sql, tree.SQL())
			}
		}
	}
}

func TestLegacyClickHouseCheckShape(t *testing.T) {
	tree := parseWith(t, "CREATE TABLE t (check UInt32, a Int8)", keywords.DialectClickHouse, parser.WithLegacyExpressionShapes(), parser.WithStableNameMarks())
	if got := len(tree.Statements[0].(*ast.CreateTableStatement).Constraints); got != 1 {
		t.Fatalf("legacy CHECK constraints: got %d, want 1", got)
	}
}

func TestClickHouseAliasMarks(t *testing.T) {
	tree := parseWith(t, `SELECT "any"(x), quantile(0.5)(distinct) FROM t AS "any" LEFT JOIN u AS "anti" USING (id)`, keywords.DialectClickHouse)
	s := tree.Statements[0].(*ast.SelectStatement)
	if ref := s.From[0]; ref.AliasAS || ref.Alias != "any" || !ref.AliasQuote.Part(0) {
		t.Errorf("FROM alias: %+v", ref)
	}
	if ref := s.Joins[0].Right; ref.AliasAS || ref.Alias != "anti" {
		t.Errorf("JOIN alias: %+v", ref)
	}
	if fc := s.Columns[0].(*ast.FunctionCall); fc.NameQuote.HasParts() {
		t.Error("any(x) acquired column quotes")
	}
	fc := s.Columns[1].(*ast.FunctionCall)
	if fc.Distinct || len(fc.Arguments) != 1 || fc.Arguments[0].(*ast.Identifier).Name != "distinct" {
		t.Errorf("quantile argument: %+v", fc)
	}
}

func TestBareMiddleNameMarks(t *testing.T) {
	tree := parseWith(t, `SELECT public.First.id, "public".First.id, public."First".id FROM public."first"`, keywords.DialectPostgreSQL)
	for i, expr := range tree.Statements[0].(*ast.SelectStatement).Columns {
		id := expr.(*ast.Identifier)
		if id.Table != "public.First" || id.Name != "id" || id.Quotes.BareHash() != (i != 2) {
			t.Errorf("name %d: %+v", i, id)
		}
	}
}
