// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

func parseCoveragePostgres(t *testing.T, sql string) *ast.AST {
	t.Helper()
	tkz, err := tokenizer.NewWithDialect(keywords.DialectPostgreSQL)
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := tkz.TokenizeString(sql)
	if err != nil {
		t.Fatal(err)
	}
	tree, err := NewParser(WithDialect("postgresql")).ParseFromModelTokens(tokens)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ast.ReleaseAST(tree) })
	return tree
}

func TestCoveragePostgreSQLQueryTree(t *testing.T) {
	t.Run("record", func(t *testing.T) {
		tree := parseCoveragePostgres(t, `SELECT * FROM f() AS (a jsonb, b _int4, c numeric(10, 2), d text[] COLLATE "C")`)
		ref := &tree.Statements[0].(*ast.SelectStatement).From[0]
		cols := ref.ColumnAliases
		if ref.Alias != "" || cols == nil || !slices.Equal(cols.Names, []string{"a", "b", "c", "d"}) {
			t.Fatalf("table function = %#v", ref)
		}
		for i, want := range []string{"jsonb", "_int4", "numeric(10,2)", "text[]"} {
			if got := strings.ReplaceAll(strings.ToLower(cols.Types[i]), " ", ""); got != want {
				t.Errorf("column %d type = %q, want %q", i, got, want)
			}
		}
		if got := cols.Collations[3]; got == nil || got.Collation != "C" || !got.Quoted {
			t.Errorf("record collation = %#v", got)
		}
	})
	t.Run("joined table", func(t *testing.T) {
		tree := parseCoveragePostgres(t, "CREATE VIEW v AS SELECT * FROM (a JOIN b USING (id)) AS j(x)")
		s := tree.Statements[0].(*ast.CreateViewStatement).Query.(*ast.SelectStatement)
		ref := &s.From[0]
		group := ast.TableRefJoinGroup(ref)
		if ref.Alias != "j" || !ref.AliasAS || group == nil || len(group.Joins) != 1 || len(s.Joins) != 0 {
			t.Fatalf("joined table alias escaped its group: %#v", ref)
		}
	})
	t.Run("empty select", func(t *testing.T) {
		tree := parseCoveragePostgres(t, "SELECT ALL FROM t WHERE a = 1")
		s := tree.Statements[0].(*ast.SelectStatement)
		if len(s.Columns) != 0 || s.DialectExtras().DistinctWord != ast.SelectAllRows || s.Where == nil || s.From[0].Name != "t" {
			t.Fatalf("empty SELECT = %#v", s)
		}
	})
	t.Run("with values", func(t *testing.T) {
		tree := parseCoveragePostgres(t, "WITH x AS (INSERT INTO y VALUES (0) RETURNING a) VALUES (FALSE)")
		v := tree.Statements[0].(*ast.Values)
		if v.With == nil || len(v.With.CTEs) != 1 || len(v.Rows) != 1 || len(v.Children()) != 2 {
			t.Fatalf("WITH VALUES = %#v", v)
		}
	})
}

func TestCoveragePostgreSQLQueryDialects(t *testing.T) {
	for _, d := range []keywords.SQLDialect{keywords.DialectGeneric, keywords.DialectMySQL, keywords.DialectSQLServer} {
		for _, sql := range []string{"SELECT FROM t", "SELECT * FROM f() AS (a int)", "SELECT * FROM (a JOIN b USING (id)) j", "WITH x AS (SELECT 1) VALUES (FALSE)"} {
			if err := ValidateWithDialect(sql, d); err == nil {
				t.Errorf("%s accepted %s", d, sql)
			}
		}
	}
}
