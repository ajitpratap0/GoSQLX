// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestTSQLExecLeafClauses(t *testing.T) {
	for _, sql := range []string{
		"EXECUTE AS USER = 'bob'", "EXECUTE AS LOGIN = 'app' WITH NO REVERT", "EXEC dbo.p", "EXEC [db].[schema].[p]", "EXEC \"schema\".\"p\"", "EXECUTE @proc",
		"EXEC [dbo].[p] @s = N'it''s ready', @n = DEFAULT", "EXEC @proc @x OUTPUT",
		"EXEC (@sql, N'it''s ready', @x OUTPUT) AT [remote]",
		"EXEC @ret = dbo.p @x = 1 OUTPUT, DEFAULT", "EXEC ('SELECT 1')",
		"EXEC (@sql + N' more', @x OUTPUT) AT [server]", "EXEC dbo.p AS USER = 'bo''b'",
		"EXEC dbo.p AS LOGIN = 'bob' WITH RECOMPILE", "EXEC dbo.p WITH RESULT SETS NONE",
		"EXEC ('SELECT 1') AT DATA_SOURCE [remote]", "EXEC ('SELECT 1') AT \"remote\"",
	} {
		t.Run(sql, func(t *testing.T) {
			tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			s, ok := tree.Statements[0].(*ast.ExecStatement)
			if !ok {
				t.Fatalf("got %T", tree.Statements[0])
			}
			if got := s.SQL(); got != sql {
				t.Fatalf("SQL() = %q, want %q", got, sql)
			}
		})
	}
}

func TestTSQLExecLeafFields(t *testing.T) {
	const sql = "execute @Ret = dbo.p @Arg = @Val OUTPUT, DEFAULT WITH RECOMPILE"
	tree := parseS2(t, sql+"; EXEC (@sql, @value OUTPUT) AS USER = 'bob' AT [remote]")
	defer ast.ReleaseAST(tree)
	if len(tree.Statements) != 2 {
		t.Fatalf("got %d statements", len(tree.Statements))
	}
	module, ok := tree.Statements[0].(*ast.ExecStatement)
	if !ok || module.Text != sql || module.Keyword != "EXECUTE" || module.ReturnVar != "@Ret" ||
		module.Module.Name != "dbo.p" || module.Options != "WITH RECOMPILE" || len(module.Args) != 2 ||
		module.Args[0].Name != "@Arg" || !module.Args[0].Output || module.Args[0].Value == nil || !module.Args[1].Default {
		t.Fatalf("module call: %#v", tree.Statements[0])
	}
	dynamic, ok := tree.Statements[1].(*ast.ExecStatement)
	if !ok || len(dynamic.Dynamic) != 1 || len(dynamic.DynamicArgs) != 1 || !dynamic.DynamicArgs[0].Output ||
		dynamic.As != "USER" || dynamic.AsName != "bob" || dynamic.AtServer != "[remote]" {
		t.Fatalf("dynamic call: %#v", tree.Statements[1])
	}
}

func TestTSQLExecLeafFallbacks(t *testing.T) {
	for _, sql := range []string{
		"EXEC dbo.p WITH", "EXEC (@sql, )", "EXEC dbo.p @x = 1 extra",
		"EXEC dbo.p AS USER = N'bob'",
		`EXEC [db]."p"`,              // NameQuote represents one delimiter style.
		`EXEC dbo.p @x OUT`,          // ExecArg renders the OUTPUT spelling.
		`EXEC dbo.p AS USER = @user`, // AsName represents a string, not an expression.
	} {
		t.Run(sql, func(t *testing.T) {
			tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			if _, ok := tree.Statements[0].(*ast.UtilityStatement); !ok {
				t.Fatalf("got %T, want fallback", tree.Statements[0])
			}
		})
	}
}
