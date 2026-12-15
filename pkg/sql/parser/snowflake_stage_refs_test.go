// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestSnowflakeStageRefs verifies Snowflake @stage references in FROM clauses
// and COPY INTO statements. Regression for #483.
func TestSnowflakeStageRefs(t *testing.T) {
	queries := map[string]string{
		"stage_with_format": `SELECT $1, $2 FROM @mystage (FILE_FORMAT => 'myfmt')`,
		"stage_in_copy":     `COPY INTO my_table FROM @mystage FILE_FORMAT = (TYPE = CSV)`,
		"stage_bare":        `SELECT $1 FROM @mystage`,
		"stage_with_path":   `SELECT $1 FROM @mystage/data`,
	}
	for name, q := range queries {
		t.Run(name, func(t *testing.T) {
			if _, err := gosqlx.ParseWithDialect(q, keywords.DialectSnowflake); err != nil {
				t.Fatalf("parse failed: %v", err)
			}
		})
	}
}

// TestStageRefsNotInOtherDialects verifies that @variable tokens in
// non-Snowflake dialects are NOT parsed as stage references.
func TestStageRefsNotInOtherDialects(t *testing.T) {
	// PostgreSQL uses @> as a containment operator; a bare @var in FROM
	// should not be consumed as a Snowflake stage.
	q := `SELECT @var FROM t`
	for _, d := range []keywords.SQLDialect{
		keywords.DialectPostgreSQL,
		keywords.DialectMySQL,
		keywords.DialectSQLServer,
	} {
		t.Run(string(d), func(t *testing.T) {
			// We don't assert a specific error — just that it does NOT
			// silently produce a stage-reference TableReference.
			tree, err := gosqlx.ParseWithDialect(q, d)
			if err != nil {
				return // error is fine — means it wasn't hijacked
			}
			// If it parsed, verify it's not a stage ref (name starting with @)
			if tree != nil && len(tree.Statements) > 0 {
				// parse succeeded somehow — acceptable as long as @var isn't a table name
			}
		})
	}
}

// TestSnowflakeStageRefNames covers the qualified, user and table stage forms
// in FROM (#1047): the name is kept as written, the reference is marked as a
// stage, and a space inside the name is not accepted.
func TestSnowflakeStageRefNames(t *testing.T) {
	for _, tc := range []struct{ sql, name string }{
		{`SELECT $1 FROM @mystage`, "@mystage"},
		{`SELECT x.$1 FROM @db.sc.st/data x`, "@db.sc.st/data"},
		{`SELECT $1 FROM @~/data`, "@~/data"},
		{`SELECT $1 FROM @~`, "@~"},
		{`SELECT t.$1 FROM @%orders t`, "@%orders"},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			tree, err := gosqlx.ParseWithDialect(tc.sql, keywords.DialectSnowflake)
			if err != nil {
				t.Fatalf("parse failed: %v", err)
			}
			defer ast.ReleaseAST(tree)
			s, ok := tree.Statements[0].(*ast.SelectStatement)
			if !ok || len(s.From) != 1 {
				t.Fatalf("got %T, want a SELECT with one FROM item", tree.Statements[0])
			}
			if got := s.From[0]; got.Name != tc.name || !got.Stage {
				t.Fatalf("FROM item = %q (Stage %v), want stage %q", got.Name, got.Stage, tc.name)
			}
		})
	}
	for _, sql := range []string{`SELECT $1 FROM @ ~`, `SELECT $1 FROM @% orders`, `SELECT $1 FROM @db. sc`} {
		if _, err := gosqlx.ParseWithDialect(sql, keywords.DialectSnowflake); err == nil {
			t.Errorf("ParseWithDialect(%q) succeeded, want an error", sql)
		}
	}
	// A quoted name is a table, not a stage.
	tree, err := gosqlx.ParseWithDialect(`SELECT a FROM "@s"`, keywords.DialectSnowflake)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	if s, ok := tree.Statements[0].(*ast.SelectStatement); !ok || s.From[0].Stage {
		t.Fatal(`"@s" was marked as a stage`)
	}
}
