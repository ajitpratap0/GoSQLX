// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func TestSnowflakeCoverageStages(t *testing.T) {
	t.Run("delimited name", func(t *testing.T) {
		s := snowflakeCoverageStatement(t, `SELECT * FROM @"stage"`).(*ast.SelectStatement)
		r := &s.From[0]
		loc := r.Modifiers.Dialect.StageLocation
		if !r.Stage || loc.Quoted || loc.Table || loc.User || len(loc.Parts) != 1 ||
			loc.Parts[0].Name != "stage" || !loc.Parts[0].Quote.Part(0) || len(r.Children()) != 1 {
			t.Fatalf("unexpected delimited stage: %+v", loc)
		}
	})
	t.Run("quoted location", func(t *testing.T) {
		s := snowflakeCoverageStatement(t, "SELECT * FROM '@stage/path' (FILE_FORMAT => 'f')").(*ast.SelectStatement)
		loc := s.From[0].Modifiers.Dialect.StageLocation
		if !loc.Quoted || loc.Path != "/path" || len(loc.Parts) != 1 || loc.Parts[0].Name != "stage" ||
			len(loc.Options) != 1 || loc.Options[0].Name != "FILE_FORMAT" || loc.Options[0].Value.(*ast.LiteralValue).Value != "f" {
			t.Fatalf("unexpected quoted stage: %+v", loc)
		}
	})
	t.Run("qualified table stage", func(t *testing.T) {
		s := snowflakeCoverageStatement(t, "SELECT * FROM @ns.%t/path").(*ast.SelectStatement)
		loc := s.From[0].Modifiers.Dialect.StageLocation
		if !loc.Table || loc.Quoted || loc.Path != "/path" || len(loc.Parts) != 2 ||
			loc.Parts[0].Name != "ns" || loc.Parts[1].Name != "t" {
			t.Fatalf("unexpected table stage: %+v", loc)
		}
	})
}
