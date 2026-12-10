// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/cmd"
	"github.com/ajitpratap0/GoSQLX/internal/dropcheck"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

func TestTSQLFormatterDropcheck(t *testing.T) {
	files, err := filepath.Glob("../../../testdata/realworld/sqlserver/*.sql")
	if err != nil || len(files) == 0 {
		t.Fatalf("find SQL Server corpus: %v", err)
	}
	for _, file := range files {
		file, err = filepath.Abs(file)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(filepath.Base(file), func(t *testing.T) {
			input, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			tree, err := parser.ParseWithDialect(string(input), keywords.DialectSQLServer)
			defer ast.ReleaseAST(tree)
			if err != nil {
				// The boundary golden separately pins this baseline rejection.
				t.Logf("corpus input rejected before formatting: %v", err)
				return
			}
			for _, compact := range []bool{false, true} {
				var out, diagnostics bytes.Buffer
				formatter := cmd.NewFormatter(&out, &diagnostics, cmd.CLIFormatterOptions{
					Dialect: "sqlserver", Uppercase: true, Compact: compact, IndentSize: 2,
				})
				result, err := formatter.Format([]string{file})
				if err != nil || result.FailedFiles != 0 {
					t.Fatalf("format corpus: %v: %s", err, diagnostics.String())
				}
				if lost := dropcheck.DroppedWords(string(input), out.String(), "sqlserver"); len(lost) != 0 {
					t.Errorf("compact=%t: formatter dropped %v", compact, lost)
				}
			}
		})
	}
}
