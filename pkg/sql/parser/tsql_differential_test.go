// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"encoding/json"
	"errors"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"testing"

	sqlerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Regenerate only against the untouched pre-refactor parser. A changed parser
// must pass the recorded boundaries rather than rewrite its own expectations.
var updateTSQLBoundaries = flag.Bool("update-tsql-boundaries", false, "record T-SQL boundary baseline (untouched base parser only)")

type tsqlBoundaryRecord struct {
	Path   string            `json:"path"`
	Status string            `json:"status"`
	Count  int               `json:"count"`
	Starts []models.Location `json:"starts"`
	Ends   []models.Location `json:"ends"`
}

func tsqlBoundaryFiles(t *testing.T) []string {
	t.Helper()
	var paths []string
	// Include every parser fixture conservatively, even fixtures for other
	// dialects: all are parsed in SQL Server mode for this compatibility snapshot.
	for _, root := range []string{"../../../testdata/realworld/sqlserver", "testdata"} {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !entry.IsDir() && filepath.Ext(path) == ".sql" {
				paths = append(paths, filepath.ToSlash(path))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	sort.Strings(paths)
	if len(paths) == 0 {
		t.Fatal("no T-SQL boundary fixtures found")
	}
	return paths
}

func tsqlBoundarySnapshot(t *testing.T) []byte {
	t.Helper()
	var records []tsqlBoundaryRecord
	for _, path := range tsqlBoundaryFiles(t) {
		input, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		record := tsqlBoundaryRecord{Path: path, Status: "ok", Starts: []models.Location{}, Ends: []models.Location{}}
		tree, err := ParseWithDialect(string(input), keywords.DialectSQLServer)
		if err != nil {
			var structured *sqlerrors.Error
			if !errors.As(err, &structured) {
				t.Fatalf("%s: unstructured parse error: %v", path, err)
			}
			record.Status = string(structured.Code)
		}
		if tree != nil {
			record.Count = len(tree.Statements)
			record.Starts = append(record.Starts, tree.StatementStarts...)
			record.Ends = append(record.Ends, tree.StatementEnds...)
			ast.ReleaseAST(tree)
		}
		records = append(records, record)
	}
	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(data, '\n')
}

func TestTSQLDifferentialBoundaries(t *testing.T) {
	got := tsqlBoundarySnapshot(t)
	const golden = "testdata/tsql_boundaries.golden"
	if *updateTSQLBoundaries {
		if err := os.WriteFile(golden, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("T-SQL boundary snapshot differs from untouched parser baseline\nwant:\n%s\ngot:\n%s", want, got)
	}
}

func BenchmarkParseTSQLProcedural(b *testing.B) {
	paths, err := filepath.Glob("../../../testdata/realworld/sqlserver/*.sql")
	if err != nil {
		b.Fatal(err)
	}
	sort.Strings(paths)
	if len(paths) == 0 {
		b.Fatal("no SQL Server real-world fixtures found")
	}
	for _, path := range paths {
		input, err := os.ReadFile(path)
		if err != nil {
			b.Fatal(err)
		}
		sql := string(input)
		// Preserve failure paths too: some corpus fixtures contain syntax
		// beyond the parser's supported subset.
		tree, preflightErr := ParseWithDialect(sql, keywords.DialectSQLServer)
		ast.ReleaseAST(tree)
		expectedStatus := "ok"
		if preflightErr != nil {
			var structured *sqlerrors.Error
			if !errors.As(preflightErr, &structured) {
				b.Fatalf("%s: unstructured preflight error: %v", path, preflightErr)
			}
			expectedStatus = string(structured.Code)
		}
		b.Run(filepath.Base(path), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(sql)))
			for i := 0; i < b.N; i++ {
				tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
				ast.ReleaseAST(tree)
				status := "ok"
				if err != nil {
					var structured *sqlerrors.Error
					if !errors.As(err, &structured) {
						b.Fatalf("unstructured parse error: %v", err)
					}
					status = string(structured.Code)
				}
				if status != expectedStatus {
					b.Fatalf("parse status = %s, preflight status = %s", status, expectedStatus)
				}
			}
		})
	}
}
