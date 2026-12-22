// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// Keep the wrappers containing statements, such as IfBranch and subquery
// expressions, so equal counts cannot hide changed branch ownership.
type conditionalFormatShape struct {
	Type     string
	Kind     string
	Children []conditionalFormatShape
}

func conditionalFormatTreeShape(node ast.Node) (conditionalFormatShape, int) {
	shape := conditionalFormatShape{Type: fmt.Sprintf("%T", node)}
	count := 0
	if stmt, ok := node.(ast.Statement); ok {
		shape.Kind = ast.StatementKind(stmt)
		count++
	}
	for _, child := range node.Children() {
		if child == nil {
			continue
		}
		nested, statements := conditionalFormatTreeShape(child)
		if statements > 0 {
			shape.Children = append(shape.Children, nested)
			count += statements
		}
	}
	return shape, count
}

func checkConditionalFormatterRoundtrip(t *testing.T, sql string, original *ast.AST) {
	t.Helper()
	wantShape, wantCount := conditionalFormatTreeShape(original)
	defaults := gosqlx.DefaultFormatOptions()
	uppercase := defaults
	uppercase.UppercaseKeywords, uppercase.AddSemicolon = true, true
	for _, mode := range []struct {
		name string
		opts gosqlx.FormatOptions
	}{
		{"default", defaults},
		{"uppercase semicolons", uppercase},
	} {
		formatted, err := gosqlx.FormatWithDialect(sql, mode.opts, keywords.DialectSQLServer)
		if err != nil {
			t.Fatalf("%s format: %v\ninput:\n%s", mode.name, err, sql)
		}
		again, err := parser.ParseWithDialect(formatted, keywords.DialectSQLServer)
		if err != nil {
			t.Fatalf("%s reparse: %v\ninput:\n%s\nformatted:\n%s", mode.name, err, sql, formatted)
		}
		gotShape, gotCount := conditionalFormatTreeShape(again)
		ast.ReleaseAST(again)
		if wantCount != gotCount || !reflect.DeepEqual(wantShape, gotShape) {
			t.Fatalf("%s changed recursive statements (count %d -> %d):\nbefore: %#v\nafter: %#v\ninput:\n%s\nformatted:\n%s",
				mode.name, wantCount, gotCount, wantShape, gotShape, sql, formatted)
		}
		fixed, err := gosqlx.FormatWithDialect(formatted, mode.opts, keywords.DialectSQLServer)
		if err != nil {
			t.Fatalf("%s second format: %v\nformatted:\n%s", mode.name, err, formatted)
		}
		if fixed != formatted {
			t.Fatalf("%s format is not a fixpoint:\nfirst:\n%s\nsecond:\n%s", mode.name, formatted, fixed)
		}
	}
}

func TestTSQLConditionalFormatterCorpusRoundtrip(t *testing.T) {
	paths, err := filepath.Glob("../../../testdata/realworld/sqlserver/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("no SQL Server whole-file fixtures found")
	}
	accepted := 0
	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			input, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			tree, err := parser.ParseWithDialect(string(input), keywords.DialectSQLServer)
			if err != nil {
				t.Skipf("original whole-file SQL is unsupported: %v", err)
			}
			defer ast.ReleaseAST(tree)
			accepted++
			checkConditionalFormatterRoundtrip(t, string(input), tree)
		})
	}
	if accepted == 0 {
		t.Fatal("whole-file formatter coverage is vacuous: no originals parsed")
	}
}

func TestTSQLConditionalFormatterGeneratedRoundtrip(t *testing.T) {
	cases := []string{
		"IF @x = 1 SELECT 1 ELSE SELECT 2; SELECT 3",
		"IF @x = 1 SELECT 1 ELSE IF @x = 2 SELECT 2 ELSE IF @x = 3 SELECT 3 ELSE SELECT 4",
		"IF @x = 1 IF @y = 2 SELECT 1 ELSE SELECT 2 ELSE SELECT 3",
		"IF @x = 1 WHILE @y = 2 IF @z = 3 SELECT 1 ELSE SELECT 2 ELSE SELECT 3",
		"WHILE @x = 1 BEGIN IF @y = 2 BREAK ELSE CONTINUE; SELECT 4; END; SELECT 5",
		"BEGIN TRY IF @x = 1 SELECT 1 ELSE SELECT 2 END TRY BEGIN CATCH WHILE @x = 1 PRINT 3 END CATCH",
		"IF @x = 1 BEGIN TRY SELECT 1 END TRY BEGIN CATCH THROW END CATCH ELSE PRINT 2",
		"IF @x = 1 BEGIN SELECT 1; label1: BREAK CONTINUE; END ELSE BEGIN PRINT 2; label2: BREAK CONTINUE; END",
		"WHILE @x = 1 BEGIN PRINT 'ELSE END GO'; label1: BREAK CONTINUE; END",
		"IF EXISTS (SELECT 1 FROM t WHERE id = @x) BEGIN EXEC dbo.p; END ELSE DBCC CHECKDB",
		"IF @x = 1 BEGIN SELECT 1; END\nGO\nWHILE @x = 2 PRINT 2\nGO 3\nSELECT 3",
		"IF @x = 1 -- branch\nBEGIN /* body */ SELECT 1; END ELSE PRINT 'BEGIN ELSE END'",
	}
	for i := 0; i < 64; i++ {
		cases = append(cases, generatedConditionalFormatSQL([]byte{byte(i), byte(i * 7), byte(i*13 + 1), byte(i*23 + 2)}))
	}
	for i, sql := range cases {
		t.Run(fmt.Sprintf("case-%02d", i), func(t *testing.T) {
			tree, err := parser.ParseWithDialect(sql, keywords.DialectSQLServer)
			if err != nil {
				t.Fatalf("generated valid SQL failed to parse: %v\n%s", err, sql)
			}
			defer ast.ReleaseAST(tree)
			checkConditionalFormatterRoundtrip(t, sql, tree)
		})
	}
}

// Generate valid, bounded procedural grammar rather than fuzzing arbitrary
// bytes whose parse failures would dominate the formatter's coverage.
func generatedConditionalFormatSQL(data []byte) string {
	index := 0
	next := func() byte {
		if len(data) == 0 {
			return 0
		}
		value := data[index%len(data)]
		index++
		return value
	}
	var statement func(int) string
	statement = func(depth int) string {
		choice := next()
		condition := fmt.Sprintf("@v%d = %d", depth, next()%5)
		if depth == 0 {
			switch choice % 5 {
			case 0:
				return "SELECT 1"
			case 1:
				return "PRINT 'ELSE END GO'"
			case 2:
				return "EXEC dbo.p"
			case 3:
				return "DBCC CHECKDB"
			default:
				return "BEGIN SELECT 1; leaf_label: BREAK CONTINUE; END"
			}
		}
		switch choice % 6 {
		case 0:
			return "IF " + condition + " " + statement(depth-1)
		case 1:
			return "IF " + condition + " " + statement(depth-1) + " ELSE " + statement(depth-1)
		case 2:
			return "IF " + condition + " SELECT 1 ELSE IF @other = 2 " + statement(depth-1) + " ELSE SELECT 3"
		case 3:
			return "WHILE " + condition + " " + statement(depth-1)
		case 4:
			return "BEGIN " + statement(depth-1) + "; SELECT 4; END"
		default:
			return "BEGIN TRY " + statement(depth-1) + "; END TRY BEGIN CATCH PRINT 'caught'; END CATCH"
		}
	}
	// Always include a conditional even when the generated body starts with a
	// block or TRY/CATCH, and a following statement to check its outer boundary.
	return "IF @entry = 1 " + strings.TrimSpace(statement(3)) + "; SELECT 9"
}

func FuzzTSQLConditionalFormatterRoundtrip(f *testing.F) {
	for _, data := range [][]byte{{}, {0}, {1}, {2}, {3}, {4}, {5}, {1, 3, 0, 4}, {5, 2, 4, 1}} {
		f.Add(data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		sql := generatedConditionalFormatSQL(data)
		tree, err := parser.ParseWithDialect(sql, keywords.DialectSQLServer)
		if err != nil {
			t.Fatalf("generated valid SQL failed to parse: %v\n%s", err, sql)
		}
		defer ast.ReleaseAST(tree)
		checkConditionalFormatterRoundtrip(t, sql, tree)
	})
}
