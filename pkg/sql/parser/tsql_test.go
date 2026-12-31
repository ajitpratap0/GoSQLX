// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package parser

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestTSQL_TopSelect(t *testing.T) {
	result, err := ParseWithDialect("SELECT TOP 10 id, name FROM users WHERE active = 1", keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	stmt, ok := result.Statements[0].(*ast.SelectStatement)
	if !ok {
		t.Fatal("expected SelectStatement")
	}
	if stmt.Top == nil {
		t.Fatal("expected Top clause")
	}
	lit, ok2 := stmt.Top.Count.(*ast.LiteralValue)
	if !ok2 {
		t.Fatal("expected Top.Count to be LiteralValue")
	}
	if lit.Value != "10" {
		t.Errorf("expected Top.Count value '10', got %q", lit.Value)
	}
	if stmt.Top.IsPercent {
		t.Error("expected IsPercent=false")
	}
	if len(stmt.Columns) != 2 {
		t.Errorf("expected 2 columns, got %d", len(stmt.Columns))
	}
}

func TestTSQL_TopPercent(t *testing.T) {
	result, err := ParseWithDialect("SELECT TOP 50 PERCENT id, name FROM employees ORDER BY salary DESC", keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	stmt := result.Statements[0].(*ast.SelectStatement)
	if stmt.Top == nil {
		t.Fatal("expected Top clause")
	}
	lit, ok := stmt.Top.Count.(*ast.LiteralValue)
	if !ok {
		t.Fatal("expected Top.Count to be LiteralValue")
	}
	if lit.Value != "50" {
		t.Errorf("expected Top.Count value '50', got %q", lit.Value)
	}
	if !stmt.Top.IsPercent {
		t.Error("expected IsPercent=true")
	}
}

func TestTSQL_CrossApply(t *testing.T) {
	sql := `SELECT u.name, o.total
FROM users u
CROSS APPLY (
    SELECT TOP 3 total FROM orders WHERE user_id = u.id ORDER BY total DESC
) AS o`
	result, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	stmt := result.Statements[0].(*ast.SelectStatement)
	if len(stmt.Joins) != 1 {
		t.Fatalf("expected 1 join, got %d", len(stmt.Joins))
	}
	if stmt.Joins[0].Type != "CROSS APPLY" {
		t.Errorf("expected join type 'CROSS APPLY', got %q", stmt.Joins[0].Type)
	}
	if stmt.Joins[0].Right.Subquery == nil {
		t.Error("expected subquery in CROSS APPLY")
	}
	if stmt.Joins[0].Right.Alias != "o" {
		t.Errorf("expected alias 'o', got %q", stmt.Joins[0].Right.Alias)
	}
}

func TestTSQL_OuterApply(t *testing.T) {
	sql := `SELECT u.name, o.cnt
FROM users u
OUTER APPLY (
    SELECT COUNT(*) as cnt FROM orders WHERE user_id = u.id
) AS o`
	result, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	stmt := result.Statements[0].(*ast.SelectStatement)
	if len(stmt.Joins) != 1 {
		t.Fatalf("expected 1 join, got %d", len(stmt.Joins))
	}
	if stmt.Joins[0].Type != "OUTER APPLY" {
		t.Errorf("expected join type 'OUTER APPLY', got %q", stmt.Joins[0].Type)
	}
}

func TestTSQL_SquareBracketIdentifiers(t *testing.T) {
	sql := `SELECT [user_id], [first_name] FROM [dbo].[users] WHERE [active] = 1`
	result, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	stmt := result.Statements[0].(*ast.SelectStatement)
	if len(stmt.Columns) != 2 {
		t.Errorf("expected 2 columns, got %d", len(stmt.Columns))
	}
}

func TestTSQL_OffsetFetch(t *testing.T) {
	sql := `SELECT id, title FROM posts ORDER BY created_at DESC OFFSET 20 ROWS FETCH NEXT 10 ROWS ONLY`
	result, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	stmt := result.Statements[0].(*ast.SelectStatement)
	if stmt.Offset == nil || *stmt.Offset != 20 {
		t.Error("expected offset 20")
	}
	if stmt.Fetch == nil {
		t.Fatal("expected Fetch clause")
	}
	if stmt.Fetch.FetchValue == nil || *stmt.Fetch.FetchValue != 10 {
		t.Error("expected fetch 10")
	}
}

func TestTSQL_MergeStatement(t *testing.T) {
	sql := `MERGE INTO target_table AS target
USING source_table AS source
ON target.id = source.id
WHEN MATCHED THEN
    UPDATE SET target.value = source.value
WHEN NOT MATCHED THEN
    INSERT (id, value) VALUES (source.id, source.value)`
	result, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	stmt, ok := result.Statements[0].(*ast.MergeStatement)
	if !ok {
		t.Fatal("expected MergeStatement")
	}
	if len(stmt.WhenClauses) != 2 {
		t.Errorf("expected 2 WHEN clauses, got %d", len(stmt.WhenClauses))
	}
}

func TestTSQL_InsertOutput(t *testing.T) {
	sql := `INSERT INTO users (name, email) OUTPUT INSERTED.id, INSERTED.name VALUES ('John', 'john@example.com')`
	result, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	stmt := result.Statements[0].(*ast.InsertStatement)
	if len(stmt.Output) != 2 {
		t.Errorf("expected 2 OUTPUT columns, got %d", len(stmt.Output))
	}
}

func TestTSQL_NegativeNumberInFunction(t *testing.T) {
	sql := `SELECT DATEADD(MONTH, -6, GETDATE())`
	result, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	stmt := result.Statements[0].(*ast.SelectStatement)
	// The first column should be a function call; verify the -6 arg is a UnaryExpression
	fc, ok := stmt.Columns[0].(*ast.FunctionCall)
	if !ok {
		t.Fatal("expected FunctionCall")
	}
	unary, ok := fc.Arguments[1].(*ast.UnaryExpression)
	if !ok {
		t.Fatalf("expected UnaryExpression for -6, got %T", fc.Arguments[1])
	}
	if unary.Operator != ast.Minus {
		t.Errorf("expected operator Minus, got %v", unary.Operator)
	}
}

func TestTSQL_TopWithParentheses(t *testing.T) {
	result, err := ParseWithDialect("SELECT TOP (10) id, name FROM users", keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	stmt := result.Statements[0].(*ast.SelectStatement)
	if stmt.Top == nil {
		t.Fatal("expected Top clause")
	}
	lit, ok := stmt.Top.Count.(*ast.LiteralValue)
	if !ok {
		t.Fatalf("expected LiteralValue, got %T", stmt.Top.Count)
	}
	if lit.Value != "10" {
		t.Errorf("expected '10', got %q", lit.Value)
	}
}

func TestTSQL_TargetAsColumnName(t *testing.T) {
	// TARGET should be usable as identifier in SQL Server (non-reserved keyword)
	sql := `SELECT target, source FROM my_table`
	_, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("unexpected error in SQL Server dialect: %v", err)
	}
}

func TestTSQL_WithNolock(t *testing.T) {
	sql := `SELECT id, name FROM users WITH (NOLOCK) WHERE active = 1`
	result, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	stmt, ok := result.Statements[0].(*ast.SelectStatement)
	if !ok {
		t.Fatal("expected SelectStatement")
	}
	if len(stmt.From) == 0 {
		t.Fatal("expected FROM clause")
	}
	if len(stmt.From[0].TableHints) != 1 {
		t.Fatalf("expected 1 table hint, got %d", len(stmt.From[0].TableHints))
	}
	if stmt.From[0].TableHints[0] != "NOLOCK" {
		t.Errorf("expected hint 'NOLOCK', got %q", stmt.From[0].TableHints[0])
	}
}

func TestTSQL_WithMultipleHints(t *testing.T) {
	sql := `SELECT id FROM orders WITH (ROWLOCK, UPDLOCK) WHERE status = 'pending'`
	result, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	stmt := result.Statements[0].(*ast.SelectStatement)
	if len(stmt.From[0].TableHints) != 2 {
		t.Fatalf("expected 2 table hints, got %d", len(stmt.From[0].TableHints))
	}
	if stmt.From[0].TableHints[0] != "ROWLOCK" {
		t.Errorf("expected hint 'ROWLOCK', got %q", stmt.From[0].TableHints[0])
	}
	if stmt.From[0].TableHints[1] != "UPDLOCK" {
		t.Errorf("expected hint 'UPDLOCK', got %q", stmt.From[0].TableHints[1])
	}
}

func TestTSQL_WithNolockAlias(t *testing.T) {
	sql := `SELECT u.id FROM users u WITH (NOLOCK) WHERE u.active = 1`
	result, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	stmt := result.Statements[0].(*ast.SelectStatement)
	if stmt.From[0].Alias != "u" {
		t.Errorf("expected alias 'u', got %q", stmt.From[0].Alias)
	}
	if len(stmt.From[0].TableHints) != 1 {
		t.Fatalf("expected 1 table hint, got %d", len(stmt.From[0].TableHints))
	}
	if stmt.From[0].TableHints[0] != "NOLOCK" {
		t.Errorf("expected hint 'NOLOCK', got %q", stmt.From[0].TableHints[0])
	}
}

func TestTSQL_TopWithTies(t *testing.T) {
	sql := `SELECT TOP 10 WITH TIES id, salary FROM employees ORDER BY salary DESC`
	result, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	stmt, ok := result.Statements[0].(*ast.SelectStatement)
	if !ok {
		t.Fatal("expected SelectStatement")
	}
	if stmt.Top == nil {
		t.Fatal("expected Top clause")
	}
	lit, ok := stmt.Top.Count.(*ast.LiteralValue)
	if !ok {
		t.Fatalf("expected LiteralValue, got %T", stmt.Top.Count)
	}
	if lit.Value != "10" {
		t.Errorf("expected '10', got %q", lit.Value)
	}
	if stmt.Top.IsPercent {
		t.Error("expected IsPercent=false")
	}
	if !stmt.Top.WithTies {
		t.Error("expected WithTies=true")
	}
}

func TestTSQL_TopPercentWithTies(t *testing.T) {
	sql := `SELECT TOP (10) PERCENT WITH TIES id FROM employees ORDER BY salary DESC`
	result, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	stmt := result.Statements[0].(*ast.SelectStatement)
	if stmt.Top == nil {
		t.Fatal("expected Top clause")
	}
	if !stmt.Top.IsPercent {
		t.Error("expected IsPercent=true")
	}
	if !stmt.Top.WithTies {
		t.Error("expected WithTies=true")
	}
}

func TestTSQL_OuterWithoutApplyError(t *testing.T) {
	sql := `SELECT * FROM users u OUTER JOIN orders o ON u.id = o.user_id`
	_, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err == nil {
		t.Fatal("expected error for OUTER without APPLY")
	}
	if !strings.Contains(err.Error(), "APPLY") {
		t.Errorf("expected error to mention APPLY, got: %v", err)
	}
}

// TestTSQL_TestdataFiles validates all testdata/mssql/ files that should parse
func TestTSQL_TestdataFiles(t *testing.T) {
	// Files that are expected to pass
	expectedPass := map[string]bool{
		"01_top_select.sql":      true,
		"02_top_percent.sql":     true,
		"03_square_brackets.sql": true,
		"04_offset_fetch.sql":    true,
		"05_merge_statement.sql": true,
		"06_cte_basic.sql":       true,
		// "07_recursive_cte.sql" uses OPTION (MAXRECURSION) - not yet supported
		"08_window_row_number.sql": true,
		"09_window_rank.sql":       true,
		"10_window_lag_lead.sql":   true,
		"11_pivot.sql":             true,
		"12_unpivot.sql":           true,
		"13_cross_apply.sql":       true,
		"14_outer_apply.sql":       true,
		"15_try_convert.sql":       true,
		"16_string_functions.sql":  true,
		"17_iif_function.sql":      true,
		"18_datepart.sql":          true,
		"19_json_functions.sql":    true,
		"20_output_clause.sql":     true,
	}

	files, err := filepath.Glob("../../../testdata/mssql/*.sql")
	if err != nil {
		t.Skipf("could not find testdata: %v", err)
	}
	if len(files) == 0 {
		// Try from repo root
		files, _ = filepath.Glob("testdata/mssql/*.sql")
	}
	if len(files) == 0 {
		t.Skip("no testdata/mssql/ files found")
	}

	for _, f := range files {
		name := filepath.Base(f)
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatalf("failed to read %s: %v", name, err)
			}
			sql := strings.TrimSpace(string(data))
			_, parseErr := ParseWithDialect(sql, keywords.DialectSQLServer)
			if expectedPass[name] {
				if parseErr != nil {
					t.Errorf("expected %s to parse, got: %v", name, parseErr)
				}
			} else {
				// These are known to not yet be supported (OPTION)
				t.Logf("%s: %v (not yet supported)", name, parseErr)
			}
		})
	}
}

func TestTSQL_PivotBasic(t *testing.T) {
	sql := `SELECT * FROM (
    SELECT product, region, sales
    FROM sales_data
) AS SourceTable
PIVOT (
    SUM(sales) FOR region IN ([North], [South], [East], [West])
) AS PivotTable`

	result, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result.Statements) != 1 {
		t.Fatalf("expected 1 statement, got %d", len(result.Statements))
	}
	stmt, ok := result.Statements[0].(*ast.SelectStatement)
	if !ok {
		t.Fatalf("expected SelectStatement, got %T", result.Statements[0])
	}
	if len(stmt.From) == 0 {
		t.Fatal("expected at least one FROM reference")
	}
	ref := stmt.From[0]
	if ref.Pivot == nil {
		t.Fatal("expected Pivot clause on table reference")
	}
	if ref.Pivot.PivotColumn != "region" {
		t.Errorf("expected pivot column 'region', got %q", ref.Pivot.PivotColumn)
	}
	if len(ref.Pivot.InValues) != 4 {
		t.Errorf("expected 4 IN values, got %d", len(ref.Pivot.InValues))
	}
	expected := []string{"[North]", "[South]", "[East]", "[West]"}
	for i, v := range expected {
		if i < len(ref.Pivot.InValues) && ref.Pivot.InValues[i] != v {
			t.Errorf("IN value [%d]: expected %q, got %q", i, v, ref.Pivot.InValues[i])
		}
	}
	if ref.Pivot.AggregateFunction == nil {
		t.Error("expected aggregate function in PIVOT")
	}
	if ref.Alias != "PivotTable" {
		t.Errorf("expected alias 'PivotTable', got %q", ref.Alias)
	}
}

func TestTSQL_UnpivotBasic(t *testing.T) {
	sql := `SELECT product, region, sales FROM (
    SELECT product, north_sales, south_sales, east_sales, west_sales
    FROM regional_sales
) AS SourceTable
UNPIVOT (
    sales FOR region IN (north_sales, south_sales, east_sales, west_sales)
) AS UnpivotTable`

	result, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result.Statements) != 1 {
		t.Fatalf("expected 1 statement, got %d", len(result.Statements))
	}
	stmt, ok := result.Statements[0].(*ast.SelectStatement)
	if !ok {
		t.Fatalf("expected SelectStatement, got %T", result.Statements[0])
	}
	if len(stmt.From) == 0 {
		t.Fatal("expected at least one FROM reference")
	}
	ref := stmt.From[0]
	if ref.Unpivot == nil {
		t.Fatal("expected Unpivot clause on table reference")
	}
	if ref.Unpivot.ValueColumn != "sales" {
		t.Errorf("expected value column 'sales', got %q", ref.Unpivot.ValueColumn)
	}
	if ref.Unpivot.NameColumn != "region" {
		t.Errorf("expected name column 'region', got %q", ref.Unpivot.NameColumn)
	}
	if len(ref.Unpivot.InColumns) != 4 {
		t.Errorf("expected 4 IN columns, got %d", len(ref.Unpivot.InColumns))
	}
	expected := []string{"north_sales", "south_sales", "east_sales", "west_sales"}
	for i, v := range expected {
		if i < len(ref.Unpivot.InColumns) && ref.Unpivot.InColumns[i] != v {
			t.Errorf("IN column [%d]: expected %q, got %q", i, v, ref.Unpivot.InColumns[i])
		}
	}
	if ref.Alias != "UnpivotTable" {
		t.Errorf("expected alias 'UnpivotTable', got %q", ref.Alias)
	}
}

func TestTSQL_PivotWithoutAlias(t *testing.T) {
	sql := `SELECT * FROM sales_data PIVOT (SUM(amount) FOR quarter IN (Q1, Q2, Q3, Q4))`

	result, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	stmt, ok := result.Statements[0].(*ast.SelectStatement)
	if !ok {
		t.Fatalf("expected SelectStatement, got %T", result.Statements[0])
	}
	ref := stmt.From[0]
	if ref.Pivot == nil {
		t.Fatal("expected Pivot clause")
	}
	if ref.Name != "sales_data" {
		t.Errorf("expected table name 'sales_data', got %q", ref.Name)
	}
	if ref.Pivot.PivotColumn != "quarter" {
		t.Errorf("expected pivot column 'quarter', got %q", ref.Pivot.PivotColumn)
	}
	if len(ref.Pivot.InValues) != 4 {
		t.Errorf("expected 4 IN values, got %d", len(ref.Pivot.InValues))
	}
}

func TestTSQL_PivotWithASAlias(t *testing.T) {
	sql := `SELECT * FROM t PIVOT (COUNT(id) FOR status IN (active, inactive)) AS pvt`

	result, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	stmt, ok := result.Statements[0].(*ast.SelectStatement)
	if !ok {
		t.Fatalf("expected SelectStatement, got %T", result.Statements[0])
	}
	ref := stmt.From[0]
	if ref.Pivot == nil {
		t.Fatal("expected Pivot clause")
	}
	if ref.Alias != "pvt" {
		t.Errorf("expected alias 'pvt', got %q", ref.Alias)
	}
}

// TestPivotNegativeCases covers parser error paths for malformed PIVOT/UNPIVOT.
func TestPivotNegativeCases(t *testing.T) {
	cases := []struct {
		name string
		sql  string
	}{
		{"missing_lparen", "SELECT * FROM t PIVOT SUM(x) FOR c IN (a))"},
		{"missing_for", "SELECT * FROM t PIVOT (SUM(x) c IN (a))"},
		{"missing_in", "SELECT * FROM t PIVOT (SUM(x) FOR c (a))"},
		{"missing_in_lparen", "SELECT * FROM t PIVOT (SUM(x) FOR c IN a)"},
		{"empty_in_list", "SELECT * FROM t PIVOT (SUM(x) FOR c IN ())"},
		{"unpivot_missing_for", "SELECT * FROM t UNPIVOT (v c IN (a))"},
		{"unpivot_empty_in_list", "SELECT * FROM t UNPIVOT (v FOR n IN ())"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseWithDialect(tc.sql, keywords.DialectSQLServer)
			if err == nil {
				t.Fatalf("expected parse error, got nil for: %s", tc.sql)
			}
		})
	}
}

// TestPivotBracketedInValuesPreserved verifies SQL Server bracket-quoted IN
// values survive parsing so the formatter can re-emit them.
func TestPivotBracketedInValuesPreserved(t *testing.T) {
	sql := `SELECT * FROM sales PIVOT (SUM(amt) FOR region IN ([North], [South])) AS p`
	result, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	stmt, ok := result.Statements[0].(*ast.SelectStatement)
	if !ok {
		t.Fatalf("expected SelectStatement, got %T", result.Statements[0])
	}
	got := stmt.From[0].Pivot.InValues
	want := []string{"[North]", "[South]"}
	if len(got) != len(want) {
		t.Fatalf("expected %d values, got %d (%v)", len(want), len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("InValues[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

// TestPivotIdentifierInNonTSQLDialects verifies PIVOT/UNPIVOT remain valid
// identifiers in dialects that don't recognize the contextual clause.
// Regression for global-tokenizer-keyword leak.
func TestPivotIdentifierInNonTSQLDialects(t *testing.T) {
	cases := []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{keywords.DialectPostgreSQL, "SELECT pivot FROM users"},
		{keywords.DialectPostgreSQL, "SELECT unpivot FROM users"},
		{keywords.DialectMySQL, "SELECT pivot, unpivot FROM t"},
		{keywords.DialectSQLite, "SELECT pivot FROM t AS pivot"},
	}
	for _, tc := range cases {
		t.Run(string(tc.dialect)+"_"+tc.sql, func(t *testing.T) {
			if _, err := ParseWithDialect(tc.sql, tc.dialect); err != nil {
				t.Fatalf("expected pivot/unpivot to parse as identifier in %s, got: %v", tc.dialect, err)
			}
		})
	}
}

func TestTSQLCursorLoopLabel(t *testing.T) {
	cases := []struct {
		sql   string
		kinds []string
		texts []string
	}{
		{"OPEN c; FETCH NEXT FROM c INTO @id; CLOSE c; DEALLOCATE c;", []string{"OPEN", "FETCH", "CLOSE", "DEALLOCATE"}, []string{"OPEN c", "FETCH NEXT FROM c INTO @id", "CLOSE c", "DEALLOCATE c"}},
		{"FETCH ABSOLUTE 5 FROM GLOBAL c INTO @a, @b;", []string{"FETCH"}, nil},
		{"FETCH c;", []string{"FETCH"}, nil},
		{"DECLARE c CURSOR FOR SELECT id FROM t ORDER BY id OFFSET 10 ROWS FETCH NEXT 5 ROWS ONLY OPEN c", []string{"DECLARE", "OPEN"}, []string{"DECLARE c CURSOR FOR SELECT id FROM t ORDER BY id OFFSET 10 ROWS FETCH NEXT 5 ROWS ONLY", "OPEN c"}},
		{"DECLARE c CURSOR FOR SELECT open FROM close;", []string{"DECLARE"}, []string{"DECLARE c CURSOR FOR SELECT open FROM close"}},
		{"DECLARE c CURSOR FOR SELECT DISTINCT open FROM t", []string{"DECLARE"}, []string{"DECLARE c CURSOR FOR SELECT DISTINCT open FROM t"}},
		{"DECLARE c CURSOR FOR SELECT id + open FROM t", []string{"DECLARE"}, []string{"DECLARE c CURSOR FOR SELECT id + open FROM t"}},
		{"DECLARE c CURSOR FOR SELECT id FROM t WHERE close > 0", []string{"DECLARE"}, []string{"DECLARE c CURSOR FOR SELECT id FROM t WHERE close > 0"}},
		{"DECLARE c CURSOR FOR SELECT id, open FROM t ORDER BY open OPEN c", []string{"DECLARE", "OPEN"}, nil},
		{"oPeN c; fEtCh c; cLoSe c; bReAk; cOnTiNuE; gOtO Lbl; Lbl:", []string{"OPEN", "FETCH", "CLOSE", "BREAK", "CONTINUE", "GOTO", "LABEL"}, []string{"oPeN c", "fEtCh c", "cLoSe c", "BREAK", "CONTINUE", "gOtO Lbl", "Lbl:"}},
		{"FETCH PRIOR FROM c; FETCH FIRST FROM c; FETCH LAST FROM c; FETCH RELATIVE -2 FROM c;", []string{"FETCH", "FETCH", "FETCH", "FETCH"}, nil},
		{"WHILE @@FETCH_STATUS = 0 BEGIN FETCH NEXT FROM c INTO @id; IF @id > 10 BREAK; CONTINUE; END", []string{"WHILE"}, nil},
		{"lbl: PRINT 1; GOTO lbl;", []string{"LABEL", "PRINT", "GOTO"}, []string{"lbl:", "PRINT 1", "GOTO lbl"}},
		{"DECLARE c CURSOR FOR SELECT id FROM t\nOPEN c\nFETCH NEXT FROM c INTO @id\nWHILE @@FETCH_STATUS = 0\nBEGIN\nPRINT @id\nFETCH NEXT FROM c INTO @id\nEND\nCLOSE c\nDEALLOCATE c", []string{"DECLARE", "OPEN", "FETCH", "WHILE", "CLOSE", "DEALLOCATE"}, nil},
		{"BREAK", []string{"BREAK"}, nil},
		{"CONTINUE", []string{"CONTINUE"}, nil},
		{"PRINT 1 lbl_2: GOTO lbl_2", []string{"PRINT", "LABEL", "GOTO"}, nil},
		{"label_with_more_than_sixteen_characters: PRINT 1", []string{"LABEL", "PRINT"}, nil},
		{"IF @x = 1 BREAK ELSE CONTINUE PRINT 2", []string{"IF", "PRINT"}, nil},
		{"WHILE @x = 1 FETCH NEXT FROM c INTO @id CLOSE c", []string{"WHILE", "CLOSE"}, nil},
		{"BEGIN TRY OPEN c FETCH c CLOSE c END TRY BEGIN CATCH DEALLOCATE c GOTO done END CATCH done:", []string{"BEGIN TRY", "LABEL"}, nil},
		{"SELECT id FROM t OPEN c CLOSE c DEALLOCATE c", []string{"SELECT", "OPEN", "CLOSE", "DEALLOCATE"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.sql, func(t *testing.T) {
			tree, err := ParseWithDialect(tc.sql, keywords.DialectSQLServer)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			if len(tree.Statements) != len(tc.kinds) {
				t.Fatalf("got %d statements, want %d", len(tree.Statements), len(tc.kinds))
			}
			for i, kind := range tc.kinds {
				if kind == "SELECT" {
					if _, ok := tree.Statements[i].(*ast.SelectStatement); !ok {
						t.Fatalf("statement %d: got %T", i, tree.Statements[i])
					}
					continue
				}
				stmt := tree.Statements[i]
				switch kind {
				case "DECLARE":
					if _, ok := stmt.(*ast.DeclareStatement); !ok {
						t.Fatalf("statement %d: got %T", i, stmt)
					}
				case "PRINT":
					if _, ok := stmt.(*ast.PrintStatement); !ok {
						t.Fatalf("statement %d: got %T", i, stmt)
					}
				case "BEGIN TRY":
					if _, ok := stmt.(*ast.TryCatchStatement); !ok {
						t.Fatalf("statement %d: got %T, want *ast.TryCatchStatement", i, stmt)
					}
				case "IF":
					if _, ok := stmt.(*ast.IfStatement); !ok {
						t.Fatalf("statement %d: got %T, want *ast.IfStatement", i, stmt)
					}
				case "WHILE":
					if _, ok := stmt.(*ast.WhileStatement); !ok {
						t.Fatalf("statement %d: got %T, want *ast.WhileStatement", i, stmt)
					}
				case "BREAK":
					if _, ok := stmt.(*ast.BreakStatement); !ok {
						t.Fatalf("statement %d: got %T, want *ast.BreakStatement", i, stmt)
					}
				case "CONTINUE":
					if _, ok := stmt.(*ast.ContinueStatement); !ok {
						t.Fatalf("statement %d: got %T, want *ast.ContinueStatement", i, stmt)
					}
				default:
					if _, ok := stmt.(*ast.UtilityStatement); !ok {
						t.Fatalf("statement %d: got %T, want *ast.UtilityStatement", i, stmt)
					}
				}
				if got := ast.StatementKind(stmt); got != kind {
					t.Errorf("statement %d: kind %q, want %q", i, got, kind)
				}
				if tc.texts != nil && utilSQLOf(t, stmt) != tc.texts[i] {
					t.Errorf("SQL = %q, want %q", utilSQLOf(t, stmt), tc.texts[i])
				}
				round, err := ParseWithDialect(utilSQLOf(t, stmt), keywords.DialectSQLServer)
				if err != nil {
					t.Fatalf("round trip %q: %v", utilSQLOf(t, stmt), err)
				}
				if len(round.Statements) != 1 {
					t.Fatalf("round trip count = %d", len(round.Statements))
				}
				roundStmt := round.Statements[0]
				if fmt.Sprintf("%T", roundStmt) != fmt.Sprintf("%T", stmt) || ast.StatementKind(roundStmt) != kind || utilSQLOf(t, roundStmt) != utilSQLOf(t, stmt) {
					t.Errorf("round trip changed %q", utilSQLOf(t, stmt))
				}
				ast.ReleaseAST(round)
			}
		})
	}
}

func TestTSQLCursorNamesAndOffsetFetch(t *testing.T) {
	for _, sql := range []string{
		"SELECT * FROM t ORDER BY id OFFSET 10 ROWS FETCH NEXT 5 ROWS ONLY;",
		"SELECT [open], [fetch] FROM [close]",
		"SELECT 1::int",
		"SELECT open FROM close",
		"SELECT t.open FROM close AS t",
	} {
		t.Run(sql, func(t *testing.T) {
			tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			if len(tree.Statements) != 1 {
				t.Fatalf("got %d statements", len(tree.Statements))
			}
			if _, ok := tree.Statements[0].(*ast.SelectStatement); !ok {
				t.Fatalf("got %T", tree.Statements[0])
			}
		})
	}
}

func TestTSQLCursorLoopLabelOtherDialects(t *testing.T) {
	for _, dialect := range []keywords.SQLDialect{"", keywords.DialectPostgreSQL, keywords.DialectMySQL} {
		for _, sql := range []string{"OPEN c", "FETCH c", "CLOSE c", "BREAK", "CONTINUE", "GOTO x", "lbl: SELECT 1"} {
			if (sql == "FETCH c" || sql == "CLOSE c") && dialect != keywords.DialectMySQL {
				continue // SQL-standard / PostgreSQL cursor statements (see TestParser_AdminUtilityStatements)
			}
			t.Run(string(dialect)+"/"+sql, func(t *testing.T) {
				tree, err := ParseWithDialect(sql, dialect)
				if tree != nil {
					defer ast.ReleaseAST(tree)
				}
				assertUtilityExpectedError(t, err, "statement")
			})
		}
	}
}

func TestTSQLLabelColonIsolation(t *testing.T) {
	for _, sql := range []string{"lbl:: SELECT 1", "SELECT x: y", "SELECT :id"} {
		t.Run(sql, func(t *testing.T) {
			tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
			if tree != nil {
				defer ast.ReleaseAST(tree)
			}
			if err == nil {
				t.Fatal("expected a syntax error away from a label boundary")
			}
		})
	}
}

func TestTSQLCursorLoopControlBodies(t *testing.T) {
	for _, body := range []string{"OPEN c", "FETCH c", "CLOSE c", "DEALLOCATE c", "BREAK", "CONTINUE", "GOTO done", "done:"} {
		for _, prefix := range []string{"IF @x = 1 ", "WHILE @x = 1 "} {
			t.Run(prefix+body, func(t *testing.T) {
				tree, err := ParseWithDialect(prefix+body+" PRINT 2", keywords.DialectSQLServer)
				if err != nil {
					t.Fatal(err)
				}
				defer ast.ReleaseAST(tree)
				if len(tree.Statements) != 2 {
					t.Fatalf("got %d statements, want 2", len(tree.Statements))
				}
				stmt := tree.Statements[0]
				if ast.StatementKind(stmt) != strings.Fields(prefix)[0] || utilSourceText(t, stmt) != prefix+body {
					t.Fatalf("body did not end before PRINT: %#v", tree.Statements[0])
				}
				if got := ast.StatementKind(tree.Statements[1]); got != "PRINT" {
					t.Fatalf("following statement kind = %q, want PRINT", got)
				}
			})
		}
	}
}

// TestTSQLLabel_OtherDialectsKeepColon pins that the T-SQL label rule
// (identifier followed by ':') applies only in SQL Server: elsewhere the same
// token shape is semi-structured access or an array slice.
func TestTSQLLabel_OtherDialectsKeepColon(t *testing.T) {
	cases := []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{keywords.DialectSnowflake, "SELECT v:name, v:addr.city FROM t"},
		{keywords.DialectPostgreSQL, "SELECT arr[lo:hi], arr[1:2] FROM t"},
		{keywords.DialectMySQL, "SELECT a FROM t"},
	}
	for _, tc := range cases {
		t.Run(string(tc.dialect), func(t *testing.T) {
			tree, err := ParseWithDialect(tc.sql, tc.dialect)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			defer ast.ReleaseAST(tree)
			if n := len(tree.Statements); n != 1 {
				t.Fatalf("got %d statements, want 1", n)
			}
			if _, ok := tree.Statements[0].(*ast.SelectStatement); !ok {
				t.Fatalf("got %T, want *ast.SelectStatement", tree.Statements[0])
			}
		})
	}
}

// TestTSQLCursorWords_StayNamesElsewhere pins that the T-SQL cursor and
// flow-control words remain ordinary transaction, savepoint and table names
// outside SQL Server statement boundaries (they once leaked into the shared
// statement-start list and broke SAVEPOINT open in every dialect).
func TestTSQLCursorWords_StayNamesElsewhere(t *testing.T) {
	words := []string{"open", "fetch", "close", "deallocate", "break", "continue", "goto"}
	dialects := []keywords.SQLDialect{keywords.DialectGeneric, keywords.DialectPostgreSQL,
		keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectSQLite, keywords.DialectOracle}
	for _, d := range dialects {
		for _, w := range words {
			for _, sql := range []string{"SAVEPOINT " + w, "ROLLBACK TO SAVEPOINT " + w} {
				tree, err := ParseWithDialect(sql, d)
				if err != nil {
					t.Errorf("%s: %q: %v", d, sql, err)
					continue
				}
				if n := len(tree.Statements); n != 1 {
					t.Errorf("%s: %q: got %d statements, want 1", d, sql, n)
				}
				ast.ReleaseAST(tree)
			}
		}
	}
	// SQL Server keeps a same-line name; only a new line starts the statement.
	for _, w := range words {
		sql := "BEGIN TRAN " + w
		tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
		if err != nil {
			t.Errorf("sqlserver: %q: %v", sql, err)
			continue
		}
		if n := len(tree.Statements); n != 1 {
			t.Errorf("sqlserver: %q: got %d statements, want 1", sql, n)
		}
		ast.ReleaseAST(tree)
	}
}

// TestTSQLCursorFetch_AfterOffsetClause pins how FETCH after OFFSET ... ROWS
// is read in SQL Server: FIRST / NEXT with a row count is the row-limit
// clause; any other FETCH is the next (cursor) statement.
func TestTSQLCursorFetch_AfterOffsetClause(t *testing.T) {
	cases := []struct {
		sql  string
		want int
	}{
		{"SELECT a FROM t ORDER BY a OFFSET 5 ROWS FETCH NEXT 3 ROWS ONLY", 1},
		{"SELECT a FROM t ORDER BY a OFFSET 5 ROWS FETCH FIRST 1 ROW ONLY", 1},
		{"SELECT a FROM t ORDER BY a OFFSET 5 ROWS FETCH NEXT (@n) ROWS ONLY", 1},
		{"SELECT a FROM t ORDER BY a OFFSET 5 ROWS FETCH NEXT FROM c INTO @x", 2},
		{"SELECT a FROM t ORDER BY a OFFSET 5 ROWS FETCH NEXT FROM GLOBAL c", 2},
		{"SELECT a FROM t ORDER BY a OFFSET 5 ROWS FETCH PRIOR FROM c", 2},
		{"SELECT a FROM t ORDER BY a OFFSET 5 ROWS\nFETCH c", 2},
		{"SELECT a FROM t UNION SELECT b FROM u ORDER BY 1 OFFSET 0 ROWS FETCH NEXT FROM c", 2},
	}
	for _, tc := range cases {
		tree, err := ParseWithDialect(tc.sql, keywords.DialectSQLServer)
		if err != nil {
			t.Errorf("%q: %v", tc.sql, err)
			continue
		}
		if n := len(tree.Statements); n != tc.want {
			t.Errorf("%q: got %d statements, want %d", tc.sql, n, tc.want)
		}
		ast.ReleaseAST(tree)
	}
}
