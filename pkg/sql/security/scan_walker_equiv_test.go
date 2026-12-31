// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package security

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/benchcorpus"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Inspect-based reference for TestScanWalkerEquivalence: the pre-pooling traversal,
// including executable routine bodies and the whole-predicate flag. Positions are compared separately.
func scanInspectReference(s *Scanner, tree *ast.AST) *ScanResult {
	result := &ScanResult{
		Findings: make([]Finding, 0),
	}

	if tree == nil {
		return result
	}

	// Ancestry is local to the scan, so concurrent scans share no walk state.
	// Preallocated so typical nesting depths need no regrowth.
	ancestors := make([]ast.Node, 0, 16)
	ast.Inspect(tree, func(node ast.Node) bool {
		if node == nil {
			ancestors = ancestors[:len(ancestors)-1]
			return false
		}
		var parent ast.Node
		if len(ancestors) > 0 {
			parent = ancestors[len(ancestors)-1]
		}
		if join, ok := parent.(*ast.JoinClause); ok && node == &join.Left {
			// Left repeats FROM or an earlier join's right reference,
			// including its subquery and table function.
			return false
		}
		switch n := node.(type) {
		case *ast.BinaryExpression:
			s.scanBlindComparison(n, models.Location{}, result)
		case *ast.FunctionCall:
			s.scanFunctionCall(n, models.Location{}, result)
			s.scanCondition(n.Filter, models.Location{}, true, result)
		case *ast.TableReference:
			s.scanTableReference(n, models.Location{}, result)
		case *ast.SetOperation:
			// Direct operands are already checked by the outer operation.
			// Operations inside CTEs and subqueries start a new check.
			if _, nested := parent.(*ast.SetOperation); !nested {
				s.checkUnionInjection(n, false, models.Location{}, result)
			}
		case *ast.SelectStatement:
			s.scanReadCondition(n.Where, models.Location{}, result)
			s.scanReadCondition(n.Having, models.Location{}, result)
			s.scanReadCondition(n.Qualify, models.Location{}, result)
			s.scanReadCondition(n.PrewhereClause, models.Location{}, result)
			s.scanCondition(n.StartWith, models.Location{}, false, result)
		case *ast.ConnectByClause:
			s.scanCondition(n.Condition, models.Location{}, false, result)
		case *ast.JoinClause:
			s.scanCondition(n.Condition, models.Location{}, false, result)
			s.scanCondition(n.MatchCondition, models.Location{}, false, result)
		case *ast.UpdateStatement:
			s.scanCondition(n.Where, models.Location{}, true, result)
		case *ast.Update:
			s.scanCondition(n.Where, models.Location{}, true, result)
		case *ast.DeleteStatement:
			s.scanCondition(n.Where, models.Location{}, true, result)
		case *ast.Delete:
			s.scanCondition(n.Where, models.Location{}, true, result)
		case *ast.MergeStatement:
			s.scanCondition(n.OnCondition, models.Location{}, false, result)
		case *ast.MergeWhenClause:
			s.scanCondition(n.Condition, models.Location{}, false, result)
		case *ast.MergeAction:
			s.scanCondition(n.Where, models.Location{}, true, result)
			s.scanCondition(n.DeleteWhere, models.Location{}, true, result)
		case *ast.WhenClause:
			s.scanCondition(n.Condition, models.Location{}, false, result)
		case *ast.OnConflict:
			s.scanCondition(n.TargetWhere, models.Location{}, true, result)
			s.scanCondition(n.Action.Where, models.Location{}, true, result)
		case *ast.Values:
			s.scanStatementText(n.SQL(), models.Location{}, result)
			return false
		case *ast.ProcedurePart:
			s.scanCondition(n.Condition, models.Location{}, false, result)
		case *ast.UtilityStatement:
			if n.Body != nil {
				break
			}
			s.scanStatementText(n.Text, models.Location{}, result)
			return false
		case *ast.CopyIntoStatement:
			if n.Text != "" {
				s.scanStatementText(n.Text, models.Location{}, result)
				return false
			}
		case *ast.CreateTriggerStatement:
			hasBody := false
			for _, st := range n.Body {
				if u, ok := st.(*ast.UtilityStatement); ok && u.Body != nil {
					hasBody = true
				}
			}
			if !hasBody && n.Text != "" {
				s.scanStatementText(n.Text, models.Location{}, result)
				return false
			}
		case *ast.CreateTaskStatement:
			if n.Text != "" {
				s.scanStatementText(n.Text, models.Location{}, result)
				return false
			}
		case *ast.MaterializedViewLogStatement:
			if n.Text != "" {
				s.scanStatementText(n.Text, models.Location{}, result)
				return false
			}
		case *ast.AlterCompileStatement:
			if n.Text != "" {
				s.scanStatementText(n.Text, models.Location{}, result)
				return false
			}
		case *ast.BlockStatement:
			if n.Text != "" {
				s.scanStatementText(n.Text, models.Location{}, result)
				return false
			}
		case *ast.TryCatchStatement:
			if n.Text != "" {
				s.scanStatementText(n.Text, models.Location{}, result)
				return false
			}
		case *ast.IfStatement:
			if n.Text != "" {
				s.scanStatementText(n.Text, models.Location{}, result)
				return false
			}
		case *ast.WhileStatement:
			if n.Text != "" {
				s.scanStatementText(n.Text, models.Location{}, result)
				return false
			}
		case *ast.DeclareStatement:
			if n.Text != "" {
				s.scanStatementText(n.Text, models.Location{}, result)
				return false
			}
		case *ast.SetVariableStatement:
			if n.Text != "" {
				s.scanStatementText(n.Text, models.Location{}, result)
				return false
			}
		case *ast.PrintStatement:
			if n.Text != "" {
				s.scanStatementText(n.Text, models.Location{}, result)
				return false
			}
		case *ast.ReturnStatement:
			if n.Text != "" {
				s.scanStatementText(n.Text, models.Location{}, result)
				return false
			}
		case *ast.ThrowStatement:
			if n.Text != "" {
				s.scanStatementText(n.Text, models.Location{}, result)
				return false
			}
		case *ast.RaiserrorStatement:
			if n.Text != "" {
				s.scanStatementText(n.Text, models.Location{}, result)
				return false
			}
		case *ast.WaitForStatement:
			if n.Text != "" {
				s.scanStatementText(n.Text, models.Location{}, result)
				return false
			}
		case *ast.ExecStatement:
			if n.Text != "" {
				s.scanStatementText(n.Text, models.Location{}, result)
				return false
			}
		case *ast.SetStatement:
			s.scanStatementText(n.Text, models.Location{}, result)
			return false
		case *ast.TransactionStatement:
			s.scanStatementText(n.Text, models.Location{}, result)
			return false
		case *ast.UseStatement:
			s.scanStatementText(n.Text, models.Location{}, result)
			return false
		case *ast.UnsupportedStatement:
			s.scanStatementText(n.RawSQL, models.Location{}, result)
			return false
		}
		ancestors = append(ancestors, node)
		return true
	})

	s.scanStacked(tree, result)

	// Update counts
	s.updateCounts(result)

	return result
}

type scanWalkerCase struct {
	name    string
	sql     string
	dialect keywords.SQLDialect
}

// scanWalkerTargetCases is also used by the concurrent pool test. Keep the
// small tree immediately after the deep tree to exercise the next scan.
func scanWalkerTargetCases() []scanWalkerCase {
	const pg = keywords.DialectPostgreSQL
	const ch = keywords.DialectClickHouse
	return []scanWalkerCase{
		{"table function join", "SELECT * FROM url(concat('http://x', c)) AS a JOIN s3(y) AS b ON a.id = b.id", ch},
		{"three table functions", "SELECT * FROM url(concat('http://x', c)) AS a JOIN s3(y) AS b ON a.id = b.id JOIN remote(z) AS c ON b.id = c.id", ch},
		{"CTE set operations", "WITH c AS (SELECT a FROM t UNION SELECT b FROM u UNION SELECT NULL, NULL FROM information_schema.tables) SELECT * FROM c", pg},
		{"subquery set operations", "SELECT * FROM (SELECT a FROM t UNION SELECT b FROM u UNION SELECT NULL, NULL FROM information_schema.tables) AS c", pg},
		{"right set operation", "SELECT a FROM t UNION (SELECT b FROM u UNION SELECT NULL, NULL FROM information_schema.tables)", pg},
		{"nested VALUES", "SELECT * FROM (VALUES (pg_sleep(5))) v", pg},
		{"utility text", "EXEC xp_cmdshell 'dir'", keywords.DialectSQLServer},
		{"if text", "IF @x = 1 EXEC xp_cmdshell 'dir' ELSE SELECT 1", keywords.DialectSQLServer},
		{"while text", "WHILE @x = 1 EXEC xp_cmdshell 'dir'", keywords.DialectSQLServer},
		{"set text", "SET @a = SLEEP(5)", keywords.DialectMySQL},
		{"transaction text", "COMMIT PREPARED 'SLEEP(5)'", pg},
		{"use text", "USE `SLEEP(5)`", keywords.DialectMySQL},
		{"VALUES text", "VALUES (pg_sleep(5))", pg},
		{"merge condition", "MERGE INTO t USING s ON t.id = s.other_id WHEN MATCHED AND x = 1 OR 1=1 THEN UPDATE SET x = s.x", pg},
		{"conflict condition", "INSERT INTO t VALUES (1) ON CONFLICT (id) DO UPDATE SET x = 1 WHERE 1=1", pg},
		{"START WITH condition", "SELECT * FROM t START WITH id = 1 OR 1=1 CONNECT BY PRIOR id = pid", keywords.DialectOracle},
		{"deep chain", "SELECT * FROM t WHERE " + strings.Repeat("1=1 OR ", 4999) + "1=1", pg},
		{"small after deep", "SELECT pg_sleep(5)", pg},
	}
}

func scanWalkerResultDump(r *ScanResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "total=%d critical=%d high=%d medium=%d low=%d\n", r.TotalCount, r.CriticalCount, r.HighCount, r.MediumCount, r.LowCount)
	for i, f := range r.Findings {
		fmt.Fprintf(&b, "%d: Severity=%q Pattern=%q Line=%d Column=%d Description=%q Risk=%q SQL=%q Suggestion=%q\n", i, f.Severity, f.Pattern, f.Line, f.Column, f.Description, f.Risk, f.SQL, f.Suggestion)
	}
	return b.String()
}

func TestScanWalkerEquivalence(t *testing.T) {
	s := NewScanner()
	compare := func(t *testing.T, tree *ast.AST, requireFinding bool) (int, int) {
		t.Helper()
		got, want := s.Scan(tree), scanInspectReference(s, tree)
		// Positions come from the walker's ancestry and are tested in
		// TestScanFindingsCarryPositions; the reference does not track them.
		stripPositions := func(r *ScanResult) *ScanResult {
			c := *r
			c.Findings = append([]Finding(nil), r.Findings...)
			for i := range c.Findings {
				c.Findings[i].Line, c.Findings[i].Column = 0, 0
			}
			return &c
		}
		if scanWalkerResultDump(stripPositions(got)) != scanWalkerResultDump(stripPositions(want)) {
			t.Fatalf("Scan/reference mismatch\nScan:\n%sreference:\n%s", scanWalkerResultDump(got), scanWalkerResultDump(want))
		}
		if again := s.Scan(tree); !reflect.DeepEqual(got, again) {
			t.Fatalf("Scan changed across calls\nfirst:\n%ssecond:\n%s", scanWalkerResultDump(got), scanWalkerResultDump(again))
		}
		if requireFinding && len(got.Findings) == 0 {
			t.Fatal("targeted fixture must produce at least one finding")
		}
		return len(got.Findings), len(want.Findings)
	}
	parseCompare := func(t *testing.T, sql string, dialect keywords.SQLDialect, requireFinding bool) (int, int) {
		t.Helper()
		tree, err := gosqlx.ParseWithDialect(sql, dialect)
		if err != nil {
			if requireFinding {
				t.Fatalf("targeted fixture parse: %v", err)
			}
			t.Skipf("unparseable corpus statement: %v", err)
		}
		defer ast.ReleaseAST(tree)
		return compare(t, tree, requireFinding)
	}
	corpus, err := benchcorpus.Default()
	if err != nil {
		t.Fatal(err)
	}
	stride := 1
	if raceEnabled || testing.Short() {
		stride = 4
	}
	t.Run("corpus", func(t *testing.T) {
		for i, st := range corpus.All() {
			if i%stride != 0 {
				continue
			}
			t.Run(fmt.Sprintf("%s/%d", st.Dialect, i), func(t *testing.T) {
				parseCompare(t, st.SQL, keywords.SQLDialect(st.Dialect), false)
			})
		}
	})
	total, referenceTotal := 0, 0
	t.Run("realworld suffixes", func(t *testing.T) {
		suffixes := []string{"", " OR 1=1", " OR a=a", " UNION SELECT NULL,NULL FROM information_schema.tables", "; DROP TABLE x", " AND SLEEP(5)", " OR 'a'='a'"}
		for _, dialect := range benchcorpus.Dialects() {
			for i, st := range corpus.RealWorld(dialect) {
				if i%stride != 0 {
					continue
				}
				for j, suffix := range suffixes {
					t.Run(fmt.Sprintf("%s/%d/%d", dialect, i, j), func(t *testing.T) {
						n, ref := parseCompare(t, st.SQL+suffix, keywords.SQLDialect(dialect), false)
						total += n
						referenceTotal += ref
					})
				}
			}
		}
		if total == 0 || referenceTotal == 0 {
			t.Fatalf("realworld suffix matrix is vacuous: Scan findings=%d reference findings=%d", total, referenceTotal)
		}
	})
	t.Run("targeted", func(t *testing.T) {
		for _, tc := range scanWalkerTargetCases() {
			t.Run(tc.name, func(t *testing.T) { parseCompare(t, tc.sql, tc.dialect, true) })
		}
		t.Run("unsupported text", func(t *testing.T) {
			// The parser never constructs UnsupportedStatement; cover this legacy
			// node directly, as TestScan_RawStatementNodeTypes does.
			tree := &ast.AST{Statements: []ast.Statement{&ast.UnsupportedStatement{RawSQL: "SELECT pg_sleep(5)"}}}
			defer ast.ReleaseAST(tree)
			compare(t, tree, true)
		})
	})
}
