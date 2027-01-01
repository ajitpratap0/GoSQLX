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

package cmd

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/security"
)

// SQLAnalyzer provides deep AST-based analysis of SQL queries
type SQLAnalyzer struct {
	// Unified analysis results
	Issues            []AnalysisIssue
	ComplexityMetrics ComplexityMetrics

	// Score tracking
	SecurityScore    int
	PerformanceScore int

	// AST traversal state
	currentDepth      int
	maxDepth          int
	joinCount         int
	subqueryCount     int
	functionCount     int
	hasCartesian      bool
	hasSelectStar     bool
	hasLiteralInWhere bool

	// focus limits the issues, recommendations and overall score to some
	// parts of the report; the zero value means all of them.
	focus analysisFocus
}

// NewSQLAnalyzer creates a new AST-based SQL analyzer
func NewSQLAnalyzer() *SQLAnalyzer {
	return &SQLAnalyzer{
		Issues:           make([]AnalysisIssue, 0),
		SecurityScore:    100,
		PerformanceScore: 100,
	}
}

// Analyze performs comprehensive AST-based analysis
func (a *SQLAnalyzer) Analyze(astObj *ast.AST, sqlArgs ...string) (*AnalysisReport, error) {
	// Extract optional SQL string for query metadata
	sql := ""
	if len(sqlArgs) > 0 {
		sql = sqlArgs[0]
	}

	// Reset analyzer state
	a.reset()
	if a.focus == (analysisFocus{}) {
		a.focus = fullAnalysis
	}

	// Traverse AST using visitor pattern
	for _, stmt := range astObj.Statements {
		if err := ast.Walk(a, stmt); err != nil {
			return nil, fmt.Errorf("AST traversal failed: %w", err)
		}
	}

	// Run security scanner for injection patterns (tautologies, UNION-based, time-based, etc.)
	securityScanner := security.NewScanner()
	securityResult := mergeSecurityFindings(securityScanner.ScanSQL(sql), securityScanner.Scan(astObj))
	a.convertSecurityFindings(securityResult)

	// Calculate final metrics and scores
	a.calculateComplexityMetrics()
	a.calculateScores()

	a.Issues = a.focus.keep(a.Issues)

	// Generate recommendations
	recommendations := a.generateRecommendations()

	// Count issues by severity
	critical, high, medium, low := CountIssuesBySeverity(a.Issues)

	// Calculate final scores
	securityScore := a.calculateSecurityScore()
	overallScore := a.calculateOverallScore()

	// Build query metadata
	queryInfo := a.buildQueryInfo(astObj, sql)

	return &AnalysisReport{
		Timestamp:         time.Now(),
		Version:           "2.0.0-unified",
		Query:             queryInfo,
		Issues:            a.Issues,
		ComplexityMetrics: a.ComplexityMetrics,
		SecurityScore:     securityScore,
		PerformanceScore:  a.PerformanceScore,
		OverallScore:      overallScore,
		Grade:             CalculateGrade(overallScore),
		TotalIssues:       len(a.Issues),
		CriticalIssues:    critical,
		HighIssues:        high,
		MediumIssues:      medium,
		LowIssues:         low,
		Recommendations:   recommendations,
	}, nil
}

// Visit implements ast.Visitor interface for AST traversal
func (a *SQLAnalyzer) Visit(node ast.Node) (ast.Visitor, error) {
	if node == nil {
		// End of traversal for this branch
		a.currentDepth--
		return nil, nil
	}

	// Track nesting depth
	a.currentDepth++
	if a.currentDepth > a.maxDepth {
		a.maxDepth = a.currentDepth
	}

	// Analyze specific node types
	switch n := node.(type) {
	case *ast.SelectStatement:
		a.analyzeSelectStatement(n)
	case *ast.InsertStatement:
		a.analyzeInsertStatement(n)
	case *ast.UpdateStatement:
		a.analyzeUpdateStatement(n)
	case *ast.DeleteStatement:
		a.analyzeDeleteStatement(n)
	case *ast.JoinClause:
		a.analyzeJoinClause(n)
	case *ast.BinaryExpression:
		a.analyzeBinaryExpression(n)
	case *ast.FunctionCall:
		a.analyzeFunctionCall(n)
	case *ast.Identifier:
		a.analyzeIdentifier(n)
	case *ast.LiteralValue:
		a.analyzeLiteralValue(n)
	}

	// Continue traversal
	return a, nil
}

// analyzeSelectStatement analyzes SELECT statements for issues
func (a *SQLAnalyzer) analyzeSelectStatement(stmt *ast.SelectStatement) {
	// Check for SELECT *
	for _, col := range stmt.Columns {
		if id, ok := col.(*ast.Identifier); ok && id.Name == "*" {
			a.hasSelectStar = true
			a.addPerformanceIssue("SELECT_STAR", "MEDIUM",
				"SELECT * can be inefficient and may break if table schema changes",
				"performance", "Specify explicit column names instead of SELECT *")
		}
	}

	// Analyze FROM clause. A comma-separated table function (UNNEST, JSON_TABLE,
	// json_each, FLATTEN) or LATERAL subquery is evaluated once per row of the
	// tables before it, so it does not form a cartesian product.
	if countCartesianSources(stmt.From) > 1 {
		// Multiple tables in FROM without explicit JOIN
		a.hasCartesian = true
		a.addPerformanceIssue("CARTESIAN_PRODUCT", "HIGH",
			"Multiple tables in FROM clause may cause cartesian product",
			"performance", "Use explicit JOIN syntax instead of comma-separated tables")
	}

	// Check for missing WHERE clause on large table operations
	if stmt.Where == nil && len(stmt.From) > 0 {
		a.addPerformanceIssue("MISSING_WHERE", "MEDIUM",
			"SELECT without WHERE clause may scan entire table",
			"performance", "Add WHERE clause to limit result set")
	}

	// Analyze subqueries
	if len(stmt.From) > 0 {
		a.subqueryCount++
	}
}

// countCartesianSources counts the FROM entries that are joined by a comma
// without a correlation: everything except table functions and LATERAL
// subqueries, which read the entries before them.
func countCartesianSources(from []ast.TableReference) int {
	n := 0
	for i := range from {
		if from[i].TableFunc != nil || from[i].Lateral {
			continue
		}
		n++
	}
	return n
}

// analyzeInsertStatement analyzes INSERT statements
func (a *SQLAnalyzer) analyzeInsertStatement(stmt *ast.InsertStatement) {
	// Check for INSERT without explicit columns
	if len(stmt.Columns) == 0 && len(stmt.Values) > 0 {
		a.addSecurityIssue("INSERT_WITHOUT_COLUMNS", "MEDIUM",
			"INSERT without explicit columns is brittle and error-prone",
			"Always specify column names in INSERT statements")
	}

	// Check for bulk operations without transaction
	if len(stmt.Values) > 100 {
		a.addPerformanceIssue("BULK_INSERT", "LOW",
			"Large INSERT operations should use batch processing",
			"performance", "Consider using batch INSERT or COPY operations")
	}
}

// analyzeUpdateStatement analyzes UPDATE statements
func (a *SQLAnalyzer) analyzeUpdateStatement(stmt *ast.UpdateStatement) {
	// Check for UPDATE without WHERE clause
	if stmt.Where == nil {
		a.addSecurityIssue("UPDATE_WITHOUT_WHERE", "CRITICAL",
			"UPDATE without WHERE clause will modify all rows in table",
			"Always include WHERE clause in UPDATE statements")
	}
}

// analyzeDeleteStatement analyzes DELETE statements
func (a *SQLAnalyzer) analyzeDeleteStatement(stmt *ast.DeleteStatement) {
	// DELETE HISTORY removes system-versioned history rows, selected by
	// BEFORE SYSTEM_TIME or all of them by design; a WHERE clause does not
	// exist for it.
	if isDeleteHistory(stmt) {
		return
	}
	// Check for DELETE without WHERE clause
	if stmt.Where == nil {
		a.addSecurityIssue("DELETE_WITHOUT_WHERE", "CRITICAL",
			"DELETE without WHERE clause will remove all rows from table",
			"Always include WHERE clause in DELETE statements")
	}
}

// isDeleteHistory reports MariaDB's DELETE HISTORY FROM t [BEFORE SYSTEM_TIME ...].
func isDeleteHistory(stmt *ast.DeleteStatement) bool {
	if stmt.BeforeSystemTime != nil {
		return true
	}
	x := stmt.Extras
	return x != nil && (x.History != nil || slices.Contains(x.Modifiers, "HISTORY"))
}

// joinNeedsCondition reports whether a join without ON or USING is a mistake:
// NATURAL joins match columns by name, APPLY and joins to a table function or
// LATERAL subquery are correlated, and none of them has a join condition.
func joinNeedsCondition(join *ast.JoinClause) bool {
	if join.Condition != nil || len(join.Using) != 0 {
		return false
	}
	if strings.HasPrefix(join.Type, "NATURAL") || strings.Contains(join.Type, "APPLY") {
		return false
	}
	return join.Right.TableFunc == nil && !join.Right.Lateral
}

// analyzeJoinClause analyzes JOIN operations
func (a *SQLAnalyzer) analyzeJoinClause(join *ast.JoinClause) {
	a.joinCount++

	// Check for JOIN without a condition (ON or USING; NATURAL, APPLY and
	// correlated table-function joins have none by definition)
	if joinNeedsCondition(join) {
		a.hasCartesian = true
		a.addPerformanceIssue("JOIN_WITHOUT_CONDITION", "HIGH",
			"JOIN without ON condition creates cartesian product",
			"performance", "Add explicit ON condition to JOIN clause")
	}

	// Analyze JOIN complexity
	if a.joinCount > 5 {
		a.addPerformanceIssue("COMPLEX_JOIN", "MEDIUM",
			fmt.Sprintf("Query has %d JOINs, which may impact performance", a.joinCount),
			"performance", "Consider denormalizing data or using materialized views")
	}
}

// analyzeBinaryExpression analyzes binary expressions (comparisons, etc.)
func (a *SQLAnalyzer) analyzeBinaryExpression(expr *ast.BinaryExpression) {
	// Check for literal values in WHERE clause (potential SQL injection)
	if lit, ok := expr.Right.(*ast.LiteralValue); ok {
		if lit.Type == "STRING" {
			a.hasLiteralInWhere = true
			a.addSecurityIssue("LITERAL_IN_WHERE", "MEDIUM",
				"Literal values in WHERE clause may indicate SQL injection vulnerability",
				"Use parameterized queries instead of string literals")
		}
	}

	// Check for function calls on left side of comparison
	if _, ok := expr.Left.(*ast.FunctionCall); ok {
		a.addPerformanceIssue("FUNCTION_IN_WHERE", "MEDIUM",
			"Function calls in WHERE clause prevent index usage",
			"performance", "Avoid functions on indexed columns in WHERE clause")
	}
}

// analyzeFunctionCall analyzes function calls
func (a *SQLAnalyzer) analyzeFunctionCall(fn *ast.FunctionCall) {
	a.functionCount++

	// Check for potentially expensive functions
	expensiveFunctions := map[string]bool{
		"SUBSTRING": true, "UPPER": true, "LOWER": true,
		"CONCAT": true, "REGEXP": true, "MD5": true,
	}

	if expensiveFunctions[strings.ToUpper(fn.Name)] {
		a.addPerformanceIssue("EXPENSIVE_FUNCTION", "LOW",
			fmt.Sprintf("Function %s may be expensive in large result sets", fn.Name),
			"performance", "Consider precalculating values or using indexes")
	}

	// Analyze window functions
	if fn.Over != nil {
		a.addPerformanceIssue("WINDOW_FUNCTION", "LOW",
			"Window functions can be resource intensive",
			"performance", "Ensure proper indexing for window function performance")
	}
}

// analyzeIdentifier analyzes identifiers
func (a *SQLAnalyzer) analyzeIdentifier(id *ast.Identifier) {
	// Check for unqualified column names in multi-table queries
	if id.Table == "" && a.joinCount > 0 {
		a.addPerformanceIssue("UNQUALIFIED_COLUMN", "LOW",
			"Unqualified column names in multi-table queries can be ambiguous",
			"performance", "Use table aliases to qualify column names")
	}
}

// analyzeLiteralValue analyzes literal values
func (a *SQLAnalyzer) analyzeLiteralValue(lit *ast.LiteralValue) {
	// Check for very large literals that might indicate hardcoded data
	if lit.Type == "STRING" {
		if str, ok := lit.Value.(string); ok && len(str) > 1000 {
			a.addPerformanceIssue("LARGE_LITERAL", "LOW",
				"Very large string literals may indicate hardcoded data",
				"performance", "Consider storing large data separately and referencing by ID")
		}
	}
}

// Helper methods for adding issues using the unified system
func (a *SQLAnalyzer) addSecurityIssue(issueType, severity, description, suggestion string) {
	var sev IssueSeverity
	switch strings.ToLower(severity) {
	case "critical":
		sev = IssueSeverityCritical
	case "high":
		sev = IssueSeverityHigh
	case "medium":
		sev = IssueSeverityMedium
	case "low":
		sev = IssueSeverityLow
	default:
		sev = IssueSeverityMedium
	}

	issue := NewIssue(issueType, IssueCategorySecurity, sev).
		WithDescription(description).
		WithSuggestion(suggestion).
		Build()

	a.Issues = append(a.Issues, issue)
	a.adjustSecurityScore(sev)
}

func (a *SQLAnalyzer) addPerformanceIssue(issueType, severity, description, impact, suggestion string) {
	var sev IssueSeverity
	switch strings.ToLower(severity) {
	case "critical":
		sev = IssueSeverityCritical
	case "high":
		sev = IssueSeverityHigh
	case "medium":
		sev = IssueSeverityMedium
	case "low":
		sev = IssueSeverityLow
	default:
		sev = IssueSeverityMedium
	}

	issue := NewIssue(issueType, IssueCategoryPerformance, sev).
		WithDescription(description).
		WithImpact(impact).
		WithSuggestion(suggestion).
		Build()

	a.Issues = append(a.Issues, issue)
	a.adjustPerformanceScore(sev)
}

func (a *SQLAnalyzer) adjustSecurityScore(severity IssueSeverity) {
	switch severity {
	case IssueSeverityCritical:
		a.SecurityScore -= 30
	case IssueSeverityHigh:
		a.SecurityScore -= 20
	case IssueSeverityMedium:
		a.SecurityScore -= 10
	case IssueSeverityLow:
		a.SecurityScore -= 5
	}
	if a.SecurityScore < 0 {
		a.SecurityScore = 0
	}
}

func (a *SQLAnalyzer) adjustPerformanceScore(severity IssueSeverity) {
	switch severity {
	case IssueSeverityCritical:
		a.PerformanceScore -= 25
	case IssueSeverityHigh:
		a.PerformanceScore -= 15
	case IssueSeverityMedium:
		a.PerformanceScore -= 10
	case IssueSeverityLow:
		a.PerformanceScore -= 5
	}

	if a.PerformanceScore < 0 {
		a.PerformanceScore = 0
	}
}

// calculateComplexityMetrics calculates complexity metrics
func (a *SQLAnalyzer) calculateComplexityMetrics() {
	// Cyclomatic complexity based on conditions and branches
	cyclomaticComplexity := 1 + len(a.Issues)

	// Overall complexity calculation
	complexityScore := float64(a.maxDepth)*2.0 +
		float64(a.joinCount)*1.5 +
		float64(a.subqueryCount)*3.0 +
		float64(a.functionCount)*0.5

	var complexityLevel string
	switch {
	case complexityScore < 5:
		complexityLevel = "LOW"
	case complexityScore < 15:
		complexityLevel = "MEDIUM"
	case complexityScore < 30:
		complexityLevel = "HIGH"
	default:
		complexityLevel = "VERY_HIGH"
	}

	a.ComplexityMetrics = ComplexityMetrics{
		CyclomaticComplexity: cyclomaticComplexity,
		NestingDepth:         a.maxDepth,
		JoinComplexity:       a.joinCount,
		SubqueryDepth:        a.subqueryCount,
		FunctionCount:        a.functionCount,
		OverallComplexity:    complexityLevel,
		ComplexityScore:      complexityScore,
	}
}

// calculateScores calculates final analysis scores
func (a *SQLAnalyzer) calculateScores() {
	// Performance score is already calculated during issue detection
}

// calculateSecurityScore calculates security score based on issues
func (a *SQLAnalyzer) calculateSecurityScore() int {
	return CalculateScoreFromIssues(a.Issues, IssueCategorySecurity)
}

// calculateOverallScore calculates overall analysis score
func (a *SQLAnalyzer) calculateOverallScore() int {
	securityScore := a.calculateSecurityScore()
	performanceScore := a.PerformanceScore

	// Weight: 40% security, 40% performance, 20% complexity
	complexityPenalty := int(a.ComplexityMetrics.ComplexityScore * 2)
	complexityScore := max(100-complexityPenalty, 0)

	// The weights of the parts in focus are scaled up to 100.
	total, weights := 0, 0
	add := func(inFocus bool, score, weight int) {
		if inFocus {
			total += score * weight
			weights += weight
		}
	}
	add(a.focus.security, securityScore, 40)
	add(a.focus.performance, performanceScore, 40)
	add(a.focus.complexity, complexityScore, 20)
	return total / weights
}

// generateRecommendations generates actionable recommendations
func (a *SQLAnalyzer) generateRecommendations() []string {
	var recommendations []string

	// Get security issues
	securityIssues := 0
	performanceIssues := 0
	for _, issue := range a.Issues {
		switch issue.Category {
		case IssueCategorySecurity:
			securityIssues++
		case IssueCategoryPerformance:
			performanceIssues++
		}
	}

	// Security recommendations
	if securityIssues > 0 {
		recommendations = append(recommendations, "Review and fix security vulnerabilities before production deployment")
	}

	// Performance recommendations
	if a.focus.performance && a.PerformanceScore < 70 {
		recommendations = append(recommendations, "Consider query optimization techniques to improve performance")
	}

	if a.focus.performance && a.hasSelectStar {
		recommendations = append(recommendations, "Replace SELECT * with explicit column lists")
	}

	if a.focus.performance && a.hasCartesian {
		recommendations = append(recommendations, "Review JOIN conditions to avoid cartesian products")
	}

	if a.focus.performance && a.joinCount > 3 {
		recommendations = append(recommendations, "Consider denormalization or materialized views for complex JOINs")
	}

	// Complexity recommendations
	if a.focus.complexity && (a.ComplexityMetrics.OverallComplexity == "HIGH" || a.ComplexityMetrics.OverallComplexity == "VERY_HIGH") {
		recommendations = append(recommendations, "Break down complex queries into simpler components")
	}

	if len(recommendations) == 0 {
		if a.focus == fullAnalysis {
			recommendations = append(recommendations, "Query follows good SQL practices")
		} else {
			recommendations = append(recommendations, "Nothing to improve in the selected parts of the analysis")
		}
	}

	return recommendations
}

// buildQueryInfo constructs query metadata from the AST
func (a *SQLAnalyzer) buildQueryInfo(astObj *ast.AST, sql string) QueryInfo {
	stmtTypes := make([]string, 0, len(astObj.Statements))

	for _, stmt := range astObj.Statements {
		switch stmt.(type) {
		case *ast.BatchSeparator:
			// A GO line is a client directive, not a statement.
			continue
		case *ast.SelectStatement:
			stmtTypes = append(stmtTypes, "SELECT")
		case *ast.InsertStatement:
			stmtTypes = append(stmtTypes, "INSERT")
		case *ast.UpdateStatement:
			stmtTypes = append(stmtTypes, "UPDATE")
		case *ast.DeleteStatement:
			stmtTypes = append(stmtTypes, "DELETE")
		case *ast.CreateTableStatement:
			stmtTypes = append(stmtTypes, "CREATE TABLE")
		case *ast.CreateIndexStatement:
			stmtTypes = append(stmtTypes, "CREATE INDEX")
		case *ast.AlterTableStatement: //nolint:staticcheck // AlterTableStatement kept for backward compatibility
			stmtTypes = append(stmtTypes, "ALTER TABLE")
		default:
			stmtTypes = append(stmtTypes, "OTHER")
		}
	}

	size := len(sql)
	lines := 1
	if size > 0 {
		lines = strings.Count(sql, "\n") + 1
	}

	return QueryInfo{
		Size:           size,
		Lines:          lines,
		StatementCount: len(stmtTypes),
		StatementTypes: stmtTypes,
	}
}

// reset resets analyzer state for new analysis
func (a *SQLAnalyzer) reset() {
	a.Issues = a.Issues[:0]
	a.SecurityScore = 100
	a.PerformanceScore = 100
	a.currentDepth = 0
	a.maxDepth = 0
	a.joinCount = 0
	a.subqueryCount = 0
	a.functionCount = 0
	a.hasCartesian = false
	a.hasSelectStar = false
	a.hasLiteralInWhere = false
}

// convertSecurityFindings converts security scanner findings to unified AnalysisIssue format
func (a *SQLAnalyzer) convertSecurityFindings(result *security.ScanResult) {
	for _, finding := range result.Findings {
		// Map security severity to analysis severity
		var sev IssueSeverity
		switch finding.Severity {
		case security.SeverityCritical:
			sev = IssueSeverityCritical
		case security.SeverityHigh:
			sev = IssueSeverityHigh
		case security.SeverityMedium:
			sev = IssueSeverityMedium
		case security.SeverityLow:
			sev = IssueSeverityLow
		default:
			sev = IssueSeverityMedium
		}

		// Create issue from security finding
		builder := NewIssue(string(finding.Pattern), IssueCategorySecurity, sev).
			WithDescription(finding.Description).
			WithSuggestion(finding.Suggestion)
		if finding.Line > 0 {
			builder = builder.WithPosition(finding.Line, finding.Column)
		}
		issue := builder.Build()

		// Add risk as impact if available
		if finding.Risk != "" {
			issue.Impact = finding.Risk
		}

		a.Issues = append(a.Issues, issue)
		a.adjustSecurityScore(sev)
	}
}

// mergeSecurityFindings combines scan results, preserving distinct descriptions
// while avoiding duplicate reports from the scan paths. Pass the raw-text scan
// first: its positions point at the offending token, the AST scan's at the
// enclosing node. A finding is dropped only when an earlier result already
// reported the same finding as many times, so two identical findings at
// different locations in one statement both survive.
func mergeSecurityFindings(results ...*security.ScanResult) *security.ScanResult {
	merged := &security.ScanResult{}
	type findingKey struct {
		pattern     security.PatternType
		severity    security.Severity
		description string
	}
	seen := make(map[findingKey]int)
	for _, result := range results {
		local := make(map[findingKey]int)
		for _, finding := range result.Findings {
			key := findingKey{finding.Pattern, finding.Severity, finding.Description}
			if finding.Pattern == security.PatternStackedQuery {
				// Each scan path reports at most one stacked statement per
				// input, with its own wording; the two describe one finding.
				key.description = ""
			}
			local[key]++
			if local[key] <= seen[key] {
				continue
			}
			merged.Findings = append(merged.Findings, finding)
			merged.TotalCount++
			switch finding.Severity {
			case security.SeverityCritical:
				merged.CriticalCount++
			case security.SeverityHigh:
				merged.HighCount++
			case security.SeverityMedium:
				merged.MediumCount++
			case security.SeverityLow:
				merged.LowCount++
			}
		}
		for k, n := range local {
			if n > seen[k] {
				seen[k] = n
			}
		}
	}
	return merged
}
