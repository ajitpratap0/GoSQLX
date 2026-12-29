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

// Package security provides SQL injection detection and security scanning for GoSQLX.
//
// The primary entry points are NewScanner (creates a scanner that reports all severity
// levels), NewScannerWithSeverity (creates a scanner filtered to a minimum severity),
// Scanner.Scan (analyzes a parsed *ast.AST via deep tree traversal), and Scanner.ScanSQL
// (analyzes a raw SQL string by tokenizing it). Both methods apply the same rules and return a
// *ScanResult containing all Findings with severity, pattern type, risk description, and
// remediation suggestions, plus summary counts accessible via HasCritical(),
// HasHighOrAbove(), and IsClean().
//
// # Overview
//
// The security scanner performs static analysis on SQL to detect potential
// injection attacks and unsafe patterns. Scan walks the AST; ScanSQL tokenizes
// the text (strings, comments, quoted identifiers and dollar quotes are skipped
// by a lexer, so their contents never match) and folds constant predicates.
// The time-delay, out-of-band and dangerous-function function names are also
// matched by a literal-prefiltered pattern set. Every Finding carries a 1-based
// Line and Column.
//
// # Pattern Detection
//
// The scanner detects 8 types of SQL injection patterns:
//
//   - TAUTOLOGY: A constant-true predicate (1=1, 2>1, 'a'='a', TRUE, 'x' LIKE 'x',
//     1 BETWEEN 0 AND 2, 1 IN (1), col = col, or a NOT or AND of constants)
//     joined by OR (CRITICAL), the whole WHERE or HAVING condition, or AND-ed
//     after another term (id = 1 AND 1=1, MEDIUM). A leading WHERE 1=1 AND ...,
//     assignments such as SET c = c + 1, and JOIN ... ON 1=1 are not reported
//   - COMMENT_BYPASS: A comment that truncates a statement mid-clause or follows a
//     quote with no space; a comment after a complete statement is not reported
//   - UNION_BASED: UNION SELECT with an injection fingerprint (NULL padding, a system
//     catalog, server metadata, a column-count probe or a credential column); a plain
//     UNION or recursive CTE is not reported
//   - STACKED_QUERY: A dangerous statement after ";" (DROP, DELETE, TRUNCATE, UPDATE,
//     INSERT, ALTER, EXEC, EXECUTE, COPY, SYSTEM, UNLOAD, EXPORT, ATTACH, PRAGMA,
//     CREATE ROLE, USER or LOGIN); BEGIN...END, procedure and trigger bodies are
//     one statement
//   - TIME_BASED: Time delay functions (SLEEP, WAITFOR, pg_sleep) for blind injection
//   - OUT_OF_BAND: External data exfiltration (xp_cmdshell, LOAD_FILE, UTL_HTTP)
//   - DANGEROUS_FUNCTION: Dynamic SQL execution (EXEC, sp_executesql, PREPARE FROM)
//   - BOOLEAN_BASED: Conditional logic exploitation for data extraction
//
// # Severity Levels
//
// Each finding is assigned one of four severity levels:
//
//   - CRITICAL: Definite injection pattern detected (e.g., OR 1=1 --)
//   - HIGH: Highly suspicious patterns requiring immediate review
//   - MEDIUM: Potentially unsafe patterns that need investigation
//   - LOW: Informational findings and best practice violations
//
// # Basic Usage
//
// AST-based scanning:
//
//	import (
//	    "github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
//	    "github.com/ajitpratap0/GoSQLX/pkg/sql/security"
//	)
//
//	// Parse SQL into AST
//	ast, err := parser.Parse(tokens)
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	// Scan for security issues
//	scanner := security.NewScanner()
//	results := scanner.Scan(ast)
//
//	// Review findings
//	for _, finding := range results.Findings {
//	    fmt.Printf("[%s] %s: %s\n",
//	        finding.Severity,
//	        finding.Pattern,
//	        finding.Description)
//	}
//
// Raw SQL scanning:
//
//	scanner := security.NewScanner()
//	results := scanner.ScanSQL("SELECT * FROM users WHERE id = 1 OR 1=1 --")
//
//	if results.HasCritical() {
//	    fmt.Println("CRITICAL security issues found!")
//	    for _, f := range results.Findings {
//	        fmt.Printf("  - %s: %s\n", f.Pattern, f.Description)
//	        fmt.Printf("    Risk: %s\n", f.Risk)
//	        fmt.Printf("    Suggestion: %s\n", f.Suggestion)
//	    }
//	}
//
// # Filtering by Severity
//
// Filter findings by minimum severity level:
//
//	// Only report HIGH and CRITICAL findings
//	scanner, err := security.NewScannerWithSeverity(security.SeverityHigh)
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	results := scanner.Scan(ast)
//	fmt.Printf("Found %d high-severity issues\n", results.HighCount + results.CriticalCount)
//
// # Scan Results
//
// The ScanResult structure provides comprehensive information:
//
//	results := scanner.Scan(ast)
//
//	fmt.Printf("Total findings: %d\n", results.TotalCount)
//	fmt.Printf("Critical: %d, High: %d, Medium: %d, Low: %d\n",
//	    results.CriticalCount,
//	    results.HighCount,
//	    results.MediumCount,
//	    results.LowCount)
//
//	// Check severity thresholds
//	if results.IsClean() {
//	    fmt.Println("No security issues detected")
//	}
//
//	if results.HasHighOrAbove() {
//	    fmt.Println("High-priority security issues require attention")
//	}
//
// # Finding Details
//
// Each Finding contains detailed information:
//
//	for _, finding := range results.Findings {
//	    fmt.Printf("Pattern: %s\n", finding.Pattern)      // Pattern type
//	    fmt.Printf("Severity: %s\n", finding.Severity)    // Risk level
//	    fmt.Printf("Description: %s\n", finding.Description) // What was found
//	    fmt.Printf("Risk: %s\n", finding.Risk)           // Security impact
//	    fmt.Printf("Suggestion: %s\n", finding.Suggestion) // Remediation advice
//	    if finding.Line > 0 {
//	        fmt.Printf("Location: Line %d, Column %d\n", finding.Line, finding.Column)
//	    }
//	}
//
// # Performance Considerations
//
// ScanSQL lexes each interpretation of the input once into a pooled token buffer.
// The function-name pattern groups (time delay, out-of-band, dangerous function)
// are pre-compiled at package load and use derived literal filters checked with
// one case-fold-aware automaton pass per input, so clean input rarely reaches the
// regex engine. Scanning is thread-safe and suitable for concurrent use.
//
// # Production Integration
//
// Example CI/CD integration:
//
//	scanner := security.NewScanner()
//	results := scanner.ScanSQL(userProvidedSQL)
//
//	if results.HasCritical() {
//	    // Block deployment
//	    log.Fatal("CRITICAL security vulnerabilities detected")
//	}
//
//	if results.HasHighOrAbove() {
//	    // Require security review
//	    fmt.Println("WARNING: High-severity security issues require review")
//	}
//
// # Pattern Examples
//
// TAUTOLOGY detection:
//
//	"SELECT * FROM users WHERE username='admin' OR 1=1 --"
//	→ CRITICAL: Always-true condition detected
//
// UNION_BASED detection:
//
//	"SELECT name FROM products UNION SELECT password FROM users"
//	→ CRITICAL: UNION-based data extraction
//
// TIME_BASED detection:
//
//	"SELECT * FROM orders WHERE id=1 AND SLEEP(5)"
//	→ HIGH: Time-based blind injection
//
// STACKED_QUERY detection:
//
//	"SELECT * FROM users; DROP TABLE users --"
//	→ CRITICAL: Stacked query with destructive operation
//
// # Version
//
// This package is part of GoSQLX v1.6.0 and is production-ready for enterprise use.
package security

import (
	"fmt"
	"math/bits"
	"sync"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// Severity represents the severity level of a security finding.
// It is used to categorize the risk and priority of detected vulnerabilities.
type Severity string

const (
	// SeverityCritical indicates definite injection (e.g., OR 1=1 --)
	SeverityCritical Severity = "CRITICAL"
	// SeverityHigh indicates likely injection (suspicious patterns)
	SeverityHigh Severity = "HIGH"
	// SeverityMedium indicates potentially unsafe patterns (needs review)
	SeverityMedium Severity = "MEDIUM"
	// SeverityLow indicates informational findings
	SeverityLow Severity = "LOW"
)

// severityOrder maps severity levels to numeric values for comparison.
// Unknown severities default to highest priority (included in all scans).
var severityOrder = map[Severity]int{
	SeverityLow:      0,
	SeverityMedium:   1,
	SeverityHigh:     2,
	SeverityCritical: 3,
}

// patternGroup is the set of regexes for one PatternType together with the
// severity, risk and suggestion reported for any of them.
type patternGroup struct {
	patterns   []compiledPattern
	severity   Severity
	risk       string
	suggestion string
}

// Pattern tables and the literal matchers are initialized together and read-only
// afterwards, so concurrent scans share no mutable state. Tautologies, UNION,
// comments and stacked statements are not regex patterns: they are decided on
// tokens by textscan.go.
var (
	patternsOnce   sync.Once
	literalMatcher *litMatcher
	regexGroups    map[PatternType]*patternGroup

	// wordPatterns lists every group's patterns in report order. wordMatcher
	// finds their leading words, and wordUsers maps a word's literal id to
	// the bit set of patterns (indices into wordPatterns) that start with it.
	wordPatterns []groupPattern
	wordMatcher  *litMatcher
	wordUsers    []patternMask
)

// groupPattern is one pattern of a group with the PatternType it reports.
type groupPattern struct {
	*compiledPattern
	group       *patternGroup
	patternType PatternType
}

// patternMask is a set of indices into wordPatterns.
type patternMask uint32

const maxWordPatterns = 32

// patternGroupOrder is the order in which pattern findings are reported.
var patternGroupOrder = [...]PatternType{PatternTimeBased, PatternOutOfBand, PatternDangerousFunc}

func initPatterns() {
	initCompiledPatterns()
	var patterns []*compiledPattern
	for _, pt := range patternGroupOrder {
		group := regexGroups[pt]
		for i := range group.patterns {
			patterns = append(patterns, &group.patterns[i])
			wordPatterns = append(wordPatterns, groupPattern{&group.patterns[i], group, pt})
		}
	}
	// The token-analysis gate literals share the matcher, so finding them
	// costs nothing beyond the scan ScanSQL already does.
	patterns = append(patterns, gatePatterns()...)
	literalMatcher = buildLiteralMatcher(patterns)
	literalMatcher.markWords(gateWords())

	if len(wordPatterns) > maxWordPatterns {
		panic("security: more word patterns than patternMask holds")
	}
	var words []string
	ids := make(map[string]int)
	for i, p := range wordPatterns {
		id, ok := ids[p.word.word]
		if !ok {
			id = len(words)
			ids[p.word.word] = id
			words = append(words, p.word.word)
			wordUsers = append(wordUsers, 0)
		}
		wordUsers[id] |= 1 << i
	}
	wordMatcher = newLitMatcher(words)
}

// initCompiledPatterns initializes all regex patterns once at package level.
func initCompiledPatterns() {
	regexGroups = map[PatternType]*patternGroup{
		// Time-based blind injection functions
		PatternTimeBased: {
			patterns: []compiledPattern{
				wordPattern(tailParen, "SLEEP", ""),
				wordPattern(tailWord, "WAITFOR", "DELAY"),
				wordPattern(tailParen, "pg_sleep", ""),
				wordPattern(tailParen, "BENCHMARK", ""),
				wordPattern(tailParen, "DBMS_LOCK.SLEEP", ""),
			},
			severity:   SeverityHigh,
			risk:       "Time-based blind SQL injection",
			suggestion: "Review and sanitize SQL input",
		},

		// Out-of-band / dangerous functions. ClickHouse table functions
		// (FROM url(...), s3(...), remote(...)) and the functions in funcRules
		// are decided on tokens: only a non-literal location is a finding.
		PatternOutOfBand: {
			patterns: []compiledPattern{
				wordPattern(tailBoundary, "xp_cmdshell", ""),
				wordPattern(tailParen, "LOAD_FILE", ""),
				wordPattern(tailWord, "INTO", "OUTFILE"),
				wordPattern(tailWord, "INTO", "DUMPFILE"),
				wordPattern(tailBoundary, "UTL_HTTP", ""),
				wordPattern(tailBoundary, "DBMS_LDAP", ""),
				wordPattern(tailWord, "EXEC", "master"),
				wordPattern(tailBoundary, "sp_oacreate", ""),
			},
			severity:   SeverityCritical,
			risk:       "Out-of-band data exfiltration or command execution",
			suggestion: "Review and sanitize SQL input",
		},

		// Dangerous functions that might indicate injection
		PatternDangerousFunc: {
			patterns: []compiledPattern{
				wordPattern(tailParen, "EXEC", ""),
				wordPattern(tailWord, "EXECUTE", "IMMEDIATE"),
				wordPattern(tailBoundary, "sp_executesql", ""),
				wordPattern(tailNamedWord, "PREPARE", "FROM"),
			},
			severity:   SeverityMedium,
			risk:       "Dynamic SQL execution vulnerability",
			suggestion: "Review and sanitize SQL input",
		},
	}
}

// MaxScanInputSize matches tokenizer.MaxInputSize (10 MiB). Larger inputs are
// rejected with an unconditional CRITICAL finding before lexical processing or regex matching.
const MaxScanInputSize = 10 * 1024 * 1024

// System table prefixes for precise matching (avoids false positives)
var systemTablePrefixes = []string{
	"information_schema.",
	"sys.",
	"mysql.",
	"pg_catalog.",
	"pg_",
	"sqlite_",
	"system.",
	"master.dbo.",
	"msdb.",
	"tempdb.",
}

// Exact system table names
var systemTableNames = []string{
	"information_schema",
	"pg_catalog",
	"sys",
}

// PatternType categorizes the type of SQL injection pattern detected by the scanner.
// Each pattern type represents a specific attack vector or vulnerability class.
type PatternType string

const (
	// PatternInputTooLarge indicates input that was not scanned due to its size.
	PatternInputTooLarge PatternType = "INPUT_TOO_LARGE"

	// PatternTautology detects always-true conditions (1=1, 'a'='a') used to bypass authentication
	PatternTautology PatternType = "TAUTOLOGY"

	// PatternComment detects comment-based injection (--, /**/, #) to bypass validation
	PatternComment PatternType = "COMMENT_BYPASS"

	// PatternStackedQuery detects multiple statements with destructive operations (DROP, DELETE)
	PatternStackedQuery PatternType = "STACKED_QUERY"

	// PatternUnionBased detects UNION SELECT patterns for data extraction and schema enumeration
	PatternUnionBased PatternType = "UNION_BASED"

	// PatternUnionInjection detects UNION SELECT patterns with injection fingerprints (system
	// table access or NULL-column padding). This is a CRITICAL severity signal used by ScanSQL.
	PatternUnionInjection PatternType = "UNION_INJECTION"

	// PatternUnionGeneric detects any UNION SELECT pattern. HIGH severity - may be legitimate.
	// Used by ScanSQL to flag generic UNION SELECT for review.
	PatternUnionGeneric PatternType = "UNION_GENERIC"

	// PatternTimeBased detects time delay functions (SLEEP, WAITFOR, pg_sleep) for blind injection
	PatternTimeBased PatternType = "TIME_BASED"

	// PatternBooleanBased detects conditional logic exploitation for data extraction
	PatternBooleanBased PatternType = "BOOLEAN_BASED"

	// PatternOutOfBand detects external data exfiltration (xp_cmdshell, LOAD_FILE, UTL_HTTP)
	PatternOutOfBand PatternType = "OUT_OF_BAND"

	// PatternDangerousFunc detects dynamic SQL execution (EXEC, sp_executesql, PREPARE FROM)
	PatternDangerousFunc PatternType = "DANGEROUS_FUNCTION"
)

// Finding represents a single security finding from the scanner.
// It contains detailed information about a detected vulnerability including
// severity, pattern type, location, and remediation suggestions.
type Finding struct {
	// Severity indicates the risk level (CRITICAL, HIGH, MEDIUM, LOW)
	Severity Severity `json:"severity"`

	// Pattern indicates the type of injection pattern detected
	Pattern PatternType `json:"pattern"`

	// Description provides human-readable explanation of what was found
	Description string `json:"description"`

	// Risk describes the potential security impact
	Risk string `json:"risk"`

	// Line number where the issue was detected (if available)
	Line int `json:"line,omitempty"`

	// Column number where the issue was detected (if available)
	Column int `json:"column,omitempty"`

	// SQL contains the problematic SQL fragment (if available)
	SQL string `json:"sql,omitempty"`

	// Suggestion provides remediation advice
	Suggestion string `json:"suggestion,omitempty"`
}

// ScanResult contains all findings from a security scan along with summary statistics.
// Use the helper methods HasCritical(), HasHighOrAbove(), and IsClean() to
// quickly assess the scan results.
type ScanResult struct {
	// Findings contains all detected security issues
	Findings []Finding `json:"findings"`

	// TotalCount is the total number of findings across all severity levels
	TotalCount int `json:"total_count"`

	// CriticalCount is the number of CRITICAL severity findings
	CriticalCount int `json:"critical_count"`

	// HighCount is the number of HIGH severity findings
	HighCount int `json:"high_count"`

	// MediumCount is the number of MEDIUM severity findings
	MediumCount int `json:"medium_count"`

	// LowCount is the number of LOW severity findings
	LowCount int `json:"low_count"`
}

// Scanner performs security analysis on SQL ASTs and raw SQL strings.
// It detects SQL injection patterns using a combination of AST traversal,
// regex pattern matching, and heuristic analysis.
//
// Scanner is safe for concurrent use from multiple goroutines as it uses
// pre-compiled patterns and maintains no mutable state during scanning.
//
// Example usage:
//
//	scanner := security.NewScanner()
//	results := scanner.Scan(ast)
//	if results.HasCritical() {
//	    log.Fatal("Critical security issues detected")
//	}
type Scanner struct {
	// MinSeverity filters findings below this severity level.
	// Only findings with severity >= MinSeverity are included in results.
	MinSeverity Severity
}

// NewScanner creates a new security scanner with default settings.
// The default scanner reports all findings (MinSeverity = SeverityLow).
//
// The scanner is immediately ready to use and is safe for concurrent scanning
// from multiple goroutines.
//
// Example:
//
//	scanner := security.NewScanner()
//	results := scanner.Scan(ast)
func NewScanner() *Scanner {
	// Initialize package-level patterns once
	patternsOnce.Do(initPatterns)

	return &Scanner{
		MinSeverity: SeverityLow,
	}
}

// NewScannerWithSeverity creates a scanner filtering by minimum severity.
// Only findings at or above the specified severity level will be reported.
//
// Returns an error if the severity level is not recognized. Valid severity levels are:
// SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical.
//
// Example:
//
//	// Only report HIGH and CRITICAL findings
//	scanner, err := security.NewScannerWithSeverity(security.SeverityHigh)
//	if err != nil {
//	    log.Fatal(err)
//	}
//	results := scanner.Scan(ast)
func NewScannerWithSeverity(minSeverity Severity) (*Scanner, error) {
	// Validate severity
	if !isValidSeverity(minSeverity) {
		return nil, fmt.Errorf("invalid severity level: %s", minSeverity)
	}

	s := NewScanner()
	s.MinSeverity = minSeverity
	return s, nil
}

// isValidSeverity checks if a severity level is recognized.
func isValidSeverity(severity Severity) bool {
	_, exists := severityOrder[severity]
	return exists
}

// Scan analyzes a parsed SQL AST for SQL injection patterns and vulnerabilities.
// It performs deep traversal of the AST to detect suspicious patterns including
// tautologies, dangerous functions, UNION-based injection, and other attack vectors.
//
// The method is safe for concurrent use as it does not modify the Scanner state.
// Walk state is drawn from a pool and exclusively owned for each call.
//
// Returns a ScanResult containing all detected findings that meet the MinSeverity
// threshold, along with summary statistics by severity level.
//
// Example:
//
//	ast, err := parser.Parse(tokens)
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	scanner := security.NewScanner()
//	results := scanner.Scan(ast)
//
//	fmt.Printf("Found %d security issues\n", results.TotalCount)
//	for _, finding := range results.Findings {
//	    fmt.Printf("[%s] %s\n", finding.Severity, finding.Description)
//	}
func (s *Scanner) Scan(tree *ast.AST) *ScanResult {
	result := &ScanResult{
		Findings: make([]Finding, 0),
	}

	if tree == nil {
		return result
	}

	w := acquireScanWalker(s, result, tree)
	// scanWalker.Visit never returns an error, so the Walk result is ignored.
	_ = ast.Walk(w, tree)
	// release is deliberately not deferred: if the walk panics, the walker
	// (possibly holding dirty ancestor slots) is dropped instead of pooled.
	w.release()

	s.scanStacked(tree, result)

	// Update counts
	s.updateCounts(result)

	return result
}

// ScanSQL analyzes raw SQL string for injection patterns using regex-based detection.
// This method is useful for detecting patterns that might not be visible in the AST,
// such as SQL comments, or when you don't have a parsed AST available.
//
// The method uses pre-compiled regex patterns to detect:
//   - Comment-based injection (--, /**/, #)
//   - Time-based blind injection (SLEEP, WAITFOR, pg_sleep, BENCHMARK)
//   - Out-of-band data exfiltration (xp_cmdshell, LOAD_FILE, UTL_HTTP,
//     ClickHouse FROM url/file/remote/s3/... table functions)
//   - Dangerous functions (EXEC, sp_executesql, PREPARE FROM)
//   - UNION-based injection (UNION SELECT, information_schema)
//   - Stacked query injection (semicolon-separated destructive statements)
//
// The method is safe for concurrent use.
//
// Example:
//
//	scanner := security.NewScanner()
//	results := scanner.ScanSQL("SELECT * FROM users WHERE id = 1 OR 1=1 --")
//
//	if results.HasCritical() {
//	    fmt.Println("CRITICAL security issue detected!")
//	    for _, finding := range results.Findings {
//	        fmt.Printf("  %s: %s\n", finding.Pattern, finding.Description)
//	    }
//	}
func (s *Scanner) ScanSQL(sql string) *ScanResult {
	return s.scanSQL(sql, true)
}

// scanSQL implements ScanSQL. With prefilter set, each pattern is skipped when
// the case-folded input lacks one of the literals every match must contain, and
// the rest are matched by their hand-written verifiers. With prefilter unset
// every regex runs; tests use that path as the reference implementation to
// prove the prefilters and verifiers never change findings.
func (s *Scanner) scanSQL(sql string, prefilter bool) *ScanResult {
	result := &ScanResult{
		Findings: make([]Finding, 0),
	}

	if len(sql) > MaxScanInputSize {
		result.Findings = append(result.Findings, Finding{
			Severity:    SeverityCritical,
			Pattern:     PatternInputTooLarge,
			Description: fmt.Sprintf("input exceeds maximum scannable size (%d bytes > %d bytes); not scanned", len(sql), MaxScanInputSize),
			Risk:        "SQL could not be checked for injection",
			Suggestion:  "Reject oversized SQL or reduce it below the scanning limit",
		})
		s.updateCounts(result)
		return result
	}

	// Blank dollar-quoted string content to prevent false positives. Every
	// transformation of the text keeps its length, so offsets in any view are
	// offsets in the caller's SQL.
	orig := sql
	sql = stripDollarQuotedStrings(sql)

	// Scan the stripped input once; the zero value disables filters and guards.
	var pf scanPrefilter
	var words wordEnds
	if prefilter {
		patternsOnce.Do(initPatterns)
		pf = scanPrefilter{on: true, present: literalMatcher.scan(sql, &words)}
	}

	// Normalized views only add matches: comments are blanked under each
	// dialect's rules. The raw text is always views[0].
	views := append([]string{sql}, commentViews(sql)...)

	// Tautologies, UNION fingerprints, comment truncation, stacked statements
	// and dangerous functions are decided on tokens, in every view and under
	// each string-escape interpretation.
	// With the prefilter on, texts that hold none of the literals any token
	// check needs skip the analysis (needsTextAnalysis), and so do comment views
	// that lex to the raw text's tokens. The reference path runs everything, so
	// the equivalence tests prove neither shortcut drops a finding.
	if !pf.on || needsTextAnalysis(sql, pf.present, &words) {
		sink := getSink(orig)
		analyzeText(sql, views, sink, pf.on)
		for _, f := range sink.findings {
			if s.shouldInclude(f.Severity) {
				result.Findings = append(result.Findings, f)
			}
		}
		putSink(sink)
	}

	if pf.on {
		s.detectWordPatterns(orig, views, pf.present, result)
	} else {
		for _, pt := range patternGroupOrder {
			s.detectRegexPatterns(orig, views, pt, result)
		}
	}

	s.updateCounts(result)

	return result
}

// scanStatementText covers statements whose bodies are retained as text rather
// than expression nodes, including PREPARE/EXECUTE, T-SQL blocks and CREATE
// POLICY/TRIGGER. These nodes take only the text path, so AST and text checks
// cannot report the same occurrence twice. Counts are updated once by Scan.
func (s *Scanner) scanStatementText(text string, at models.Location, result *ScanResult) {
	findings := s.ScanSQL(text)
	for _, f := range findings.Findings {
		// Positions in the text are relative to its first byte.
		if f.Line > 0 && at.Line > 0 {
			if f.Line == 1 {
				f.Column += at.Column - 1
			}
			f.Line += at.Line - 1
		}
		result.Findings = append(result.Findings, f)
	}
}

// detectWordPatterns reports, for each pattern whose literal filter passes
// present and whose severity s includes, its leftmost match in the first view
// that has one, as the regex reference does. Each view is scanned once for the
// leading words of the pending patterns; every occurrence is verified in place
// by the pattern's wordVerifier. Findings follow wordPatterns order.
func (s *Scanner) detectWordPatterns(sql string, views []string, present litSet, result *ScanResult) {
	var pending patternMask
	for i := range wordPatterns {
		p := &wordPatterns[i]
		if p.filter.pass(present) && s.shouldInclude(p.group.severity) {
			pending |= 1 << i
		}
	}
	if pending == 0 {
		return
	}
	type match struct {
		view        string
		start, stop int
	}
	var matches [maxWordPatterns]match
	var matched patternMask
	for _, view := range views {
		var inView patternMask
		for end, ids := range wordMatcher.hits(view) {
			for cand := wordPatternsOf(ids) & pending &^ inView; cand != 0; cand &= cand - 1 {
				i := bits.TrailingZeros32(uint32(cand))
				if start, stop, ok := wordPatterns[i].word.verifyAt(view, end); ok {
					matches[i] = match{view, start, stop}
					inView |= 1 << i
				}
			}
			if inView == pending {
				break
			}
		}
		matched |= inView
		if pending &^= inView; pending == 0 {
			break
		}
	}
	for ; matched != 0; matched &= matched - 1 {
		i := bits.TrailingZeros32(uint32(matched))
		p, m := &wordPatterns[i], &matches[i]
		line, col := lineCol(sql, m.start)
		result.Findings = append(result.Findings, Finding{
			Severity:    p.group.severity,
			Pattern:     p.patternType,
			Description: "Pattern detected: " + m.view[m.start:m.stop],
			Risk:        p.group.risk,
			Suggestion:  p.group.suggestion,
			Line:        line,
			Column:      col,
		})
	}
}

// wordPatternsOf returns the patterns whose leading word is in ids. There are
// at most maxWordPatterns words, so every id is in ids[0].
func wordPatternsOf(ids litSet) patternMask {
	var m patternMask
	for w := ids[0]; w != 0; w &= w - 1 {
		m |= wordUsers[bits.TrailingZeros64(w)]
	}
	return m
}

// detectRegexPatterns is the reference implementation of detectWordPatterns:
// it runs every regex of the patternType group over the views, unfiltered.
// Only the unfiltered scan path (scanSQL with prefilter unset) uses it.
func (s *Scanner) detectRegexPatterns(sql string, views []string, patternType PatternType, result *ScanResult) {
	patternsOnce.Do(initPatterns)

	group, ok := regexGroups[patternType]
	if !ok {
		return
	}

	for _, p := range group.patterns {
		for _, view := range views {
			if loc := p.re.FindStringIndex(view); loc != nil {
				line, col := lineCol(sql, loc[0])
				finding := Finding{
					Severity:    group.severity,
					Pattern:     patternType,
					Description: "Pattern detected: " + view[loc[0]:loc[1]],
					Risk:        group.risk,
					Suggestion:  group.suggestion,
					Line:        line,
					Column:      col,
				}
				if s.shouldInclude(finding.Severity) {
					result.Findings = append(result.Findings, finding)
				}
				break
			}
		}
	}
}

// shouldInclude checks if a finding meets the minimum severity threshold.
// Unknown severities are treated as highest priority (always included) for security.
func (s *Scanner) shouldInclude(severity Severity) bool {
	findingSeverity, findingExists := severityOrder[severity]
	minSeverity, minExists := severityOrder[s.MinSeverity]

	// Unknown severities are always included (fail-safe: don't hide potential issues)
	if !findingExists {
		return true
	}

	// If minimum severity is unknown, default to showing all
	if !minExists {
		return true
	}

	return findingSeverity >= minSeverity
}

// updateCounts updates the count fields in the result.
func (s *Scanner) updateCounts(result *ScanResult) {
	result.TotalCount = len(result.Findings)
	for _, f := range result.Findings {
		switch f.Severity {
		case SeverityCritical:
			result.CriticalCount++
		case SeverityHigh:
			result.HighCount++
		case SeverityMedium:
			result.MediumCount++
		case SeverityLow:
			result.LowCount++
		}
	}
}

// HasCritical returns true if any CRITICAL severity findings exist.
// Use this to quickly check for definite security vulnerabilities that
// require immediate attention.
//
// Example:
//
//	if results.HasCritical() {
//	    log.Fatal("CRITICAL security vulnerabilities detected - blocking deployment")
//	}
func (r *ScanResult) HasCritical() bool {
	return r.CriticalCount > 0
}

// HasHighOrAbove returns true if any HIGH or CRITICAL severity findings exist.
// Use this to check for issues that require security review before deployment.
//
// Example:
//
//	if results.HasHighOrAbove() {
//	    fmt.Println("WARNING: High-priority security issues require review")
//	    // Trigger security team notification
//	}
func (r *ScanResult) HasHighOrAbove() bool {
	return r.CriticalCount > 0 || r.HighCount > 0
}

// IsClean returns true if no findings of any severity level exist.
// A clean result indicates no security issues were detected.
//
// Example:
//
//	if results.IsClean() {
//	    fmt.Println("✓ No security issues detected")
//	} else {
//	    fmt.Printf("⚠ Found %d security issues\n", results.TotalCount)
//	}
func (r *ScanResult) IsClean() bool {
	return r.TotalCount == 0
}
