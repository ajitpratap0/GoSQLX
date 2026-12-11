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
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func analyzeSQLServer(t *testing.T, sql string) *AnalysisReport {
	t.Helper()
	var out, errOut bytes.Buffer
	a := NewAnalyzer(&out, &errOut, CLIAnalyzerOptions{All: true, Format: "json", Dialect: "sqlserver"})
	// A file, because direct-SQL detection only recognises statements that
	// start with SELECT, INSERT, UPDATE and the like, not BEGIN.
	path := filepath.Join(t.TempDir(), "q.sql")
	if err := os.WriteFile(path, []byte(sql), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := a.Analyze(path)
	if err != nil {
		t.Fatal(err)
	}
	return res.Report
}

// TestAnalyzeTSQLBlocksLookInside pins that analyze examines the statements
// inside SQL Server BEGIN...END and TRY...CATCH blocks as it does top-level
// statements: the same statements give the same issues whether or not a
// block wraps them.
func TestAnalyzeTSQLBlocksLookInside(t *testing.T) {
	tests := []struct {
		name, block, top string
		minIssues        int
	}{
		{"update without where in BEGIN", "BEGIN UPDATE t SET a = 1 END", "UPDATE t SET a = 1", 1},
		{"join and update", "BEGIN SELECT a FROM t1 JOIN t2 ON t1.id = t2.id; UPDATE t3 SET x = 1; END",
			"SELECT a FROM t1 JOIN t2 ON t1.id = t2.id; UPDATE t3 SET x = 1", 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			blk, top := analyzeSQLServer(t, tt.block), analyzeSQLServer(t, tt.top)
			if blk.TotalIssues < tt.minIssues {
				t.Fatalf("block reports %d issues, want at least %d", blk.TotalIssues, tt.minIssues)
			}
			if blk.TotalIssues != top.TotalIssues || blk.CriticalIssues != top.CriticalIssues ||
				blk.HighIssues != top.HighIssues || blk.MediumIssues != top.MediumIssues {
				t.Errorf("block issues %d/%d/%d/%d differ from top-level %d/%d/%d/%d",
					blk.TotalIssues, blk.CriticalIssues, blk.HighIssues, blk.MediumIssues,
					top.TotalIssues, top.CriticalIssues, top.HighIssues, top.MediumIssues)
			}
			if blk.SecurityScore != top.SecurityScore || blk.PerformanceScore != top.PerformanceScore {
				t.Errorf("block scores %d/%d differ from top-level %d/%d",
					blk.SecurityScore, blk.PerformanceScore, top.SecurityScore, top.PerformanceScore)
			}
		})
	}
}

// TestAnalyzeTSQLBlocksPinned pins the issues, scores, grade and complexity
// that analyze reports for blocks. Before the statements inside blocks were
// typed, these inputs were one opaque statement and scored a clean A.
func TestAnalyzeTSQLBlocksPinned(t *testing.T) {
	tests := []struct {
		name, sql                      string
		total, critical                int
		security, performance, overall int
		grade                          string
		nesting                        int
	}{
		{"begin", "BEGIN UPDATE t SET a = 1 END", 1, 1, 70, 100, 84, "B", 4},
		{
			"try catch",
			"BEGIN TRY UPDATE a SET x=1 UPDATE b SET y=2 END TRY BEGIN CATCH SELECT ERROR_MESSAGE() END CATCH",
			2, 2, 40, 100, 72, "C", 4,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := analyzeSQLServer(t, tt.sql)
			got := fmt.Sprintf("%d %d %d %d %d %s %d", r.TotalIssues, r.CriticalIssues, r.SecurityScore,
				r.PerformanceScore, r.OverallScore, r.Grade, r.ComplexityMetrics.NestingDepth)
			want := fmt.Sprintf("%d %d %d %d %d %s %d", tt.total, tt.critical, tt.security, tt.performance,
				tt.overall, tt.grade, tt.nesting)
			if got != want {
				t.Errorf("total critical security performance overall grade nesting = %s, want %s", got, want)
			}
			found := false
			for _, issue := range r.Issues {
				if issue.Severity == IssueSeverityCritical && issue.Description != "" {
					found = true
				}
			}
			if !found {
				t.Errorf("no critical issue reported: %+v", r.Issues)
			}
		})
	}
}
