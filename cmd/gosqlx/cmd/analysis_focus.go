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
	"slices"

	"gopkg.in/yaml.v3"
)

// analysisFocus is the set of report parts an analysis covers.
type analysisFocus struct {
	security, performance, complexity bool
}

var fullAnalysis = analysisFocus{security: true, performance: true, complexity: true}

// focus returns the parts the options ask for; none chosen means all.
func (o CLIAnalyzerOptions) focus() analysisFocus {
	f := analysisFocus{security: o.Security, performance: o.Performance, complexity: o.Complexity}
	if o.All || f == (analysisFocus{}) {
		return fullAnalysis
	}
	return f
}

// keep returns the issues that belong to a part in focus. An issue of any
// other category is kept only in a full analysis.
func (f analysisFocus) keep(issues []AnalysisIssue) []AnalysisIssue {
	if f == fullAnalysis {
		return issues
	}
	return slices.DeleteFunc(issues, func(issue AnalysisIssue) bool {
		switch issue.Category {
		case IssueCategorySecurity:
			return !f.security
		case IssueCategoryPerformance:
			return !f.performance
		case IssueCategoryComplexity:
			return !f.complexity
		default:
			return true
		}
	})
}

// focusedReport is an AnalysisReport without the fields of the parts that are
// not in focus. Its fields hide those of the same JSON name in the report, and
// a nil one is left out, so a score of 0 is still written.
type focusedReport struct {
	*AnalysisReport
	ComplexityMetrics *ComplexityMetrics `json:"complexity_metrics,omitempty"`
	SecurityScore     *int               `json:"security_score,omitempty"`
	PerformanceScore  *int               `json:"performance_score,omitempty"`
}

// jsonReport returns the value to encode as the JSON report.
func (f analysisFocus) jsonReport(report *AnalysisReport) any {
	if f == fullAnalysis {
		return report
	}
	out := focusedReport{AnalysisReport: report}
	if f.complexity {
		out.ComplexityMetrics = &report.ComplexityMetrics
	}
	if f.security {
		out.SecurityScore = &report.SecurityScore
	}
	if f.performance {
		out.PerformanceScore = &report.PerformanceScore
	}
	return out
}

// yamlReport returns the value to encode as the YAML report.
func (f analysisFocus) yamlReport(report *AnalysisReport) (any, error) {
	if f == fullAnalysis {
		return report, nil
	}
	node := &yaml.Node{}
	if err := node.Encode(report); err != nil {
		return nil, err
	}
	drop := map[string]bool{
		"complexitymetrics": !f.complexity,
		"securityscore":     !f.security,
		"performancescore":  !f.performance,
	}
	kept := node.Content[:0]
	for i := 0; i+1 < len(node.Content); i += 2 {
		if !drop[node.Content[i].Value] {
			kept = append(kept, node.Content[i], node.Content[i+1])
		}
	}
	node.Content = kept
	return node, nil
}
