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

package linter

import (
	"errors"
	"testing"
)

func violations(severities ...Severity) []Violation {
	out := make([]Violation, 0, len(severities))
	for _, s := range severities {
		out = append(out, Violation{Rule: "L000", Severity: s})
	}
	return out
}

func TestCountSeverities(t *testing.T) {
	got := CountSeverities(violations(SeverityError, SeverityWarning, SeverityWarning, SeverityInfo, "unknown"))
	want := SeverityCounts{Errors: 1, Warnings: 2, Infos: 1}
	if got != want {
		t.Fatalf("CountSeverities = %+v, want %+v (unknown severities are not counted)", got, want)
	}
	if got := CountSeverities(nil); got != (SeverityCounts{}) {
		t.Fatalf("CountSeverities(nil) = %+v, want zero", got)
	}
}

func TestSeverityCountsFails(t *testing.T) {
	for _, tc := range []struct {
		name       string
		counts     SeverityCounts
		failOnWarn bool
		want       bool
	}{
		{"clean", SeverityCounts{}, false, false},
		{"clean, fail on warn", SeverityCounts{}, true, false},
		{"error", SeverityCounts{Errors: 1}, false, true},
		{"warning", SeverityCounts{Warnings: 3}, false, false},
		{"warning, fail on warn", SeverityCounts{Warnings: 1}, true, true},
		{"info never fails", SeverityCounts{Infos: 5}, true, false},
	} {
		if got := tc.counts.Fails(tc.failOnWarn); got != tc.want {
			t.Errorf("%s: Fails(%v) = %v, want %v", tc.name, tc.failOnWarn, got, tc.want)
		}
	}
}

func TestFileResultFails(t *testing.T) {
	boom := errors.New("boom")
	for _, tc := range []struct {
		name       string
		result     FileResult
		failOnWarn bool
		want       bool
	}{
		{"clean", FileResult{}, false, false},
		{"read error", FileResult{Error: boom}, false, true},
		{"tokenize error", FileResult{TokenizeError: boom}, false, true},
		{"parse error", FileResult{ParseError: boom}, false, true},
		{"error violation", FileResult{Violations: violations(SeverityError)}, false, true},
		{"warning violation", FileResult{Violations: violations(SeverityWarning)}, false, false},
		{"warning violation, fail on warn", FileResult{Violations: violations(SeverityWarning)}, true, true},
		{"info violation", FileResult{Violations: violations(SeverityInfo)}, true, false},
	} {
		if got := tc.result.Fails(tc.failOnWarn); got != tc.want {
			t.Errorf("%s: Fails(%v) = %v, want %v", tc.name, tc.failOnWarn, got, tc.want)
		}
	}
}

// The verdict for real content follows `gosqlx lint`: invalid SQL fails,
// and so does content whose only problems are error-severity violations,
// while warnings alone pass.
func TestFileResultFailsLintedContent(t *testing.T) {
	l := New()
	if r := l.LintString("SELEC 1 FROM", "bad.sql"); !r.Fails(false) || r.SyntaxError() == nil {
		t.Fatalf("invalid SQL: Fails = %v, SyntaxError = %v; want a failing result with a syntax error", r.Fails(false), r.SyntaxError())
	}
	if r := l.LintString("", "empty.sql"); r.Fails(true) {
		t.Fatalf("empty content fails: %+v", r)
	}
}
