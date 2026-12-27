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

// SeverityCounts tallies violations by severity.
type SeverityCounts struct {
	Errors   int
	Warnings int
	Infos    int
}

// CountSeverities counts violations by severity. Violations with an unknown
// severity are not counted.
func CountSeverities(violations []Violation) SeverityCounts {
	var c SeverityCounts
	for _, v := range violations {
		switch v.Severity {
		case SeverityError:
			c.Errors++
		case SeverityWarning:
			c.Warnings++
		case SeverityInfo:
			c.Infos++
		}
	}
	return c
}

// Fails applies the lint pass/fail rule shared by every surface (the
// `gosqlx lint` exit code, MCP lint_sql, the WASM playground and the C and
// Python bindings): error-severity violations fail; warnings fail only when
// failOnWarn is set; info violations never fail. Invalid SQL also fails; see
// FileResult.Fails. The result depends on the active rules. A DELETE without
// WHERE fails L011 in the WASM playground, gosqlx.Lint and the CLI's full
// profile. The default CLI profile covers L001-L010.
func (c SeverityCounts) Fails(failOnWarn bool) bool {
	return c.Errors > 0 || (failOnWarn && c.Warnings > 0)
}

// Fails reports whether this result fails a lint run under the shared rule:
// the content could not be read or linted (Error), is not valid SQL
// (SyntaxError), or has violations that fail per SeverityCounts.Fails.
// Content with no statements (empty, whitespace, comments or only ";") is
// valid SQL.
func (r FileResult) Fails(failOnWarn bool) bool {
	return r.Error != nil || r.SyntaxError() != nil || CountSeverities(r.Violations).Fails(failOnWarn)
}
