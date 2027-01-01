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
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// Lint reports go to CI logs, so the line they show must not hold a password.
func TestFormatViolationMasksCredentials(t *testing.T) {
	line := "CREATE USER u IDENTIFIED BY 'S3cretPw';  "
	v := Violation{Rule: "L001", Line: line, Location: models.Location{Line: 1, Column: 41}}
	got := FormatViolation(v)
	if strings.Contains(got, "S3cretPw") {
		t.Errorf("report shows the password:\n%s", got)
	}
	// Same length, so the column marker still points at the right place.
	if want := "CREATE USER u IDENTIFIED BY '********';  \n"; !strings.Contains(got, want) {
		t.Errorf("report lacks %q:\n%s", want, got)
	}
	if v.Line != line {
		t.Error("the violation itself was changed")
	}
}

// A password can stand on its own line, below the words that name it.
func TestReportMasksCredentialBelowItsName(t *testing.T) {
	for _, sql := range []string{
		"CREATE USER u IDENTIFIED BY\n  'S3cretPw'  \n;",
		"SELECT 1;\r\nALTER USER u\r\nWITH PASSWORD\r\n'S3cretPw'  \r\n",
		"SELECT * FROM mysql('h', 'd', 't', 'u',\n'S3cretPw'  \n)",
	} {
		result := New(trailingSpaces{}).LintString(sql, "a.sql")
		if len(result.Violations) == 0 {
			t.Fatalf("no violation in %q", sql)
		}
		if got := FormatResult(Result{Files: []FileResult{result}}); strings.Contains(got, "S3cretPw") || !strings.Contains(got, "'********'  ") {
			t.Errorf("report of %q:\n%s", sql, got)
		}
		// Without the file, FormatViolation can not know, and hides the string.
		if got := FormatViolation(result.Violations[0]); strings.Contains(got, "S3cretPw") {
			t.Errorf("violation of %q alone:\n%s", sql, got)
		}
		// The report of a dbt template shows its line, not the linted one.
		result.Violations[0].Line = strings.Replace(result.Violations[0].Line, "'S3cretPw'", "'{{a()}}x'", 1)
		if got := result.FormatViolations()[0]; !strings.Contains(got, "'********'  ") {
			t.Errorf("report of the changed line:\n%s", got)
		}
	}
}

func TestFormatViolationKeepsOtherStrings(t *testing.T) {
	sql := "SELECT a FROM t WHERE b IN (\n  'active',  \n'x', 'y' )  "
	result := New(trailingSpaces{}).LintString(sql, "a.sql")
	got := strings.Join(result.FormatViolations(), "")
	if !strings.Contains(got, "'active'") || !strings.Contains(got, "'x', 'y'") {
		t.Errorf("report hides strings that are no credentials:\n%s", got)
	}
	if got := FormatViolation(result.Violations[1]); !strings.Contains(got, "'*', 'y'") {
		t.Errorf("violation alone:\n%s", got)
	}
}

type trailingSpaces struct{ BaseRule }

func (trailingSpaces) Check(ctx *Context) ([]Violation, error) {
	var found []Violation
	for i, line := range ctx.Lines {
		if strings.HasSuffix(strings.TrimSuffix(line, "\r"), " ") {
			found = append(found, Violation{Rule: "T001", Line: line, Location: models.Location{Line: i + 1, Column: 1}})
		}
	}
	return found, nil
}

func (trailingSpaces) Fix(content string, _ []Violation) (string, error) { return content, nil }
