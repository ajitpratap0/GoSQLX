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

package linter_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/config"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func fullLinter() *linter.Linter {
	return linter.New(rules.FullRules(rules.DefaultCoreConfig())...)
}

func ruleIDs(r linter.FileResult) string {
	var ids []string
	for _, v := range r.Violations {
		ids = append(ids, v.Rule)
	}
	slices.Sort(ids)
	return strings.Join(ids, " ")
}

func TestIgnoreComments(t *testing.T) {
	for _, tc := range []struct {
		name, sql  string
		want       string // rules still reported
		suppressed int
	}{
		{"end of the line", "SELECT * FROM t WHERE id = 1 -- gosqlx:ignore L016", "", 1},
		{"line above", "-- gosqlx:ignore L016\nSELECT * FROM t WHERE id = 1", "", 1},
		{"every rule", "select * FROM t WHERE id = 1 -- gosqlx:ignore", "", 2},
		{"other rules stay", "select * FROM t WHERE id = 1 -- gosqlx:ignore L016", "L007", 1},
		{"several rules", "select * FROM t WHERE id = 1 -- gosqlx:ignore L016, L007", "", 2},
		{"spaces between rules", "select * FROM t WHERE id = 1 -- gosqlx:ignore L016 l007", "", 2},
		{"reason", "SELECT * FROM t WHERE id = 1 -- gosqlx:ignore L016 -- the export needs L007", "", 1},
		{"reason without rules", "select * FROM t WHERE id = 1 -- gosqlx:ignore -- legacy", "", 2},
		{"text that is no rule silences nothing", "SELECT * FROM t WHERE id = 1 -- gosqlx:ignore legacy report", "L016", 0},
		{"another word", "SELECT * FROM t WHERE id = 1 -- gosqlx:ignored L016", "L016", 0},
		{"not at the start", "SELECT * FROM t WHERE id = 1 -- see gosqlx:ignore L016", "L016", 0},
		{"in a string", "SELECT *, '-- gosqlx:ignore L016' FROM t WHERE id = 1", "L016", 0},
		{"block comment above", "/* gosqlx:ignore L016 */\nSELECT * FROM t WHERE id = 1", "", 1},
		{"block comment before the SQL", "/* gosqlx:ignore L016 */ SELECT * FROM t WHERE id = 1;\nSELECT * FROM u WHERE id = 1", "L016", 1},
		{"block comment inside the SQL", "SELECT /* gosqlx:ignore L016 */ * FROM t WHERE id = 1", "", 1},
		{"long block comment", "/* gosqlx:ignore L016\n*/\nSELECT * FROM t WHERE id = 1", "", 1},
		{"stacked", "-- gosqlx:ignore L016\n\n/* why\n * so */\n-- gosqlx:ignore L007\nselect * FROM t WHERE id = 1", "", 2},
		{"only the next line", "-- gosqlx:ignore L016\nSELECT * FROM t WHERE id = 1;\nSELECT * FROM u WHERE id = 1", "L016", 1},
		{"only its own line", "SELECT 1; -- gosqlx:ignore L016\nSELECT * FROM t WHERE id = 1", "L016", 0},
		{"whole file", "SELECT * FROM t WHERE id = 1;\nSELECT * FROM u WHERE id = 1;\n-- gosqlx:ignore-file L016", "", 2},
		{"whole file, every rule", "select * FROM t WHERE id = 1; -- gosqlx:ignore-file", "", 2},
		{"CRLF", "-- gosqlx:ignore L016\r\nSELECT * FROM t WHERE id = 1\r\n", "", 1},
		{"blank lines", "SELECT 1;\n-- gosqlx:ignore L003\n\n\n\nSELECT 2", "", 1},
		{"nothing after it", "SELECT 1;\n-- gosqlx:ignore L016\n", "", 0},
		{"syntax error", "SELEC 1 -- gosqlx:ignore L001 ", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := fullLinter().LintString(tc.sql, "q.sql")
			if ids := ruleIDs(got); ids != tc.want || got.Suppressed != tc.suppressed {
				t.Errorf("reported %q, suppressed %d; want %q, %d", ids, got.Suppressed, tc.want, tc.suppressed)
			}
		})
	}
}

func TestIgnoreCommentMySQLHash(t *testing.T) {
	l := fullLinter()
	l.SetDialect(keywords.DialectMySQL)
	if got := l.LintString("SELECT * FROM t WHERE id = 1 # gosqlx:ignore L016", "q.sql"); len(got.Violations) != 0 {
		t.Errorf("reported %q", ruleIDs(got))
	}
}

func TestFormatResultCountsSuppressed(t *testing.T) {
	r := fullLinter().LintString("SELECT * FROM t WHERE id = 1 -- gosqlx:ignore L016", "q.sql")
	if out := linter.FormatResult(linter.Result{Files: []linter.FileResult{r}, TotalFiles: 1}); !strings.Contains(out, "Silenced by comments: 1\n") {
		t.Errorf("output does not count the silenced finding:\n%s", out)
	}
}

func TestFix(t *testing.T) {
	for _, tc := range []struct{ name, sql, want string }{
		{"all rules", "select  1  \n\n\n\nfrom t", "SELECT 1\n\nFROM t"},
		{"L001", "SELECT 1, \n  2 -- gosqlx:ignore L001 \n", "SELECT 1,\n  2 -- gosqlx:ignore L001 \n"},
		{"L002", "SELECT\n\ta, -- gosqlx:ignore L002\n  b,\n\tc", "SELECT\n\ta, -- gosqlx:ignore L002\n  b,\n    c"},
		{"L003", "SELECT 1;\n-- gosqlx:ignore L003\n\n\n\nSELECT 2;\n\n\nSELECT 3", "SELECT 1;\n-- gosqlx:ignore L003\n\n\n\nSELECT 2;\n\nSELECT 3"},
		{"L007", "select 1; -- gosqlx:ignore L007\nselect 2", "select 1; -- gosqlx:ignore L007\nSELECT 2"},
		{"L010", "SELECT  1; -- gosqlx:ignore L010\nSELECT  2", "SELECT  1; -- gosqlx:ignore L010\nSELECT 2"},
		{"whole file", "select  1 -- gosqlx:ignore-file L007", "select 1 -- gosqlx:ignore-file L007"},
		{"nothing to fix", "SELECT * FROM t", "SELECT * FROM t"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := fullLinter()
			got, err := l.Fix(tc.sql)
			if err != nil || got != tc.want {
				t.Errorf("Fix = %q, %v; want %q", got, err, tc.want)
			}
			if again, _ := l.Fix(got); again != got {
				t.Errorf("second Fix changed %q to %q", got, again)
			}
		})
	}
}

// A severity override wraps the rule; the wrapper must not hide what the rule
// can do from SetDialect and Fix.
func TestSeverityOverrideKeepsRuleAbilities(t *testing.T) {
	cfg := &config.Config{DefaultSeverity: "info"}
	l := linter.New(cfg.BuiltinRules(false, rules.DefaultCoreConfig())...)
	l.SetDialect(keywords.DialectClickHouse)
	const sql = "select nullIf(a, 1) FROM t; -- gosqlx:ignore L007\nselect nullIf(a, 1) FROM t"
	got, err := l.Fix(sql)
	if want := "select nullIf(a, 1) FROM t; -- gosqlx:ignore L007\nSELECT nullIf(a, 1) FROM t"; err != nil || got != want {
		t.Errorf("Fix = %q, %v; want %q", got, err, want)
	}
}
