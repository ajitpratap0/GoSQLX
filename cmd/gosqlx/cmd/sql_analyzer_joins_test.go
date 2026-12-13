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
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// analyzeIssueIDs parses sql in the dialect and returns the IDs of the issues
// the analyzer reports for it.
func analyzeIssueIDs(t *testing.T, dialect keywords.SQLDialect, sql string) map[string]bool {
	t.Helper()
	tree, err := gosqlx.ParseWithDialect(sql, dialect)
	if err != nil {
		t.Fatalf("parse %q: %v", sql, err)
	}
	defer ast.ReleaseAST(tree)
	report, err := NewSQLAnalyzer().Analyze(tree)
	if err != nil {
		t.Fatalf("analyze %q: %v", sql, err)
	}
	ids := make(map[string]bool, len(report.Issues))
	for _, issue := range report.Issues {
		ids[issue.ID] = true
	}
	return ids
}

// TestSQLAnalyzer_JoinConditionFalsePositives pins the statements that used to
// be flagged although they have a join condition or are not a join mistake:
// NATURAL and USING joins, correlated table functions and DELETE HISTORY.
func TestSQLAnalyzer_JoinConditionFalsePositives(t *testing.T) {
	tests := []struct {
		name    string
		dialect keywords.SQLDialect
		sql     string
		absent  []string // issue IDs that must not be reported
		present []string // issue IDs that must still be reported
	}{
		{"natural join", keywords.DialectMariaDB, "SELECT * FROM a NATURAL JOIN b WHERE a.x = 1",
			[]string{"JOIN_WITHOUT_CONDITION"}, nil},
		{"natural left join", keywords.DialectMySQL, "SELECT * FROM a NATURAL LEFT JOIN b WHERE a.x = 1",
			[]string{"JOIN_WITHOUT_CONDITION"}, nil},
		{"using join", keywords.DialectMariaDB, "SELECT * FROM a JOIN b USING (id) WHERE a.x = 1",
			[]string{"JOIN_WITHOUT_CONDITION"}, nil},
		{"cross apply", keywords.DialectSQLServer, "SELECT * FROM a CROSS APPLY f(a.id) AS x WHERE a.x = 1",
			[]string{"JOIN_WITHOUT_CONDITION"}, nil},
		{"comma JSON_TABLE", keywords.DialectMariaDB, "SELECT jt.a FROM t, JSON_TABLE(t.doc, '$[*]' COLUMNS (a INT PATH '$.a')) AS jt WHERE t.id = 1",
			[]string{"CARTESIAN_PRODUCT"}, nil},
		{"comma UNNEST", keywords.DialectPostgreSQL, "SELECT x FROM t, unnest(t.arr) AS x WHERE t.id = 1",
			[]string{"CARTESIAN_PRODUCT"}, nil},
		{"comma tables are still a cartesian product", keywords.DialectPostgreSQL, "SELECT * FROM a, b WHERE a.x = 1",
			nil, []string{"CARTESIAN_PRODUCT"}},
		{"cross join is still reported", keywords.DialectPostgreSQL, "SELECT * FROM a CROSS JOIN b WHERE a.x = 1",
			nil, []string{"JOIN_WITHOUT_CONDITION"}},
		{"delete history", keywords.DialectMariaDB, "DELETE HISTORY FROM t BEFORE SYSTEM_TIME '2020-01-01'",
			[]string{"DELETE_WITHOUT_WHERE"}, nil},
		{"delete history all", keywords.DialectMariaDB, "DELETE HISTORY FROM t",
			[]string{"DELETE_WITHOUT_WHERE"}, nil},
		{"delete without where is still flagged", keywords.DialectMariaDB, "DELETE FROM t",
			nil, []string{"DELETE_WITHOUT_WHERE"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ids := analyzeIssueIDs(t, tt.dialect, tt.sql)
			for _, id := range tt.absent {
				if ids[id] {
					t.Errorf("%q: reported %s, want it absent (got %v)", tt.sql, id, ids)
				}
			}
			for _, id := range tt.present {
				if !ids[id] {
					t.Errorf("%q: %s not reported (got %v)", tt.sql, id, ids)
				}
			}
		})
	}
}
