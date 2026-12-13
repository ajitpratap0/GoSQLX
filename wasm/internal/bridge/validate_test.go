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

package bridge

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/internal/goldens"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

type bridgeInput struct{ sql, dialect string }

func bridgeCorpusInputs(t *testing.T) []bridgeInput {
	t.Helper()
	var inputs []bridgeInput
	for _, stmt := range goldens.Corpus(t) {
		half := len(stmt.SQL) / 2
		for half > 0 && !utf8.RuneStart(stmt.SQL[half]) {
			half--
		}
		for _, d := range []string{stmt.Dialect, "", "sqlserver"} {
			for _, sql := range []string{stmt.SQL, stmt.SQL[:half], stmt.SQL + " )"} {
				inputs = append(inputs, bridgeInput{sql, d})
			}
		}
	}
	for _, sql := range []string{"", "   ", "-- c", "/* c */", "SELECT 'abc", "SELECT /* x", "SELEC 1", "SELECT TOP 5 * FROM t", "SELECT a FROM t LIMIT 1"} {
		for _, d := range []string{"", "postgresql", "sqlserver", "mysql", "oracle"} {
			inputs = append(inputs, bridgeInput{sql, d})
		}
	}
	return inputs
}

func TestValidate_Dialect(t *testing.T) {
	for _, tc := range []struct {
		sql, dialect string
		valid        bool
	}{
		{"SELECT TOP 5 * FROM t", "sqlserver", true},
		{"SELECT TOP 5 * FROM t", "", false},
		{"SELECT TOP 5 * FROM t", "mysql", false},
		{"SELECT a FROM t LIMIT 1", "sqlserver", false},
		{"SELECT a FROM t LIMIT 1", "oracle", false},
		{"SELECT a FROM t LIMIT 1", "", true},
		{"SELECT a FROM t LIMIT 1", "postgresql", true},
		{"SELECT a FROM t LIMIT 1", "Postgres", true},
		{"SELECT TOP 5 * FROM t", "MSSQL", true},
	} {
		t.Run(tc.dialect+tc.sql, func(t *testing.T) {
			err := Validate(tc.sql, tc.dialect)
			if (err == nil) != tc.valid {
				t.Fatalf("Validate=%v valid=%v", err, tc.valid)
			}
			if err != nil && (!errors.Is(err, gosqlx.ErrSyntax) || !strings.HasPrefix(err.Error(), "gosqlx: syntax error: ")) {
				t.Fatalf("unexpected syntax error %v", err)
			}
		})
	}
	for _, d := range []string{"", "postgresql", "sqlserver", "mysql", "oracle"} {
		for _, blank := range []string{"", " \n", "-- c", ";"} {
			if got := Validate(blank, d); got != nil {
				t.Errorf("no-statements %q (%q) must be valid, got %v", blank, d, got)
			}
		}
	}
}

func TestValidate_ConsistentWithParse(t *testing.T) {
	inputs := bridgeCorpusInputs(t)
	goldens.Parallel(len(inputs), func(i int) {
		in := inputs[i]
		tree, parseErr := Parse(in.sql, in.dialect)
		if tree != nil {
			ast.ReleaseAST(tree)
		}
		validateErr := Validate(in.sql, in.dialect)
		if (parseErr == nil) != (validateErr == nil) {
			t.Errorf("Validate/Parse divergence sql=%q dialect=%q: Validate=%v Parse=%v", in.sql, in.dialect, validateErr, parseErr)
		}
		if noStatementTokens(in.sql, in.dialect) && (parseErr != nil || validateErr != nil) {
			t.Errorf("no-statements input sql=%q dialect=%q must be valid: Validate=%v Parse=%v", in.sql, in.dialect, validateErr, parseErr)
		}
	})
}

// Input with no statements parses and formats to nothing instead of failing.
func TestNoStatementsInputIsValidEverywhere(t *testing.T) {
	for _, sql := range []string{"", "  \n", "-- c", "/* c */", ";", " ; ;", "/*! SET x=1 */", "/*+ hint */"} {
		for _, d := range []string{"", "postgresql", "sqlserver"} {
			tree, err := Parse(sql, d)
			if err != nil {
				t.Errorf("Parse(%q, %q) = %v", sql, d, err)
				continue
			}
			if n := len(tree.Statements); n != 0 {
				t.Errorf("Parse(%q, %q) has %d statements", sql, d, n)
			}
			ast.ReleaseAST(tree)
			// Blank input formats to "", anything else is returned
			// unchanged (gosqlx.Format's rule).
			want := sql
			if strings.TrimSpace(sql) == "" {
				want = ""
			}
			if got := Format(sql, d); got.Error != "" || got.Result != want {
				t.Errorf("Format(%q, %q) = %+v, want %q", sql, d, got, want)
			}
		}
	}
}

func TestLintNoStatementsIsClean(t *testing.T) {
	for _, sql := range []string{"", "-- c", ";", " ; ;"} {
		got := Lint(sql, "")
		if got.ParseError != "" || got.Error != "" || len(got.Violations) != 0 {
			t.Errorf("Lint(%q) = %+v, want clean", sql, got)
		}
	}
}

// Oracle WITH FUNCTION / WITH PROCEDURE declarations are not parsed, so the
// playground reports them as unchecked, as the CLI and MCP do (#1051).
func TestUncheckedReportsWithFunction(t *testing.T) {
	const sql = "WITH FUNCTION f(x NUMBER) RETURN NUMBER IS BEGIN RETURN x*2; END; SELECT f(1) FROM dual"
	if err := Validate(sql, "oracle"); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	got := UncheckedStatements(sql, "oracle")
	if len(got) != 1 || got[0].Kind != "WITH FUNCTION" || got[0].Pos.Line != 1 || got[0].Pos.Column != 1 {
		t.Fatalf("UncheckedStatements = %+v, want one WITH FUNCTION at 1:1", got)
	}
	if js := ValidateResultJSON(nil, got); !strings.Contains(js, `"count":1`) {
		t.Errorf("ValidateResultJSON = %s, want count 1", js)
	}
}
