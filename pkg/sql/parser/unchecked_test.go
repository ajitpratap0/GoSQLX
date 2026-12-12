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

package parser_test

import (
	"reflect"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// TestUncheckedStatementsFromParser pins which parsed inputs report verbatim
// procedural code, for the dialects whose bodies are kept as text.
func TestUncheckedStatementsFromParser(t *testing.T) {
	cases := []struct {
		name    string
		dialect string
		sql     string
		kinds   []string
	}{
		{"plain select", "sqlserver", "SELECT 1", nil},
		{"typed T-SQL block", "sqlserver", "BEGIN SELECT 1; SELECT 2; END", nil},
		{"top-level GRANT", "sqlserver", "GRANT SELECT ON t TO u", nil},
		{"T-SQL block with verbatim WAITFOR leaf", "sqlserver", "BEGIN WAITFOR DELAY '00:00:01'; SELECT 1; END", []string{"WAITFOR"}},
		{"MySQL routine", "mysql", "CREATE PROCEDURE p() BEGIN SELEC 1; END", []string{"CREATE PROCEDURE"}},
		{"MySQL view is not procedural", "mysql", "CREATE ALGORITHM = MERGE VIEW v AS SELECT 1", nil},
		{"PL/SQL anonymous block", "oracle", "BEGIN SELECT 1 INTO x FROM dual DBMS_OUTPUT.PUT_LINE('x'); END;", []string{"BEGIN"}},
		{"PL/SQL DECLARE block", "oracle", "DECLARE x NUMBER; BEGIN x := 1; END;", []string{"DECLARE"}},
		{"ordinary select in oracle", "oracle", "SELECT 1 FROM dual", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tkz := tokenizer.GetTokenizer()
			defer tokenizer.PutTokenizer(tkz)
			tkz.SetDialect(keywords.SQLDialect(tc.dialect))
			tokens, err := tkz.TokenizeString(tc.sql)
			if err != nil {
				t.Fatalf("tokenize: %v", err)
			}
			p := parser.NewParser(parser.WithDialect(tc.dialect))
			tree, err := p.ParseFromModelTokens(tokens)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			defer ast.ReleaseAST(tree)
			var kinds []string
			for _, u := range tree.UncheckedStatements() {
				kinds = append(kinds, u.Kind)
			}
			if !reflect.DeepEqual(kinds, tc.kinds) {
				t.Errorf("unchecked kinds = %v, want %v", kinds, tc.kinds)
			}
		})
	}
}
