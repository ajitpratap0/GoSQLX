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
		{"T-SQL block with typed WAITFOR", "sqlserver", "BEGIN WAITFOR DELAY '00:00:01'; SELECT 1; END", nil},
		{"T-SQL block with verbatim WAITFOR leaf", "sqlserver", "BEGIN WAITFOR (RECEIVE 1); SELECT 1; END", []string{"WAITFOR"}},
		{"MySQL routine", "mysql", "CREATE PROCEDURE p() BEGIN SELEC 1; END", []string{"CREATE PROCEDURE"}},
		{"MySQL view is not procedural", "mysql", "CREATE ALGORITHM = MERGE VIEW v AS SELECT 1", nil},
		{"PL/SQL anonymous block", "oracle", "BEGIN SELECT 1 INTO x FROM dual DBMS_OUTPUT.PUT_LINE('x'); END;", []string{"BEGIN"}},
		{"PL/SQL DECLARE block", "oracle", "DECLARE x NUMBER; BEGIN x := 1; END;", []string{"DECLARE"}},
		{"ordinary select in oracle", "oracle", "SELECT 1 FROM dual", nil},
		// WITH FUNCTION / PROCEDURE declarations are kept as verbatim text
		// and not parsed (#1051); the query after them is parsed.
		{"Oracle WITH FUNCTION", "oracle", "WITH FUNCTION f(x NUMBER) RETURN NUMBER IS BEGIN RETURN x*2; END; SELECT f(1) FROM dual", []string{"WITH FUNCTION"}},
		{"Oracle WITH PROCEDURE", "oracle", "WITH PROCEDURE p IS BEGIN NULL; END; SELECT 1 FROM dual", []string{"WITH PROCEDURE"}},
		{"Oracle WITH PROCEDURE then FUNCTION is one clause", "oracle", "WITH PROCEDURE p IS BEGIN NULL; END; FUNCTION f RETURN NUMBER IS BEGIN RETURN 1; END; c AS (SELECT f() v FROM dual) SELECT v FROM c", []string{"WITH PROCEDURE"}},
		{"Oracle CTE named function is not procedural", "oracle", "WITH function AS (SELECT 1 a FROM dual) SELECT a FROM function", nil},
		// A typed trigger (#1047) reports its verbatim body with the body's
		// own kind; a fully typed body is checked and not reported.
		{"Oracle trigger body", "oracle", "CREATE OR REPLACE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW BEGIN :NEW.id := 1; END;", []string{"BEGIN"}},
		{"MySQL trigger SET body", "mysql", "CREATE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW SET NEW.a = 1", []string{"SET"}},
		{"PostgreSQL trigger is typed", "postgresql", "CREATE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION f()", nil},
		{"SQLite trigger is typed", "sqlite", "CREATE TRIGGER trg AFTER INSERT ON t BEGIN UPDATE u SET n = n + 1; END", nil},
		{"Oracle ALTER ... COMPILE is typed", "oracle", "ALTER PROCEDURE p COMPILE", nil},
		{"Oracle ALTER PROCEDURE other forms stay verbatim", "oracle", "ALTER PROCEDURE p EDITIONABLE", []string{"ALTER PROCEDURE"}},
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

// TestUncheckedWithFunctionPosition pins the reported position of Oracle WITH
// FUNCTION declarations: the WITH keyword that opens them (#1051).
func TestUncheckedWithFunctionPosition(t *testing.T) {
	sql := "SELECT 1 FROM dual;\nWITH\n  FUNCTION f RETURN NUMBER IS BEGIN RETURN 1; END;\nSELECT f() FROM dual"
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.SetDialect(keywords.DialectOracle)
	tokens, err := tkz.TokenizeString(sql)
	if err != nil {
		t.Fatalf("tokenize: %v", err)
	}
	tree, err := parser.NewParser(parser.WithDialect("oracle")).ParseFromModelTokens(tokens)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	defer ast.ReleaseAST(tree)
	got := tree.UncheckedStatements()
	if len(got) != 1 {
		t.Fatalf("unchecked = %+v, want one entry", got)
	}
	if u := got[0]; u.Index != 1 || u.Kind != "WITH FUNCTION" || u.Pos.Line != 2 || u.Pos.Column != 1 {
		t.Errorf("unchecked = %+v, want index 1, kind WITH FUNCTION at 2:1", u)
	}
}
