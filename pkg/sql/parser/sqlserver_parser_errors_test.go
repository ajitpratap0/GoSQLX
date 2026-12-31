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
	"errors"
	"strings"
	"testing"

	sqlerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

type parserErrorCase struct {
	name    string
	sql     string
	message string
	line    int
	column  int
}

func checkParserErrors(t *testing.T, dialect keywords.SQLDialect, cases []parserErrorCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree, err := parseIn(dialect, tc.sql)
			if tree != nil {
				defer ast.ReleaseAST(tree)
			}

			var diagnostic *sqlerrors.Error
			if !errors.As(err, &diagnostic) {
				t.Fatalf("parse %q: got %v, want a structured parser error", tc.sql, err)
			}
			if !strings.Contains(diagnostic.Message, tc.message) {
				t.Errorf("parse %q: message = %q, want %q", tc.sql, diagnostic.Message, tc.message)
			}
			if loc := diagnostic.Location; loc.Line != tc.line || loc.Column != tc.column {
				t.Errorf("parse %q: location = %d:%d, want %d:%d", tc.sql, loc.Line, loc.Column, tc.line, tc.column)
			}
		})
	}
}

func TestSQLServerParserDiagnostics(t *testing.T) {
	checkParserErrors(t, keywords.DialectSQLServer, []parserErrorCase{
		{"tracking_expression", "WITH CHANGE_TRACKING_CONTEXT (1 +\n  ) UPDATE t SET c = 1", "unexpected token: RPAREN", 2, 3},
		{"namespace_uri", "WITH XMLNAMESPACES (DEFAULT 42) SELECT 1", "expected namespace URI", 1, 29},
		{"namespace_prefix", "WITH XMLNAMESPACES ('urn:example' AS 42) SELECT 1", "expected AS namespace prefix", 1, 38},
		{"namespace_close", "WITH XMLNAMESPACES (DEFAULT 'urn:example' SELECT 1", "expected )", 1, 43},
		{"write_target", "UPDATE t SET @v.WRITE('x', 0, 1)", "expected column before .WRITE", 1, 16},
		{"write_arguments", "UPDATE t SET c.WRITE('x', , 1)", "unexpected token: COMMA", 1, 27},
		{"partition_keyword", "TRUNCATE TABLE t WITH (PARTITION (1))", "expected PARTITIONS", 1, 24},
		{"partition_open", "TRUNCATE TABLE t WITH (PARTITIONS 1)", "expected (", 1, 35},
		{"partition_start", "TRUNCATE TABLE t WITH (PARTITIONS ('x'))", "expected partition number", 1, 36},
		{"partition_close", "TRUNCATE TABLE t WITH (PARTITIONS (1) ;", "expected )", 1, 39},
		{"change_version_comma", "SELECT * FROM CHANGETABLE(CHANGES dbo.t 1) AS ct", "expected , before sync version", 1, 41},
		{"change_version", "SELECT * FROM CHANGETABLE(CHANGES t, ) AS ct", "unexpected token: RPAREN", 1, 38},
		{"change_force_seek", "SELECT * FROM CHANGETABLE(CHANGES t, 1, NOLOCK) AS ct", "expected FORCESEEK", 1, 41},
		{"change_close", "SELECT * FROM CHANGETABLE(CHANGES t, 1 ;", "expected )", 1, 40},
		{"openxml_table_close", "SELECT * FROM OPENXML(@doc, '/r') WITH (dbo.t ;", "expected ) after OPENXML table name", 1, 47},
		{"openxml_column", "SELECT * FROM OPENXML(@doc, '/r') WITH (, id INT)", "expected OPENXML column name", 1, 41},
		{"openxml_type", "SELECT * FROM OPENXML(@doc, '/r') WITH (id 42)", "expected data type", 1, 44},
		{"openxml_schema_close", "SELECT * FROM OPENXML(@doc, '/r') WITH (id INT ;", "expected ) after OPENXML schema", 1, 48},
		{"fulltext_language", "CREATE FULLTEXT INDEX ON dbo.t (body LANGUAGE ;) KEY INDEX ix", "unexpected token: SEMICOLON", 1, 47},
		{"fulltext_tracking", "CREATE FULLTEXT INDEX ON dbo.t (body) KEY INDEX ix WITH CHANGE_TRACKING = YES", "expected AUTO, MANUAL or OFF", 1, 75},
		{"key_name", "CREATE SYMMETRIC KEY 42 WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE cert", "expected key or certificate name", 1, 22},
		{"key_algorithm", "CREATE SYMMETRIC KEY k ENCRYPTION BY CERTIFICATE cert", "expected WITH ALGORITHM = algorithm", 1, 24},
		{"key_encryption", "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 BY CERTIFICATE cert", "expected ENCRYPTION BY", 1, 49},
		{"key_protection", "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY 42", "expected certificate, key or password", 1, 63},
		{"key_encrypt_password", "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY PASSWORD = 42", "expected = password literal", 1, 74},
		{"send_handle", "SEND ON CONVERSATION 42", "expected conversation handle", 1, 22},
		{"send_handle_expression", "SEND ON CONVERSATION $PARTITION.;", "expected partition function name", 1, 33},
		{"send_body", "SEND ON CONVERSATION @handle ()", "unexpected token: RPAREN", 1, 31},
		{"send_close", "SEND ON CONVERSATION @handle ('x' ;", "expected ) after message", 1, 35},
		{"receive_top_expression", "RECEIVE TOP () message_body FROM q", "expected expression after TOP", 1, 14},
		{"receive_columns", "RECEIVE , FROM q", "unexpected token: COMMA", 1, 9},
		{"receive_from", "RECEIVE message_body ;", "expected FROM queue", 1, 22},
		{"receive_into", "RECEIVE message_body FROM q INTO 42", "expected table variable", 1, 34},
		{"vector_value", "SELECT * FROM VECTOR_SEARCH(TABLE = , COLUMN = v, SIMILAR_TO = @v, METRIC = 'cosine', TOP_N = 5)", "unexpected token: COMMA", 1, 37},
		{"vector_table_alias", "SELECT * FROM VECTOR_SEARCH(TABLE = t AS , COLUMN = v, SIMILAR_TO = @v, METRIC = 'cosine', TOP_N = 5)", "expected table alias", 1, 42},
		{"merge_top_expression", "MERGE TOP () INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE;", "expected expression after TOP", 1, 12},
		{"sequence_window", "SELECT NEXT VALUE FOR seq OVER 42", "expected (", 1, 32},
	})
}
