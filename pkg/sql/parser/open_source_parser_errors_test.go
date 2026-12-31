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
	"fmt"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestMySQLParserDiagnostics(t *testing.T) {
	checkParserErrors(t, keywords.DialectMySQL, []parserErrorCase{
		{"import_file", "IMPORT TABLE FROM 42", "expected SDI file name", 1, 19},
		{"clone_directory_keywords", "CLONE LOCAL DATA DIR = '/backup'", "expected DIRECTORY", 1, 18},
		{"instance_reload", "ALTER INSTANCE RELOAD SSL", "expected TLS", 1, 23},
		{"instance_rotate", "ALTER INSTANCE RESET INNODB MASTER KEY", "expected ROTATE", 1, 16},
		{"instance_key_type", "ALTER INSTANCE ROTATE REDO MASTER KEY", "expected INNODB or BINLOG", 1, 23},
		{"instance_master_key", "ALTER INSTANCE ROTATE INNODB MASTER PASSWORD", "expected KEY", 1, 37},
		{"signal_sqlstate_keyword", "SIGNAL '45000'", "expected SQLSTATE", 1, 8},
		{"signal_sqlstate_characters", "SIGNAL SQLSTATE '4500!'", "expected SQLSTATE", 1, 17},
		{"signal_item_equals", "SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT 'failure'", "expected =", 1, 42},
		{"signal_item_value", "SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = )", "expected diagnostic value", 1, 44},
		{"signal_dollar_quote", "SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = $$bad$$", "dollar quoting is not a string literal in mysql", 1, 44},
		{"diagnostics_keyword", "GET CURRENT 'DIAGNOSTICS' @n = NUMBER", "expected DIAGNOSTICS", 1, 13},
		{"diagnostics_condition", "GET CURRENT DIAGNOSTICS CONDITION '1' @m = MESSAGE_TEXT", "expected condition number", 1, 35},
		{"diagnostics_target", "GET DIAGNOSTICS 42 = NUMBER", "expected user variable", 1, 17},
		{"diagnostics_equals", "GET DIAGNOSTICS @n NUMBER", "expected =", 1, 20},
		{"odbc_join_first", "SELECT * FROM {oj 42 LEFT OUTER JOIN b ON a.id = b.id}", "expected identifier", 1, 19},
		{"odbc_join_condition", "SELECT * FROM {oj a LEFT OUTER JOIN b ON }", "unexpected token: RBRACE", 1, 42},
		{"subpartition_engine", "CREATE TABLE t (a INT) PARTITION BY RANGE (a) SUBPARTITION BY HASH (a) (PARTITION p0 VALUES LESS THAN (10) (SUBPARTITION s0 ENGINE = BOGUS))", "expected partition storage engine", 1, 134},
	})
}

func TestMariaDBParserDiagnostics(t *testing.T) {
	checkParserErrors(t, keywords.DialectMariaDB, []parserErrorCase{
		{"aggregate_limit", "SELECT GROUP_CONCAT(v LIMIT ) FROM t", "unexpected token: RPAREN", 1, 29},
		{"aggregate_offset", "SELECT GROUP_CONCAT(v LIMIT 2 OFFSET ) FROM t", "unexpected token: RPAREN", 1, 38},
		{"vector_m", "CREATE TABLE t (v VECTOR(3) NOT NULL, VECTOR INDEX ix(v) M = 2.5)", "expected integer for M", 1, 62},
		{"vector_distance", "CREATE TABLE t (v VECTOR(3) NOT NULL, VECTOR INDEX ix(v) DISTANCE = MANHATTAN)", "expected COSINE or EUCLIDEAN", 1, 69},
	})
}

func TestPostgreSQLParserDiagnostics(t *testing.T) {
	checkParserErrors(t, keywords.DialectPostgreSQL, []parserErrorCase{
		{"compression_method", "CREATE TABLE t (v text COMPRESSION 'pglz')", "expected compression method", 1, 36},
		{"typed_table_name", "CREATE TABLE t OF 42", "expected identifier", 1, 19},
		{"typed_table_column", "CREATE TABLE t OF row_t (,)", "expected typed table column", 1, 26},
		{"returning_alias_open", "DELETE FROM t RETURNING WITH OLD AS o o.id", "expected (", 1, 30},
		{"returning_alias_kind", "DELETE FROM t RETURNING WITH (BEFORE AS o) o.id", "expected OLD or NEW", 1, 31},
		{"returning_alias_as", "DELETE FROM t RETURNING WITH (OLD o) o.id", "expected AS", 1, 35},
		{"returning_alias_name", "DELETE FROM t RETURNING WITH (OLD AS ) id", "expected alias after AS", 1, 38},
		{"returning_alias_close", "DELETE FROM t RETURNING WITH (OLD AS o ;", "expected )", 1, 40},
		{"join_using_alias", "SELECT * FROM a JOIN b USING (id) AS ;", "expected alias after USING (...) AS", 1, 38},
		{"variadic_value", "SELECT f(VARIADIC + )", "unexpected token: RPAREN", 1, 21},
		{"json_returning_type", "SELECT JSON_ARRAY(1 RETURNING )", "expected data type", 1, 31},
		{"interval_precision", "SELECT INTERVAL(7) '1 second'", "expected interval precision from 0 to 6", 1, 17},
		{"insert_subscript", "INSERT INTO t (arr[]) VALUES (1)", "empty array subscript", 1, 20},
	})
}

func TestSQLiteParserDiagnostics(t *testing.T) {
	checkParserErrors(t, keywords.DialectSQLite, []parserErrorCase{
		{"delete_index_name", "DELETE FROM t INDEXED BY 42 WHERE id = 1", "expected index name", 1, 26},
		{"second_conflict_action", "INSERT INTO t (a, b) VALUES (1, 2) ON CONFLICT(a) DO NOTHING ON CONFLICT(b) NOTHING", "expected DO", 1, 77},
	})
}

func TestJoinGroupRecursionDiagnostic(t *testing.T) {
	const levels = 100
	const prefix = "SELECT * FROM t"
	const join = " CROSS JOIN "
	beforeLimit := prefix + strings.Repeat(join+"(t", levels) + join
	sql := beforeLimit + "(t CROSS JOIN t)" + strings.Repeat(")", levels)
	checkParserErrors(t, keywords.DialectPostgreSQL, []parserErrorCase{
		{"nested_join_operand", sql, fmt.Sprintf("recursion depth %d exceeds limit of %d", levels+1, levels), 1, len(beforeLimit) + 1},
	})
}
