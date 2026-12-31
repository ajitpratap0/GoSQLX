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
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestRedshiftParserDiagnostics(t *testing.T) {
	checkParserErrors(t, keywords.DialectRedshift, []parserErrorCase{
		{"group_name", "CREATE GROUP 42", "expected group name", 1, 14},
		{"group_user_name", "CREATE GROUP g WITH USER 42", "expected user name", 1, 26},
		{"group_user_keyword", "CREATE GROUP g WITH 42", "expected USER after WITH", 1, 21},
		{"policy_name", "CREATE MASKING POLICY 42 WITH (v INT) USING (v)", "expected policy name", 1, 23},
		{"policy_parameters", "CREATE MASKING POLICY p WITH (42 INT) USING (0)", "expected parameter name", 1, 31},
		{"policy_with", "CREATE MASKING POLICY p USING (0)", "expected WITH", 1, 25},
		{"policy_alias", "CREATE RLS POLICY p AS 42 USING (TRUE)", "expected policy alias", 1, 24},
		{"policy_using", "CREATE RLS POLICY p USING TRUE", "expected USING (expression)", 1, 27},
		{"policy_expression_close", "CREATE MASKING POLICY p WITH (v INT) USING (v ;", "expected ) after policy expression", 1, 47},
		{"policy_attach_on", "ATTACH RLS POLICY p t TO ROLE r", "expected ON", 1, 21},
		{"policy_attach_table", "ATTACH RLS POLICY p ON TABLE 42 TO ROLE r", "expected table name", 1, 30},
		{"policy_attach_more_tables", "ATTACH RLS POLICY p ON TABLE t, 42 TO ROLE r", "expected table name", 1, 33},
		{"policy_attach_inputs", "ATTACH MASKING POLICY p ON t(c) USING (42) TO ROLE r", "expected input columns", 1, 40},
		{"policy_detach_from", "DETACH MASKING POLICY p ON t(c) TO ROLE r", "expected FROM", 1, 33},
		{"policy_principal", "ATTACH RLS POLICY p ON TABLE t TO ROLE 42", "expected user or role", 1, 40},
		{"policy_priority", "ATTACH MASKING POLICY p ON t(c) TO ROLE r PRIORITY 'high'", "expected priority number", 1, 52},
		{"share_name", "CREATE DATASHARE 42", "expected datashare name", 1, 18},
		{"share_grant_to", "GRANT USAGE ON DATASHARE s ;", "expected recipient clause", 1, 28},
		{"share_recipient_kind", "GRANT USAGE ON DATASHARE s TO ROLE r", "expected NAMESPACE or ACCOUNT", 1, 31},
		{"share_recipient_value", "GRANT USAGE ON DATASHARE s TO ACCOUNT 123456789012", "expected recipient string", 1, 39},
		{"share_setting", "ALTER DATASHARE s SET UNKNOWN TRUE", "expected datashare setting", 1, 23},
		{"share_flag", "ALTER DATASHARE s SET PUBLICACCESSIBLE = 42", "expected TRUE or FALSE", 1, 42},
		{"share_for_schema", "ALTER DATASHARE s SET INCLUDENEW = TRUE SCHEMA sales", "expected FOR SCHEMA", 1, 41},
		{"share_schema_name", "ALTER DATASHARE s SET INCLUDENEW = TRUE FOR SCHEMA 42", "expected schema name", 1, 52},
		{"share_action", "ALTER DATASHARE s RENAME TO new_name", "expected ADD, REMOVE or SET", 1, 19},
		{"share_object_kind", "ALTER DATASHARE s ADD VIEW v", "expected TABLE or SCHEMA", 1, 23},
		{"share_object_name", "ALTER DATASHARE s ADD TABLE 42", "expected datashare object name", 1, 29},
		{"share_function_signature", "ALTER DATASHARE s ADD FUNCTION f ;", "expected function name and signature", 1, 34},
		{"share_function_type", "ALTER DATASHARE s ADD FUNCTION f(\n  42)", "expected data type", 2, 3},
		{"share_function_close", "ALTER DATASHARE s ADD FUNCTION f(INT ;", "expected ) after signature", 1, 38},
		{"row_security_state", "ALTER TABLE t ROW LEVEL SECURITY 42", "expected ON or OFF", 1, 34},
		{"row_security_conjunction", "ALTER TABLE t ROW LEVEL SECURITY ON CONJUNCTION TYPE XOR", "expected AND or OR", 1, 54},
		{"column_encoding", "ALTER TABLE t ALTER COLUMN c ENCODE 42", "expected compression encoding", 1, 37},
		{"unpivot_object", "SELECT * FROM UNPIVOT t.;", "expected identifier after .", 1, 25},
		{"row_security_level", "ALTER TABLE t ROW \"LEVEL\" SECURITY ON", "expected ROW LEVEL SECURITY", 1, 19},
	})
}

func TestOracleParserDiagnostics(t *testing.T) {
	checkParserErrors(t, keywords.DialectOracle, []parserErrorCase{
		{"year_precision", "SELECT INTERVAL '1' YEAR(10) FROM dual", "expected YEAR precision from 0 to 9", 1, 26},
		{"year_precision_close", "SELECT INTERVAL '1' YEAR(2 TO MONTH FROM dual", "expected ) after YEAR precision", 1, 28},
		{"type_test_open", "SELECT * FROM t WHERE val IS OF TYPE person_t", "expected ( after IS OF", 1, 38},
		{"type_test_close", "SELECT * FROM t WHERE val IS OF (person_t ;", "expected ) after type name", 1, 43},
		{"collection_operand", "SELECT * FROM t WHERE v MEMBER OF )", "unexpected token: RPAREN", 1, 35},
		{"xmlquery_passing_expression", "SELECT XMLQUERY('$x' PASSING ) FROM dual", "unexpected token: RPAREN", 1, 30},
		{"xmlquery_variable", "SELECT XMLQUERY('$x' PASSING v AS\n  42 RETURNING CONTENT) FROM t", "expected XMLQUERY variable name", 2, 3},
		{"xmlquery_close", "SELECT XMLQUERY('$x' RETURNING CONTENT FROM dual", "expected )", 1, 40},
		{"drop_column_name", "ALTER TABLE t DROP (a, )", "expected column name", 1, 24},
		{"drop_columns_close", "ALTER TABLE t DROP (a ;", "expected ) after column names", 1, 23},
		{"cluster_open", "CREATE TABLE t (c INT) CLUSTER cl ;", "expected ( after cluster name", 1, 35},
		{"cluster_column", "CREATE TABLE t (c INT) CLUSTER cl ()", "expected column name", 1, 36},
		{"cluster_close", "CREATE TABLE t (c INT) CLUSTER cl (c ;", "expected ) after cluster columns", 1, 38},
		{"vector_organization", "CREATE VECTOR INDEX ix ON t (v) ORGANIZATION HASH", "expected vector index organization", 1, 46},
		{"vector_distance", "CREATE VECTOR INDEX ix ON t (v) DISTANCE HAMMING2", "expected vector distance metric", 1, 42},
		{"vector_accuracy", "CREATE VECTOR INDEX ix ON t (v) WITH TARGET ACCURACY '95'", "expected target accuracy", 1, 54},
		{"duality_actions", "CREATE JSON RELATIONAL DUALITY VIEW dv AS SELECT JSON {'_id' : t.id} FROM t WITH ;", "expected INSERT, UPDATE or DELETE", 1, 82},
		{"index_parameter_string", "CREATE INDEX ix ON t (c) INDEXTYPE IS ctxsys.context PARAMETERS (42)", "expected parenthesized PARAMETERS string", 1, 66},
		{"index_parameter_close", "CREATE INDEX ix ON t (c) INDEXTYPE IS ctxsys.context PARAMETERS ('SYNC (ON COMMIT)' ;", "expected ) after index parameters", 1, 85},
		{"cast_default", "SELECT CAST(v AS NUMBER DEFAULT ) FROM t", "unexpected token: RPAREN", 1, 33},
		{"drop_empty_column_name", "ALTER TABLE t DROP (\"\")", "expected column name", 1, 21},
	})
}

func TestBigQueryParserDiagnostics(t *testing.T) {
	checkParserErrors(t, keywords.DialectBigQuery, []parserErrorCase{
		{"aggregate_having_kind", "SELECT ANY_VALUE(v HAVING SUM x) FROM t", "expected MAX or MIN after HAVING", 1, 27},
		{"aggregate_having_expr", "SELECT ANY_VALUE(v HAVING MAX ) FROM t", "unexpected token: RPAREN", 1, 31},
		{"aggregate_limit", "SELECT ARRAY_AGG(v ORDER BY v LIMIT ) FROM t", "unexpected token: RPAREN", 1, 37},
		{"clone_system_time", "CREATE TABLE snapshot CLONE t FOR SYSTEM_DATE AS OF CURRENT_TIMESTAMP()", "expected SYSTEM_TIME after FOR", 1, 35},
		{"privacy_options", "SELECT WITH DIFFERENTIAL_PRIVACY OPTIONS = 1 COUNT(*) FROM t", "expected ( after OPTIONS", 1, 42},
	})
}

func TestSnowflakeParserDiagnostics(t *testing.T) {
	checkParserErrors(t, keywords.DialectSnowflake, []parserErrorCase{
		{"object_exclude", "SELECT OBJECT_CONSTRUCT(* EXCLUDE (,)) FROM t", "expected column name", 1, 36},
		{"table_tag", "CREATE TABLE t (a INT) WITH TAG 42", "expected (", 1, 33},
	})
}
