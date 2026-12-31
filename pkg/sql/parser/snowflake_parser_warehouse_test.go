// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestSnowflakeWarehouseSyntaxErrors(t *testing.T) {
	checkWarehouseSyntaxErrors(t, keywords.DialectSnowflake, []warehouseSyntaxCase{
		{"object wildcard exclude", "SELECT {* EXCLUDE ()} FROM t", "expected column name,", 1, 20},
		{"typed lambda precision", "SELECT TRANSFORM(items, x NUMBER('bad') -> x) FROM t", "expected numeric type parameter", 1, 34},
		{"typed lambda arrow", "SELECT TRANSFORM(items, x NUMBER(10) x) FROM t", "expected -> after lambda parameter type,", 1, 38},
		{"template opening parenthesis", "CREATE TABLE t USING TEMPLATE SELECT 1", "expected ( after USING TEMPLATE,", 1, 31},
		{"template query", "CREATE TABLE t USING TEMPLATE (1)", "expected SELECT or WITH,", 1, 32},
		{"template closing parenthesis", "CREATE TABLE t USING TEMPLATE (SELECT 1;", "expected ) after template query,", 1, 40},
		{"row access policy name", "CREATE TABLE t (id INT) WITH ROW ACCESS POLICY 123 ON (id)", "expected identifier,", 1, 48},
		{"row access policy on clause", "CREATE TABLE t (id INT) WITH ROW ACCESS POLICY p (id)", "expected ON after row access policy,", 1, 50},
		{"table tag equals", "CREATE TABLE t (id INT) WITH TAG (classification 'public')", "expected name = value,", 1, 50},
		{"view column masking policy keyword", "CREATE VIEW v (id WITH MASKING p) AS SELECT id FROM t", "expected POLICY after MASKING,", 1, 32},
		{"tag string value", "CREATE TABLE t (id INT) WITH TAG (classification = public_label)", "expected literal value,", 1, 52},
		{"tag closing parenthesis", "CREATE TABLE t (id INT) WITH TAG (classification = 'public';", "expected ),", 1, 60},
		{"result query id", "DESCRIBE RESULT 123", "expected query id or LAST_QUERY_ID(),", 1, 17},
		{"result function argument", "DESCRIBE RESULT LAST_QUERY_ID(,)", "unexpected token: COMMA (',')", 1, 31},
		{"comment object type", "COMMENT IF EXISTS ON 123 p IS 'description'", "expected object type,", 1, 22},
		{"comment object name", "COMMENT IF EXISTS ON TABLE 123 IS 'description'", "expected object name IS comment,", 1, 28},
		{"semantic view name", "SELECT * FROM SEMANTIC_VIEW(123 DIMENSIONS customers.region)", "expected semantic view name,", 1, 29},
		{"semantic view where before dimensions", "SELECT * FROM SEMANTIC_VIEW(sales\n  WHERE region = 'west')", "expected semantic view clause before WHERE,", 2, 3},
		{"semantic view clause", "SELECT * FROM SEMANTIC_VIEW(sales )", "expected DIMENSIONS, METRICS or FACTS,", 1, 35},
		{"semantic view first dimension", "SELECT * FROM SEMANTIC_VIEW(sales DIMENSIONS )", "unexpected token: RPAREN (')')", 1, 46},
		{"semantic view next dimension", "SELECT * FROM SEMANTIC_VIEW(sales DIMENSIONS customers.region, )", "unexpected token: RPAREN (')')", 1, 64},
		{"semantic view where closing parenthesis", "SELECT * FROM SEMANTIC_VIEW(sales DIMENSIONS customers.region WHERE customers.region = 'west';", "expected ),", 1, 94},
		{"flow step", "SELECT 1 ->>\n  SELECT FROM t", "expected column expression,", 2, 10},
		{"procedure name", "WITH 123 AS PROCEDURE () RETURNS INT AS $$ BEGIN RETURN 1; END; $$ CALL p()", "expected name AS PROCEDURE,", 1, 6},
		{"procedure parameter list", "WITH p AS PROCEDURE RETURNS INT AS $$ BEGIN RETURN 1; END; $$ CALL p()", "expected parameter list,", 1, 21},
		{"procedure parameter name", "WITH p AS PROCEDURE (123 INT) RETURNS INT AS $$ BEGIN RETURN 1; END; $$ CALL p()", "expected parameter name,", 1, 22},
		{"procedure parameter type", "WITH p AS PROCEDURE (n) RETURNS INT AS $$ BEGIN RETURN 1; END; $$ CALL p()", "expected data type,", 1, 23},
		{"procedure parameters closing parenthesis", "WITH p AS PROCEDURE (n INT RETURNS INT AS $$ BEGIN RETURN 1; END; $$ CALL p()", "expected ) after parameters,", 1, 28},
		{"procedure returns clause", "WITH p AS PROCEDURE () INT AS $$ BEGIN RETURN 1; END; $$ CALL p()", "expected RETURNS,", 1, 24},
		{"procedure return type", "WITH p AS PROCEDURE () RETURNS 123 AS $$ BEGIN RETURN 1; END; $$ CALL p()", "expected data type,", 1, 32},
		{"procedure language", "WITH p AS PROCEDURE () RETURNS INT LANGUAGE RUST AS $$ BEGIN RETURN 1; END; $$ CALL p()", "expected SQL, JAVASCRIPT, PYTHON, JAVA or SCALA,", 1, 45},
		{"procedure body string", "WITH p AS PROCEDURE () RETURNS INT LANGUAGE SQL AS 123 CALL p()", "expected procedure body,", 1, 52},
		{"procedure missing body", "WITH p AS PROCEDURE () RETURNS INT LANGUAGE SQL CALL p()", "expected AS procedure body or imported handler,", 1, 49},
		{"procedure call keyword", "WITH p AS PROCEDURE () RETURNS INT LANGUAGE SQL AS $$ BEGIN RETURN 1; END; $$ SELECT 1", "expected CALL,", 1, 79},
		{"procedure call argument", "WITH p AS PROCEDURE (n INT) RETURNS INT LANGUAGE SQL AS $$ BEGIN RETURN n; END; $$ CALL p(,)", "unexpected token: COMMA (',')", 1, 91},
		{"procedure call parentheses", "WITH p AS PROCEDURE () RETURNS INT LANGUAGE SQL AS $$ BEGIN RETURN 1; END; $$ CALL p;", "expected CALL argument list,", 1, 85},
		{"view column comment", "CREATE VIEW v (id COMMENT 123) AS SELECT id FROM t", "expected column comment string,", 1, 27},
		{"procedure handler required", "WITH p AS PROCEDURE () RETURNS INT LANGUAGE PYTHON RUNTIME_VERSION = '3.11' AS $$ def run(session): return 1 $$ CALL p()", "expected HANDLER,", 1, 77},
		{"procedure handler equals", "WITH p AS PROCEDURE () RETURNS INT LANGUAGE PYTHON HANDLER 'run' AS $$ def run(session): return 1 $$ CALL p()", "expected = after HANDLER,", 1, 60},
		{"procedure package list", "WITH p AS PROCEDURE () RETURNS INT LANGUAGE PYTHON PACKAGES = 'snowflake-snowpark-python' HANDLER = 'run' AS $$ def run(session): return 1 $$ CALL p()", "expected one parenthesized PACKAGES list,", 1, 63},
		{"procedure import string", "WITH p AS PROCEDURE () RETURNS INT LANGUAGE PYTHON IMPORTS = (123) HANDLER = 'module.run' CALL p()", "expected string literal in IMPORTS,", 1, 63},
		{"procedure package list closing parenthesis", "WITH p AS PROCEDURE () RETURNS INT LANGUAGE PYTHON PACKAGES = ('snowflake-snowpark-python' HANDLER = 'run' AS $$ def run(session): return 1 $$ CALL p()", "expected ) after PACKAGES,", 1, 92},
		{"procedure runtime version", "WITH p AS PROCEDURE () RETURNS INT LANGUAGE PYTHON RUNTIME_VERSION = bad HANDLER = 'run' AS $$ def run(session): return 1 $$ CALL p()", "expected one runtime version,", 1, 70},
		{"procedure handler string", "WITH p AS PROCEDURE () RETURNS INT LANGUAGE PYTHON HANDLER = 123 AS $$ def run(session): return 1 $$ CALL p()", "expected one handler string,", 1, 62},
	})
}

func TestSnowflakeWarehouseLists(t *testing.T) {
	t.Run("multiple tags", func(t *testing.T) {
		const sql = "CREATE TABLE t (id INT) WITH TAG (classification = 'public', retention = 'short')"
		stmt := parseWarehouseStatement[*ast.CreateTableStatement](t, keywords.DialectSnowflake, sql)
		if stmt.Tags == nil || stmt.Tags.Type != "WITH TAG" {
			t.Fatalf("expected WITH TAG, got %#v", stmt.Tags)
		}
		tags, ok := stmt.Tags.Expr.(*ast.TupleExpression)
		if !ok || len(tags.Expressions) != 2 {
			t.Fatalf("expected two tag assignments, got %#v", stmt.Tags.Expr)
		}
		for i, want := range []struct{ name, value string }{{"classification", "public"}, {"retention", "short"}} {
			assignment, ok := tags.Expressions[i].(*ast.BinaryExpression)
			if !ok || assignment.Operator != "=" {
				t.Fatalf("tag %d: expected assignment, got %#v", i, tags.Expressions[i])
			}
			name, nameOK := assignment.Left.(*ast.Identifier)
			value, valueOK := assignment.Right.(*ast.LiteralValue)
			if !nameOK || name.Name != want.name || !valueOK || value.Value != want.value {
				t.Fatalf("tag %d: expected %s = %q, got %#v", i, want.name, want.value, assignment)
			}
		}
	})
	t.Run("multiple semantic dimensions", func(t *testing.T) {
		const sql = "SELECT * FROM SEMANTIC_VIEW(sales DIMENSIONS customers.region, customers.city)"
		stmt := parseWarehouseStatement[*ast.SelectStatement](t, keywords.DialectSnowflake, sql)
		if len(stmt.From) != 1 || stmt.From[0].TableFunc == nil {
			t.Fatalf("expected one semantic view source, got %#v", stmt.From)
		}
		call := stmt.From[0].TableFunc
		if call.Name != "SEMANTIC_VIEW" || len(call.Arguments) != 3 {
			t.Fatalf("expected view name and two dimensions, got %#v", call)
		}
		view, viewOK := call.Arguments[0].(*ast.Identifier)
		dimensions, dimensionsOK := call.Arguments[1].(*ast.KeywordArgument)
		city, cityOK := call.Arguments[2].(*ast.Identifier)
		if !viewOK || view.Name != "sales" || !dimensionsOK || dimensions.Keyword != "DIMENSIONS" ||
			!cityOK || city.Table != "customers" || city.Name != "city" {
			t.Fatalf("unexpected semantic view arguments %#v", call.Arguments)
		}
		region, ok := dimensions.Value.(*ast.Identifier)
		if !ok || region.Table != "customers" || region.Name != "region" {
			t.Fatalf("expected customers.region as the first dimension, got %#v", dimensions.Value)
		}
	})
}

func TestSnowflakeWarehouseCommentIfExists(t *testing.T) {
	const sql = "COMMENT IF EXISTS ON TABLE sales.orders IS 'Archived orders'"
	stmt := parseWarehouseStatement[*ast.CommentStatement](t, keywords.DialectSnowflake, sql)
	if !stmt.IfExists || stmt.ObjectKind != "TABLE" || stmt.Object.Name != "sales.orders" {
		t.Fatalf("expected a guarded comment on sales.orders, got %#v", stmt)
	}
	comment, ok := stmt.Comment.(*ast.LiteralValue)
	if !ok || comment.Type != "string" || comment.Value != "Archived orders" {
		t.Fatalf("expected the table comment string, got %#v", stmt.Comment)
	}
}
