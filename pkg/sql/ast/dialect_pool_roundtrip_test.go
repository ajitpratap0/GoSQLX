// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast_test

import (
	"reflect"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

func checkDialectStatement(t *testing.T, stmt, kind ast.Statement, wantSQL, wantToken string) string {
	t.Helper()
	if reflect.TypeOf(stmt) != reflect.TypeOf(kind) {
		t.Fatalf("statement type = %T, want %T", stmt, kind)
	}
	renderer, ok := stmt.(interface{ SQL() string })
	if !ok {
		t.Fatalf("%T has no SQL method", stmt)
	}
	got := renderer.SQL()
	if got != wantSQL {
		t.Errorf("SQL() = %q, want %q", got, wantSQL)
	}
	if wantToken != "" && stmt.TokenLiteral() != wantToken {
		t.Errorf("TokenLiteral() = %q, want %q", stmt.TokenLiteral(), wantToken)
	}
	return got
}

func parseDialectStatements(t *testing.T, dialect keywords.SQLDialect, sql string, count int, check func([]ast.Statement)) {
	t.Helper()
	tree, err := parser.ParseWithDialect(sql, dialect)
	if err != nil {
		t.Fatalf("parse %q in %s: %v", sql, dialect, err)
	}
	defer ast.ReleaseAST(tree)
	if len(tree.Statements) != count {
		t.Fatalf("parse %q: got %d statements, want %d", sql, len(tree.Statements), count)
	}
	check(tree.Statements)
}

func TestDialectASTReleaseAndReparse(t *testing.T) {
	const (
		my = keywords.DialectMySQL
		ma = keywords.DialectMariaDB
		ts = keywords.DialectSQLServer
		sf = keywords.DialectSnowflake
		rs = keywords.DialectRedshift
		bq = keywords.DialectBigQuery
		ch = keywords.DialectClickHouse
		or = keywords.DialectOracle
	)
	// A real pooled ALTER makes ReleaseAST walk the batch even when the
	// dialect statement itself and all its children were allocated on the heap.
	const pooledTail = "; ALTER TABLE pool_probe ADD COLUMN pool_column INT"
	for _, tc := range []struct {
		name                 string
		dialect              keywords.SQLDialect
		kind                 ast.Statement
		token, first, second string
	}{
		{"signal", my, (*ast.SignalStatement)(nil), "SIGNAL",
			"SIGNAL SQLSTATE VALUE '45000' SET MESSAGE_TEXT = 'invalid order', MYSQL_ERRNO = 1001",
			"SIGNAL SQLSTATE '45001'"},
		{"get diagnostics", my, (*ast.GetDiagnosticsStatement)(nil), "GET DIAGNOSTICS",
			"GET DIAGNOSTICS CONDITION 1 @message = MESSAGE_TEXT, @errno = MYSQL_ERRNO",
			"GET DIAGNOSTICS @count = NUMBER"},
		{"clone", my, (*ast.CloneStatement)(nil), "CLONE",
			"CLONE LOCAL DATA DIRECTORY = '/backup/first'",
			"CLONE LOCAL DATA DIRECTORY = '/backup/second'"},
		{"import table", my, (*ast.ImportTableStatement)(nil), "IMPORT TABLE",
			"IMPORT TABLE FROM 'orders.sdi', 'items.sdi'",
			"IMPORT TABLE FROM 'users.sdi'"},
		{"symmetric key", ts, (*ast.SymmetricKeyStatement)(nil), "CREATE",
			"CREATE SYMMETRIC KEY orders_key AUTHORIZATION owner_name WITH ALGORITHM = AES_256 ENCRYPTION BY PASSWORD = 'first password'",
			"CLOSE SYMMETRIC KEY users_key"},
		{"send", ts, (*ast.SendStatement)(nil), "SEND",
			"SEND ON CONVERSATION @first MESSAGE TYPE order_message (@body)",
			"SEND ON CONVERSATION @second"},
		{"receive", ts, (*ast.ReceiveStatement)(nil), "RECEIVE",
			"RECEIVE TOP (5) message_body, message_type_name FROM orders_queue INTO @messages WHERE conversation_handle = @first",
			"RECEIVE message_body FROM users_queue"},
		{"redshift policy", rs, (*ast.RedshiftPolicyStatement)(nil), "CREATE",
			"CREATE RLS POLICY order_policy WITH (region INT, owner_id INT) AS src USING (src.region = 1 AND src.owner_id = 2)",
			"CREATE RLS POLICY user_policy WITH (enabled BOOLEAN) USING (enabled)"},
		{"cancel", rs, (*ast.CancelStatement)(nil), "CANCEL",
			"CANCEL 123 'stop the first query'",
			"CANCEL 456"},
		{"datashare", rs, (*ast.DatashareStatement)(nil), "",
			"GRANT USAGE ON DATASHARE orders TO NAMESPACE 'first-namespace'",
			"CREATE DATASHARE users"},
		{"comment", sf, (*ast.CommentStatement)(nil), "COMMENT",
			"COMMENT IF EXISTS ON TABLE orders IS 'first comment'",
			"COMMENT IF EXISTS ON VIEW users IS 'second comment'"},
		{"anonymous procedure with handler", sf, (*ast.AnonymousProcedureStatement)(nil), "WITH",
			"WITH p AS PROCEDURE (x INT) RETURNS INT LANGUAGE PYTHON RUNTIME_VERSION = '3.11' PACKAGES = ('snowflake-snowpark-python') IMPORTS = ('@stage/p.py') HANDLER = 'p.run' CALL p(8)",
			"WITH q AS PROCEDURE () RETURNS INT LANGUAGE SQL AS 'BEGIN RETURN 2; END;' CALL q()"},
		{"anonymous procedure with body", sf, (*ast.AnonymousProcedureStatement)(nil), "WITH",
			"WITH p AS PROCEDURE (x INT) RETURNS INT LANGUAGE SQL AS 'BEGIN RETURN x; END;' CALL p(8)",
			"WITH q AS PROCEDURE () RETURNS INT LANGUAGE SQL AS 'BEGIN RETURN 2; END;' CALL q()"},
		{"view options", bq, (*ast.CreateViewStatement)(nil), "",
			"CREATE VIEW orders (a, b OPTIONS (description = 'customer id')) AS SELECT a, b FROM src",
			"CREATE VIEW users AS SELECT id FROM src"},
		{"view policies and tags", sf, (*ast.CreateViewStatement)(nil), "",
			"CREATE VIEW orders (a WITH MASKING POLICY p USING (a, b) TAG (k = 'internal'), b) WITH ROW ACCESS POLICY rp ON (a) TAG (k = 'view') AS SELECT a, b FROM src",
			"CREATE VIEW users AS SELECT id FROM src"},
		{"table tags", sf, (*ast.CreateTableStatement)(nil), "",
			"CREATE TABLE orders (id INT) WITH TAG (k = 'internal')",
			"CREATE TABLE users (id INT)"},
		{"materialized view refresh", ch, (*ast.CreateMaterializedViewStatement)(nil), "",
			"CREATE MATERIALIZED VIEW orders REFRESH EVERY 1 HOUR TO dst AS SELECT a FROM src",
			"CREATE MATERIALIZED VIEW users TO other_dst AS SELECT id FROM other_src"},
		{"truncate partitions", ts, (*ast.TruncateStatement)(nil), "",
			"TRUNCATE TABLE orders WITH (PARTITIONS (1, 3 TO 5))",
			"TRUNCATE TABLE users"},
		{"write and change tracking", ts, (*ast.UpdateStatement)(nil), "",
			"WITH CHANGE_TRACKING_CONTEXT (@tracking) UPDATE orders SET body.WRITE('patch', 0, 5), version = 2",
			"UPDATE users SET body = 'new'"},
		{"xml namespaces and openxml", ts, (*ast.SelectStatement)(nil), "",
			"WITH XMLNAMESPACES ('urn:orders' AS ord) SELECT a.id, b.id FROM OPENXML(@h, '/order') WITH (dbo.orders) AS a CROSS JOIN OPENXML(@h, '/item') WITH (id INT '@id') AS b",
			"SELECT id FROM OPENXML(@other, '/user') AS u"},
		{"aggregate offset", ma, (*ast.SelectStatement)(nil), "",
			"SELECT GROUP_CONCAT(id ORDER BY id LIMIT 2 OFFSET 1) FROM orders",
			"SELECT GROUP_CONCAT(id) FROM users"},
		{"type predicate", or, (*ast.SelectStatement)(nil), "",
			"SELECT id FROM orders WHERE item IS OF (TYPE order_type) FETCH APPROX FIRST 5 ROWS ONLY",
			"SELECT id FROM users WHERE id IS NOT NULL"},
		{"with expression", bq, (*ast.SelectStatement)(nil), "",
			"SELECT WITH(a AS 1, b AS a + 1, a + b)",
			"SELECT WITH(x AS 7, x)"},
		{"object wildcard", sf, (*ast.SelectStatement)(nil), "",
			"SELECT {*} FROM orders",
			"SELECT {'id': 7} FROM users"},
		{"merge cte", ts, (*ast.MergeStatement)(nil), "",
			"WITH s AS (SELECT id FROM orders) MERGE TOP (2) INTO dst AS d USING s ON d.id = s.id WHEN MATCHED THEN DELETE",
			"MERGE INTO dst d USING users u ON d.id = u.id WHEN MATCHED THEN DELETE"},
		{"fulltext index", ts, (*ast.CreateIndexStatement)(nil), "",
			"CREATE FULLTEXT INDEX ON orders (body) KEY INDEX orders_pk ON catalog WITH CHANGE_TRACKING = AUTO",
			"CREATE FULLTEXT INDEX ON users (bio) KEY INDEX users_pk"},
		{"table function", bq, (*ast.CreateTableFunctionStatement)(nil), "CREATE TABLE FUNCTION",
			"CREATE TABLE FUNCTION ds.orders(x INT64, y STRING) RETURNS TABLE<a INT64, b STRING> OPTIONS (description = 'orders') AS (SELECT x AS a, y AS b)",
			"CREATE TABLE FUNCTION ds.users(i INT64) AS (SELECT i)"},
		{"model options", bq, (*ast.ModelOptionsStatement)(nil), "",
			"ALTER MODEL IF EXISTS ds.orders SET OPTIONS (description = 'first model')",
			"EXPORT MODEL ds.users OPTIONS (uri = 'gs://bucket/users')"},
		{"undrop schema", bq, (*ast.UndropSchemaStatement)(nil), "UNDROP SCHEMA",
			"UNDROP SCHEMA IF NOT EXISTS old_orders",
			"UNDROP SCHEMA old_users"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parseDialectStatements(t, tc.dialect, tc.second+pooledTail, 2, func(clean []ast.Statement) {
				exercise := func(t *testing.T) {
					parseDialectStatements(t, tc.dialect, tc.first+pooledTail, 2, func(first []ast.Statement) {
						stmt := first[0]
						rendered := checkDialectStatement(t, stmt, tc.kind, tc.first, tc.token)
						parseDialectStatements(t, tc.dialect, rendered+pooledTail, 2, func(reparsed []ast.Statement) {
							if !reflect.DeepEqual(stmt, reparsed[0]) {
								t.Errorf("reparsing %q changed its AST", rendered)
							}
						})
					})
					parseDialectStatements(t, tc.dialect, tc.second+pooledTail, 2, func(next []ast.Statement) {
						checkDialectStatement(t, next[0], tc.kind, tc.second, "")
						if !reflect.DeepEqual(clean[0], next[0]) {
							t.Errorf("reparsing %q after releasing %q changed its AST", tc.second, tc.first)
						}
					})
				}
				exercise(t)
				t.Run("concurrent", func(t *testing.T) {
					for range 4 {
						t.Run("worker", func(t *testing.T) {
							t.Parallel()
							for range 4 {
								exercise(t)
							}
						})
					}
				})
			})
		})
	}
}
