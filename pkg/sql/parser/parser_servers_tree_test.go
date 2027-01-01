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

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func parseServerTree[T ast.Statement](t *testing.T, dialect keywords.SQLDialect, sql, wantSQL string) T {
	t.Helper()
	tree, err := parseIn(dialect, sql)
	if err != nil {
		t.Fatalf("parse %q: %v", sql, err)
	}
	t.Cleanup(func() { ast.ReleaseAST(tree) })
	if len(tree.Statements) != 1 {
		t.Fatalf("parse %q: got %d statements, want 1", sql, len(tree.Statements))
	}
	if got := tree.SQL(); got != wantSQL {
		t.Errorf("SQL() = %q, want %q", got, wantSQL)
	}
	return vendorNode[T](t, tree.Statements[0])
}

func TestSQLServerSymmetricKeyProtectionTree(t *testing.T) {
	const create = "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY "
	cases := []struct {
		protection string
		clause     string
		protector  string
		password   string
	}{
		{"ASYMMETRIC KEY", "ASYMMETRIC KEY protector", "protector", ""},
		{"SYMMETRIC KEY", "SYMMETRIC KEY protector", "protector", ""},
		{"PASSWORD", "PASSWORD = 'secret'", "", "secret"},
	}
	for _, tc := range cases {
		t.Run(tc.protection, func(t *testing.T) {
			sql := create + tc.clause
			stmt := parseServerTree[*ast.SymmetricKeyStatement](t, keywords.DialectSQLServer, sql, sql)
			if stmt.Action != "CREATE" || stmt.Name.Name != "k" || stmt.Algorithm != "AES_256" ||
				stmt.Protection != tc.protection || stmt.Protector.Name != tc.protector {
				t.Errorf("unexpected key definition: %+v", stmt)
			}
			if tc.password == "" {
				if stmt.Password != nil {
					t.Errorf("key protection %q unexpectedly has a password", tc.protection)
				}
				return
			}
			password := vendorNode[*ast.LiteralValue](t, stmt.Password)
			if password.Type != "string" || password.Value != tc.password {
				t.Errorf("password = %+v, want a string literal with value %q", password, tc.password)
			}
		})
	}
}

func TestSQLServerReceiveIntoTree(t *testing.T) {
	const sql = "RECEIVE TOP (5) message_body FROM q INTO @messages"
	stmt := parseServerTree[*ast.ReceiveStatement](t, keywords.DialectSQLServer, sql, sql)
	if stmt.Top == nil || !stmt.Top.Parenthesized || stmt.Top.IsPercent || stmt.Top.WithTies {
		t.Fatalf("TOP = %+v, want TOP (count)", stmt.Top)
	}
	count := vendorNode[*ast.LiteralValue](t, stmt.Top.Count)
	if count.Type != "int" || count.Value != "5" {
		t.Errorf("TOP count = %+v, want integer 5", count)
	}
	if len(stmt.Columns) != 1 {
		t.Fatalf("received column count = %d, want 1", len(stmt.Columns))
	}
	column := vendorNode[*ast.Identifier](t, stmt.Columns[0])
	queue := vendorNode[*ast.Identifier](t, stmt.Queue)
	into := vendorNode[*ast.LiteralValue](t, stmt.Into)
	if column.Name != "message_body" || queue.Name != "q" || into.Type != "placeholder" || into.Value != "@messages" {
		t.Errorf("receive column = %+v, queue = %+v, INTO = %+v", column, queue, into)
	}
}

func TestRedshiftDatashareRecipientTree(t *testing.T) {
	const sql = "GRANT USAGE ON DATASHARE analytics TO ACCOUNT '123456789012'"
	stmt := parseServerTree[*ast.DatashareStatement](t, keywords.DialectRedshift, sql, sql)
	account := vendorNode[*ast.LiteralValue](t, stmt.Recipient)
	if stmt.Verb != "GRANT" || stmt.Name.Name != "analytics" || stmt.RecipientKind != "ACCOUNT" ||
		account.Type != "string" || account.Value != "123456789012" {
		t.Errorf("unexpected grant: %+v, recipient %+v", stmt, account)
	}
}

func TestOracleMultisetParenthesizedOperandTree(t *testing.T) {
	const sql = "SELECT a MULTISET UNION DISTINCT (b) FROM t"
	stmt := parseServerTree[*ast.SelectStatement](t, keywords.DialectOracle, sql, sql)
	if len(stmt.Columns) != 1 {
		t.Fatalf("select column count = %d, want 1", len(stmt.Columns))
	}
	union := vendorNode[*ast.BinaryExpression](t, stmt.Columns[0])
	left := vendorNode[*ast.Identifier](t, union.Left)
	group := vendorNode[*ast.ParenthesizedExpression](t, union.Right)
	right := vendorNode[*ast.Identifier](t, group.Expr)
	if union.Operator != "MULTISET UNION DISTINCT" || left.Name != "a" || right.Name != "b" {
		t.Errorf("unexpected multiset union: %+v, operands %+v and %+v", union, left, right)
	}
}

func TestOracleQuotedCollectionWordAliasTree(t *testing.T) {
	const sql = `SELECT a "member" FROM t`
	const wantSQL = `SELECT a AS "member" FROM t`
	stmt := parseServerTree[*ast.SelectStatement](t, keywords.DialectOracle, sql, wantSQL)
	if len(stmt.Columns) != 1 {
		t.Fatalf("select column count = %d, want 1", len(stmt.Columns))
	}
	alias := vendorNode[*ast.AliasedExpression](t, stmt.Columns[0])
	column := vendorNode[*ast.Identifier](t, alias.Expr)
	if alias.Alias != "member" || !alias.AliasQuote.Part(0) || column.Name != "a" {
		t.Errorf("unexpected alias: %+v for column %+v", alias, column)
	}
}

func TestOracleDomainIndexParametersTree(t *testing.T) {
	const sql = "CREATE INDEX ix ON t (c) INDEXTYPE IS ctxsys.context PARAMETERS ('SYNC (ON COMMIT)')"
	stmt := parseServerTree[*ast.CreateIndexStatement](t, keywords.DialectOracle, sql, sql)
	indexType := vendorNode[*ast.Identifier](t, stmt.IndexType)
	parameters := vendorNode[*ast.LiteralValue](t, stmt.IndexParameters)
	if stmt.Name != "ix" || stmt.Table != "t" || indexType.Table != "ctxsys" || indexType.Name != "context" ||
		parameters.Type != "string" || parameters.Value != "SYNC (ON COMMIT)" {
		t.Errorf("index = %+v, index type = %+v, parameters = %+v", stmt, indexType, parameters)
	}
}

func TestMySQLFamilySubpartitionEngineTree(t *testing.T) {
	const prefix = "CREATE TABLE t (a INT) PARTITION BY RANGE (a) SUBPARTITION BY HASH (a) " +
		"(PARTITION p0 VALUES LESS THAN (10) (SUBPARTITION s0 ENGINE = "
	cases := []struct {
		dialect keywords.SQLDialect
		engine  string
		want    ast.PartitionEngine
	}{
		{keywords.DialectMySQL, "MyISAM", ast.PartitionEngineMyISAM},
		{keywords.DialectMySQL, "NDB", ast.PartitionEngineNDB},
		{keywords.DialectMySQL, "NDBCLUSTER", ast.PartitionEngineNDBCluster},
		{keywords.DialectMariaDB, "Aria", ast.PartitionEngineAria},
	}
	for _, tc := range cases {
		t.Run(tc.engine, func(t *testing.T) {
			sql := prefix + tc.engine + "))"
			stmt := parseServerTree[*ast.CreateTableStatement](t, tc.dialect, sql, sql)
			if stmt.Name != "t" || len(stmt.Partitions) != 1 {
				t.Fatalf("table = %q, partitions = %+v, want table t with one partition", stmt.Name, stmt.Partitions)
			}
			partition := stmt.Partitions[0]
			if partition.Name != "p0" || len(partition.SubPartitions) != 1 {
				t.Fatalf("partition = %+v, want p0 with one subpartition", partition)
			}
			sub := partition.SubPartitions[0]
			if sub.Name != "s0" || sub.Engine != tc.want || sub.Storage {
				t.Errorf("subpartition = %+v, want s0 with ENGINE = %s", sub, tc.engine)
			}
		})
	}
}

func TestPostgreSQLTypedTableQualifiedTypeTree(t *testing.T) {
	const sql = `CREATE TABLE t OF "geo.types"."point.v1"`
	stmt := parseServerTree[*ast.CreateTableStatement](t, keywords.DialectPostgreSQL, sql, sql)
	if stmt.Name != "t" || stmt.OfType != "geo.types.point.v1" || stmt.SourceDots() == 0 ||
		!stmt.SourceQuote.Part(0) || !stmt.SourceQuote.Part(1) || len(stmt.Columns) != 0 {
		t.Errorf("unexpected typed table: %+v", stmt)
	}
}

func TestPostgreSQLJSONReturningFormatTree(t *testing.T) {
	const sql = "SELECT JSON_ARRAY(1 RETURNING text FORMAT JSON)"
	stmt := parseServerTree[*ast.SelectStatement](t, keywords.DialectPostgreSQL, sql, sql)
	if len(stmt.Columns) != 1 {
		t.Fatalf("select column count = %d, want 1", len(stmt.Columns))
	}
	call := vendorNode[*ast.FunctionCall](t, stmt.Columns[0])
	if call.Name != "JSON_ARRAY" || len(call.Arguments) != 1 || call.Extras == nil || len(call.Extras.Tail) != 2 {
		t.Fatalf("unexpected JSON_ARRAY call: %+v", call)
	}
	item := vendorNode[*ast.LiteralValue](t, call.Arguments[0])
	returning := vendorNode[*ast.KeywordArgument](t, call.Extras.Tail[0])
	format := vendorNode[*ast.KeywordArgument](t, call.Extras.Tail[1])
	if item.Type != "int" || item.Value != "1" || returning.Keyword != "RETURNING" || returning.TypeName != "text" ||
		format.Keyword != "FORMAT JSON" || format.Value != nil || format.TypeName != "" {
		t.Errorf("unexpected JSON array item or options: item %+v, returning %+v, format %+v", item, returning, format)
	}
}
