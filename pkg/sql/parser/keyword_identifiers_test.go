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

package parser

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// firstColumn returns the first select-list item of a single SELECT.
func utilFirstColumn(t *testing.T, d keywords.SQLDialect, sql string) ast.Expression {
	t.Helper()
	stmt := utilParseOne(t, d, sql)
	sel, ok := stmt.(*ast.SelectStatement)
	if !ok {
		t.Fatalf("%q: got %T, want *ast.SelectStatement", sql, stmt)
	}
	if len(sel.Columns) == 0 {
		t.Fatalf("%q: no select columns", sql)
	}
	return sel.Columns[0]
}

// After AS only a name can follow, so keywords spelled as plain words are
// accepted as select-list aliases; words that start a clause are not.
func TestParser_KeywordAliasAfterAS(t *testing.T) {
	tests := []struct {
		dialect keywords.SQLDialect
		sql     string
		alias   string
	}{
		{keywords.DialectPostgreSQL, "SELECT a AS share FROM t", "share"},
		{keywords.DialectPostgreSQL, "SELECT a AS filter FROM t", "filter"},
		{keywords.DialectPostgreSQL, "SELECT a AS key FROM t", "key"},
		{keywords.DialectMariaDB, "SELECT a AS next FROM t", "next"},
		{keywords.DialectMariaDB, "SELECT a AS first FROM t", "first"},
		{keywords.DialectMySQL, "SELECT a AS last FROM t", "last"},
		{keywords.DialectSnowflake, "SELECT a AS final FROM t", "final"},
		{keywords.DialectSnowflake, "SELECT a AS index FROM t", "index"},
		{keywords.DialectMySQL, "SELECT 1 AS `exists`", "exists"},
		{keywords.DialectPostgreSQL, "SELECT d AS date FROM t", "date"},
	}
	for _, tt := range tests {
		t.Run(string(tt.dialect)+"/"+tt.sql, func(t *testing.T) {
			col := utilFirstColumn(t, tt.dialect, tt.sql)
			ae, ok := col.(*ast.AliasedExpression)
			if !ok {
				t.Fatalf("got %T, want *ast.AliasedExpression", col)
			}
			if ae.Alias != tt.alias {
				t.Errorf("Alias = %q, want %q", ae.Alias, tt.alias)
			}
		})
	}

	for _, sql := range []string{"SELECT a AS FROM t", "SELECT a AS WHERE x = 1", "SELECT a AS UNION SELECT b"} {
		if _, err := ParseWithDialect(sql, keywords.DialectPostgreSQL); err == nil {
			t.Errorf("%q parsed, want an error", sql)
		}
	}
}

// Role-option words (OWNER, URL, MEMBER, ...) are keyword tokens only so the
// role and ALTER statements can match them; as an operand they are names.
func TestParser_KeywordColumnNames(t *testing.T) {
	tests := []struct {
		dialect keywords.SQLDialect
		sql     string
		name    string
		table   string
	}{
		{keywords.DialectPostgreSQL, "SELECT owner FROM t", "owner", ""},
		{keywords.DialectPostgreSQL, "SELECT t.owner FROM t", "owner", "t"},
		{keywords.DialectMySQL, "SELECT url FROM links", "url", ""},
		{keywords.DialectPostgreSQL, "SELECT member FROM teams WHERE member = 1", "member", ""},
		{keywords.DialectSnowflake, "SELECT policy FROM t", "policy", ""},
		{keywords.DialectPostgreSQL, "SELECT key FROM settings WHERE key = 'a'", "key", ""},
		{keywords.DialectSQLite, "SELECT s.key FROM settings s", "key", "s"},
		{keywords.DialectPostgreSQL, "SELECT index FROM t", "index", ""},
		{keywords.DialectPostgreSQL, "SELECT first, last FROM people", "first", ""},
		{keywords.DialectMySQL, "SELECT next FROM t", "next", ""},
		{keywords.DialectMySQL, "SELECT source, target FROM edges", "source", ""},
		{keywords.DialectPostgreSQL, "SELECT filter FROM t", "filter", ""},
		{keywords.DialectMySQL, "SELECT share FROM t", "share", ""},
		{keywords.DialectSnowflake, "SELECT final FROM t", "final", ""},
		{keywords.DialectPostgreSQL, "SELECT temporary FROM t", "temporary", ""},
	}
	for _, tt := range tests {
		t.Run(string(tt.dialect)+"/"+tt.sql, func(t *testing.T) {
			col := utilFirstColumn(t, tt.dialect, tt.sql)
			id, ok := col.(*ast.Identifier)
			if !ok {
				t.Fatalf("got %T, want *ast.Identifier", col)
			}
			if id.Name != tt.name || id.Table != tt.table {
				t.Errorf("name/table = %q/%q, want %q/%q", id.Name, id.Table, tt.name, tt.table)
			}
		})
	}

	// KEY, INDEX and VIEW are reserved in MySQL, MariaDB, SQL Server's and
	// Oracle's grammars; a keyword followed by '(' is not a column.
	for _, tc := range []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{keywords.DialectMySQL, "SELECT key FROM t"},
		{keywords.DialectMariaDB, "SELECT index FROM t"},
		{keywords.DialectOracle, "SELECT view FROM t"},
		{keywords.DialectPostgreSQL, "SELECT share(1)"},
	} {
		if _, err := ParseWithDialect(tc.sql, tc.dialect); err == nil {
			t.Errorf("%s: %q parsed, want an error", tc.dialect, tc.sql)
		}
	}
}

// A delimited identifier is a name, never a keyword: `key`, `from` and
// [Group] parse as identifiers, record their delimiter, and render with it.
func TestParser_DelimitedKeywordIdentifiers(t *testing.T) {
	tests := []struct {
		dialect keywords.SQLDialect
		sql     string
		name    string
		style   rune
		want    string // Identifier.SQL()
	}{
		{keywords.DialectMySQL, "SELECT `key` FROM t", "key", '`', "`key`"},
		{keywords.DialectMySQL, "SELECT `from` FROM t", "from", '`', "`from`"},
		{keywords.DialectMariaDB, "SELECT `default` FROM t", "default", '`', "`default`"},
		{keywords.DialectMySQL, "SELECT `my col` FROM t", "my col", '`', "`my col`"},
		{keywords.DialectMySQL, "SELECT `users`.`select` FROM users", "select", '`', "users.`select`"},
		{keywords.DialectMySQL, "SELECT `id` FROM t", "id", '`', "id"},
		{keywords.DialectSQLServer, "SELECT [Group] FROM t", "Group", '[', "[Group]"},
		{keywords.DialectSQLServer, "SELECT [Order].[x y] FROM t", "x y", '[', "[Order].[x y]"},
		{keywords.DialectPostgreSQL, `SELECT "select" FROM t`, "select", '"', `"select"`},
	}
	for _, tt := range tests {
		t.Run(string(tt.dialect)+"/"+tt.sql, func(t *testing.T) {
			col := utilFirstColumn(t, tt.dialect, tt.sql)
			id, ok := col.(*ast.Identifier)
			if !ok {
				t.Fatalf("got %T, want *ast.Identifier", col)
			}
			if id.Name != tt.name || id.QuoteStyle != tt.style {
				t.Errorf("name/style = %q/%q, want %q/%q", id.Name, id.QuoteStyle, tt.name, tt.style)
			}
			if got := id.SQL(); got != tt.want {
				t.Errorf("SQL() = %s, want %s", got, tt.want)
			}
			// Quoted keeps its meaning: ANSI double quotes only.
			if id.Quoted != (tt.style == '"') {
				t.Errorf("Quoted = %v for style %q", id.Quoted, tt.style)
			}
		})
	}
}

// A delimited identifier may follow a column as an implicit alias.
func TestParser_DelimitedImplicitAlias(t *testing.T) {
	col := utilFirstColumn(t, keywords.DialectMariaDB, "SELECT b `z` FROM t")
	ae, ok := col.(*ast.AliasedExpression)
	if !ok {
		t.Fatalf("got %T, want *ast.AliasedExpression", col)
	}
	if ae.Alias != "z" {
		t.Errorf("Alias = %q, want z", ae.Alias)
	}
}

// SQL Server system variables are names that are never quoted.
func TestParser_SystemVariableNotQuoted(t *testing.T) {
	col := utilFirstColumn(t, keywords.DialectSQLServer, "SELECT @@VERSION")
	id, ok := col.(*ast.Identifier)
	if !ok {
		t.Fatalf("got %T, want *ast.Identifier", col)
	}
	if got := id.SQL(); got != "@@VERSION" {
		t.Errorf("SQL() = %s, want @@VERSION", got)
	}
	// A delimited name that happens to start with @ stays delimited.
	col = utilFirstColumn(t, keywords.DialectSQLServer, "SELECT [@@VERSION] FROM t")
	id, ok = col.(*ast.Identifier)
	if !ok {
		t.Fatalf("got %T, want *ast.Identifier", col)
	}
	if got := id.SQL(); got != "[@@VERSION]" {
		t.Errorf("SQL() = %s, want [@@VERSION]", got)
	}
}

// A select item may be followed by a bare alias whatever the expression is:
// a column, a qualified column, a function or a literal.
func TestParser_ImplicitSelectAlias(t *testing.T) {
	tests := []struct {
		dialect keywords.SQLDialect
		sql     string
		alias   string
	}{
		{keywords.DialectMySQL, "SELECT id name FROM users", "name"},
		{keywords.DialectMySQL, "SELECT name n FROM users", "n"},
		{keywords.DialectSQLite, "SELECT id x FROM t", "x"},
		{keywords.DialectSQLite, "SELECT t.id mail FROM t", "mail"},
		{keywords.DialectMariaDB, "SELECT b y FROM t", "y"},
		{keywords.DialectGeneric, "SELECT c d FROM t", "d"},
		{keywords.DialectPostgreSQL, "SELECT count(*) total FROM t", "total"},
		{keywords.DialectPostgreSQL, "SELECT a b, c d FROM t", "b"},
		{keywords.DialectSQLServer, "SELECT id x FROM t", "x"},
		{keywords.DialectOracle, "SELECT id x FROM t", "x"},
		{keywords.DialectSnowflake, "SELECT id x FROM t", "x"},
		{keywords.DialectClickHouse, "SELECT id x FROM t", "x"},
		// Implicit string aliases, where AS 'x' is also accepted.
		{keywords.DialectSQLite, "SELECT id 'ident' FROM t", "ident"},
		{keywords.DialectMySQL, "SELECT id 'ident' FROM t", "ident"},
		{keywords.DialectMariaDB, "SELECT id 'ident' FROM t", "ident"},
		{keywords.DialectSQLServer, "SELECT id 'ident' FROM t", "ident"},
		{keywords.DialectSQLServer, "SELECT id AS 'c d' FROM t", "c d"},
	}
	for _, tt := range tests {
		t.Run(string(tt.dialect)+"/"+tt.sql, func(t *testing.T) {
			col := utilFirstColumn(t, tt.dialect, tt.sql)
			ae, ok := col.(*ast.AliasedExpression)
			if !ok {
				t.Fatalf("got %T, want *ast.AliasedExpression", col)
			}
			if ae.Alias != tt.alias {
				t.Errorf("Alias = %q, want %q", ae.Alias, tt.alias)
			}
		})
	}

	// ROW is reserved in MySQL 8 (engine-confirmed), not in MariaDB.
	for _, sql := range []string{"SELECT row FROM t", "SELECT 1 FROM t row"} {
		if _, err := ParseWithDialect(sql, keywords.DialectMySQL); err == nil {
			t.Errorf("MySQL: %q parsed, want an error", sql)
		}
	}

	// A clause keyword, a set operator or the end of the item is not an alias.
	for _, tc := range []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{keywords.DialectPostgreSQL, "SELECT a FROM t"},
		{keywords.DialectPostgreSQL, "SELECT a, b FROM t WHERE a = 1"},
		{keywords.DialectPostgreSQL, "SELECT a INTO t2 FROM t"},
		{keywords.DialectMySQL, "SELECT a LIMIT 1"},
		{keywords.DialectPostgreSQL, "SELECT a ORDER BY a"},
	} {
		col := utilFirstColumn(t, tc.dialect, tc.sql)
		if _, ok := col.(*ast.Identifier); !ok {
			t.Errorf("%s %q: first column is %T, want a bare *ast.Identifier", tc.dialect, tc.sql, col)
		}
	}

	// A string literal followed by another one is MySQL's literal
	// concatenation, not an alias.
	if col := utilFirstColumn(t, keywords.DialectMySQL, "SELECT 'a' 'b'"); func() bool { _, ok := col.(*ast.AliasedExpression); return ok }() {
		t.Errorf("MySQL adjacent string literals parsed as an alias")
	}
}

// Without semicolons, T-SQL scripts run one statement into the next; the
// word that starts the next statement is not an alias for the select item.
func TestParser_ImplicitAliasKeepsTSQLStatementBoundary(t *testing.T) {
	for _, sql := range []string{
		"SELECT a FROM t\nSELECT b FROM u",
		"SELECT a\nUPDATE t SET x = 1",
		"SELECT 1\nINSERT INTO t VALUES (1)",
		"SELECT a\nDELETE FROM t",
		"SELECT a\nEXEC p",
		"SELECT a\nDECLARE @x INT",
		"SELECT a\nSET @x = 1",
		"SELECT a\nIF 1 = 1 SELECT 2",
		"SELECT a\nPRINT 'x'",
		"SELECT a\nGO\nSELECT b",
		"SELECT a\nRETURN",
		"SELECT a\nDROP TABLE t",
		"SELECT a\nCREATE TABLE t (x INT)",
		"SELECT a\nTRUNCATE TABLE t",
		"SELECT a\nWITH c AS (SELECT 1) SELECT * FROM c",
		"SELECT a\nBEGIN TRANSACTION",
		"SELECT a\nCOMMIT",
		"SELECT a\nUSE db",
		"SELECT a\nWHILE 1 = 1 SELECT 2",
		"SELECT a\nTHROW",
		"SELECT a\nTHROW 50000, 'x', 1",
	} {
		tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
		if err != nil {
			t.Errorf("%q: %v", sql, err)
			continue
		}
		if len(tree.Statements) < 2 {
			t.Errorf("%q: got %d statements, want at least 2", sql, len(tree.Statements))
		}
	}
}

// Statement words the parser does not support are still refused after a
// select item in a script without semicolons, as before: they are not read as
// an alias, which would silently absorb the statement. RECONFIGURE and
// SHUTDOWN are utility statements now, so they start a second statement.
func TestParser_UnsupportedTSQLStatementWordIsNotAlias(t *testing.T) {
	for _, sql := range []string{"SELECT a\nRECONFIGURE", "SELECT a\nSHUTDOWN"} {
		tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
		if err != nil {
			t.Errorf("%q: %v", sql, err)
			continue
		}
		if len(tree.Statements) != 2 {
			t.Errorf("%q: got %d statements, want 2", sql, len(tree.Statements))
		}
	}
	for _, sql := range []string{
		"SELECT a\nREVERT",
		"SELECT a\nKILL 51", "SELECT a\nCHECKPOINT", "SELECT a\nSETUSER",
		"SELECT a\nREADTEXT t.c @p 0 1",
	} {
		if _, err := ParseWithDialect(sql, keywords.DialectSQLServer); err == nil {
			t.Errorf("%q parsed, want an error (the word starts a statement)", sql)
		}
	}
}

// TABLESAMPLE is a clause word, never an implicit select-list alias.
func TestParser_TableSampleIsNotAnAlias(t *testing.T) {
	for _, d := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectSQLServer, keywords.DialectGeneric} {
		if _, err := ParseWithDialect("SELECT a TABLESAMPLE", d); err == nil {
			t.Errorf("%s: SELECT a TABLESAMPLE parsed, want an error", d)
		}
	}
}

// MySQL 8 reserves ROW, so it is not a table name there.
func TestParser_RowStaysReservedInMySQL(t *testing.T) {
	for _, sql := range []string{"INSERT INTO row (a) VALUES (1)", "CREATE TABLE row (a INT)"} {
		if _, err := ParseWithDialect(sql, keywords.DialectMySQL); err == nil {
			t.Errorf("%q parsed in MySQL, want an error", sql)
		}
	}
}

// Words that are not reserved in a dialect are plain names there.
func TestParser_NonReservedWordsAsNames(t *testing.T) {
	tests := []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{keywords.DialectMariaDB, "SELECT end FROM t"},
		{keywords.DialectMariaDB, "SELECT row FROM t"},
		{keywords.DialectMariaDB, "SELECT share, first, last, next, current FROM t"},
		{keywords.DialectMariaDB, "SELECT a FROM t row"},
		{keywords.DialectMariaDB, "SELECT a FROM row"},
		{keywords.DialectMariaDB, "SELECT t.end, t.row FROM t"},
		{keywords.DialectMySQL, "SELECT t.end, t.row FROM t"},
		{keywords.DialectMySQL, "SELECT end, current FROM t"},
		{keywords.DialectMySQL, "SELECT 1 FROM t end"},
		{keywords.DialectMySQL, "INSERT INTO end (a) VALUES (1)"},
		{keywords.DialectMySQL, "CREATE TABLE end (current INT)"},
		{keywords.DialectMariaDB, "INSERT INTO row (a) VALUES (1)"},
		{keywords.DialectMariaDB, "CREATE TABLE current (end INT, row INT)"},
		{keywords.DialectMySQL, "UPDATE end SET a = 1"},
		{keywords.DialectMySQL, "DELETE FROM end"},
		{keywords.DialectPostgreSQL, "SELECT 1 FROM t target WHERE target.a = 1"},
		{keywords.DialectPostgreSQL, "SELECT 1 FROM t AS target WHERE target.a = 1"},
		{keywords.DialectPostgreSQL, "SELECT 1 FROM t source, u matched"},
	}
	for _, tt := range tests {
		t.Run(string(tt.dialect)+"/"+tt.sql, func(t *testing.T) {
			utilParseOne(t, tt.dialect, tt.sql)
		})
	}
}

// ClickHouse takes a trailing comma in the select list and lets LIKE / ILIKE
// be called as functions.
func TestParser_ClickHouseSelectExtras(t *testing.T) {
	for _, sql := range []string{
		"SELECT user_id, FROM events",
		"SELECT a, b, FROM events WHERE a = 1",
		"SELECT * FROM events WHERE ilike(url, '%x%')",
		"SELECT like(url, '%x%') AS m FROM events",
		"SELECT notILike(url, 'a') FROM events",
	} {
		utilParseOne(t, keywords.DialectClickHouse, sql)
	}
	for _, d := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectSQLite} {
		if _, err := ParseWithDialect("SELECT a, FROM t", d); err == nil {
			t.Errorf("%s: trailing comma in the select list parsed, want an error", d)
		}
	}
}
