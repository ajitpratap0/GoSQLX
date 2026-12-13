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

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestConstraintCharacteristics checks that the engine-valid clauses that
// follow a column or table constraint parse, are kept in the AST and render
// back to SQL that parses to the same tree.
func TestConstraintCharacteristics(t *testing.T) {
	cases := []struct {
		name    string
		dialect keywords.SQLDialect
		sql     string
		want    string // rendered statement; defaults to sql
	}{
		// PostgreSQL
		{"pg exclude", keywords.DialectPostgreSQL, "CREATE TABLE r (a int, b tstzrange, EXCLUDE USING gist (a WITH =, b WITH &&))", ""},
		{"pg exclude full", keywords.DialectPostgreSQL, "CREATE TABLE r (a int, CONSTRAINT x EXCLUDE USING gist (a WITH =, (a + 1) int4_ops DESC WITH <>) INCLUDE (a) WHERE (a > 0) DEFERRABLE)", ""},
		{"pg check not valid", keywords.DialectPostgreSQL, "CREATE TABLE l (b numeric, CONSTRAINT c CHECK (b >= 0) NOT VALID)", ""},
		{"pg check no inherit", keywords.DialectPostgreSQL, "CREATE TABLE l (b numeric CHECK (b >= 0) NO INHERIT)", ""},
		{"pg fk not valid", keywords.DialectPostgreSQL, "CREATE TABLE l (b int, FOREIGN KEY (b) REFERENCES p (x) NOT VALID)", ""},
		{"pg alter unique using index", keywords.DialectPostgreSQL, "ALTER TABLE t ADD CONSTRAINT u UNIQUE USING INDEX i", ""},
		{"pg alter pk using index", keywords.DialectPostgreSQL, "ALTER TABLE t ADD CONSTRAINT u PRIMARY KEY USING INDEX i DEFERRABLE", ""},
		{"pg alter exclude", keywords.DialectPostgreSQL, "ALTER TABLE t ADD CONSTRAINT e EXCLUDE (a WITH =)", ""},
		{"pg unique include with", keywords.DialectPostgreSQL, "CREATE TABLE t (a int, b int, UNIQUE (a) INCLUDE (b) WITH (fillfactor = 70) USING INDEX TABLESPACE ts)", ""},
		{"pg inline pk include", keywords.DialectPostgreSQL, "CREATE TABLE t (a int PRIMARY KEY USING INDEX TABLESPACE ts)", ""},
		{"pg fk match full", keywords.DialectPostgreSQL, "CREATE TABLE t (a int, b int, FOREIGN KEY (a, b) REFERENCES p (x, y) MATCH FULL ON DELETE CASCADE NOT DEFERRABLE)", ""},
		{"pg inline references match", keywords.DialectPostgreSQL, "CREATE TABLE t (a int REFERENCES p (x) MATCH SIMPLE ON DELETE CASCADE DEFERRABLE INITIALLY IMMEDIATE)", ""},
		{"generic constraint attributes", keywords.DialectGeneric, "CREATE TABLE t (a int REFERENCES p (x) MATCH FULL DEFERRABLE INITIALLY IMMEDIATE, b int UNIQUE NOT DEFERRABLE)", ""},

		{"pg exclude operator()", keywords.DialectPostgreSQL, "CREATE TABLE r (a int, EXCLUDE USING gist (a WITH OPERATOR(pg_catalog.=)))", ""},
		{"sqlserver column pk filegroup", keywords.DialectSQLServer, "CREATE TABLE t (a INT PRIMARY KEY CLUSTERED ON [PRIMARY], b INT UNIQUE ON [PRIMARY])", ""},
		{"mysql pk using", keywords.DialectMySQL, "CREATE TABLE r (a INT, PRIMARY KEY (a) USING BTREE)", "CREATE TABLE r (a INT, PRIMARY KEY USING BTREE (a))"},

		// MySQL and MariaDB
		{"mysql fulltext parser", keywords.DialectMySQL, "CREATE TABLE r (b TEXT, FULLTEXT INDEX ft (b) WITH PARSER ngram)", ""},
		{"mysql invisible index", keywords.DialectMySQL, "CREATE TABLE r (a INT, INDEX i (a) INVISIBLE)", ""},
		{"mysql comment visible", keywords.DialectMySQL, "CREATE TABLE r (a INT, KEY i (a) COMMENT 'x' VISIBLE)", ""},
		{"mysql key block size", keywords.DialectMySQL, "CREATE TABLE r (a INT, KEY i (a) KEY_BLOCK_SIZE=8 USING BTREE)", "CREATE TABLE r (a INT, KEY i USING BTREE (a) KEY_BLOCK_SIZE = 8)"},
		{"mysql unique options", keywords.DialectMySQL, "CREATE TABLE r (a INT, UNIQUE KEY i (a) COMMENT 'x' INVISIBLE)", ""},
		// origin/main accepts USING both before and after the key part list
		// (parity); MySQL keeps the last one, and so does the AST.
		{"mysql key using before and after columns", keywords.DialectMySQL, "CREATE TABLE r (a INT, KEY i USING BTREE (a) USING HASH)", "CREATE TABLE r (a INT, KEY i USING HASH (a))"},
		{"mysql alter key using before and after columns", keywords.DialectMySQL, "ALTER TABLE r ADD UNIQUE KEY i USING BTREE (a) USING HASH", ""},
		{"mysql pk comment", keywords.DialectMySQL, "CREATE TABLE r (a INT, PRIMARY KEY (a) COMMENT 'x')", ""},
		{"mysql check not enforced", keywords.DialectMySQL, "CREATE TABLE r (a INT, CHECK (a > 0) NOT ENFORCED)", ""},
		{"mariadb without overlaps", keywords.DialectMariaDB, "CREATE TABLE r (a INT, UNIQUE (a, pp WITHOUT OVERLAPS))", ""},
		{"mariadb pk without overlaps", keywords.DialectMariaDB, "CREATE TABLE r (a INT, PRIMARY KEY (a, pp WITHOUT OVERLAPS))", ""},
		{"mariadb compressed", keywords.DialectMariaDB, "CREATE TABLE r (a TEXT COMPRESSED, b TEXT COMPRESSED=zlib)", ""},

		// SQL Server
		{"mssql period columns hidden", keywords.DialectSQLServer, "CREATE TABLE t (a INT, s DATETIME2 GENERATED ALWAYS AS ROW START HIDDEN NOT NULL, e DATETIME2 GENERATED ALWAYS AS ROW END HIDDEN)", ""},
		{"mssql alter add hidden", keywords.DialectSQLServer, "ALTER TABLE t ADD s DATETIME2 GENERATED ALWAYS AS ROW START HIDDEN", ""},
		{"mssql default for", keywords.DialectSQLServer, "ALTER TABLE t ADD CONSTRAINT df DEFAULT 'US' FOR c", ""},
		{"mssql default for bracket", keywords.DialectSQLServer, "ALTER TABLE t ADD CONSTRAINT df DEFAULT ('US') FOR [c]", "ALTER TABLE t ADD CONSTRAINT df DEFAULT ('US') FOR c"},
		{"mssql unnamed default for", keywords.DialectSQLServer, "ALTER TABLE t ADD DEFAULT 0 FOR c", ""},
		{"mssql sparse", keywords.DialectSQLServer, "CREATE TABLE t (a INT SPARSE NULL)", ""},
		{"mssql pk with options", keywords.DialectSQLServer, "CREATE TABLE t (a INT, PRIMARY KEY (a) WITH (FILLFACTOR = 80))", ""},
		{"mssql unique filegroup", keywords.DialectSQLServer, "CREATE TABLE t (a INT, CONSTRAINT u UNIQUE NONCLUSTERED (a) WITH (PAD_INDEX = ON) ON [PRIMARY])", ""},

		// SQLite
		{"sqlite unique on conflict", keywords.DialectSQLite, "CREATE TABLE t (a TEXT UNIQUE ON CONFLICT IGNORE)", ""},
		{"sqlite pk desc", keywords.DialectSQLite, "CREATE TABLE t (id INTEGER PRIMARY KEY DESC, v TEXT)", ""},
		{"sqlite pk asc autoincrement", keywords.DialectSQLite, "CREATE TABLE t (id INTEGER PRIMARY KEY ASC AUTOINCREMENT, v TEXT)", ""},
		{"sqlite inline conflicts", keywords.DialectSQLite, "CREATE TABLE t (id INTEGER PRIMARY KEY ON CONFLICT REPLACE, v TEXT NOT NULL ON CONFLICT FAIL)", ""},
		{"sqlite table conflicts", keywords.DialectSQLite, "CREATE TABLE t (a, b, PRIMARY KEY (a, b) ON CONFLICT ROLLBACK, UNIQUE (a) ON CONFLICT REPLACE)", ""},
		{"sqlite fk match", keywords.DialectSQLite, "CREATE TABLE t (a, b, FOREIGN KEY (a, b) REFERENCES p (x, y) MATCH SIMPLE)", ""},
		{"sqlite match after actions", keywords.DialectSQLite, "CREATE TABLE t (a REFERENCES p (x) ON DELETE SET NULL MATCH FULL DEFERRABLE INITIALLY DEFERRED)", "CREATE TABLE t (a REFERENCES p (x) MATCH FULL ON DELETE SET NULL DEFERRABLE INITIALLY DEFERRED)"},

		// Oracle
		{"oracle check disable novalidate", keywords.DialectOracle, "CREATE TABLE t (a NUMBER, CONSTRAINT c CHECK (a > 0) DISABLE NOVALIDATE)", ""},
		{"oracle pk using index", keywords.DialectOracle, "CREATE TABLE t (a NUMBER, CONSTRAINT p PRIMARY KEY (a) USING INDEX TABLESPACE users ENABLE)", ""},
		{"oracle invisible default on null", keywords.DialectOracle, "CREATE TABLE t (a NUMBER INVISIBLE, b NUMBER DEFAULT ON NULL 5 NOT NULL)", ""},
		{"oracle inline state", keywords.DialectOracle, "CREATE TABLE t (a NUMBER CONSTRAINT nn NOT NULL ENABLE, b NUMBER REFERENCES p (x) ON DELETE SET NULL DISABLE)", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := tc.want
			if want == "" {
				want = tc.sql
			}
			tree, err := gosqlx.ParseWithDialect(tc.sql, tc.dialect)
			if err != nil {
				t.Fatalf("parse %q: %v", tc.sql, err)
			}
			defer ast.ReleaseAST(tree)
			writer, ok := tree.Statements[0].(interface{ SQL() string })
			if !ok {
				t.Fatalf("statement %T lacks SQL", tree.Statements[0])
			}
			if got := writer.SQL(); got != want {
				t.Errorf("SQL() = %q, want %q", got, want)
			}
			// The formatter must keep every clause: formatting then
			// parsing again yields the same tree.
			formatted, err := gosqlx.FormatWithDialect(tc.sql, gosqlx.DefaultFormatOptions(), tc.dialect)
			if err != nil {
				t.Fatalf("format %q: %v", tc.sql, err)
			}
			other, err := gosqlx.ParseWithDialect(formatted, tc.dialect)
			if err != nil {
				t.Fatalf("reparse %q: %v", formatted, err)
			}
			defer ast.ReleaseAST(other)
			clearDDLSourcePositions(reflect.ValueOf(tree))
			clearDDLSourcePositions(reflect.ValueOf(other))
			if !reflect.DeepEqual(tree.Statements, other.Statements) {
				t.Errorf("tree changed after formatting to %q", formatted)
			}
		})
	}
}

// TestConstraintCharacteristics_Rejected checks that a characteristic only
// parses after the constraint kinds and dialects that take it.
func TestConstraintCharacteristics_Rejected(t *testing.T) {
	cases := []struct {
		name    string
		dialect keywords.SQLDialect
		sql     string
	}{
		{"not valid is not a column attribute", keywords.DialectPostgreSQL, "CREATE TABLE t (a int NOT VALID)"},
		{"no inherit only follows CHECK", keywords.DialectPostgreSQL, "CREATE TABLE t (a int, UNIQUE (a) NO INHERIT)"},
		{"on conflict is SQLite", keywords.DialectPostgreSQL, "CREATE TABLE t (a int UNIQUE ON CONFLICT IGNORE)"},
		{"on conflict does not follow CHECK", keywords.DialectSQLite, "CREATE TABLE t (a int CHECK (a > 0) ON CONFLICT ABORT)"},
		{"unknown conflict action", keywords.DialectSQLite, "CREATE TABLE t (a int UNIQUE ON CONFLICT NOPE)"},
		{"using index needs a name in postgres", keywords.DialectPostgreSQL, "ALTER TABLE t ADD CONSTRAINT u UNIQUE USING INDEX"},
		{"exclude needs an operator", keywords.DialectPostgreSQL, "CREATE TABLE t (a int, EXCLUDE (a WITH))"},
		{"exclude operator cannot start a comment", keywords.DialectPostgreSQL, "CREATE TABLE t (a int, EXCLUDE (a WITH --))"},
		{"default for needs a column", keywords.DialectSQLServer, "ALTER TABLE t ADD CONSTRAINT df DEFAULT 1 FOR"},
		{"enable is oracle", keywords.DialectPostgreSQL, "CREATE TABLE t (a int, CHECK (a > 0) ENABLE)"},
		{"repeated match", keywords.DialectSQLite, "CREATE TABLE t (a REFERENCES p(x) MATCH FOO ON DELETE CASCADE MATCH BAR)"},
		{"repeated not valid", keywords.DialectPostgreSQL, "CREATE TABLE t (a int, CHECK (a > 0) NOT VALID NOT VALID)"},
		{"repeated no inherit", keywords.DialectPostgreSQL, "CREATE TABLE t (a int, CHECK (a > 0) NO INHERIT NO INHERIT)"},
		{"repeated using", keywords.DialectMySQL, "CREATE TABLE t (a int, PRIMARY KEY (a) USING BTREE USING HASH)"},
		{"repeated comment", keywords.DialectMySQL, "CREATE TABLE t (a int, KEY (a) COMMENT 'a' COMMENT 'b')"},
		{"repeated visibility", keywords.DialectMySQL, "CREATE TABLE t (a int, KEY (a) VISIBLE INVISIBLE)"},
		{"check takes no index options", keywords.DialectMySQL, "CREATE TABLE t (a int, CHECK (a > 0) COMMENT 'x' VISIBLE)"},
		{"foreign key takes no index options", keywords.DialectMySQL, "CREATE TABLE t (a int, FOREIGN KEY (a) REFERENCES p (a) COMMENT 'x')"},
		{"exclude operator is one token run", keywords.DialectPostgreSQL, "CREATE TABLE t (a int, EXCLUDE (a WITH = = =))"},
		{"dangling ON after REFERENCES", keywords.DialectPostgreSQL, "CREATE TABLE a (x INT REFERENCES p ON)"},
		{"default without FOR", keywords.DialectSQLServer, "ALTER TABLE t ADD DEFAULT 1"},
		{"default type without FOR", keywords.DialectSQLServer, "ALTER TABLE t ADD DEFAULT INT"},
		{"index options are mysql", keywords.DialectPostgreSQL, "CREATE TABLE t (a int, UNIQUE (a) INVISIBLE)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree, err := gosqlx.ParseWithDialect(tc.sql, tc.dialect)
			if err == nil {
				ast.ReleaseAST(tree)
				t.Fatalf("parse %q succeeded; want an error", tc.sql)
			}
		})
	}
}
