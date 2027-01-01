// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// [@t] is a table, @t a table variable: the delimiters must stay.
func TestFormatKeepsDelimitedAtNames(t *testing.T) {
	const body = "DECLARE @t TABLE (id INT); DELETE FROM [@t]; INSERT INTO [@t] VALUES (1); UPDATE [@t] SET id = 1; SELECT * FROM [@t]; DELETE FROM @t; END"
	for _, tc := range []struct {
		dialect   keywords.SQLDialect
		sql, want string
	}{
		{keywords.DialectSQLServer, "CREATE PROC p AS BEGIN " + body, "CREATE PROC p AS BEGIN " + body},
		{keywords.DialectSQLServer, "DELETE FROM [@t]", "DELETE FROM [@t]"},
		{keywords.DialectSQLServer, `UPDATE "@t" SET a = 1`, `UPDATE "@t" SET a = 1`},
		{keywords.DialectSnowflake, `SELECT * FROM "@s"`, `SELECT * FROM "@s"`},
		{keywords.DialectSnowflake, `SELECT * FROM @s`, `SELECT * FROM @s`},
	} {
		got, err := gosqlx.FormatWithDialect(tc.sql, gosqlx.DefaultFormatOptions(), tc.dialect)
		if err != nil {
			t.Fatalf("%s: %v", tc.sql, err)
		}
		if got = strings.Join(strings.Fields(got), " "); got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", tc.sql, got, tc.want)
		}
	}
}

// The statement of a condition handler may be a compound one without BEGIN.
func TestMySQLCompoundHandlers(t *testing.T) {
	for _, conditions := range []string{
		"SQLEXCEPTION", "NOT FOUND", "`c 1`",
		"SQLSTATE '23000', SQLSTATE VALUE '23001', 1051, my_c, SQLWARNING",
	} {
		for _, stmt := range []string{
			"IF @a THEN SELECT 1; END IF", "WHILE @a DO SELECT 1; END WHILE", "REPEAT SET @a = 1; UNTIL @a END REPEAT",
			"LOOP SELECT 1; END LOOP", "CASE @a WHEN 1 THEN SELECT 1; END CASE", "BEGIN SELECT 1; END", "SET @a = 1", "ROLLBACK",
		} {
			sql := "CREATE PROCEDURE p() BEGIN DECLARE CONTINUE HANDLER FOR " + conditions + " " + stmt + "; SELECT 8; END"
			for _, dialect := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB} {
				if got := gosqlx.SplitStatements(sql+";\nSELECT 9;", string(dialect)); len(got) != 2 {
					t.Errorf("%s: split into %d statements, want 2", sql, len(got))
				}
				if got := parseRoutineBody(t, dialect, sql).UncheckedStatements(); len(got) != 0 {
					t.Errorf("%s: unchecked %+v", sql, got)
				}
			}
		}
	}
}

func TestExtractColumnsTriggerTargets(t *testing.T) {
	const sql = "CREATE TRIGGER g BEFORE UPDATE ON t FOR EACH ROW BEGIN SET NEW.cost = price * 2; SET @x = 1; END"
	tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectMySQL)
	if err != nil {
		t.Fatal(err)
	}
	got := gosqlx.ExtractColumns(tree)
	slices.Sort(got)
	if want := []string{"cost", "price"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
