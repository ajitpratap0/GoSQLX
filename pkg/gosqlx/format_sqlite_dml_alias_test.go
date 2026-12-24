// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx

import (
	"database/sql"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestSQLiteDMLTargetAlias runs the output on SQLite, which rejects an
// UPDATE or DELETE target alias written without AS.
func TestSQLiteDMLTargetAlias(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("CREATE TABLE t (x INT); CREATE TABLE u (x INT)"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		from      keywords.SQLDialect
		sql, want string
	}{
		{keywords.DialectSQLite, "UPDATE t AS a SET x = 1 FROM u AS b WHERE a.x = b.x", "UPDATE t AS a SET x = 1 FROM u b WHERE a.x = b.x"},
		{keywords.DialectSQLite, "DELETE FROM t AS a WHERE a.x = 1", "DELETE FROM t AS a WHERE a.x = 1"},
		{keywords.DialectPostgreSQL, "UPDATE t a SET x = 1 WHERE a.x = 2", "UPDATE t AS a SET x = 1 WHERE a.x = 2"},
		{keywords.DialectPostgreSQL, "DELETE FROM t a WHERE a.x = 2", "DELETE FROM t AS a WHERE a.x = 2"},
	} {
		got, err := Transpile(tc.sql, tc.from, keywords.DialectSQLite)
		if err != nil || got != tc.want {
			t.Errorf("%s %q = %q, %v; want %q", tc.from, tc.sql, got, err, tc.want)
			continue
		}
		formatted, err := FormatWithDialect(got, DefaultFormatOptions(), keywords.DialectSQLite)
		if err != nil {
			t.Errorf("format %q: %v", got, err)
			continue
		}
		for _, q := range []string{got, formatted} {
			if _, err := db.Exec(q); err != nil {
				t.Errorf("SQLite rejects %q: %v", q, err)
			}
		}
	}
	// Other dialects keep the short form.
	if got, err := Transpile("UPDATE t AS a SET x = 1", keywords.DialectPostgreSQL, keywords.DialectPostgreSQL); err != nil || got != "UPDATE t a SET x = 1" {
		t.Errorf("postgresql = %q, %v", got, err)
	}
}
