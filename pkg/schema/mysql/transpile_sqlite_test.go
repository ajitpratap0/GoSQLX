// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package mysql_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// Compare only fixed, read-only expressions on the shared source servers and SQLite.
func TestTranspileTrimSQLite(t *testing.T) {
	for _, source := range []struct {
		dialect keywords.SQLDialect
		start   func(*testing.T) *sql.DB
	}{
		{keywords.DialectMySQL, startMySQL},
		{keywords.DialectMariaDB, startMariaDB},
	} {
		t.Run(string(source.dialect), func(t *testing.T) {
			src := source.start(t)
			dst, err := sql.Open("sqlite", ":memory:")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = dst.Close() }()
			dst.SetMaxOpenConns(1)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			read := func(db *sql.DB, query string) sql.NullString {
				t.Helper()
				var value sql.NullString
				if err := db.QueryRowContext(ctx, query).Scan(&value); err != nil {
					t.Fatalf("%s: %v", query, err)
				}
				return value
			}
			for _, query := range []string{
				"SELECT TRIM(BOTH 'x' FROM 'xxaxxbxx')",
				"SELECT TRIM('x' FROM NULL)",
				"SELECT TRIM(LEADING '猫' FROM '猫猫a猫')",
				"SELECT TRIM(TRAILING '猫' FROM '猫a猫猫')",
				"SELECT TRIM(TRAILING FROM '  a  ')",
			} {
				out, err := gosqlx.Transpile(query, source.dialect, keywords.DialectSQLite)
				if err != nil {
					t.Fatalf("%s: %v", query, err)
				}
				if want, got := read(src, query), read(dst, out); got != want {
					t.Errorf("%s gave %+v, SQLite %s gave %+v", query, want, out, got)
				}
			}

			for _, tc := range []struct{ query, want string }{
				{"SELECT TRIM(BOTH 'ab' FROM 'abaab')", "a"},
				{"SELECT TRIM(BOTH 'x' FROM 0x78)", ""},
			} {
				if got := read(src, tc.query); !got.Valid || got.String != tc.want {
					t.Fatalf("%s gave %+v, want %q", tc.query, got, tc.want)
				}
				out, err := gosqlx.Transpile(tc.query, source.dialect, keywords.DialectSQLite)
				var u *transpiler.UnsupportedConstructError
				if !errors.As(err, &u) || u.Target != keywords.DialectSQLite || u.Output || u.Construct != "TRIM(... BOTH ...)" || out != "" {
					t.Fatalf("%s: expected SQLite TRIM refusal, got %q, %v", tc.query, out, err)
				}
			}
		})
	}
}
