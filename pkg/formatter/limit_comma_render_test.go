// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestLimitCommaPlaceholders checks that MySQL, MariaDB and SQLite
// LIMIT ?, ? keeps the offset-first spelling: LIMIT ? OFFSET ? binds the two
// values the other way round (#1043). Literal values and other dialects keep
// the LIMIT .. OFFSET form, which is unambiguous for them.
func TestLimitCommaPlaceholders(t *testing.T) {
	tests := []struct {
		dialect keywords.SQLDialect
		in      string
		want    string
	}{
		{keywords.DialectMySQL, "SELECT a FROM t LIMIT ?, ?", "SELECT a FROM t LIMIT ?, ?"},
		{keywords.DialectMariaDB, "SELECT a FROM t LIMIT ?, ?", "SELECT a FROM t LIMIT ?, ?"},
		{keywords.DialectSQLite, "SELECT a FROM t LIMIT ?, ?", "SELECT a FROM t LIMIT ?, ?"},
		{keywords.DialectSQLite, "SELECT a FROM t LIMIT ?2, ?1", "SELECT a FROM t LIMIT ?2, ?1"},
		{keywords.DialectMySQL, "SELECT a FROM t LIMIT ? OFFSET ?", "SELECT a FROM t LIMIT ? OFFSET ?"},
		// Literals keep the spelling written (SelectExtras.LimitComma).
		{keywords.DialectMySQL, "SELECT a FROM t LIMIT 5, 10", "SELECT a FROM t LIMIT 5, 10"},
		{keywords.DialectPostgreSQL, "SELECT a FROM t OFFSET $1 LIMIT $2", "SELECT a FROM t OFFSET $1 LIMIT $2"},
		{keywords.DialectMySQL, "SELECT a FROM t LIMIT ?", "SELECT a FROM t LIMIT ?"},
	}
	for _, tt := range tests {
		t.Run(string(tt.dialect)+"/"+tt.in, func(t *testing.T) {
			got, err := gosqlx.FormatWithDialect(tt.in, gosqlx.FormatOptions{}, tt.dialect)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("FormatWithDialect = %q, want %q", got, tt.want)
			}
		})
	}
}
