// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestFormatSyntaxInExecutableComment: a MySQL/MariaDB statement whose
// required syntax is inside an executable comment parses only as the server
// runs it. It is written as in the source and the other statements are
// formatted; input that does not parse that way either is still refused.
func TestFormatSyntaxInExecutableComment(t *testing.T) {
	const in = "INSERT INTO t /*!VALUES (1)*/;\nselect  b from u;"
	for _, d := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB} {
		out, err := FormatWithDialect(in, DefaultFormatOptions(), d)
		if err != nil {
			t.Fatalf("%s: %v", d, err)
		}
		if !strings.Contains(out, "INSERT INTO t /*!VALUES (1)*/;") || strings.Contains(out, "select  b") {
			t.Errorf("%s:\n%s", d, out)
		}
	}
	for _, tc := range []struct {
		sql string
		d   keywords.SQLDialect
	}{
		{"INSERT INTO t /*!VALUES (1*/;", keywords.DialectMySQL},
		{"INSERT INTO t /*!VALUES (1)*/;", keywords.DialectPostgreSQL},
		{"INSERT INTO t /*!VALUES (1)*/;", ""},
		// The rest of the script cannot be formatted: the parse error stands.
		{"INSERT INTO t /*!VALUES (1)*/;\nSELECT a /*+ H */ FROM t;", keywords.DialectMySQL},
	} {
		out, err := FormatWithDialect(tc.sql, DefaultFormatOptions(), tc.d)
		if err == nil || !errors.Is(err, ErrSyntax) {
			t.Errorf("%q (%s): got %q, %v; want ErrSyntax", tc.sql, tc.d, out, err)
		}
	}
}
