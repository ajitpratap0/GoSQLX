// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestFormat_UnpreservableNameReportsStart checks that the refusal for a name
// whose delimiters cannot be kept points at the start of that name, not at
// the token after it.
func TestFormat_UnpreservableNameReportsStart(t *testing.T) {
	_, err := FormatWithDialect("SELECT * FROM `a.b.c.d.e.f.g.h.i.j`", DefaultFormatOptions(), keywords.DialectBigQuery)
	if !errors.Is(err, formatter.ErrUnpreservableName) {
		t.Fatalf("err = %v, want ErrUnpreservableName", err)
	}
	if !strings.Contains(err.Error(), "the name at line 1, column 15 ") {
		t.Errorf("err = %q, want it to name line 1, column 15", err)
	}
}
