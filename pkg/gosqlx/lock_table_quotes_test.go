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

package gosqlx

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestFormat_LockTableQuotes checks that the tables of FOR UPDATE OF keep the
// delimiters they need: "a.b" is one name and not column b of a.
func TestFormat_LockTableQuotes(t *testing.T) {
	pg, my, ora := keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectOracle
	for _, tc := range []struct {
		dialect  keywords.SQLDialect
		of, want string
	}{
		{pg, `"a.b"`, `"a.b"`},
		{pg, `s."a.b", t`, `s."a.b", t`},
		{pg, `t, "a.b".c, "T"`, `t, "a.b".c, "T"`},
		{pg, `"select"`, `"select"`},
		{pg, `"my t" NOWAIT`, `"my t" NOWAIT`},
		{pg, `a.b`, `a.b`},
		{pg, `"a.b.c.d.e.f.g.h.i"`, `"a.b.c.d.e.f.g.h.i"`},
		{my, "`a.b`, `select` SKIP LOCKED", "`a.b`, `select` SKIP LOCKED"},
		{my, "`my t`", "`my t`"},
		{ora, `"Emp"."a.b"`, `"Emp"."a.b"`},
		{ora, `e.emp#`, `e.emp#`},
	} {
		sql := "SELECT 1 FROM t FOR UPDATE OF " + tc.of
		want := "SELECT 1\nFROM t FOR UPDATE OF " + tc.want
		got, err := FormatWithDialect(sql, DefaultFormatOptions(), tc.dialect)
		if err != nil || got != want {
			t.Errorf("%s: format %q = %q (%v), want %q", tc.dialect, sql, got, err, want)
		}
		tree, err := ParseWithDialect(sql, tc.dialect)
		if err != nil {
			t.Fatalf("parse %q: %v", sql, err)
		}
		if got, err := FormatWithDialect(tree.SQL(), DefaultFormatOptions(), tc.dialect); err != nil || got != want {
			t.Errorf("%s: SQL() %q formats to %q (%v), want %q", tc.dialect, tree.SQL(), got, err, want)
		}
	}
	// Nine dots inside one part cannot be recorded: refused, not rewritten.
	if got, err := FormatWithDialect(`SELECT 1 FROM t FOR UPDATE OF "a.b.c.d.e.f.g.h.i.j"`, DefaultFormatOptions(), pg); err == nil {
		t.Errorf("a name with too many inner dots is formatted to %q", got)
	}
	// Another dialect's delimiters.
	if got, err := Transpile(`SELECT 1 FROM t FOR UPDATE OF "a.b", "my t"`, pg, my); err != nil || got != "SELECT 1 FROM t FOR UPDATE OF `a.b`, `my t`" {
		t.Errorf("transpile = %q, %v", got, err)
	}
}
