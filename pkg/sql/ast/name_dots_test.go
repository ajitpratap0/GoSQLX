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

package ast

import "testing"

func TestNameDots(t *testing.T) {
	type part struct {
		dots      int
		delimited bool
	}
	build := func(parts ...part) (NameDots, bool) {
		var d NameDots
		ok := true
		for _, p := range parts {
			if d, ok = d.AppendPart(p.dots, p.delimited); !ok {
				return 0, false
			}
		}
		return d, true
	}
	for _, tc := range []struct {
		name  string
		parts []part
		want  NameDots
		ok    bool
	}{
		{"plain", []part{{0, false}, {0, true}}, 0, true},
		{`s."a.b"`, []part{{0, false}, {1, true}}, 0b1, true},
		{`"a.b".c`, []part{{1, true}, {0, false}}, 0b10, true},
		{`"a.b"."c.d.e"`, []part{{1, true}, {2, true}}, 0b1011, true},
		{"bare dots separate", []part{{1, false}}, 0, true},
		{"eight dots", []part{{8, true}}, 0xff, true},
		{"nine dots", []part{{9, true}}, 0, false},
		{"last dot that fits", []part{{1, true}, {6, false}}, 0x80, true},
		{"pushed out", []part{{1, true}, {7, false}}, 0, false},
		{"partly pushed out", []part{{2, true}, {6, false}}, 0, false},
		{"last delimited part that fits", []part{{1, true}, {6, true}}, 0xbf, true},
		{"delimited part one dot too long", []part{{1, true}, {7, true}}, 0, false},
		{"eight dots after a plain part", []part{{0, false}, {8, true}}, 0xff, true},
		{"nine dots after a plain part", []part{{0, false}, {9, true}}, 0, false},
		{"bare part of any length", []part{{0, true}, {20, false}}, 0, true},
		{"part after eight dots", []part{{8, true}, {0, false}}, 0, false},
		{"part after seven dots", []part{{7, true}, {0, false}}, 0xfe, true},
	} {
		if got, ok := build(tc.parts...); got != tc.want || ok != tc.ok {
			t.Errorf("%s: %08b, %v; want %08b, %v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

// TestNameDots_ReplacedName checks that dots recorded for a name do not apply
// to one that replaced it: the marks of the old name's parts are gone.
func TestNameDots_ReplacedName(t *testing.T) {
	id := &Identifier{Table: "a.b", Name: "c", Quotes: NameQuote(0).WithPart(1).WithStyle('"')}
	id.SetNameDots(0b10)
	if got := id.SQL(); got != `"a.b".c` {
		t.Fatalf("SQL() = %s", got)
	}
	id.Table, id.Quotes = "db.t", NameQuoteOf('"').WithPart(0)
	if got := id.SQL(); got != `db.t."c"` {
		t.Errorf("after replacing the qualifier SQL() = %s", got)
	}
	ref := TableReference{Name: "s.a.b", NameQuote: QuotedName('"')}
	ref.SetNameDots(0b1)
	stmt := &SelectStatement{Columns: []Expression{&Identifier{Name: "*"}}, From: []TableReference{ref}}
	if got := stmt.SQL(); got != `SELECT * FROM s."a.b"` {
		t.Errorf("table SQL() = %s", got)
	}
	stmt.From[0].Name, stmt.From[0].NameQuote = "x.y.z", NameQuoteOf('"')
	if got := stmt.SQL(); got != "SELECT * FROM x.y.z" {
		t.Errorf("renamed table SQL() = %s", got)
	}
}

func TestTargetNameDots(t *testing.T) {
	d := GetDeleteStatement()
	d.TableName, d.TableNameQuote = "s.a.b", QuotedName('"')
	d.SetTableNameDots(1)
	if got := d.SQL(); got != `DELETE FROM s."a.b"` {
		t.Errorf("DELETE SQL() = %s", got)
	}
	PutDeleteStatement(d)

	reused := GetDeleteStatement()
	defer PutDeleteStatement(reused)
	reused.TableName, reused.TableNameQuote = "x.y", QuotedName('"')
	if got := reused.SQL(); got != `DELETE FROM x."y"` {
		t.Errorf("after release SQL() = %s", got)
	}

	drop := &DropStatement{ObjectType: "TABLE", Names: []string{"t", "db.s.x.a.b"}, NameQuotes: []NameQuote{0, QuotedName('"').WithPart(1)}}
	drop.SetNameDots(1, 0b101)
	if got := drop.SQL(); got != `DROP TABLE t, db."s.x"."a.b"` {
		t.Errorf("DROP SQL() = %s", got)
	}
	drop.Names[1], drop.NameQuotes[1] = "x.y.z", NameQuoteOf('"')
	if got := drop.SQL(); got != "DROP TABLE t, x.y.z" {
		t.Errorf("after replacing the name SQL() = %s", got)
	}
}
