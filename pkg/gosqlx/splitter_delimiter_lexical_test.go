// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx

import (
	"reflect"
	"strings"
	"testing"
)

// TestSplitStatements_DelimiterIsLexical pins that a MySQL client delimiter
// only ends a statement at top level: a copy of it inside a comment, an
// executable comment (/*! */, /*!NNNNN */, /*M! */), a string or a quoted
// identifier is text (#1049). Where a comment opener starts with the
// delimiter (DELIMITER / before "/*", DELIMITER - before "-- "), the longer
// opener wins; where they are the same text (DELIMITER #), the delimiter
// does, as in the mysql client.
func TestSplitStatements_DelimiterIsLexical(t *testing.T) {
	type tc struct {
		name, body string
		want       []string
	}
	// Each case is run inside "DELIMITER <d>\n" ... "DELIMITER ;\n" for
	// every delimiter below, with "%d" in body and want replaced by it.
	cases := []tc{
		{"executable comment", "SELECT 1 /*!50000 + 1 */ %d\nSELECT 2%d",
			[]string{"SELECT 1 /*!50000 + 1 */ ", "\nSELECT 2"}},
		{"bare executable comment", "SELECT 1 /*! + 1 */%d\nSELECT 2%d",
			[]string{"SELECT 1 /*! + 1 */", "\nSELECT 2"}},
		{"mariadb executable comment", "SELECT 1 /*M!100100 + 1 */ %d\nSELECT 2%d",
			[]string{"SELECT 1 /*M!100100 + 1 */ ", "\nSELECT 2"}},
		{"delimiter inside executable comment", "SELECT 1 /*!50000 + 1 %d */ %d\nSELECT 2%d",
			[]string{"SELECT 1 /*!50000 + 1 %d */ ", "\nSELECT 2"}},
		{"block comment", "SELECT 1 /* a %d b */ %d\nSELECT 2%d",
			[]string{"SELECT 1 /* a %d b */ ", "\nSELECT 2"}},
		{"comment-only statement", "/*!40101 SET NAMES utf8 */ %d\nSELECT 2%d",
			[]string{"/*!40101 SET NAMES utf8 */ ", "\nSELECT 2"}},
		{"line comment", "SELECT 1 -- a %d b\n%d\nSELECT 2%d",
			[]string{"SELECT 1 -- a %d b\n", "\nSELECT 2"}},
		{"hash comment", "SELECT 1 # a %d b\n%d\nSELECT 2%d",
			[]string{"SELECT 1 # a %d b\n", "\nSELECT 2"}},
		{"single-quoted string", "SELECT 'a %d b' %d\nSELECT 2%d",
			[]string{"SELECT 'a %d b' ", "\nSELECT 2"}},
		{"double-quoted string", "SELECT \"a %d b\" %d\nSELECT 2%d",
			[]string{"SELECT \"a %d b\" ", "\nSELECT 2"}},
		{"backtick identifier", "SELECT 1 AS `a %d b` %d\nSELECT 2%d",
			[]string{"SELECT 1 AS `a %d b` ", "\nSELECT 2"}},
		{"semicolons are text", "CREATE PROCEDURE p() BEGIN SELECT 1; SELECT 2; END %d\nSELECT 2%d",
			[]string{"CREATE PROCEDURE p() BEGIN SELECT 1; SELECT 2; END ", "\nSELECT 2"}},
	}
	for _, d := range []string{"/", "//", ";;", "$$", "$", "-", "!", "|"} {
		for _, c := range cases {
			sub := func(s string) string { return strings.ReplaceAll(s, "%d", d) }
			src := "DELIMITER " + d + "\n" + sub(c.body) + "\nDELIMITER ;\nSELECT 3;"
			want := make([]string, 0, len(c.want)+1)
			for _, w := range c.want {
				want = append(want, sub(w))
			}
			want = append(want, "SELECT 3")
			got := SplitStatements(src, "mysql")
			if !reflect.DeepEqual(got, want) {
				t.Errorf("DELIMITER %s, %s:\n src  %q\n got  %q\n want %q", d, c.name, src, got, want)
			}
		}
	}
}

// TestSplitStatements_DelimiterCommentOpenerTies pins the cases where the
// delimiter and a comment opener are the same text, or the opener is not a
// comment in MySQL: the delimiter ends the statement, as in the mysql client.
func TestSplitStatements_DelimiterCommentOpenerTies(t *testing.T) {
	cases := []struct {
		name, src string
		want      []string
	}{
		{"hash delimiter", "DELIMITER #\nSELECT 1#\nSELECT 2#\nDELIMITER ;\n",
			[]string{"SELECT 1", "\nSELECT 2"}},
		{"slash-star delimiter", "DELIMITER /*\nSELECT 1/*\nSELECT 2/*\nDELIMITER ;\n",
			[]string{"SELECT 1", "\nSELECT 2"}},
		// "--" needs whitespace after it to start a MySQL comment, so "--1"
		// is two minus signs and a dash delimiter still ends the statement.
		{"dash delimiter before --1", "DELIMITER -\nSELECT 5 --1-\nDELIMITER ;\n",
			[]string{"SELECT 5 ", "", "1"}},
		{"slash delimiter, division", "DELIMITER /\nSELECT 4/2/\nDELIMITER ;\n",
			[]string{"SELECT 4", "2"}},
	}
	for _, c := range cases {
		if got := SplitStatements(c.src, "mysql"); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n got  %q\n want %q", c.name, got, c.want)
		}
	}
}

// TestSplitScript_DelimiterSlashExecutableComment is the #1049 report: with
// DELIMITER / the statement holding an executable comment stays whole in the
// script parts too.
func TestSplitScript_DelimiterSlashExecutableComment(t *testing.T) {
	parts := SplitScript("DELIMITER /\nSELECT 1 /*!50000 + 1 */ /\nDELIMITER ;\n", "mysql")
	var stmts []string
	for _, p := range parts {
		if !p.Directive {
			stmts = append(stmts, p.Text)
			if p.Terminator != "/" {
				t.Errorf("terminator %q, want /", p.Terminator)
			}
		}
	}
	if want := []string{"SELECT 1 /*!50000 + 1 */ "}; !reflect.DeepEqual(stmts, want) {
		t.Errorf("statements %q, want %q", stmts, want)
	}
}
