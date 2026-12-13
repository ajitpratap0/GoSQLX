// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx

import (
	"reflect"
	"strings"
	"testing"
)

// TestSplitStatements_DelimiterIsLexical pins that a MySQL client delimiter
// only ends a statement at top level: a copy of it inside an open comment, a
// string or a quoted identifier is text, as in the mysql and mariadb clients
// (#1049). The delimiters here do not start a comment opener; see
// TestSplitStatements_DelimiterBeforeCommentOpener for those that do.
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
	for _, d := range []string{";;", "$$", "$", "!", "|", "@@"} {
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

// TestSplitStatements_DelimiterBeforeCommentOpener pins that a delimiter is
// matched before a comment opener that starts with it, as the mysql 8.4 and
// mariadb 11.8 clients do: with DELIMITER / the "/" of "/*" ends the
// statement, and with DELIMITER - the "-" of "-- " does. Both clients then
// send "*!50000 + 1 *" (or "* note *", " note") to the server, which
// rejects it (#1049). A delimiter inside a comment that is already open is
// still text.
func TestSplitStatements_DelimiterBeforeCommentOpener(t *testing.T) {
	cases := []struct {
		name, src string
		want      []string
	}{
		{"slash before executable comment", "DELIMITER /\nSELECT 1 /*!50000 + 1 */ /\nDELIMITER ;\n",
			[]string{"SELECT 1 ", "*!50000 + 1 *", " "}},
		{"slash before block comment", "DELIMITER /\nSELECT 2 /* note */ /\nDELIMITER ;\n",
			[]string{"SELECT 2 ", "* note *", " "}},
		{"dash before line comment", "DELIMITER -\nSELECT 4 -- note\n-\nDELIMITER ;\n",
			[]string{"SELECT 4 ", "", " note\n"}},
		{"double slash inside an open comment", "DELIMITER //\nSELECT 3 /* a // b */ //\nDELIMITER ;\n",
			[]string{"SELECT 3 /* a // b */ "}},
		{"slash inside a string", "DELIMITER /\nSELECT 5, 'x/y' /\nDELIMITER ;\n",
			[]string{"SELECT 5, 'x/y' "}},
	}
	for _, c := range cases {
		for _, d := range []string{"mysql", "mariadb"} {
			if got := SplitStatements(c.src, d); !reflect.DeepEqual(got, c.want) {
				t.Errorf("%s (%s):\n got  %q\n want %q", c.name, d, got, c.want)
			}
		}
	}
}
