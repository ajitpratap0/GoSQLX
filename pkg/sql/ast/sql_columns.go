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

import (
	"bytes"
	"strings"
)

// ColumnDefSQL renders a column definition (name, type and constraints).
func ColumnDefSQL(c *ColumnDef) string { return columnDefSQL(c) }

// ColumnConstraintSQL renders one column constraint.
func ColumnConstraintSQL(c *ColumnConstraint) string { return columnConstraintSQL(c) }

// TableConstraintSQL renders one table constraint or index element.
func TableConstraintSQL(tc *TableConstraint) string { return tableConstraintSQL(tc) }

func columnDefSQL(c *ColumnDef) string {
	sb := getBuf()
	defer putBuf(sb)
	if c.NamePath {
		writeQualifiedNameDots(sb, c.Name, c.NameQuote, c.NameDots())
	} else {
		writeTableAliasQ(sb, c.Name, c.NameQuote)
	}
	if c.WithOptions {
		sb.WriteString(" WITH OPTIONS")
	}
	if c.Type != "" {
		// A SQLite or ClickHouse column may have no type.
		sb.WriteString(" ")
		if c.FreeFormType {
			sb.WriteString(c.Type)
		} else {
			writeDataType(sb, c.Type)
		}
	}
	for i := range c.Constraints {
		sb.WriteString(" ")
		writeColumnConstraint(sb, &c.Constraints[i])
	}
	return sb.String()
}

func columnConstraintSQL(c *ColumnConstraint) string {
	sb := getBuf()
	defer putBuf(sb)
	writeColumnConstraint(sb, c)
	return sb.String()
}

// writeNameText writes a name kept as source text (a charset or collation,
// possibly qualified or quoted); text that is not plainly shaped is dropped,
// which leaves a clause that does not parse.
func writeNameText(buf *bytes.Buffer, v string) {
	if qualifiedNameTextIsPlain(v) {
		buf.WriteString(v)
	}
}

// writeRawArgs writes the verbatim text of an argument list when it is plain.
func writeRawArgs(buf *bytes.Buffer, args string) {
	if args != "" && rawTextIsPlain(args) {
		buf.WriteString(args)
	}
}

// writeSpacedArgs writes args after a space, or nothing when there are none.
func writeSpacedArgs(buf *bytes.Buffer, args string) {
	if args != "" && rawTextIsPlain(args) {
		buf.WriteByte(' ')
		buf.WriteString(args)
	}
}

// writeGeneratedExpr writes a generation expression, parenthesised unless
// it already is.
func writeGeneratedExpr(buf *bytes.Buffer, e Expression) {
	if _, ok := e.(*ParenthesizedExpression); ok {
		writeExpr(buf, e)
		return
	}
	buf.WriteByte('(')
	writeExpr(buf, e)
	buf.WriteByte(')')
}

func writeColumnConstraint(buf *bytes.Buffer, c *ColumnConstraint) {
	writeColumnConstraintBody(buf, c)
	writeConstraintTail(buf, c.Tail)
}

func writeColumnConstraintBody(buf *bytes.Buffer, c *ColumnConstraint) {
	if c.Name != "" {
		buf.WriteString("CONSTRAINT ")
		writeConstraintName(buf, c.Name)
		buf.WriteString(" ")
	}
	switch c.Type {
	case "ANNOTATIONS":
		buf.WriteString("ANNOTATIONS ")
		writeExpr(buf, c.Expr)
	case BigQueryColumnTypeClause:
		writeExpr(buf, c.Expr)
	case "NOT NULL", "UNIQUE", "PRIMARY KEY":
		buf.WriteString(c.Type)
		if c.Type == "UNIQUE" && c.Keyword == "KEY" {
			buf.WriteString(" KEY")
		}
		if c.Keyword == "NULLS NOT DISTINCT" || c.Keyword == "NULLS DISTINCT" {
			buf.WriteString(" " + c.Keyword)
		}
		if kw := keywordOneOf(c.Keyword, clusterKeywords); kw != "" && c.Type != "NOT NULL" {
			buf.WriteString(" ")
			buf.WriteString(kw)
		}
		if sqlServerHash(c.Tail) {
			buf.WriteString(" HASH")
		}
	case "KEY", "BINARY", "ASCII", "UNICODE":
		buf.WriteString(c.Type)
	case "COLUMN_FORMAT":
		writeColumnMode(buf, c, "FIXED", "DYNAMIC", "DEFAULT")
	case "STORAGE":
		writeColumnMode(buf, c, "DISK", "MEMORY", "DEFAULT", "PLAIN", "EXTERNAL", "EXTENDED", "MAIN")
	case "MASKED":
		writeSQLServerMask(buf, c.Expr, DDLStyle{})
	case "COLUMN_SET":
		buf.WriteString("COLUMN_SET FOR ALL_SPARSE_COLUMNS")
	case "INDEX":
		if index, ok := c.Expr.(*TableConstraint); ok && index.Tail != nil && index.Tail.SQLServer != nil {
			writeSQLServerInlineIndex(buf, index)
		}
	case "DEFAULT":
		buf.WriteString("DEFAULT ")
		if kw := keywordOneOf(c.Keyword, defaultOnNullKeywords); kw != "" {
			buf.WriteString(kw)
			buf.WriteString(" ")
		}
		writeExpr(buf, c.Default)
	case "ENCRYPT":
		buf.WriteString("ENCRYPT")
		writeSpacedArgs(buf, c.Args)
	case "ENCODE":
		buf.WriteString("ENCODE ")
		if isShowWord(c.Value) {
			buf.WriteString(c.Value)
		}
	case "GENERATED ALWAYS AS ROW START", "GENERATED ALWAYS AS ROW END",
		"GENERATED ALWAYS AS TRANSACTION_ID START", "GENERATED ALWAYS AS TRANSACTION_ID END",
		"GENERATED ALWAYS AS SEQUENCE_NUMBER START", "GENERATED ALWAYS AS SEQUENCE_NUMBER END",
		"GENERATED ALWAYS AS SUSER_SID START", "GENERATED ALWAYS AS SUSER_SID END",
		"GENERATED ALWAYS AS SUSER_SNAME START", "GENERATED ALWAYS AS SUSER_SNAME END":
		buf.WriteString(c.Type)
		if strings.EqualFold(c.Keyword, "HIDDEN") {
			buf.WriteString(" HIDDEN")
		}
	case "USING COMPRESSION":
		buf.WriteString(c.Type)
		if isShowWord(c.Value) {
			buf.WriteString(" " + c.Value)
		}
	case "COMPRESSION":
		if isShowWord(c.Value) {
			buf.WriteString(c.Type + " " + c.Value)
		}
	case "COMPRESSED":
		buf.WriteString(c.Type)
		if isShowWord(c.Value) {
			buf.WriteString("=" + c.Value)
		}
	case "REFERENCES":
		if c.Keyword == "FOREIGN KEY" {
			buf.WriteString("FOREIGN KEY ")
		}
		if c.References != nil {
			buf.WriteString(referenceSQL(c.References))
		} else {
			buf.WriteString("REFERENCES")
		}
	case "CHECK":
		buf.WriteString("CHECK (")
		writeExpr(buf, c.Check)
		buf.WriteString(")")
	case "WITH TAG", "WITH MASKING POLICY", "TAG", "MASKING POLICY":
		buf.WriteString(c.Type + " ")
		writeExpr(buf, c.Expr)
	case "COMMENT":
		buf.WriteString("COMMENT ")
		writeExpr(buf, c.Expr)
	case "CHARACTER SET":
		if strings.EqualFold(c.Keyword, "CHARSET") {
			buf.WriteString("CHARSET ")
		} else {
			buf.WriteString("CHARACTER SET ")
		}
		writeNameText(buf, c.Value)
	case "COLLATE":
		buf.WriteString("COLLATE ")
		writeNameText(buf, c.Value)
	case "ON UPDATE":
		buf.WriteString("ON UPDATE ")
		writeExpr(buf, c.Expr)
	case "SRID":
		buf.WriteString("SRID ")
		if ValidSRIDLiteral(c.Value) {
			buf.WriteString(c.Value)
		}
	case "IDENTITY":
		buf.WriteString("IDENTITY")
		if c.Expr != nil {
			buf.WriteByte(' ')
			writeExpr(buf, c.Expr)
		} else if strings.HasPrefix(c.Args, "(") {
			writeRawArgs(buf, c.Args)
		} else {
			writeSpacedArgs(buf, c.Args)
		}
	case "AUTO_INCREMENT":
		writeAutoIncrement(buf, c)
	case "GENERATED ALWAYS AS IDENTITY", "GENERATED BY DEFAULT AS IDENTITY",
		"GENERATED BY DEFAULT ON NULL AS IDENTITY":
		buf.WriteString(c.Type)
		writeSpacedArgs(buf, c.Args)
	case "GENERATED ALWAYS AS", "AS":
		buf.WriteString(c.Type)
		buf.WriteString(" ")
		if c.ExprBare {
			writeExpr(buf, c.Expr)
		} else {
			writeGeneratedExpr(buf, c.Expr)
		}
		if kw := keywordOneOf(c.Keyword, storageKeywords); kw != "" {
			buf.WriteString(" ")
			buf.WriteString(kw)
		}
	case "MATERIALIZED", "ALIAS", "EPHEMERAL":
		buf.WriteString(c.Type)
		if c.Expr != nil {
			buf.WriteString(" ")
			writeExpr(buf, c.Expr)
		}
	case "TTL":
		buf.WriteString("TTL ")
		writeExpr(buf, c.Expr)
	case "STATISTICS":
		buf.WriteString("STATISTICS")
		writeExpr(buf, c.Expr)
	case "CODEC":
		buf.WriteString("CODEC")
		writeRawArgs(buf, c.Args)
	case "OPTIONS":
		// BigQuery column options: OPTIONS (name = value, ...).
		buf.WriteString("OPTIONS (")
		if t, ok := c.Expr.(*TupleExpression); ok {
			for i, e := range t.Expressions {
				if i > 0 {
					buf.WriteString(", ")
				}
				writeExpr(buf, e)
			}
		}
		buf.WriteByte(')')
	default:
		if c.AutoIncrement {
			writeAutoIncrement(buf, c)
			return
		}
		// An unknown constraint kind is dropped.
		buf.WriteString(ColumnConstraintText(c.Type))
	}
}

func writeColumnMode(buf *bytes.Buffer, c *ColumnConstraint, modes ...string) {
	if mode := keywordOneOf(c.Value, modes); mode != "" {
		buf.WriteString(c.Type)
		buf.WriteByte(' ')
		buf.WriteString(mode)
	}
}

// writeAutoIncrement writes AUTO_INCREMENT or, when the source used it,
// AUTOINCREMENT (SQLite, Snowflake), with the Snowflake START / INCREMENT
// arguments.
func writeAutoIncrement(buf *bytes.Buffer, c *ColumnConstraint) {
	if keywordOneOf(c.Keyword, autoIncrementKeywords) != "" {
		buf.WriteString(strings.ToUpper(c.Keyword))
	} else {
		buf.WriteString("AUTO_INCREMENT")
	}
	if c.Expr != nil {
		buf.WriteByte(' ')
		writeExpr(buf, c.Expr)
	} else {
		writeSpacedArgs(buf, c.Args)
	}
}

// ValidSRIDLiteral recognizes the unsigned integer spellings the MySQL
// tokenizer emits, without allowing arbitrary SQL from hand-built nodes.
func ValidSRIDLiteral(s string) bool {
	if len(s) > 2 && s[0] == '0' {
		switch s[1] {
		case 'x', 'X':
			for i := 2; i < len(s); i++ {
				c := s[i]
				if !(c >= '0' && c <= '9' || c|32 >= 'a' && c|32 <= 'f') {
					return false
				}
			}
			return true
		case 'b', 'B':
			for i := 2; i < len(s); i++ {
				if s[i] != '0' && s[i] != '1' {
					return false
				}
			}
			return true
		}
	}
	return isDigits(s)
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func tableConstraintSQL(tc *TableConstraint) string {
	sb := getBuf()
	defer putBuf(sb)
	writeTableConstraint(sb, tc)
	return sb.String()
}

// writeKeyParts writes the parenthesised key part list of an index or key
// constraint: plain column names with their prefix length and sort order, or
// the expression parts of a functional index.
func writeKeyParts(buf *bytes.Buffer, tc *TableConstraint) {
	buf.WriteString("(")
	if len(tc.Exprs) > 0 {
		for i, e := range tc.Exprs {
			if i > 0 {
				buf.WriteString(", ")
			}
			if _, ok := e.(*Identifier); ok {
				writeExpr(buf, e)
				continue
			}
			buf.WriteByte('(')
			writeExpr(buf, e)
			buf.WriteByte(')')
		}
	} else {
		for i, n := range tc.Columns {
			if i > 0 {
				buf.WriteString(", ")
			}
			writeTableAliasQ(buf, n, nameQuoteAt(tc.ColumnQuotes, i))
			if i < len(tc.ColumnSuffix) && keySuffixIsPlain(tc.ColumnSuffix[i]) {
				sfx := tc.ColumnSuffix[i]
				if strings.HasPrefix(sfx, "(") || sfx == "" {
					buf.WriteString(sfx)
				} else {
					buf.WriteString(" ")
					buf.WriteString(sfx)
				}
			}
		}
	}
	buf.WriteString(")")
}

// writeIndexHead writes the optional KEY / INDEX word, index name and index
// method that precede the key parts of an index element.
func writeIndexHead(buf *bytes.Buffer, tc *TableConstraint) {
	if kw := keywordOneOf(tc.Keyword, indexKeywords); kw != "" {
		buf.WriteString(" ")
		buf.WriteString(kw)
	}
	writeIndexName(buf, tc)
	if m := keywordOneOf(tc.Using, indexMethodKeywords); m != "" {
		buf.WriteString(" USING ")
		buf.WriteString(m)
	}
}

func writeIndexName(buf *bytes.Buffer, tc *TableConstraint) {
	if tc.IndexName != "" {
		buf.WriteByte(' ')
		writeTableAliasQ(buf, tc.IndexName, tc.IndexNameQuote)
	}
}

// writeKeyPartsOrIndex writes the key parts of a PRIMARY KEY or UNIQUE
// constraint, or nothing for PostgreSQL's "USING INDEX name" form, which has
// none.
func writeKeyPartsOrIndex(buf *bytes.Buffer, tc *TableConstraint) {
	if len(tc.Columns) == 0 && len(tc.Exprs) == 0 && tc.Tail != nil && tc.Tail.UsingIndex != nil {
		return
	}
	buf.WriteString(" ")
	writeKeyParts(buf, tc)
}

func writeDeferrable(buf *bytes.Buffer, tc *TableConstraint) {
	if d := keywordOneOf(tc.Deferrable, deferrableKeywords); d != "" {
		buf.WriteString(" ")
		buf.WriteString(d)
	}
}

func writeTableConstraint(buf *bytes.Buffer, tc *TableConstraint) {
	if tc.Name != "" {
		buf.WriteString("CONSTRAINT ")
		writeConstraintNameQ(buf, tc.Name, tc.NameQuote)
		buf.WriteString(" ")
	} else if tc.ExplicitConstraint {
		buf.WriteString("CONSTRAINT ")
	}
	switch tc.Type {
	case "PRIMARY KEY":
		buf.WriteString("PRIMARY KEY")
		writeIndexName(buf, tc)
		if kw := keywordOneOf(tc.Cluster, clusterKeywords); kw != "" {
			buf.WriteString(" ")
			buf.WriteString(kw)
		}
		if m := keywordOneOf(tc.Using, indexMethodKeywords); m != "" {
			buf.WriteString(" USING ")
			buf.WriteString(m)
		}
		if sqlServerHash(tc.Tail) {
			buf.WriteString(" HASH")
		}
		writeKeyPartsOrIndex(buf, tc)
		writeConstraintTail(buf, tc.Tail)
		writeDeferrable(buf, tc)
	case "UNIQUE":
		buf.WriteString("UNIQUE")
		if tc.Keyword == "NULLS NOT DISTINCT" || tc.Keyword == "NULLS DISTINCT" {
			buf.WriteString(" " + tc.Keyword)
		}
		writeIndexHead(buf, tc)
		if kw := keywordOneOf(tc.Cluster, clusterKeywords); kw != "" {
			buf.WriteString(" ")
			buf.WriteString(kw)
		}
		if sqlServerHash(tc.Tail) {
			buf.WriteString(" HASH")
		}
		writeKeyPartsOrIndex(buf, tc)
		writeConstraintTail(buf, tc.Tail)
		writeDeferrable(buf, tc)
	case "FOREIGN KEY":
		buf.WriteString("FOREIGN KEY")
		writeIndexName(buf, tc)
		buf.WriteString(" (")
		writeColumnNameListQ(buf, tc.Columns, tc.ColumnQuotes)
		buf.WriteString(") ")
		if tc.References != nil {
			buf.WriteString(referenceSQL(tc.References))
		}
		writeConstraintTail(buf, tc.Tail)
		writeDeferrable(buf, tc)
	case "CHECK":
		if tc.CheckBare {
			buf.WriteString("CHECK ")
			writeExpr(buf, tc.Check)
		} else {
			buf.WriteString("CHECK (")
			writeExpr(buf, tc.Check)
			buf.WriteString(")")
		}
		writeConstraintTail(buf, tc.Tail)
		writeDeferrable(buf, tc)
	case "EXCLUDE":
		buf.WriteString("EXCLUDE")
		if ex := tc.Exclude; ex != nil {
			if isShowWord(ex.AccessMethod) {
				buf.WriteString(" USING " + ex.AccessMethod)
			}
			buf.WriteString(" ")
			writeExcludeElements(buf, ex.Elems)
		}
		writeConstraintTail(buf, tc.Tail)
		if tc.Exclude != nil && tc.Exclude.Where != nil {
			buf.WriteString(" WHERE (")
			writeExpr(buf, tc.Exclude.Where)
			buf.WriteString(")")
		}
		writeDeferrable(buf, tc)
	case "DEFAULT":
		buf.WriteString("DEFAULT ")
		if d := tc.DefaultFor; d != nil {
			writeExpr(buf, d.Default)
			buf.WriteString(" FOR ")
			writeTableAliasQ(buf, d.Column, d.ColumnQuote)
		}
		writeConstraintTail(buf, tc.Tail)
	case "ASSUME":
		buf.WriteString("ASSUME ")
		writeExpr(buf, tc.Check)
	case "CONNECTION":
		if tc.Tail != nil && tc.Tail.SQLServer != nil && tc.Tail.SQLServer.Connection != nil {
			writeSQLServerConnection(buf, tc.Tail.SQLServer.Connection)
		}
	case "KEY", "INDEX":
		if tc.Tail != nil && tc.Tail.SQLServer != nil && tc.Tail.SQLServer.InlineIndex {
			writeSQLServerInlineIndex(buf, tc)
			return
		}
		if tc.Text != "" {
			writeClickHouseIndex(buf, tc)
			return
		}
		buf.WriteString(tc.Type)
		if tc.IndexName != "" {
			buf.WriteString(" ")
			writeTableAliasQ(buf, tc.IndexName, tc.IndexNameQuote)
		}
		if m := keywordOneOf(tc.Using, indexMethodKeywords); m != "" {
			buf.WriteString(" USING ")
			buf.WriteString(m)
		}
		buf.WriteString(" ")
		writeKeyParts(buf, tc)
		writeConstraintTail(buf, tc.Tail)
	case "FULLTEXT", "SPATIAL", "VECTOR":
		buf.WriteString(tc.Type)
		writeIndexHead(buf, tc)
		buf.WriteString(" ")
		writeKeyParts(buf, tc)
		writeConstraintTail(buf, tc.Tail)
	case "LIKE":
		buf.WriteString("LIKE ")
		writeQualifiedNameDots(buf, tc.LikeTable, tc.LikeTableQuote, tc.likeTableDots)
		for _, o := range tc.LikeOptions {
			if kw := keywordOneOf(o, likeOptionKeywords); kw != "" {
				buf.WriteString(" ")
				buf.WriteString(kw)
			}
		}
	case "PROJECTION":
		writeProjection(buf, tc, false, DDLStyle{})
	default:
		// The parser only stores the kinds above; any other kind can only
		// come from a hand-built AST and is dropped, leaving a constraint
		// without a kind, which does not parse.
	}
}

// writeClickHouseIndex writes INDEX name expr TYPE type GRANULARITY n.
func writeClickHouseIndex(buf *bytes.Buffer, tc *TableConstraint) {
	buf.WriteString("INDEX ")
	writeTableAliasQ(buf, tc.IndexName, tc.IndexNameQuote)
	if len(tc.Exprs) > 0 {
		buf.WriteString(" ")
		writeExpr(buf, tc.Exprs[0])
	}
	if rawTextIsPlain(tc.Text) {
		buf.WriteString(" TYPE ")
		buf.WriteString(tc.Text)
	}
	if isDigits(tc.Granularity) {
		buf.WriteString(" GRANULARITY ")
		buf.WriteString(tc.Granularity)
	}
}
