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

// sql_ddl_objects.go - shared SQL writers for CREATE TABLE heads and tails,
// CREATE INDEX, CREATE [MATERIALIZED] VIEW, DROP and TRUNCATE. The SQL()
// methods and the formatter both use them; DDLStyle carries the
// formatter's keyword casing and nested-node rendering.

package ast

import (
	"bytes"
	"strings"
)

// DDLStyle tells the shared DDL writers how to case keywords and render
// nested expressions and queries. The zero value writes keywords as given
// (upper case) and nested nodes in their SQL() form.
type DDLStyle struct {
	// Keyword cases a keyword; nil leaves it unchanged.
	Keyword func(string) string
	// Expr renders an expression; nil uses its SQL form.
	Expr func(Expression) string
	// Stmt renders a nested query; nil uses its SQL form.
	Stmt func(Statement) string
	// ClauseSep separates a statement from its nested query and trailing
	// clauses (WHERE, WITH ...); empty means one space.
	ClauseSep string
	// NameQuote adjusts the recorded NameQuote of a name before it is
	// written (the formatter sets the target dialect's default delimiter);
	// nil leaves it unchanged.
	NameQuote func(NameQuote) NameQuote
}

func (s DDLStyle) nq(q NameQuote) NameQuote {
	if s.NameQuote == nil {
		return q
	}
	return s.NameQuote(q)
}

// nqList returns qs with each entry adjusted by s.NameQuote, or qs itself
// when there is nothing to adjust.
func (s DDLStyle) nqList(qs []NameQuote, n int) []NameQuote {
	if s.NameQuote == nil {
		return qs
	}
	out := make([]NameQuote, n)
	for i := range out {
		out[i] = s.NameQuote(nameQuoteAt(qs, i))
	}
	return out
}

func (s DDLStyle) kw(k string) string {
	if s.Keyword == nil {
		return k
	}
	return s.Keyword(k)
}

func (s DDLStyle) writeKw(buf *bytes.Buffer, k string) {
	buf.WriteString(s.kw(k))
}

func (s DDLStyle) writeExpr(buf *bytes.Buffer, e Expression) {
	if s.Expr == nil {
		writeExpr(buf, e)
		return
	}
	buf.WriteString(s.Expr(e))
}

func (s DDLStyle) writeExprList(buf *bytes.Buffer, list []Expression) {
	for i, e := range list {
		if i > 0 {
			buf.WriteString(", ")
		}
		s.writeExpr(buf, e)
	}
}

func (s DDLStyle) writeStmt(buf *bytes.Buffer, st Statement) {
	if s.Stmt == nil {
		writeStmt(buf, st)
		return
	}
	buf.WriteString(s.Stmt(st))
}

func (s DDLStyle) sep() string {
	if s.ClauseSep == "" {
		return " "
	}
	return s.ClauseSep
}

// CreateTableHeadSQL returns "CREATE [OR REPLACE] [kind] TABLE
// [IF NOT EXISTS] name [ON CLUSTER c]" followed by the LIKE, CLONE,
// PARTITION OF or AS-table source, if any.
func CreateTableHeadSQL(c *CreateTableStatement, st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	writeCreateTableHead(buf, c, st)
	return buf.String()
}

// CreateTableTailSQL returns everything written after the column list of
// CREATE TABLE (with a leading space): INHERITS, WITH SYSTEM VERSIONING,
// partitioning, table options, ClickHouse engine clauses and the AS query.
func CreateTableTailSQL(c *CreateTableStatement, st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	writeCreateTableTail(buf, c, st)
	return buf.String()
}

func writeCreateTableHead(buf *bytes.Buffer, c *CreateTableStatement, st DDLStyle) {
	st.writeKw(buf, "CREATE ")
	if c.OrReplace {
		st.writeKw(buf, "OR REPLACE ")
	}
	if c.OrAlter {
		st.writeKw(buf, "OR ALTER ")
	}
	if k := TableKindText(c.Kind); k != "" {
		st.writeKw(buf, k)
		buf.WriteByte(' ')
	} else if c.Temporary {
		st.writeKw(buf, "TEMPORARY ")
	}
	st.writeKw(buf, "TABLE ")
	if c.IfNotExists {
		st.writeKw(buf, "IF NOT EXISTS ")
	}
	if c.ClickHouse != nil && c.ClickHouse.Name != nil {
		c.ClickHouse.Name.writeSQL(buf)
	} else {
		writeQualifiedNameDots(buf, c.Name, st.nq(c.NameQuote), c.NameDots())
	}
	writeOnCluster(buf, c.OnCluster, st)
	if c.OfType != "" {
		st.writeKw(buf, " OF ")
		writeQualifiedNameDots(buf, c.OfType, st.nq(c.SourceQuote), c.SourceDots())
	}
	if len(c.AsColumns) > 0 && (c.AsQuery != nil || c.AsTableKeyword) {
		buf.WriteString(" (")
		writeColumnNameListQ(buf, c.AsColumns, st.nqList(c.AsColumnQuotes, len(c.AsColumns)))
		buf.WriteByte(')')
	}
	switch {
	case c.Like != "":
		buf.WriteByte(' ')
		st.writeKw(buf, "LIKE ")
		writeQualifiedNameDots(buf, c.Like, st.nq(c.SourceQuote), c.SourceDots())
	case c.Clone != nil:
		buf.WriteByte(' ')
		switch {
		case c.Clone.Copy:
			st.writeKw(buf, "COPY ")
		case c.Clone.As:
			st.writeKw(buf, "CLONE AS ")
		default:
			st.writeKw(buf, "CLONE ")
		}
		writeQualifiedNameDots(buf, c.Clone.Source, st.nq(c.SourceQuote), c.SourceDots())
		if c.Clone.SystemTime && c.Clone.Point != nil {
			st.writeKw(buf, " FOR SYSTEM_TIME AS OF ")
			st.writeExpr(buf, c.Clone.Point)
		} else if at := keywordOneOf(c.Clone.At, []string{"AT", "BEFORE"}); at != "" && c.Clone.Point != nil {
			if kind := keywordOneOf(c.Clone.PointKind, clonePointKeywords); kind != "" {
				buf.WriteByte(' ')
				st.writeKw(buf, at)
				buf.WriteString(" (")
				st.writeKw(buf, kind)
				buf.WriteString(" => ")
				st.writeExpr(buf, c.Clone.Point)
				buf.WriteByte(')')
			}
		}
	case c.PartitionOf != "":
		buf.WriteByte(' ')
		st.writeKw(buf, "PARTITION OF ")
		writeQualifiedNameDots(buf, c.PartitionOf, st.nq(c.SourceQuote), c.SourceDots())
	case c.AsTable != "":
		buf.WriteByte(' ')
		if c.AsTableKeyword {
			st.writeKw(buf, "AS TABLE ")
		} else {
			if c.ClickHouse != nil && c.ClickHouse.Empty {
				st.writeKw(buf, "EMPTY ")
			}
			st.writeKw(buf, "AS ")
		}
		writeQualifiedNameDots(buf, c.AsTable, st.nq(c.SourceQuote), c.SourceDots())
	}
}

func writeOnCluster(buf *bytes.Buffer, cluster string, st DDLStyle) {
	if cluster == "" {
		return
	}
	buf.WriteByte(' ')
	st.writeKw(buf, "ON CLUSTER ")
	writeOneName(buf, cluster) // one name: dots belong to it
}

func writePartitionBound(buf *bytes.Buffer, b *PartitionBound, st DDLStyle) {
	if b == nil {
		return
	}
	buf.WriteByte(' ')
	switch {
	case b.Default:
		st.writeKw(buf, "DEFAULT")
	case len(b.In) > 0:
		st.writeKw(buf, "FOR VALUES IN ")
		writeBoundList(buf, b.In, st)
	case len(b.From) > 0:
		st.writeKw(buf, "FOR VALUES FROM ")
		writeBoundList(buf, b.From, st)
		buf.WriteByte(' ')
		st.writeKw(buf, "TO ")
		writeBoundList(buf, b.To, st)
	default:
		st.writeKw(buf, "FOR VALUES WITH (MODULUS ")
		st.writeExpr(buf, b.Modulus)
		buf.WriteString(", ")
		st.writeKw(buf, "REMAINDER ")
		st.writeExpr(buf, b.Remainder)
		buf.WriteByte(')')
	}
}

// writeBoundList writes "(v, ...)" where MINVALUE, MAXVALUE and DEFAULT
// stay bare keywords.
func writeBoundList(buf *bytes.Buffer, list []Expression, st DDLStyle) {
	buf.WriteByte('(')
	for i, e := range list {
		if i > 0 {
			buf.WriteString(", ")
		}
		writeBoundValue(buf, e, st)
	}
	buf.WriteByte(')')
}

func writeBoundValue(buf *bytes.Buffer, e Expression, st DDLStyle) {
	if id, ok := e.(*Identifier); ok && id.Table == "" && !id.Quoted {
		if k := keywordOneOf(id.Name, []string{"MAXVALUE", "MINVALUE", "DEFAULT"}); k != "" {
			st.writeKw(buf, k)
			return
		}
	}
	st.writeExpr(buf, e)
}

func writeCreateTableTail(buf *bytes.Buffer, c *CreateTableStatement, st DDLStyle) {
	if c.PartitionOf != "" {
		writePartitionBound(buf, c.PartitionBound, st)
	}
	if c.ClusterName != nil {
		st.writeKw(buf, " CLUSTER ")
		st.writeExpr(buf, c.ClusterName)
		buf.WriteString(" (")
		st.writeExprList(buf, c.ClusterColumns)
		buf.WriteByte(')')
	}
	if len(c.Inherits) > 0 {
		buf.WriteByte(' ')
		st.writeKw(buf, "INHERITS (")
		writeQualifiedNameListQ(buf, c.Inherits, st.nqList(c.InheritsQuotes, len(c.Inherits)), c.inheritsDots)
		buf.WriteByte(')')
	}
	if c.WithSystemVersioning {
		buf.WriteByte(' ')
		st.writeKw(buf, "WITH SYSTEM VERSIONING")
	}
	if k := keywordOneOf(c.GraphKind, []string{"NODE", "EDGE"}); k != "" {
		buf.WriteByte(' ')
		st.writeKw(buf, "AS "+k)
	}
	if c.PartitionExpr != nil {
		buf.WriteByte(' ')
		st.writeKw(buf, "PARTITION BY")
		buf.WriteByte(' ')
		st.writeExpr(buf, c.PartitionExpr)
	}
	if len(c.ClusterBy) > 0 {
		buf.WriteByte(' ')
		st.writeKw(buf, "CLUSTER BY")
		buf.WriteByte(' ')
		st.writeExprList(buf, c.ClusterBy)
	}
	split := c.OptionsBeforePartition
	if split > len(c.Options) || c.PartitionBy == nil {
		split = len(c.Options)
	}
	writeTableOptions(buf, c.Options[:split], st)
	if c.PartitionBy != nil {
		writePartitionBy(buf, c.PartitionBy, st)
		writePartitionDefinitions(buf, c.Partitions, st)
	}
	writeTableOptions(buf, c.Options[split:], st)
	if c.WithoutRowID && !hasTableOption(c.Options, "WITHOUT ROWID") {
		buf.WriteByte(' ')
		st.writeKw(buf, "WITHOUT ROWID")
	}
	writeEngineClauses(buf, c.Engine, st)
	if c.Blockchain != nil {
		buf.WriteByte(' ')
		c.Blockchain.writeWithStyle(buf, st)
	}
	c.RowAccess.writeRowAccess(buf, st)
	if c.Tags != nil {
		buf.WriteByte(' ')
		writeColumnConstraint(buf, c.Tags)
	}
	if c.UsingTemplate {
		st.writeKw(buf, " USING TEMPLATE (")
		st.writeStmt(buf, c.AsQuery)
		buf.WriteByte(')')
		return
	}
	if c.AsTableKeyword {
		writeWithData(buf, c.WithData, st)
	}
	if c.HasClickHouseTableFunction() {
		buf.WriteByte(' ')
		if c.ClickHouse.Empty {
			st.writeKw(buf, "EMPTY ")
		}
		st.writeKw(buf, "AS ")
		st.writeExpr(buf, c.ClickHouse.AsFunction)
	}
	if c.AsQuery != nil {
		if c.AsConflict == "IGNORE" || c.AsConflict == "REPLACE" {
			buf.WriteByte(' ')
			st.writeKw(buf, c.AsConflict)
		}
		if !c.OmitQueryAS {
			buf.WriteByte(' ')
			if c.ClickHouse != nil && c.ClickHouse.Empty {
				st.writeKw(buf, "EMPTY ")
			}
			st.writeKw(buf, "AS")
		}
		buf.WriteString(st.sep())
		st.writeStmt(buf, c.AsQuery)
		writeWithData(buf, c.WithData, st)
	}
}

func writeWithData(buf *bytes.Buffer, withData *bool, st DDLStyle) {
	if withData == nil {
		return
	}
	buf.WriteString(st.sep())
	if *withData {
		st.writeKw(buf, "WITH DATA")
	} else {
		st.writeKw(buf, "WITH NO DATA")
	}
}

func hasTableOption(opts []TableOption, name string) bool {
	for i := range opts {
		if opts[i].Name == name {
			return true
		}
	}
	return false
}

// isSQLiteTableOption reports whether name is a SQLite table option, which
// are separated by commas.
func isSQLiteTableOption(name string) bool {
	return name == "STRICT" || name == "WITHOUT ROWID"
}

// writeTableOptions writes each option with a leading space (a comma
// between consecutive SQLite options). Options with an unknown name are
// dropped.
func writeTableOptions(buf *bytes.Buffer, opts []TableOption, st DDLStyle) {
	prev := ""
	for i := range opts {
		o := &opts[i]
		name := TableOptionNameText(o.Name)
		if name == "" || !optionRenderable(o) {
			continue
		}
		if isSQLiteTableOption(prev) && isSQLiteTableOption(name) {
			buf.WriteByte(',')
		}
		buf.WriteByte(' ')
		writeTableOption(buf, o, st.kw(name), st)
		prev = name
	}
}

// TableOptionsSQL returns the options written as by CREATE TABLE, each with
// a leading space.
func TableOptionsSQL(opts []TableOption, st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	writeTableOptions(buf, opts, st)
	return buf.String()
}

// isOptionWords reports whether s is one or more option-name words
// (letters, digits, '_' and '.') separated by single spaces.
func isOptionWords(s string) bool {
	if s == "" || s[0] == ' ' || s[len(s)-1] == ' ' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '_' || c == '.' || (c >= '0' && c <= '9') || (c|0x20 >= 'a' && c|0x20 <= 'z'):
		case c == ' ' && s[i-1] != ' ':
		default:
			return false
		}
	}
	return true
}

// optionRenderable reports whether o can be written: a TableOptionText
// option needs clause text that RawClauseIsSafe accepts, an option list
// entry's Group needs the same.
func optionRenderable(o *TableOption) bool { return OptionRenderable(o) }

// OptionRenderable reports whether o can be written back without losing
// text. The parser rejects an option that fails this check so a parsed
// statement is never formatted with a clause silently dropped.
func OptionRenderable(o *TableOption) bool {
	switch o.Form {
	case TableOptionText:
		return RawClauseIsSafe(o.Value)
	case TableOptionList:
		for i := range o.Sub {
			if o.Sub[i].Group != "" && !RawClauseIsSafe(o.Sub[i].Group) {
				return false
			}
		}
	}
	return true
}

// RawClauseIsSafe reports whether s can be written verbatim as the argument
// text of a table or index option: it is not empty, its string literals and
// delimited names are closed, its parentheses balance, and it holds no
// statement separator or comment opener outside a literal. The parser builds
// such text from tokens; a hand-built node with other text is not written.
func RawClauseIsSafe(s string) bool {
	if strings.TrimSpace(s) == "" {
		return false
	}
	depth := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\'', '"', '`':
			j := i + 1
			for ; j < len(s); j++ {
				if s[j] == c {
					if j+1 < len(s) && s[j+1] == c {
						j++
						continue
					}
					break
				}
			}
			if j >= len(s) {
				return false
			}
			i = j
		case '[':
			j := strings.IndexByte(s[i:], ']')
			if j < 0 {
				return false
			}
			i += j
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return false
			}
		case ';', '\\', '#':
			return false
		case '-':
			if i+1 < len(s) && s[i+1] == '-' {
				return false
			}
		case '/':
			if i+1 < len(s) && s[i+1] == '*' {
				return false
			}
		}
	}
	return depth == 0
}

func writeTableOption(buf *bytes.Buffer, o *TableOption, name string, st DDLStyle) {
	buf.WriteString(name)
	switch o.Form {
	case TableOptionFlag:
	case TableOptionText:
		buf.WriteByte(' ')
		buf.WriteString(o.Value)
	case TableOptionArgs:
		buf.WriteString(" (")
		st.writeExprList(buf, o.Args)
		buf.WriteByte(')')
	case TableOptionList:
		buf.WriteString(" (")
		writeOptionParams(buf, o.Sub)
		buf.WriteByte(')')
	case TableOptionStorage:
		writeOracleStorageOptions(buf, o.Sub, st)
	case TableOptionExpression:
		if len(o.Args) == 1 {
			buf.WriteByte(' ')
			if annotations, ok := o.Args[0].(*AnnotationsClause); ok {
				annotations.writeSQL(buf)
			} else {
				st.writeExpr(buf, o.Args[0])
			}
		}
	case TableOptionSpaced:
		buf.WriteByte(' ')
		writeTableOptionValue(buf, o, st)
	default:
		buf.WriteByte('=')
		writeTableOptionValue(buf, o, st)
	}
}

func writeOptionParams(buf *bytes.Buffer, params []OptionParam) {
	n := 0
	for i := range params {
		sub := &params[i]
		if !sub.StringName && !isOptionWords(sub.Name) {
			continue
		}
		if n > 0 {
			buf.WriteString(", ")
		}
		n++
		if sub.StringName {
			writeStringLiteral(buf, sub.Name)
		} else {
			buf.WriteString(sub.Name)
		}
		if sub.HasValue {
			buf.WriteString(" = ")
			writeOptionValueKind(buf, sub.Value, sub.ValueKind)
		}
		if sub.Group != "" {
			buf.WriteByte(' ')
			buf.WriteString(sub.Group)
		}
	}
}

func writeTableOptionValue(buf *bytes.Buffer, o *TableOption, st DDLStyle) {
	if o.ValueQuote != 0 && o.ValueKind == TableOptionWord {
		writeTableAliasQ(buf, o.Value, o.ValueQuote)
		return
	}
	if o.ValueKind == TableOptionCall {
		// Engine names occupy a name-only position. A word like Join
		// cannot introduce a clause here, even though it is reserved
		// in ordinary expressions.
		if isWordIdentifier(o.Value) {
			buf.WriteString(o.Value)
		} else {
			writeQuotedIdentifier(buf, o.Value)
		}
		buf.WriteByte('(')
		for i, a := range o.ValueArgs {
			if i > 0 {
				buf.WriteString(", ")
			}
			// Join(ANY, LEFT, k), Buffer(default, ...): a bare word stays bare.
			if id, ok := a.(*Identifier); ok && id.Table == "" && !id.Quotes.HasParts() && !id.Quoted {
				buf.WriteString(id.Name)
				continue
			}
			st.writeExpr(buf, a)
		}
		buf.WriteByte(')')
		return
	}
	writeOptionValueKind(buf, o.Value, o.ValueKind)
}

func writeOptionValueKind(buf *bytes.Buffer, v string, kind TableOptionValueKind) {
	switch kind {
	case TableOptionString:
		writeStringLiteral(buf, v)
	case TableOptionNumeric:
		if isPostgresOptionNumber(v) {
			buf.WriteString(v)
			return
		}
		writeStringLiteral(buf, v)
	case TableOptionNumber:
		if isDecimalDigits(v) {
			buf.WriteString(v)
			return
		}
		writeStringLiteral(buf, v)
	default:
		writeOptionValue(buf, v)
	}
}

func isDecimalDigits(s string) bool {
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

func writePartitionBy(buf *bytes.Buffer, pb *PartitionBy, st DDLStyle) {
	writePartitionByClause(buf, pb, st, false)
}

// writePartitionByClause writes PARTITION BY ... [PARTITIONS n], or for a
// sub is SUBPARTITION BY ... [SUBPARTITIONS n] followed by nothing further.
func writePartitionByClause(buf *bytes.Buffer, pb *PartitionBy, st DDLStyle, sub bool) {
	typ := strings.ToUpper(PartitionByText(pb.Type))
	buf.WriteByte(' ')
	if sub {
		st.writeKw(buf, "SUBPARTITION BY")
	} else {
		st.writeKw(buf, "PARTITION BY")
	}
	if pb.Linear && (typ == "HASH" || typ == "KEY") {
		buf.WriteByte(' ')
		st.writeKw(buf, "LINEAR")
	}
	if typ != "" {
		buf.WriteByte(' ')
		st.writeKw(buf, typ)
	}
	if typ == "SYSTEM_TIME" {
		if pb.Interval != nil {
			buf.WriteByte(' ')
			st.writeExpr(buf, pb.Interval)
		}
		return
	}
	// An unknown method is left out: "PARTITION BY  (cols)" does not parse.
	buf.WriteString(" (")
	if len(pb.Expressions) > 0 {
		st.writeExprList(buf, pb.Expressions)
	} else {
		writeColumnNameList(buf, pb.Columns)
	}
	buf.WriteByte(')')
	if pb.Interval != nil {
		buf.WriteByte(' ')
		st.writeKw(buf, "INTERVAL (")
		st.writeExpr(buf, pb.Interval)
		buf.WriteByte(')')
	}
	if pb.Partitions != nil {
		buf.WriteByte(' ')
		if sub {
			st.writeKw(buf, "SUBPARTITIONS ")
		} else {
			st.writeKw(buf, "PARTITIONS ")
		}
		st.writeExpr(buf, pb.Partitions)
	}
	if typ == "LIST" && pb.Automatic {
		st.writeKw(buf, " AUTOMATIC")
	}
	if !sub && pb.Sub != nil {
		writePartitionByClause(buf, pb.Sub, st, true)
	}
}

func writePartitionDefinitions(buf *bytes.Buffer, defs []PartitionDefinition, st DDLStyle) {
	if len(defs) == 0 {
		return
	}
	buf.WriteString(" (")
	for i := range defs {
		if i > 0 {
			buf.WriteString(", ")
		}
		writePartitionDefinition(buf, &defs[i], st)
	}
	buf.WriteByte(')')
}

// partitionDefTypes are the PartitionDefinition.Type values the renderers
// write.
var partitionDefTypes = []string{"LESS THAN", "IN", "FROM TO", "VALUES", "HISTORY", "CURRENT"}

func writePartitionDefinition(buf *bytes.Buffer, d *PartitionDefinition, st DDLStyle) {
	writePartitionDefinitionKw(buf, d, st, "PARTITION ")
}

// writePartitionDefinitionKw writes one partition definition; kw is
// "PARTITION " or, for a subpartition, "SUBPARTITION ".
func writePartitionDefinitionKw(buf *bytes.Buffer, d *PartitionDefinition, st DDLStyle, kw string) {
	st.writeKw(buf, kw)
	writeTableAliasQ(buf, d.Name, st.nq(d.NameQuote))
	switch typ := strings.ToUpper(keywordOneOf(d.Type, partitionDefTypes)); typ {
	case "LESS THAN":
		buf.WriteByte(' ')
		st.writeKw(buf, "VALUES LESS THAN ")
		if d.LessThan != nil && d.LessThanBare {
			writeBoundValue(buf, d.LessThan, st)
		} else if d.LessThan != nil {
			writeBoundList(buf, []Expression{d.LessThan}, st)
		} else {
			writeBoundList(buf, d.Values, st)
		}
	case "IN":
		buf.WriteByte(' ')
		st.writeKw(buf, "VALUES IN ")
		writeBoundList(buf, d.InValues, st)
	case "FROM TO":
		buf.WriteByte(' ')
		st.writeKw(buf, "VALUES FROM ")
		writeBoundList(buf, []Expression{d.From}, st)
		buf.WriteByte(' ')
		st.writeKw(buf, "TO ")
		writeBoundList(buf, []Expression{d.To}, st)
	case "VALUES":
		buf.WriteByte(' ')
		st.writeKw(buf, "VALUES ")
		writeBoundList(buf, d.Values, st)
	case "":
	default:
		buf.WriteByte(' ')
		st.writeKw(buf, typ)
	}
	if engine := d.Engine.String(); engine != "" {
		if d.Storage {
			st.writeKw(buf, " STORAGE")
		}
		st.writeKw(buf, " ENGINE = ")
		buf.WriteString(engine)
	}
	if d.Tablespace != "" {
		buf.WriteByte(' ')
		st.writeKw(buf, "TABLESPACE ")
		writeTableAliasQ(buf, d.Tablespace, st.nq(d.TablespaceQuote))
	}
	if opts := d.TableOptions(); len(opts) > 0 {
		writeTableOptions(buf, opts, st)
	}
	if kw == "PARTITION " && len(d.SubPartitions) > 0 {
		buf.WriteString(" (")
		for i := range d.SubPartitions {
			if i > 0 {
				buf.WriteString(", ")
			}
			writePartitionDefinitionKw(buf, &d.SubPartitions[i], st, "SUBPARTITION ")
		}
		buf.WriteByte(')')
	}
}

// EngineClausesSQL returns the ClickHouse clauses written after ENGINE = ...
// (with a leading space), or "" for nil.
func EngineClausesSQL(e *TableEngineClauses, st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	writeEngineClauses(buf, e, st)
	return buf.String()
}

func writeEngineClauses(buf *bytes.Buffer, e *TableEngineClauses, st DDLStyle) {
	if e == nil {
		return
	}
	clause := func(kw string, x Expression) {
		if x == nil {
			return
		}
		buf.WriteByte(' ')
		st.writeKw(buf, kw)
		buf.WriteByte(' ')
		st.writeExpr(buf, x)
	}
	clause("PARTITION BY", e.PartitionBy)
	clause("PRIMARY KEY", e.PrimaryKey)
	if e.StorageOrder != nil {
		st.writeKw(buf, " ORDER BY ")
		e.StorageOrder.writeSQL(buf, st)
	} else {
		clause("ORDER BY", e.OrderBy)
	}
	clause("SAMPLE BY", e.SampleBy)
	if len(e.TTL) > 0 {
		buf.WriteByte(' ')
		st.writeKw(buf, "TTL ")
		for i := range e.TTL {
			if i > 0 {
				buf.WriteString(", ")
			}
			writeTTLRule(buf, &e.TTL[i], st)
		}
	}
	if len(e.Settings) > 0 {
		buf.WriteByte(' ')
		st.writeKw(buf, "SETTINGS ")
		writeDDLSettings(buf, e.Settings, st)
	}
	if e.Comment != nil {
		buf.WriteByte(' ')
		st.writeKw(buf, "COMMENT ")
		writeStringLiteral(buf, *e.Comment)
	}
}

func writeDDLSettings(buf *bytes.Buffer, settings []QuerySetting, st DDLStyle) {
	for i := range settings {
		if i > 0 {
			buf.WriteString(", ")
		}
		writeOneName(buf, settings[i].Name)
		buf.WriteString(" = ")
		st.writeExpr(buf, settings[i].Value)
	}
}

func writeTTLRule(buf *bytes.Buffer, r *TTLRule, st DDLStyle) {
	st.writeExpr(buf, r.Expr)
	switch a := strings.ToUpper(TTLActionText(r.Action)); a {
	case "":
	case "DELETE":
		buf.WriteByte(' ')
		st.writeKw(buf, a)
	default:
		buf.WriteByte(' ')
		st.writeKw(buf, a)
		buf.WriteByte(' ')
		writeStringLiteral(buf, r.Target)
	}
	if r.Where != nil {
		buf.WriteByte(' ')
		st.writeKw(buf, "WHERE ")
		st.writeExpr(buf, r.Where)
	}
	if len(r.GroupBy) > 0 {
		buf.WriteByte(' ')
		st.writeKw(buf, "GROUP BY ")
		st.writeExprList(buf, r.GroupBy)
		if len(r.Set) > 0 {
			buf.WriteByte(' ')
			st.writeKw(buf, "SET ")
			writeDDLSettings(buf, r.Set, st)
		}
	}
}

// CreateIndexSQL renders a CREATE INDEX statement in the given style.
func CreateIndexSQL(c *CreateIndexStatement, st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	writeCreateIndex(buf, c, st)
	return buf.String()
}

func writeCreateIndex(buf *bytes.Buffer, c *CreateIndexStatement, st DDLStyle) {
	st.writeKw(buf, "CREATE ")
	if c.OrReplace {
		st.writeKw(buf, "OR REPLACE ")
	}
	if c.Unique {
		st.writeKw(buf, "UNIQUE ")
	}
	if k := IndexKindText(c.Kind); k != "" {
		st.writeKw(buf, k)
		buf.WriteByte(' ')
	}
	st.writeKw(buf, "INDEX ")
	if c.Concurrently {
		st.writeKw(buf, "CONCURRENTLY ")
	}
	if c.IfNotExists {
		st.writeKw(buf, "IF NOT EXISTS ")
	}
	if c.Name != "" {
		writeQualifiedNameDots(buf, c.Name, st.nq(c.NameQuote), c.NameDots())
		if c.UsingBeforeOn {
			writeCreateIndexMethod(buf, c.Using, st)
		}
		buf.WriteByte(' ')
	}
	st.writeKw(buf, "ON ")
	if c.Only {
		st.writeKw(buf, "ONLY ")
	}
	writeQualifiedNameDots(buf, c.Table, st.nq(c.TableQuote), c.TableDots())

	if c.Using != "" && !c.UsingBeforeOn {
		writeCreateIndexMethod(buf, c.Using, st)
	}

	// A columnstore index may omit the column list.
	if c.AllColumns {
		st.writeKw(buf, " (ALL COLUMNS)")
	} else if len(c.Columns) > 0 || c.Fulltext == nil && !strings.HasSuffix(strings.ToUpper(IndexKindText(c.Kind)), "COLUMNSTORE") {
		buf.WriteString(" (")
		for i := range c.Columns {
			if i > 0 {
				buf.WriteString(", ")
			}
			writeIndexColumn(buf, &c.Columns[i], st)
			if lang := c.Columns[i].Language; lang != nil {
				st.writeKw(buf, " LANGUAGE ")
				st.writeExpr(buf, lang)
			}
		}
		buf.WriteByte(')')
	}

	if c.SQLServer != nil {
		c.SQLServer.writeSQL(buf, st)
	}
	if x := c.Fulltext; x != nil {
		st.writeKw(buf, " KEY INDEX ")
		st.writeExpr(buf, x.Key)
		if x.Catalog != nil {
			st.writeKw(buf, " ON ")
			st.writeExpr(buf, x.Catalog)
		}
		if mode := keywordOneOf(x.ChangeTracking, []string{"AUTO", "MANUAL", "OFF"}); mode != "" {
			st.writeKw(buf, " WITH CHANGE_TRACKING ")
			if x.Equals {
				buf.WriteString("= ")
			}
			st.writeKw(buf, mode)
		}
	}
	if c.IndexType != nil {
		st.writeKw(buf, " INDEXTYPE IS ")
		st.writeExpr(buf, c.IndexType)
		if c.IndexParameters != nil {
			st.writeKw(buf, " PARAMETERS (")
			st.writeExpr(buf, c.IndexParameters)
			buf.WriteByte(')')
		}
	}
	if v := c.Vector; v != nil {
		if org := keywordOneOf(v.Organization, []string{"INMEMORY NEIGHBOR GRAPH", "NEIGHBOR PARTITIONS"}); org != "" {
			st.writeKw(buf, " ORGANIZATION "+org)
		}
		if d := keywordOneOf(v.Distance, []string{"COSINE", "DOT", "EUCLIDEAN", "EUCLIDEAN_SQUARED", "MANHATTAN", "HAMMING", "JACCARD"}); d != "" {
			st.writeKw(buf, " DISTANCE "+d)
		}
		if v.Accuracy != nil {
			st.writeKw(buf, " WITH TARGET ACCURACY ")
			st.writeExpr(buf, v.Accuracy)
		}
	}
	if len(c.Include) > 0 {
		buf.WriteByte(' ')
		if c.Storing {
			st.writeKw(buf, "STORING (")
		} else {
			st.writeKw(buf, "INCLUDE (")
		}
		writeColumnNameListQ(buf, c.Include, st.nqList(c.IncludeQuotes, len(c.Include)))
		buf.WriteByte(')')
	}
	split := c.OptionsBeforeWhere
	if split > len(c.Options) || c.Where == nil {
		split = len(c.Options)
	}
	// The partitioning clause follows the option (LOCAL, GLOBAL) that
	// introduces it, which may lie on either side of the WHERE predicate.
	part := c.OptionsBeforePartitioning
	if part > len(c.Options) || (c.Partitioning == nil && len(c.PartitionDefs) == 0) {
		part = -1
	}
	first, rest := c.Options[:split], c.Options[split:]
	if part >= 0 && part <= split {
		writeIndexOptions(buf, first[:part], st)
		writeIndexPartitions(buf, c, st)
		writeIndexOptions(buf, first[part:], st)
		part = -1
	} else {
		writeIndexOptions(buf, first, st)
	}
	if c.Where != nil {
		buf.WriteString(st.sep())
		st.writeKw(buf, "WHERE ")
		st.writeExpr(buf, c.Where)
	}
	if part >= 0 {
		part -= split
		writeIndexOptions(buf, rest[:part], st)
		writeIndexPartitions(buf, c, st)
		writeIndexOptions(buf, rest[part:], st)
		return
	}
	writeIndexOptions(buf, rest, st)
}

func writeCreateIndexMethod(buf *bytes.Buffer, method string, st DDLStyle) {
	if method == "" {
		return
	}
	st.writeKw(buf, " USING ")
	// An access method is a plain word even when it is a keyword.
	if isBareNameChars(method, false) {
		buf.WriteString(method)
	} else {
		writeQuotedIdentifier(buf, method)
	}
}

// writeIndexPartitions writes the Oracle GLOBAL PARTITION BY clause or LOCAL
// partition list of an index.
func writeIndexPartitions(buf *bytes.Buffer, c *CreateIndexStatement, st DDLStyle) {
	if c.Partitioning != nil {
		writePartitionBy(buf, c.Partitioning, st)
	}
	writePartitionDefinitions(buf, c.PartitionDefs, st)
}

func writeIndexOptions(buf *bytes.Buffer, opts []TableOption, st DDLStyle) {
	for i := range opts {
		name := TableOptionNameText(opts[i].Name)
		if name == "" || !optionRenderable(&opts[i]) {
			continue
		}
		buf.WriteByte(' ')
		writeTableOption(buf, &opts[i], st.kw(name), st)
	}
}

func writeIndexColumn(buf *bytes.Buffer, col *IndexColumn, st DDLStyle) {
	if col.Expr != nil {
		switch col.Expr.(type) {
		case *FunctionCall, *ParenthesizedExpression:
			st.writeExpr(buf, col.Expr)
		default:
			buf.WriteByte('(')
			st.writeExpr(buf, col.Expr)
			buf.WriteByte(')')
		}
	} else {
		writeTableAliasQ(buf, col.Column, st.nq(col.ColumnQuote))
		if col.PrefixLength != 0 {
			buf.WriteByte('(')
			writeInt(buf, int64(col.PrefixLength))
			buf.WriteByte(')')
		}
	}
	if col.Collate != "" {
		buf.WriteByte(' ')
		st.writeKw(buf, "COLLATE ")
		writeCollationName(buf, col.Collate, col.CollateQuoted)
	}
	if col.OpClassDetails != nil {
		buf.WriteByte(' ')
		col.OpClassDetails.writeSQL(buf, st)
	} else if col.OpClass != "" {
		buf.WriteByte(' ')
		writeColumnName(buf, col.OpClass)
	}
	if dir := SortDirectionText(col.Direction); dir != "" {
		buf.WriteByte(' ')
		st.writeKw(buf, dir)
	}
	if col.NullsLast {
		buf.WriteByte(' ')
		st.writeKw(buf, "NULLS LAST")
	} else if col.NullsFirst {
		buf.WriteByte(' ')
		st.writeKw(buf, "NULLS FIRST")
	}
}

// CreateViewSQL renders a CREATE VIEW statement in the given style.
func CreateViewSQL(c *CreateViewStatement, st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	writeCreateView(buf, c, st)
	return buf.String()
}

func writeCreateView(buf *bytes.Buffer, c *CreateViewStatement, st DDLStyle) {
	st.writeKw(buf, "CREATE ")
	if c.OrReplace {
		st.writeKw(buf, "OR REPLACE ")
	} else if c.OrAlter {
		st.writeKw(buf, "OR ALTER ")
	}
	if m := KeywordWordsText(c.Modifiers); m != "" {
		st.writeKw(buf, m)
		buf.WriteByte(' ')
	} else if c.Temporary {
		st.writeKw(buf, "TEMPORARY ")
	}
	if c.Duality {
		st.writeKw(buf, "JSON RELATIONAL DUALITY ")
	}
	st.writeKw(buf, "VIEW ")
	if c.IfNotExists {
		st.writeKw(buf, "IF NOT EXISTS ")
	}
	writeQualifiedNameDots(buf, c.Name, st.nq(c.NameQuote), c.NameDots())
	writeOnCluster(buf, c.OnCluster, st)
	if len(c.Columns) > 0 {
		buf.WriteString(" (")
		qs := st.nqList(c.ColumnQuotes, len(c.Columns))
		for i, name := range c.Columns {
			if i > 0 {
				buf.WriteString(", ")
			}
			writeNameQ(buf, name, nameQuoteAt(qs, i))
			if i < len(c.ColumnOptions) {
				writeTableOptions(buf, c.ColumnOptions[i], st)
			}
			policies := c.ColumnPolicies[i]
			for j := range policies {
				buf.WriteByte(' ')
				writeColumnConstraint(buf, &policies[j])
			}
			if comment, ok := c.ColumnComments[i]; ok {
				st.writeKw(buf, " COMMENT ")
				writeStringLiteral(buf, comment)
			}
		}
		buf.WriteByte(')')
	}
	writeViewAttributes(buf, c.Attributes, st)
	c.RowAccess.writeRowAccess(buf, st)
	if c.Tags != nil {
		buf.WriteByte(' ')
		writeColumnConstraint(buf, c.Tags)
	}
	writeTableOptions(buf, c.Options, st)
	buf.WriteByte(' ')
	st.writeKw(buf, "AS")
	buf.WriteString(st.sep())
	st.writeStmt(buf, c.Query)
	if len(c.QuerySettings) > 0 || c.QueryOutputFormat != nil {
		writeViewQueryTail(buf, c.QuerySettings, c.QueryOutputFormat, st)
	}
	if c.Duality && len(c.DualityActions) > 0 {
		st.writeKw(buf, " WITH")
		for _, a := range c.DualityActions {
			if v := keywordOneOf(a, []string{"INSERT", "UPDATE", "DELETE"}); v != "" {
				st.writeKw(buf, " "+v)
			}
		}
	}
	opt := ViewWithOptionText(c.WithOption)
	if c.ReadOnly {
		buf.WriteString(st.sep())
		st.writeKw(buf, "WITH READ ONLY")
		if opt == "" {
			writeViewConstraint(buf, c, st)
		}
	}
	// WithOption is CHECK OPTION, CASCADED or LOCAL CHECK OPTION; anything
	// else can only come from a hand-built AST and is dropped.
	if opt != "" {
		buf.WriteString(st.sep())
		st.writeKw(buf, "WITH ")
		st.writeKw(buf, opt)
		writeViewConstraint(buf, c, st)
	}
	if c.NoSchemaBinding {
		buf.WriteString(st.sep())
		st.writeKw(buf, "WITH NO SCHEMA BINDING")
	}
}

// writeViewAttributes writes WITH a, b for the SQL Server view attributes;
// an unknown attribute can only come from a hand-built AST and is dropped.
func writeViewAttributes(buf *bytes.Buffer, attrs []string, st DDLStyle) {
	n := 0
	for _, a := range attrs {
		if a = ViewAttributeText(a); a == "" {
			continue
		}
		if n == 0 {
			buf.WriteByte(' ')
			st.writeKw(buf, "WITH ")
		} else {
			buf.WriteString(", ")
		}
		st.writeKw(buf, a)
		n++
	}
}

// writeViewConstraint writes the Oracle CONSTRAINT name that follows WITH
// READ ONLY and WITH CHECK OPTION.
func writeViewConstraint(buf *bytes.Buffer, c *CreateViewStatement, st DDLStyle) {
	if c.ConstraintName == "" {
		return
	}
	buf.WriteByte(' ')
	st.writeKw(buf, "CONSTRAINT ")
	writeQualifiedNameQ(buf, c.ConstraintName, st.nq(c.ConstraintQuote))
}

// CreateMaterializedViewSQL renders a CREATE MATERIALIZED VIEW statement in
// the given style.
func CreateMaterializedViewSQL(c *CreateMaterializedViewStatement, st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	writeCreateMaterializedView(buf, c, st)
	return buf.String()
}

func writeCreateMaterializedView(buf *bytes.Buffer, c *CreateMaterializedViewStatement, st DDLStyle) {
	st.writeKw(buf, "CREATE ")
	if c.OrReplace {
		st.writeKw(buf, "OR REPLACE ")
	}
	st.writeKw(buf, "MATERIALIZED VIEW ")
	if c.IfNotExists {
		st.writeKw(buf, "IF NOT EXISTS ")
	}
	writeQualifiedNameDots(buf, c.Name, st.nq(c.NameQuote), c.NameDots())
	writeOnCluster(buf, c.OnCluster, st)
	if r := c.RefreshEvery; r != nil {
		st.writeKw(buf, " REFRESH EVERY ")
		st.writeExpr(buf, r.Count)
		buf.WriteByte(' ')
		writeNameQ(buf, r.Unit, 0)
	}
	if c.To != "" {
		buf.WriteByte(' ')
		st.writeKw(buf, "TO ")
		writeQualifiedNameDots(buf, c.To, st.nq(c.ToQuote), c.ToDots())
	}
	if c.CopyGrantsBeforeColumns {
		st.writeKw(buf, " COPY GRANTS")
	}
	switch {
	case len(c.ColumnDefs) > 0:
		buf.WriteString(" (")
		for i := range c.ColumnDefs {
			if i > 0 {
				buf.WriteString(", ")
			}
			buf.WriteString(columnDefSQL(&c.ColumnDefs[i]))
		}
		buf.WriteByte(')')
	case len(c.Columns) > 0:
		buf.WriteString(" (")
		writeNameListQ(buf, c.Columns, st.nqList(c.ColumnQuotes, len(c.Columns)))
		buf.WriteByte(')')
	}
	if c.AccessMethod != nil {
		writePostgresViewAccessMethod(buf, c.AccessMethod, st)
	}
	storage := len(c.Options) > 0 && c.Options[0].Name == "WITH"
	if storage {
		writeTableOptions(buf, c.Options, st)
	}
	if c.Tablespace != "" {
		buf.WriteByte(' ')
		st.writeKw(buf, "TABLESPACE ")
		writeColumnName(buf, c.Tablespace)
	}
	if c.PartitionExpr != nil {
		st.writeKw(buf, " PARTITION BY ")
		st.writeExpr(buf, c.PartitionExpr)
	}
	if len(c.ClusterBy) > 0 {
		st.writeKw(buf, " CLUSTER BY ")
		st.writeExprList(buf, c.ClusterBy)
	}
	if !storage {
		writeTableOptions(buf, c.Options, st)
	}
	writeTableOptions(buf, c.EngineOptions, st)
	writeEngineClauses(buf, c.Engine, st)
	if c.Populate {
		buf.WriteByte(' ')
		st.writeKw(buf, "POPULATE")
	}
	if r := KeywordWordsText(c.Refresh); r != "" {
		buf.WriteByte(' ')
		st.writeKw(buf, r)
	}
	if c.RefreshStart != nil {
		buf.WriteByte(' ')
		st.writeKw(buf, "START WITH ")
		st.writeExpr(buf, c.RefreshStart)
	}
	if c.RefreshNext != nil {
		buf.WriteByte(' ')
		st.writeKw(buf, "NEXT ")
		st.writeExpr(buf, c.RefreshNext)
	}
	buf.WriteByte(' ')
	st.writeKw(buf, "AS")
	buf.WriteString(st.sep())
	st.writeStmt(buf, c.Query)
	if len(c.QuerySettings) > 0 || c.QueryOutputFormat != nil {
		writeViewQueryTail(buf, c.QuerySettings, c.QueryOutputFormat, st)
	}
	writeWithData(buf, c.WithData, st)
}

// DropSQL renders a DROP statement in the given style.
func DropSQL(d *DropStatement, st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	writeDrop(buf, d, st)
	return buf.String()
}

func writeDrop(buf *bytes.Buffer, d *DropStatement, st DDLStyle) {
	st.writeKw(buf, "DROP ")
	objType := DropObjectTypeText(d.ObjectType)
	if d.Temporary && keywordOneOf(objType, []string{"TABLE"}) != "" {
		st.writeKw(buf, "TEMPORARY ")
	}
	// An unknown object type is left out: "DROP  name" does not parse.
	st.writeKw(buf, objType)
	if d.PluralTables && objType == "TABLE" {
		st.writeKw(buf, "S")
	}
	if len(d.Names) > 0 {
		buf.WriteByte(' ')
	}
	if d.Concurrently {
		st.writeKw(buf, "CONCURRENTLY ")
	}
	if d.IfExists {
		st.writeKw(buf, "IF EXISTS ")
	}
	if d.SQLServerIndexes != nil {
		writeSQLServerDropIndexTargets(buf, d, st)
		return
	}
	if len(d.ParameterizedNames) > 0 {
		writeParameterizedDropNames(buf, d, st)
	} else {
		writeQualifiedNameListQ(buf, d.Names, st.nqList(d.NameQuotes, len(d.Names)), d.nameDots)
	}
	writeOnCluster(buf, d.OnCluster, st)
	if d.OnTable != "" {
		buf.WriteByte(' ')
		st.writeKw(buf, "ON ")
		writeQualifiedNameDots(buf, d.OnTable, st.nq(d.OnTableQuote), d.OnTableDots())
	}
	if len(d.IndexOptions) > 0 {
		writeIndexOptions(buf, d.IndexOptions, st)
	}
	if c := CascadeText(d.CascadeType); c != "" {
		buf.WriteByte(' ')
		st.writeKw(buf, c)
	}
	if d.Purge {
		buf.WriteByte(' ')
		st.writeKw(buf, "PURGE")
	}
	if d.Sync {
		buf.WriteByte(' ')
		st.writeKw(buf, "SYNC")
	} else if d.NoDelay {
		st.writeKw(buf, " NO DELAY")
	}
	if len(d.Settings) > 0 || d.OutputFormat != nil {
		writeClickHouseStatementTail(buf, d.Settings, d.OutputFormat, st)
	}
}

// TruncateSQL renders a TRUNCATE statement in the given style.
func TruncateSQL(t *TruncateStatement, st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	writeTruncate(buf, t, st)
	return buf.String()
}

func writeTruncate(buf *bytes.Buffer, t *TruncateStatement, st DDLStyle) {
	st.writeKw(buf, t.TokenLiteral())
	buf.WriteByte(' ')
	if t.IfExists {
		st.writeKw(buf, "IF EXISTS ")
	}
	quotes := st.nqList(t.TableQuotes, len(t.Tables))
	if len(t.Only) == 0 {
		writeQualifiedNameListQ(buf, t.Tables, quotes, t.tableDots)
	} else {
		for i, name := range t.Tables {
			if i > 0 {
				buf.WriteString(", ")
			}
			if i < len(t.Only) && t.Only[i] {
				st.writeKw(buf, "ONLY ")
			}
			writeQualifiedNameDots(buf, name, nameQuoteAt(quotes, i), t.TableDots(i))
		}
	}
	if len(t.Partitions) > 0 {
		st.writeKw(buf, " WITH (PARTITIONS (")
		for i, r := range t.Partitions {
			if i > 0 {
				buf.WriteString(", ")
			}
			buf.WriteString(r.Start.SQL())
			if r.End != nil {
				st.writeKw(buf, " TO ")
				buf.WriteString(r.End.SQL())
			}
		}
		buf.WriteString("))")
	}
	if t.RestartIdentity {
		buf.WriteByte(' ')
		st.writeKw(buf, "RESTART IDENTITY")
	} else if t.ContinueIdentity {
		buf.WriteByte(' ')
		st.writeKw(buf, "CONTINUE IDENTITY")
	}
	if c := CascadeText(t.CascadeType); c != "" {
		buf.WriteByte(' ')
		st.writeKw(buf, c)
	}
	if s := TruncateStorageText(t.Storage); s != "" {
		buf.WriteByte(' ')
		st.writeKw(buf, s)
	}
}

// CreateSequenceSQL renders a CREATE SEQUENCE statement in the given style.
func CreateSequenceSQL(s *CreateSequenceStatement, st DDLStyle) string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	st.writeKw(buf, "CREATE")
	if s.OrReplace {
		buf.WriteByte(' ')
		st.writeKw(buf, "OR REPLACE")
	}
	if s.Temporary {
		buf.WriteByte(' ')
		st.writeKw(buf, "TEMPORARY")
	}
	buf.WriteByte(' ')
	st.writeKw(buf, "SEQUENCE")
	if s.IfNotExists {
		buf.WriteByte(' ')
		st.writeKw(buf, "IF NOT EXISTS")
	}
	writeSequenceName(buf, s.Name, st)
	writeSequenceOptions(buf, s.Options, st)
	writeTableOptions(buf, s.TableOptions, st)
	return buf.String()
}

// DropSequenceSQL renders a DROP SEQUENCE statement in the given style.
func DropSequenceSQL(s *DropSequenceStatement, st DDLStyle) string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	st.writeKw(buf, "DROP SEQUENCE")
	if s.IfExists {
		buf.WriteByte(' ')
		st.writeKw(buf, "IF EXISTS")
	}
	writeSequenceName(buf, s.Name, st)
	for _, n := range s.MoreNames {
		if n == nil || n.Name == "" {
			continue
		}
		buf.WriteByte(',')
		writeSequenceName(buf, n, st)
	}
	return buf.String()
}

// AlterSequenceSQL renders an ALTER SEQUENCE statement in the given style.
func AlterSequenceSQL(s *AlterSequenceStatement, st DDLStyle) string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	st.writeKw(buf, "ALTER SEQUENCE")
	if s.IfExists {
		buf.WriteByte(' ')
		st.writeKw(buf, "IF EXISTS")
	}
	writeSequenceName(buf, s.Name, st)
	writeSequenceOptions(buf, s.Options, st)
	return buf.String()
}

// writeSequenceName writes a space and the sequence name; nothing for a
// missing name.
func writeSequenceName(buf *bytes.Buffer, name *Identifier, st DDLStyle) {
	if name == nil || name.Name == "" {
		return
	}
	buf.WriteByte(' ')
	writeQualifiedNameDots(buf, name.Name, st.nq(name.Quotes), name.NameDots())
}

// writeSequenceOptions writes the options of CREATE / ALTER SEQUENCE, each
// with a leading space. A sign stays attached to its number (START WITH -1).
func writeSequenceOptions(buf *bytes.Buffer, opts SequenceOptions, st DDLStyle) {
	opt := func(kw string, v *LiteralValue, slot int) {
		buf.WriteByte(' ')
		switch opts.Form(slot) {
		case SeqFormEquals:
			// START = n: the keyword without its WITH / BY.
			kw, _, _ = strings.Cut(kw, " ")
			st.writeKw(buf, kw)
			buf.WriteString(" =")
		case SeqFormBare:
			kw, _, _ = strings.Cut(kw, " ")
			st.writeKw(buf, kw)
		default:
			st.writeKw(buf, kw)
		}
		buf.WriteByte(' ')
		buf.WriteString(v.TokenLiteral())
	}
	flag := func(kw string) {
		buf.WriteByte(' ')
		st.writeKw(buf, kw)
	}
	if opts.DataType != "" {
		flag("AS " + opts.DataType)
	}
	if opts.StartWith != nil {
		opt("START WITH", opts.StartWith, SeqStart)
	}
	if opts.IncrementBy != nil {
		opt("INCREMENT BY", opts.IncrementBy, SeqIncrement)
	}
	if opts.MinValue != nil {
		opt("MINVALUE", opts.MinValue, SeqMinValue)
	} else if opts.NoMinValue {
		flag("NO MINVALUE")
	}
	if opts.MaxValue != nil {
		opt("MAXVALUE", opts.MaxValue, SeqMaxValue)
	} else if opts.NoMaxValue {
		flag("NO MAXVALUE")
	}
	if opts.Cache != nil {
		opt("CACHE", opts.Cache, SeqCache)
	} else if opts.NoCache {
		flag("NOCACHE")
	}
	switch opts.CycleMode {
	case CycleBehavior:
		flag("CYCLE")
	case NoCycleBehavior:
		flag("NOCYCLE")
	}
	if opts.RestartWith != nil {
		opt("RESTART WITH", opts.RestartWith, SeqRestart)
	} else if opts.Restart {
		flag("RESTART")
	}
}

// CreateTableElements calls column, period and constraint for the elements
// of c's column list in the order they are written: each constraint in
// front of the column it preceded in the source (TableConstraint.
// BeforeColumn), then the columns, then the PERIOD FOR definitions and the
// constraints that follow every column.
func CreateTableElements(c *CreateTableStatement, column, period, constraint func(i int)) {
	n := len(c.Columns)
	for i := 0; i < n; i++ {
		for j := range c.Constraints {
			if int(c.Constraints[j].BeforeColumn) == i+1 {
				constraint(j)
			}
		}
		column(i)
	}
	for i := range c.PeriodDefinitions {
		period(i)
	}
	for j := range c.Constraints {
		if b := int(c.Constraints[j].BeforeColumn); b == 0 || b > n {
			constraint(j)
		}
	}
}
