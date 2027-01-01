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

import "bytes"

// SQLServerConstraintOptions carries the storage clauses of a SQL Server key.
type SQLServerConstraintOptions struct {
	With []SQLServerOption
	On   *SQLServerPlacement
	// Inline index properties share the key's storage-clause representation.
	InlineIndex, Columnstore, Unique, Hash bool
	OrderColumns                           []string
	OrderQuotes                            []NameQuote
	Filter                                 Expression
	Connection                             *SQLServerConnection
	// LegacyFillfactor marks WITH FILLFACTOR = n without parentheses.
	LegacyFillfactor bool
	// WithValues applies an ALTER TABLE ADD default to existing rows.
	WithValues bool
}

// SQLServerConnection is the set of valid node-table pairs for a graph edge.
type SQLServerConnection struct {
	Pairs    []SQLServerEdgePair
	OnDelete string
}

// SQLServerEdgePair names the source and destination node tables.
type SQLServerEdgePair struct {
	From, To ObjectName
}

// SQLServerPlacement is ON filegroup or ON partition_scheme (column).
type SQLServerPlacement struct {
	Name            string
	Quote           NameQuote
	PartitionColumn *Identifier
}

// SQLServerOption is one setting within the WITH clause of SQL Server DDL.
type SQLServerOption struct {
	OptionParam
	WaitAtLowPriority []SQLServerOption
	Partitions        []SQLServerPartitionRange
	Minutes           bool
	// Placement is a DROP INDEX MOVE TO or FILESTREAM_ON destination.
	Placement *SQLServerPlacement
	// Arguments are the values of a grouped option such as BOUNDING_BOX.
	Arguments []Expression
	// Sub is the parenthesized list after a value: IGNORE_DUP_KEY = ON
	// (SUPPRESS_MESSAGES = ON).
	Sub []SQLServerOption
}

// SQLServerPartitionRange is a partition number or a range of partitions.
type SQLServerPartitionRange struct {
	First, Last string
}

func writeSQLServerOptions(buf *bytes.Buffer, opts []SQLServerOption, st DDLStyle, parens bool) {
	if parens {
		buf.WriteByte('(')
	}
	for i := range opts {
		o := &opts[i]
		if !isOptionWords(o.Name) {
			continue
		}
		if i > 0 {
			buf.WriteString(", ")
		}
		buf.WriteString(st.kw(o.Name))
		if o.Placement != nil && (o.Name == "MOVE TO" || o.Name == "FILESTREAM_ON") {
			buf.WriteByte(' ')
			o.Placement.writeName(buf, st)
			continue
		}
		buf.WriteString(" = ")
		if len(o.Arguments) > 0 {
			buf.WriteByte('(')
			st.writeExprList(buf, o.Arguments)
			buf.WriteByte(')')
			continue
		}
		if o.ValueKind == TableOptionWord && isOptionWords(o.Value) {
			buf.WriteString(st.kw(o.Value))
		} else {
			writeOptionValueKind(buf, o.Value, o.ValueKind)
		}
		if o.Minutes {
			buf.WriteString(st.kw(" MINUTES"))
		}
		if len(o.WaitAtLowPriority) > 0 {
			buf.WriteString(st.kw(" (WAIT_AT_LOW_PRIORITY "))
			writeSQLServerOptions(buf, o.WaitAtLowPriority, st, true)
			buf.WriteByte(')')
		}
		if len(o.Sub) > 0 {
			buf.WriteByte(' ')
			writeSQLServerOptions(buf, o.Sub, st, true)
		}
		if len(o.Partitions) > 0 {
			buf.WriteString(st.kw(" ON PARTITIONS ("))
			for j, part := range o.Partitions {
				if j > 0 {
					buf.WriteString(", ")
				}
				if isDigits(part.First) {
					buf.WriteString(part.First)
				}
				if isDigits(part.Last) {
					buf.WriteString(st.kw(" TO "))
					buf.WriteString(part.Last)
				}
			}
			buf.WriteByte(')')
		}
	}
	if parens {
		buf.WriteByte(')')
	}
}

func (x *SQLServerPlacement) writeSQL(buf *bytes.Buffer, st DDLStyle) {
	buf.WriteString(st.kw(" ON "))
	x.writeName(buf, st)
}

func (x *SQLServerPlacement) writeName(buf *bytes.Buffer, st DDLStyle) {
	writeTableAliasQ(buf, x.Name, st.nq(x.Quote))
	if x.PartitionColumn != nil {
		buf.WriteByte('(')
		st.writeExpr(buf, x.PartitionColumn)
		buf.WriteByte(')')
	}
}

func (x *SQLServerConstraintOptions) writeSQL(buf *bytes.Buffer) {
	if len(x.With) > 0 {
		buf.WriteString(" WITH ")
		writeSQLServerOptions(buf, x.With, DDLStyle{}, !x.LegacyFillfactor)
	}
	if x.On != nil {
		x.On.writeSQL(buf, DDLStyle{})
	}
	if x.WithValues {
		buf.WriteString(" WITH VALUES")
	}
}

// IsSQLServerTargetHint reports whether a keyword is valid in the limited
// table-hint list on UPDATE and DELETE targets.
func IsSQLServerTargetHint(hint string) bool {
	switch hint {
	case "HOLDLOCK", "IGNORE_CONSTRAINTS", "IGNORE_TRIGGERS", "KEEPDEFAULTS",
		"KEEPIDENTITY", "NOLOCK", "NOWAIT", "PAGLOCK", "READCOMMITTED",
		"READCOMMITTEDLOCK", "READPAST", "READUNCOMMITTED", "REPEATABLEREAD",
		"ROWLOCK", "SERIALIZABLE", "SNAPSHOT", "TABLOCK", "TABLOCKX",
		"UPDLOCK", "XLOCK":
		return true
	}
	return false
}

func writeSQLServerTargetHints(buf *bytes.Buffer, hints []string) {
	buf.WriteString(" WITH (")
	for i, hint := range hints {
		if i > 0 {
			buf.WriteString(", ")
		}
		if IsSQLServerTargetHint(hint) {
			buf.WriteString(hint)
		}
	}
	buf.WriteByte(')')
}

func sqlServerHash(t *ConstraintTail) bool {
	return t != nil && t.SQLServer != nil && t.SQLServer.Hash
}

func writeSQLServerInlineIndex(buf *bytes.Buffer, tc *TableConstraint) {
	t, x := tc.Tail, tc.Tail.SQLServer
	buf.WriteString("INDEX ")
	writeTableAliasQ(buf, tc.IndexName, tc.IndexNameQuote)
	if x.Unique {
		buf.WriteString(" UNIQUE")
	}
	if kw := keywordOneOf(tc.Cluster, clusterKeywords); kw != "" {
		buf.WriteString(" " + kw)
	}
	if x.Columnstore {
		buf.WriteString(" COLUMNSTORE")
	}
	if x.Hash {
		buf.WriteString(" HASH")
	}
	if len(tc.Columns) > 0 {
		buf.WriteByte(' ')
		writeKeyParts(buf, tc)
	}
	if len(x.OrderColumns) > 0 {
		buf.WriteString(" ORDER (")
		writeColumnNameListQ(buf, x.OrderColumns, x.OrderQuotes)
		buf.WriteByte(')')
	}
	if len(t.Include) > 0 {
		buf.WriteString(" INCLUDE (")
		writeColumnNameListQ(buf, t.Include, t.IncludeQuotes)
		buf.WriteByte(')')
	}
	if x.Filter != nil {
		buf.WriteString(" WHERE ")
		writeExpr(buf, x.Filter)
	}
	x.writeSQL(buf)
}

func writeSQLServerConnection(buf *bytes.Buffer, c *SQLServerConnection) {
	buf.WriteString("CONNECTION (")
	for i, pair := range c.Pairs {
		if i > 0 {
			buf.WriteString(", ")
		}
		writeQualifiedNameDots(buf, pair.From.Name, pair.From.Quote, pair.From.NameDots())
		buf.WriteString(" TO ")
		writeQualifiedNameDots(buf, pair.To.Name, pair.To.Quote, pair.To.NameDots())
	}
	buf.WriteByte(')')
	if c.OnDelete == "CASCADE" || c.OnDelete == "NO ACTION" {
		buf.WriteString(" ON DELETE " + c.OnDelete)
	}
}

// SQLServerAlterTableOptions holds ALTER COLUMN storage properties and options,
// or the constraint checking state of ALTER TABLE.
type SQLServerAlterTableOptions struct {
	With           []SQLServerOption
	Mask           Expression
	Property       string
	Add            bool
	Check          bool
	AllConstraints bool
}

func (w alterWriter) writeSQLServerColumnProperty(x *SQLServerAlterTableOptions) {
	if x.Add {
		w.kwStr("ADD ")
	} else {
		w.kwStr("DROP ")
	}
	switch x.Property {
	case "MASKED":
		if x.Mask == nil {
			w.kwStr("MASKED")
			return
		}
		writeSQLServerMask(w.buf, x.Mask, w.st)
	case "SPARSE", "ROWGUIDCOL":
		w.kwStr(x.Property)
	}
}

func writeSQLServerMask(buf *bytes.Buffer, expr Expression, st DDLStyle) {
	buf.WriteString(st.kw("MASKED WITH (FUNCTION"))
	buf.WriteString(" = ")
	st.writeExpr(buf, expr)
	buf.WriteByte(')')
}

// SQLServerDropIndexes holds the tables and options for a DROP INDEX list.
type SQLServerDropIndexes struct {
	Targets []SQLServerDropIndexTarget
}

// SQLServerDropIndexTarget supplies the table and options for a DROP INDEX
// entry. The index names are stored in DropStatement.Names at the same index.
type SQLServerDropIndexTarget struct {
	Table   ObjectName
	Options []SQLServerOption
}

func writeSQLServerDropIndexTargets(buf *bytes.Buffer, d *DropStatement, st DDLStyle) {
	for i, name := range d.Names {
		if i > 0 {
			buf.WriteString(", ")
		}
		writeQualifiedNameDots(buf, name, st.nq(nameQuoteAt(d.NameQuotes, i)), d.NameDots(i))
		if i >= len(d.SQLServerIndexes.Targets) {
			continue
		}
		x := &d.SQLServerIndexes.Targets[i]
		if x.Table.Name != "" {
			buf.WriteString(st.kw(" ON "))
			writeQualifiedNameDots(buf, x.Table.Name, st.nq(x.Table.Quote), x.Table.NameDots())
		}
		if len(x.Options) > 0 {
			buf.WriteString(st.kw(" WITH "))
			writeSQLServerOptions(buf, x.Options, st, true)
		}
	}
}

// SQLServerIntoTableSQL writes the table and filegroup of SELECT INTO.
func (s *SelectInto) SQLServerIntoTableSQL(st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	s.writeSQLServerIntoTable(buf, st)
	return buf.String()
}

func (s *SelectInto) writeSQLServerIntoTable(buf *bytes.Buffer, st DDLStyle) {
	writeQualifiedNameDots(buf, s.Table, st.nq(s.TableQuote), s.TableDots)
	s.Filegroup.writeSQL(buf, st)
}

// SQLServerTableSource contains SQL Server extensions of a FROM entry.
type SQLServerTableSource struct {
	HintsBeforeAlias bool
	// Method is an XML nodes() call on a local variable.
	Method *FieldAccessExpression
	// Predict supplies a model and input table to SQL Server PREDICT.
	Predict *SQLServerPredict
	// Schema is the column list of OPENROWSET(BULK ...) or PREDICT WITH (...).
	Schema []SQLServerRowsetColumn
}

// SQLServerSource returns the SQL Server extensions of a FROM entry, if any.
func (t *TableReference) SQLServerSource() *SQLServerTableSource {
	if t.Modifiers == nil || t.Modifiers.Dialect == nil {
		return nil
	}
	return t.Modifiers.Dialect.SQLServer
}

// SQLServerHintsBeforeAlias reports whether the hints precede the alias.
func (t *TableReference) SQLServerHintsBeforeAlias() bool {
	x := t.SQLServerSource()
	return x != nil && x.HintsBeforeAlias
}

func writeLegacyTableHints(w textWriter, hints []string, kw func(string) string) {
	w.WriteString(" (")
	for i, hint := range hints {
		if i > 0 {
			w.WriteString(", ")
		}
		w.WriteString(TableHintSQL(hint, kw))
	}
	w.WriteByte(')')
}

// SQLServerSelectAssignment is SELECT @variable op= value. Operator is the
// arithmetic or bitwise operator before "=".
type SQLServerSelectAssignment struct {
	Variable Expression
	Operator string
	Value    Expression
}

func (a *SQLServerSelectAssignment) expressionNode()     {}
func (a SQLServerSelectAssignment) TokenLiteral() string { return a.Operator + "=" }
func (a SQLServerSelectAssignment) Children() []Node {
	return nodifyExpressions([]Expression{a.Variable, a.Value})
}

func (a *SQLServerSelectAssignment) SQL() string {
	buf := getBuf()
	defer putBuf(buf)
	a.writeSQL(buf)
	return buf.String()
}

func (a *SQLServerSelectAssignment) writeSQL(buf *bytes.Buffer) {
	writeExpr(buf, a.Variable)
	buf.WriteByte(' ')
	if IsCompoundAssignmentOperator(a.Operator) {
		buf.WriteString(a.Operator)
	}
	buf.WriteString("= ")
	writeExpr(buf, a.Value)
}

// SQLServerRowsetColumn defines one output column of a SQL Server rowset.
type SQLServerRowsetColumn struct {
	Name      *Identifier
	Type      string
	Collation ObjectName
	Ordinal   *LiteralValue
	Path      Expression
}

func (c SQLServerRowsetColumn) TokenLiteral() string { return c.Type }
func (c *SQLServerRowsetColumn) Children() []Node {
	var out []Node
	if c.Name != nil {
		out = append(out, c.Name)
	}
	if c.Collation.Name != "" {
		out = append(out, &c.Collation)
	}
	if c.Ordinal != nil {
		out = append(out, c.Ordinal)
	}
	if c.Path != nil {
		out = append(out, c.Path)
	}
	return out
}

func (x *SQLServerTableSource) children(nodes []Node) []Node {
	if x.Method != nil {
		nodes = append(nodes, x.Method)
	}
	if x.Predict != nil {
		nodes = append(nodes, x.Predict)
	}
	for i := range x.Schema {
		nodes = append(nodes, &x.Schema[i])
	}
	return nodes
}

func (x *SQLServerTableSource) release(mode releaseMode) {
	if x.Method != nil {
		releaseExpression(x.Method, mode)
	}
	if x.Predict != nil {
		releaseExpression(x.Predict.Model, mode)
		releaseTableReference(&x.Predict.Data, mode)
	}
	for i := range x.Schema {
		c := &x.Schema[i]
		if c.Name != nil {
			releaseExpression(c.Name, mode)
		}
		if c.Ordinal != nil {
			releaseExpression(c.Ordinal, mode)
		}
		releaseExpression(c.Path, mode)
	}
}

// RowsetSchemaSQL writes the WITH (...) clause of a SQL Server rowset.
func (x *SQLServerTableSource) RowsetSchemaSQL(st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	x.writeRowsetSchema(buf, st)
	return buf.String()
}

func (x *SQLServerTableSource) writeRowsetSchema(buf *bytes.Buffer, st DDLStyle) {
	buf.WriteString(st.kw(" WITH "))
	buf.WriteByte('(')
	for i, c := range x.Schema {
		if i > 0 {
			buf.WriteString(", ")
		}
		if c.Name != nil {
			writeTableAliasQ(buf, c.Name.Name, st.nq(c.Name.Quotes))
		}
		buf.WriteByte(' ')
		writeDataType(buf, c.Type)
		if c.Collation.Name != "" {
			buf.WriteString(st.kw(" COLLATE "))
			writeQualifiedNameDots(buf, c.Collation.Name, st.nq(c.Collation.Quote), c.Collation.NameDots())
		}
		if c.Ordinal != nil {
			buf.WriteByte(' ')
			st.writeExpr(buf, c.Ordinal)
		}
		if c.Path != nil {
			buf.WriteByte(' ')
			st.writeExpr(buf, c.Path)
		}
	}
	buf.WriteByte(')')
}

// SQLServerPredict is a PREDICT table source. Its WITH schema is kept
// alongside the call in SQLServerTableSource.
type SQLServerPredict struct {
	Model Expression
	Data  TableReference
	ONNX  bool
}

func (p *SQLServerPredict) TokenLiteral() string { return "PREDICT" }
func (p *SQLServerPredict) Children() []Node {
	if p.Model != nil {
		return []Node{p.Model, &p.Data}
	}
	return []Node{&p.Data}
}

// PredictSQL renders the call, with tableSQL used to style the DATA table.
func (p *SQLServerPredict) PredictSQL(st DDLStyle, tableSQL func(*TableReference) string) string {
	buf := getBuf()
	defer putBuf(buf)
	p.writeSQL(buf, st, tableSQL)
	return buf.String()
}

func (p *SQLServerPredict) writeSQL(buf *bytes.Buffer, st DDLStyle, tableSQL func(*TableReference) string) {
	buf.WriteString(st.kw("PREDICT(MODEL"))
	buf.WriteString(" = ")
	st.writeExpr(buf, p.Model)
	buf.WriteString(st.kw(", DATA"))
	buf.WriteString(" = ")
	if tableSQL == nil {
		writeTableRef(buf, &p.Data)
	} else {
		buf.WriteString(tableSQL(&p.Data))
	}
	if p.ONNX {
		buf.WriteString(st.kw(", RUNTIME = ONNX"))
	}
	buf.WriteByte(')')
}

// SQLServerIndexOptions holds the suffix of a spatial or XML CREATE INDEX.
type SQLServerIndexOptions struct {
	Tessellation string
	PrimaryXML   ObjectName
	XMLKind      string
	XMLPath      *Identifier // FOR (path), a secondary selective XML index
	With         []SQLServerOption
	On           *SQLServerPlacement
}

func (x *SQLServerIndexOptions) children(out []Node) []Node {
	if x.PrimaryXML.Name != "" {
		out = append(out, &x.PrimaryXML)
	}
	if x.XMLPath != nil {
		out = append(out, x.XMLPath)
	}
	for i := range x.With {
		out = append(out, nodifyExpressions(x.With[i].Arguments)...)
	}
	return out
}

func (x *SQLServerIndexOptions) release(mode releaseMode) {
	for i := range x.With {
		releaseExpressionList(x.With[i].Arguments, mode)
	}
}

func (x *SQLServerIndexOptions) writeSQL(buf *bytes.Buffer, st DDLStyle) {
	if k := sqlServerSpatialTessellation(x.Tessellation); k != "" {
		st.writeKw(buf, " USING "+k)
	}
	if x.PrimaryXML.Name != "" {
		st.writeKw(buf, " USING XML INDEX ")
		writeQualifiedNameDots(buf, x.PrimaryXML.Name, st.nq(x.PrimaryXML.Quote), x.PrimaryXML.NameDots())
		switch x.XMLKind {
		case "PATH", "VALUE", "PROPERTY":
			st.writeKw(buf, " FOR "+x.XMLKind)
		}
		if x.XMLPath != nil {
			st.writeKw(buf, " FOR (")
			st.writeExpr(buf, x.XMLPath)
			buf.WriteByte(')')
		}
	}
	if len(x.With) > 0 {
		st.writeKw(buf, " WITH ")
		writeSQLServerOptions(buf, x.With, st, true)
	}
	if x.On != nil {
		x.On.writeSQL(buf, st)
	}
}

func sqlServerSpatialTessellation(k string) string {
	switch k {
	case "GEOMETRY_GRID", "GEOMETRY_AUTO_GRID", "GEOGRAPHY_GRID", "GEOGRAPHY_AUTO_GRID":
		return k
	default:
		return ""
	}
}

// ConversationTimerStatement starts a SQL Server Service Broker timer.
type ConversationTimerStatement struct {
	StmtSpan
	Conversation Expression
	Timeout      Expression
}

func (s *ConversationTimerStatement) statementNode()      {}
func (s ConversationTimerStatement) TokenLiteral() string { return "BEGIN CONVERSATION TIMER" }
func (s ConversationTimerStatement) Children() []Node {
	return nodifyExpressions([]Expression{s.Conversation, s.Timeout})
}

func (s *ConversationTimerStatement) SQL() string { return s.RenderSQL(DDLStyle{}) }

// RenderSQL writes the timer statement with the caller's formatting style.
func (s *ConversationTimerStatement) RenderSQL(st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	s.writeTimerSQL(buf, st)
	return buf.String()
}

func (s *ConversationTimerStatement) writeSQL(buf *bytes.Buffer) {
	s.writeTimerSQL(buf, DDLStyle{})
}

func (s *ConversationTimerStatement) writeTimerSQL(buf *bytes.Buffer, st DDLStyle) {
	st.writeKw(buf, "BEGIN CONVERSATION TIMER ")
	buf.WriteByte('(')
	st.writeExpr(buf, s.Conversation)
	buf.WriteByte(')')
	st.writeKw(buf, " TIMEOUT ")
	buf.WriteString("= ")
	st.writeExpr(buf, s.Timeout)
}
