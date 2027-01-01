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

// dmlModifierKeywords are the statement modifiers the parser stores in
// DMLTargetFields.Modifiers and InsertDialectFields.Modifiers.
var dmlModifierKeywords = []string{
	"LOW_PRIORITY", "HIGH_PRIORITY", "DELAYED", "QUICK", "IGNORE", "OVERWRITE",
	"OR REPLACE", "OR IGNORE", "OR ABORT", "OR FAIL", "OR ROLLBACK",
	"HISTORY",
}

// DMLModifierText returns s when it is a known INSERT / UPDATE / DELETE
// modifier (LOW_PRIORITY, IGNORE, OR REPLACE, OVERWRITE, ...; any case) and
// "" otherwise. Renderers drop an unknown modifier instead of writing
// arbitrary text into the statement.
func DMLModifierText(s string) string { return keywordOneOf(s, dmlModifierKeywords) }

// OverridingText returns s when it is SYSTEM or USER (any case), the kinds
// of PostgreSQL OVERRIDING ... VALUE, and "" otherwise.
func OverridingText(s string) string { return keywordOneOf(s, overridingKeywords) }

var overridingKeywords = []string{"SYSTEM", "USER"}

// writeDMLModifiers writes each known modifier followed by a space.
func writeDMLModifiers(buf *bytes.Buffer, mods []string) {
	for _, m := range mods {
		if t := DMLModifierText(m); t != "" {
			buf.WriteString(t)
			buf.WriteByte(' ')
		}
	}
}

// writeDMLTop writes "TOP (n) [PERCENT] " (DML requires the parentheses).
func writeDMLTop(buf *bytes.Buffer, top *TopClause) {
	if top == nil || top.Count == nil {
		return
	}
	buf.WriteString("TOP (")
	writeExpr(buf, top.Count)
	buf.WriteByte(')')
	if top.IsPercent {
		buf.WriteString(" PERCENT")
	}
	buf.WriteByte(' ')
}

// writeDMLTargets writes the target list: name [alias] followed by Tables.
func (d *DMLTargetFields) writeDMLTargets(buf *bytes.Buffer, name string, nameQ NameQuote, dots NameDots, alias string, aliasQ NameQuote) {
	if d.Only {
		buf.WriteString("ONLY ")
	}
	first := true
	if name != "" {
		writeQualifiedNameDots(buf, name, nameQ, dots)
		writeDMLPartitionExtension(buf, d.OraclePartition)
		if d.HasTargetStar(0) {
			buf.WriteString(".*")
		}
		if d.PortionOf != nil {
			buf.WriteString(" FOR PORTION OF ")
			writeTableAliasQ(buf, d.PortionOf.Period, d.PortionOf.PeriodQuote)
			buf.WriteString(" FROM ")
			writeExpr(buf, d.PortionOf.From)
			buf.WriteString(" TO ")
			writeExpr(buf, d.PortionOf.To)
		}
		if alias != "" {
			buf.WriteByte(' ')
			writeTableAliasQ(buf, alias, aliasQ)
		}
		if d.MySQL != nil {
			WriteIndexHints(buf, d.MySQL.IndexHints, identityKeyword)
		}
		if h := d.SQLServerHints; h != nil && len(h.Items) > 0 {
			writeSQLServerTargetHints(buf, h.Items)
		}
		first = false
	}
	for i := range d.Tables {
		if !first {
			buf.WriteString(", ")
		}
		writeTableRef(buf, &d.Tables[i])
		if d.HasTargetStar(i + 1) {
			buf.WriteString(".*")
		}
		first = false
	}
}

// writeDMLJoins writes " JOIN ..." for every join.
func writeDMLJoins(buf *bytes.Buffer, joins []JoinClause) {
	for i := range joins {
		if !joins[i].Comma {
			buf.WriteByte(' ')
		}
		writeJoin(buf, &joins[i])
	}
}

// writeDMLOutput writes " OUTPUT items [INTO target [(cols)]]".
func writeDMLOutput(buf *bytes.Buffer, output []Expression, into *OutputInto) {
	if len(output) == 0 {
		return
	}
	buf.WriteString(" OUTPUT ")
	writeExprList(buf, output)
	if into != nil && into.Target != "" {
		buf.WriteString(" INTO ")
		if x := into.Following; x != nil {
			writeQualifiedNameDots(buf, into.Target, x.TargetQuote, x.TargetDots)
		} else {
			writeQualifiedName(buf, into.Target)
		}
		if len(into.Columns) > 0 {
			buf.WriteString(" (")
			writeColumnRefList(buf, into.Columns)
			buf.WriteByte(')')
		}
		if x := into.Following; x != nil {
			buf.WriteString(" OUTPUT ")
			writeExprList(buf, x.Items)
		}
	}
}

// writeDMLOrderLimit writes " ORDER BY ... LIMIT n".
func (d *DMLTargetFields) writeDMLOrderLimit(buf *bytes.Buffer) {
	if len(d.OrderBy) > 0 {
		buf.WriteString(" ORDER BY ")
		writeOrderBy(buf, d.OrderBy)
	}
	if d.Limit != nil {
		buf.WriteString(" LIMIT ")
		writeExpr(buf, d.Limit)
	}
}

// writeReturning writes " RETURNING items [INTO targets]".
func writeReturning(buf *bytes.Buffer, returning, into []Expression, aliases []ReturningAlias) {
	if len(returning) == 0 {
		return
	}
	buf.WriteString(" RETURNING ")
	if len(aliases) > 0 {
		buf.WriteString("WITH (")
		for i, a := range aliases {
			if i > 0 {
				buf.WriteString(", ")
			}
			if a.Old {
				buf.WriteString("OLD AS ")
			} else {
				buf.WriteString("NEW AS ")
			}
			writeTableAliasQ(buf, a.Name, a.Quote)
		}
		buf.WriteString(") ")
	}
	writeExprList(buf, returning)
	if len(into) > 0 {
		buf.WriteString(" INTO ")
		writeExprList(buf, into)
	}
}

// writeInsertHead writes "INSERT [modifiers] INTO target" for an INSERT
// statement, including the ClickHouse FUNCTION target.
func (i *InsertStatement) writeInsertHead(buf *bytes.Buffer) {
	defer func() {
		if by := i.extrasRO().By.clause(); by != "" {
			buf.WriteString(by)
		}
	}()
	buf.WriteString("INSERT ")
	writeDMLModifiers(buf, i.extrasRO().Modifiers)
	writeDMLTop(buf, i.extrasRO().Top)
	buf.WriteString("INTO ")
	if i.extrasRO().TableKeyword {
		buf.WriteString("TABLE ")
	}
	if i.extrasRO().TableFunction != nil {
		buf.WriteString("FUNCTION ")
		i.extrasRO().TableFunction.writeSQL(buf)
		if part := i.extrasRO().FunctionPartitionBy; part != nil {
			buf.WriteString(" PARTITION BY ")
			writeExpr(buf, part)
		}
		return
	}
	writeQualifiedNameDots(buf, i.TableName, i.extrasRO().TableNameQuote, i.TableNameDots())
	writeTableHints(buf, i.extrasRO().TableHints, false)
	writeDMLPartitionExtension(buf, i.extrasRO().OraclePartition)
	if x := i.extrasRO(); x.TableAlias != "" {
		if x.TableAliasBare {
			buf.WriteByte(' ')
		} else {
			buf.WriteString(" AS ")
		}
		writeTableAliasQ(buf, x.TableAlias, x.TableAliasQuote)
	}
	if parts := i.extrasRO().Partitions; len(parts) > 0 {
		writeDMLPartitions(buf, parts)
	}
}

func writeDMLPartitions(buf *bytes.Buffer, parts []*Identifier) {
	buf.WriteString(" PARTITION (")
	for k, part := range parts {
		if k > 0 {
			buf.WriteString(", ")
		}
		part.writeSQL(buf)
	}
	buf.WriteByte(')')
}

// writeInsertBeforeSource writes the clauses between the column list and the
// row source: ClickHouse SETTINGS and PostgreSQL OVERRIDING ... VALUE.
func (i *InsertStatement) writeInsertBeforeSource(buf *bytes.Buffer) {
	if len(i.extrasRO().Settings) > 0 {
		buf.WriteString(" SETTINGS ")
		writeQuerySettings(buf, i.extrasRO().Settings)
	}
	if t := OverridingText(i.extrasRO().Overriding); t != "" {
		buf.WriteString(" OVERRIDING ")
		buf.WriteString(t)
		buf.WriteString(" VALUE")
	}
}

// writeInsertRowAlias writes the MySQL row alias " AS name [(cols)]".
func (i *InsertStatement) writeInsertRowAlias(buf *bytes.Buffer) {
	if i.extrasRO().RowAlias == "" {
		return
	}
	buf.WriteString(" AS ")
	writeTableAlias(buf, i.extrasRO().RowAlias)
	if len(i.extrasRO().RowAliasColumns) > 0 {
		buf.WriteString(" (")
		writeColumnNameList(buf, i.extrasRO().RowAliasColumns)
		buf.WriteByte(')')
	}
}

// writeInsertFormat writes the ClickHouse " FORMAT name" suffix.
func (i *InsertStatement) writeInsertFormat(buf *bytes.Buffer) {
	if path := i.extrasRO().Infile; path != nil {
		buf.WriteString(" FROM INFILE ")
		writeExpr(buf, path)
		if method := i.extrasRO().Compression; method != nil {
			buf.WriteString(" COMPRESSION ")
			writeExpr(buf, method)
		}
	}
	if i.extrasRO().DataFormat != "" {
		buf.WriteString(" FORMAT ")
		writeSafeIdentifier(buf, i.extrasRO().DataFormat)
		buf.WriteString(i.extrasRO().InlineData)
	}
}

// writeMultiTableInsert writes an Oracle INSERT ALL / INSERT FIRST statement.
func (i *InsertStatement) writeMultiTableInsert(buf *bytes.Buffer) {
	m := i.extrasRO().MultiTable
	if m.First {
		buf.WriteString("INSERT FIRST")
	} else {
		buf.WriteString("INSERT ALL")
	}
	for bi := range m.Branches {
		b := &m.Branches[bi]
		switch {
		case b.Else:
			buf.WriteString(" ELSE")
		case b.When != nil:
			buf.WriteString(" WHEN ")
			writeExpr(buf, b.When)
			buf.WriteString(" THEN")
		}
		for j := range b.Into {
			in := &b.Into[j]
			buf.WriteString(" INTO ")
			writeQualifiedNameDots(buf, in.Table, in.TableQuote, in.tableDots)
			writeDMLPartitionExtension(buf, in.Partition)
			if len(in.Columns) > 0 {
				buf.WriteString(" (")
				writeColumnRefList(buf, in.Columns)
				buf.WriteByte(')')
			}
			if in.Values != nil {
				buf.WriteString(" VALUES (")
				writeExprList(buf, in.Values)
				buf.WriteByte(')')
			}
		}
	}
	if i.Query != nil {
		buf.WriteByte(' ')
		writeStmt(buf, i.Query)
	}
}

// writeMergeTail writes the MERGE OUTPUT and RETURNING clauses.
func (m *MergeStatement) writeMergeTail(buf *bytes.Buffer) {
	writeDMLOutput(buf, m.Output, m.OutputInto)
	writeReturning(buf, m.Returning, nil, m.ReturningAliases)
}

// mergeActionWhereSQL returns the Oracle " WHERE c" and " DELETE WHERE c"
// action predicates.
func mergeActionWhereSQL(a *MergeAction) string {
	if a.Where == nil && a.DeleteWhere == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	if a.Where != nil {
		buf.WriteString(" WHERE ")
		writeExpr(buf, a.Where)
	}
	if a.DeleteWhere != nil {
		buf.WriteString(" DELETE WHERE ")
		writeExpr(buf, a.DeleteWhere)
	}
	return buf.String()
}

// MergeActionWhereSQL returns the Oracle WHERE / DELETE WHERE predicates of
// a MERGE action, each with a leading space, or "" when there are none.
func MergeActionWhereSQL(a *MergeAction) string {
	if a == nil {
		return ""
	}
	return mergeActionWhereSQL(a)
}

// InsertValuesKeyword returns the spelling of the INSERT or REPLACE row clause.
func InsertValuesKeyword(singular bool) string {
	if singular {
		return "VALUE"
	}
	return "VALUES"
}

// writeReplaceSQL writes a REPLACE statement in the form it was parsed.
func (r *ReplaceStatement) writeReplaceSQL(buf *bytes.Buffer, options *MySQLReplaceStatement) {
	buf.WriteString("REPLACE ")
	if options != nil {
		if m := options.Modifier; m == "LOW_PRIORITY" || m == "DELAYED" {
			buf.WriteString(m)
			buf.WriteByte(' ')
		}
	}
	if !r.NoInto {
		buf.WriteString("INTO ")
	}
	writeQualifiedNameDots(buf, r.TableName, r.TableNameQuote, r.TableNameDots())
	var colons []bool
	if options != nil {
		colons = options.SetColons
		if len(options.Partitions) > 0 {
			writeDMLPartitions(buf, options.Partitions)
		}
	}
	if r.SetSyntax && r.Query == nil && len(r.Values) == 1 && len(r.Values[0]) == len(r.Columns) && len(r.Columns) > 0 {
		buf.WriteString(" SET ")
		for idx, col := range r.Columns {
			if idx > 0 {
				buf.WriteString(", ")
			}
			writeColumnRef(buf, col)
			buf.WriteByte(' ')
			buf.WriteString(InsertSetOperator(colons, idx))
			buf.WriteByte(' ')
			writeExpr(buf, r.Values[0][idx])
		}
	} else {
		if len(r.Columns) > 0 || r.EmptyColumnList {
			buf.WriteString(" (")
			writeColumnRefList(buf, r.Columns)
			buf.WriteByte(')')
		}
		if r.Query != nil {
			buf.WriteByte(' ')
			writeStmt(buf, r.Query)
		} else if len(r.Values) > 0 {
			buf.WriteByte(' ')
			buf.WriteString(InsertValuesKeyword(options != nil && options.SingularValue))
			buf.WriteByte(' ')
			if options != nil && options.ValuesRow {
				writeRowConstructorRows(buf, r.Values)
			} else {
				writeValueRows(buf, r.Values)
			}
		}
	}
	writeReturning(buf, r.Returning, nil, nil)
}

// LogErrorsRejectLimitText returns s when it is a REJECT LIMIT value the
// parser produces (digits or UNLIMITED, any case) and "" otherwise.
func LogErrorsRejectLimitText(s string) string {
	if isDigits(s) {
		return s
	}
	return keywordOneOf(s, []string{"UNLIMITED"})
}

// writeLogErrors writes " LOG ERRORS [INTO table] [(tag)] [REJECT LIMIT n]".
func writeLogErrors(buf *bytes.Buffer, l *LogErrorsClause) {
	if l == nil {
		return
	}
	buf.WriteString(" LOG ERRORS")
	if l.Into != "" {
		buf.WriteString(" INTO ")
		writeQualifiedNameDots(buf, l.Into, l.IntoQuote, l.IntoDots())
	}
	if l.Tag != nil {
		buf.WriteString(" (")
		writeExpr(buf, l.Tag)
		buf.WriteByte(')')
	}
	if lim := LogErrorsRejectLimitText(l.RejectLimit); lim != "" {
		buf.WriteString(" REJECT LIMIT ")
		buf.WriteString(lim)
	}
}
