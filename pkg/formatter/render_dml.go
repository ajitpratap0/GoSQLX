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

package formatter

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// writeDMLModifiers writes each known statement modifier followed by a space.
func writeDMLModifiers(sb *strings.Builder, f *nodeFormatter, mods []string) {
	for _, m := range mods {
		if t := ast.DMLModifierText(m); t != "" {
			sb.WriteString(f.kw(t))
			sb.WriteString(" ")
		}
	}
}

// writeDMLTop writes "TOP (n) [PERCENT] "; DML requires the parentheses.
func writeDMLTop(sb *strings.Builder, f *nodeFormatter, top *ast.TopClause) {
	if top == nil || top.Count == nil {
		return
	}
	sb.WriteString(f.kw("TOP"))
	sb.WriteString(" (")
	sb.WriteString(f.exprSQL(top.Count))
	sb.WriteString(") ")
	if top.IsPercent {
		sb.WriteString(f.kw("PERCENT"))
		sb.WriteString(" ")
	}
}

// writeDMLTargets writes the UPDATE / DELETE target list.
func writeDMLTargets(sb *strings.Builder, f *nodeFormatter, d *ast.DMLTargetFields, name string, nameQ ast.NameQuote, dots ast.NameDots, alias string, aliasQ ast.NameQuote) {
	if d.Only {
		sb.WriteString(f.kw("ONLY"))
		sb.WriteString(" ")
	}
	first := true
	if name != "" {
		sb.WriteString(ast.QuoteQualifiedNameDots(name, f.nq(nameQ), dots))
		writeDMLPartitionExtension(sb, f, d.OraclePartition)
		if d.HasTargetStar(0) {
			sb.WriteString(".*")
		}
		if po := d.PortionOf; po != nil {
			sb.WriteString(" ")
			sb.WriteString(f.kw("FOR PORTION OF"))
			sb.WriteString(" ")
			sb.WriteString(ast.QuoteTableAliasWith(po.Period, f.nq(po.PeriodQuote)))
			sb.WriteString(" ")
			sb.WriteString(f.kw("FROM"))
			sb.WriteString(" ")
			sb.WriteString(f.exprSQL(po.From))
			sb.WriteString(" ")
			sb.WriteString(f.kw("TO"))
			sb.WriteString(" ")
			sb.WriteString(f.exprSQL(po.To))
		}
		if alias != "" {
			sb.WriteString(" ")
			if strings.EqualFold(f.opts.Dialect, string(keywords.DialectSQLite)) {
				// SQLite takes the alias of an UPDATE or DELETE target only after AS.
				sb.WriteString(f.kw("AS"))
				sb.WriteString(" ")
			}
			sb.WriteString(ast.QuoteTableAliasWith(alias, f.nq(aliasQ)))
		}
		if d.MySQL != nil {
			ast.WriteIndexHints(sb, d.MySQL.IndexHints, f.kw)
		}
		if h := d.SQLServerHints; h != nil && len(h.Items) > 0 {
			sb.WriteString(f.kw(" WITH "))
			sb.WriteByte('(')
			for i, hint := range h.Items {
				if i > 0 {
					sb.WriteString(", ")
				}
				if ast.IsSQLServerTargetHint(hint) {
					sb.WriteString(f.kw(hint))
				}
			}
			sb.WriteByte(')')
		}
		first = false
	}
	for i := range d.Tables {
		if !first {
			sb.WriteString(", ")
		}
		sb.WriteString(tableRefSQL(&d.Tables[i], f))
		if d.HasTargetStar(i + 1) {
			sb.WriteString(".*")
		}
		first = false
	}
}

// writeDMLJoins writes the JOIN clauses of a multi-table UPDATE / DELETE.
func writeDMLJoins(sb *strings.Builder, f *nodeFormatter, joins []ast.JoinClause) {
	for i := range joins {
		if !joins[i].Comma {
			sb.WriteString(f.clauseSep())
		}
		sb.WriteString(joinSQL(&joins[i], f))
	}
}

// writeDMLOutput writes the SQL Server OUTPUT [INTO] clause.
func writeDMLOutput(sb *strings.Builder, f *nodeFormatter, output []ast.Expression, into *ast.OutputInto) {
	if len(output) == 0 {
		return
	}
	sb.WriteString(f.clauseSep())
	sb.WriteString(f.kw("OUTPUT"))
	sb.WriteString(" ")
	sb.WriteString(f.exprListSQL(output))
	if into != nil && into.Target != "" {
		sb.WriteString(" ")
		sb.WriteString(f.kw("INTO"))
		sb.WriteString(" ")
		if x := into.Following; x != nil {
			sb.WriteString(ast.QuoteQualifiedNameDots(into.Target, f.nq(x.TargetQuote), x.TargetDots))
		} else {
			sb.WriteString(ast.QuoteQualifiedName(into.Target))
		}
		if len(into.Columns) > 0 {
			sb.WriteString(" (")
			sb.WriteString(ast.ColumnRefListSQL(into.Columns))
			sb.WriteString(")")
		}
		if x := into.Following; x != nil {
			sb.WriteString(f.clauseSep())
			sb.WriteString(f.kw("OUTPUT"))
			sb.WriteByte(' ')
			sb.WriteString(f.exprListSQL(x.Items))
		}
	}
}

// writeDMLOrderLimit writes the single-table ORDER BY ... LIMIT n clauses.
func writeDMLOrderLimit(sb *strings.Builder, f *nodeFormatter, d *ast.DMLTargetFields) {
	if len(d.OrderBy) > 0 {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("ORDER BY"))
		sb.WriteString(" ")
		sb.WriteString(f.orderBySQL(d.OrderBy))
	}
	if d.Limit != nil {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("LIMIT"))
		sb.WriteString(" ")
		sb.WriteString(f.exprSQL(d.Limit))
	}
}

// writeReturning writes RETURNING items [INTO targets].
func writeReturning(sb *strings.Builder, f *nodeFormatter, returning, into []ast.Expression, aliases []ast.ReturningAlias) {
	if len(returning) == 0 {
		return
	}
	sb.WriteString(f.clauseSep())
	sb.WriteString(f.kw("RETURNING"))
	sb.WriteString(" ")
	if len(aliases) > 0 {
		sb.WriteString(f.kw("WITH ("))
		for i, a := range aliases {
			if i > 0 {
				sb.WriteString(", ")
			}
			if a.Old {
				sb.WriteString(f.kw("OLD AS "))
			} else {
				sb.WriteString(f.kw("NEW AS "))
			}
			sb.WriteString(ast.QuoteTableAliasWith(a.Name, f.nq(a.Quote)))
		}
		sb.WriteString(") ")
	}
	sb.WriteString(f.exprListSQL(returning))
	if len(into) > 0 {
		sb.WriteString(" ")
		sb.WriteString(f.kw("INTO"))
		sb.WriteString(" ")
		sb.WriteString(f.exprListSQL(into))
	}
}

// writeInsertHead writes "INSERT [modifiers] INTO target".
func writeInsertHead(sb *strings.Builder, f *nodeFormatter, i *ast.InsertStatement) {
	sb.WriteString(f.kw("INSERT"))
	sb.WriteString(" ")
	writeDMLModifiers(sb, f, insertExtras(i).Modifiers)
	writeDMLTop(sb, f, insertExtras(i).Top)
	sb.WriteString(f.kw("INTO"))
	sb.WriteString(" ")
	if insertExtras(i).TableKeyword {
		sb.WriteString(f.kw("TABLE"))
		sb.WriteString(" ")
	}
	if insertExtras(i).TableFunction != nil {
		sb.WriteString(f.kw("FUNCTION"))
		sb.WriteString(" ")
		sb.WriteString(f.exprSQL(insertExtras(i).TableFunction))
		if part := insertExtras(i).FunctionPartitionBy; part != nil {
			sb.WriteString(f.kw(" PARTITION BY "))
			sb.WriteString(f.exprSQL(part))
		}
		return
	}
	sb.WriteString(ast.QuoteQualifiedNameDots(i.TableName, f.nq(insertExtras(i).TableNameQuote), i.TableNameDots()))
	writeDMLPartitionExtension(sb, f, insertExtras(i).OraclePartition)
	if x := insertExtras(i); x.TableAlias != "" {
		sb.WriteString(" ")
		if !x.TableAliasBare {
			sb.WriteString(f.kw("AS"))
			sb.WriteString(" ")
		}
		sb.WriteString(ast.QuoteTableAliasWith(x.TableAlias, f.nq(x.TableAliasQuote)))
	}
	if parts := insertExtras(i).Partitions; len(parts) > 0 {
		sb.WriteString(" ")
		sb.WriteString(f.kw("PARTITION"))
		sb.WriteString(" (")
		for k, part := range parts {
			if k > 0 {
				sb.WriteString(", ")
			}
			sb.WriteString(f.exprSQL(part))
		}
		sb.WriteString(")")
	}
}

// writeInsertBeforeSource writes ClickHouse SETTINGS and PostgreSQL
// OVERRIDING ... VALUE, which sit between the column list and the source.
func writeInsertBeforeSource(sb *strings.Builder, f *nodeFormatter, i *ast.InsertStatement) {
	if settings := insertExtras(i).Settings; len(settings) > 0 {
		writeInsertSettings(sb, f, settings)
	}
	if t := ast.OverridingText(insertExtras(i).Overriding); t != "" {
		sb.WriteString(" ")
		sb.WriteString(f.kw("OVERRIDING " + t + " VALUE"))
	}
}

func writeInsertSettings(sb *strings.Builder, f *nodeFormatter, settings []ast.QuerySetting) {
	sb.WriteString(f.kw(" SETTINGS "))
	for i := range settings {
		if i > 0 {
			sb.WriteString(", ")
		}
		sb.WriteString(settings[i].SQL())
	}
}

// writeInsertAfterSource writes the MySQL row alias AS name [(cols)].
func writeInsertAfterSource(sb *strings.Builder, f *nodeFormatter, i *ast.InsertStatement) {
	if insertExtras(i).RowAlias == "" {
		return
	}
	sb.WriteString(" ")
	sb.WriteString(f.kw("AS"))
	sb.WriteString(" ")
	sb.WriteString(ast.QuoteTableAlias(insertExtras(i).RowAlias))
	if len(insertExtras(i).RowAliasColumns) > 0 {
		sb.WriteString(" (")
		sb.WriteString(quoteColumnNames(insertExtras(i).RowAliasColumns))
		sb.WriteString(")")
	}
}

// writeInsertTail writes RETURNING [INTO] and the ClickHouse FORMAT name.
func writeInsertTail(sb *strings.Builder, f *nodeFormatter, i *ast.InsertStatement) {
	writeReturning(sb, f, i.Returning, insertExtras(i).ReturningInto, insertExtras(i).ReturningAliases)
	if l := insertExtras(i).LogErrors; l != nil {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("LOG ERRORS"))
		if l.Into != "" {
			sb.WriteString(" ")
			sb.WriteString(f.kw("INTO"))
			sb.WriteString(" ")
			sb.WriteString(ast.QuoteQualifiedNameDots(l.Into, f.nq(l.IntoQuote), l.IntoDots()))
		}
		if l.Tag != nil {
			sb.WriteString(" (")
			sb.WriteString(f.exprSQL(l.Tag))
			sb.WriteString(")")
		}
		if lim := ast.LogErrorsRejectLimitText(l.RejectLimit); lim != "" {
			sb.WriteString(" ")
			sb.WriteString(f.kw("REJECT LIMIT"))
			sb.WriteString(" ")
			sb.WriteString(f.kw(lim))
		}
	}
	if path := insertExtras(i).Infile; path != nil {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("FROM INFILE"))
		sb.WriteByte(' ')
		sb.WriteString(f.exprSQL(path))
		if method := insertExtras(i).Compression; method != nil {
			sb.WriteString(f.kw(" COMPRESSION "))
			sb.WriteString(f.exprSQL(method))
		}
	}
	if insertExtras(i).DataFormat != "" {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("FORMAT"))
		sb.WriteString(" ")
		sb.WriteString(formatNameSQL(insertExtras(i).DataFormat))
		sb.WriteString(insertExtras(i).InlineData)
	}
}

// formatNameSQL writes a ClickHouse format name (CSV, JSONEachRow, Values)
// bare when it is a plain word and double-quoted otherwise.
func formatNameSQL(name string) string {
	for k := 0; k < len(name); k++ {
		c := name[k]
		if c != '_' && (c < '0' || c > '9') && (c|0x20 < 'a' || c|0x20 > 'z') {
			return ast.QuoteName(name)
		}
	}
	return name
}

// writeMergeTail writes the MERGE OUTPUT and RETURNING clauses.
func writeMergeTail(sb *strings.Builder, f *nodeFormatter, m *ast.MergeStatement) {
	writeDMLOutput(sb, f, m.Output, m.OutputInto)
	writeReturning(sb, f, m.Returning, nil, m.ReturningAliases)
}

// writeMergeActionWhere writes the Oracle WHERE / DELETE WHERE predicates of
// a MERGE action.
func writeMergeActionWhere(sb *strings.Builder, f *nodeFormatter, a *ast.MergeAction) {
	if a.Where != nil {
		sb.WriteString(" ")
		sb.WriteString(f.kw("WHERE"))
		sb.WriteString(" ")
		sb.WriteString(f.exprSQL(a.Where))
	}
	if a.DeleteWhere != nil {
		sb.WriteString(" ")
		sb.WriteString(f.kw("DELETE WHERE"))
		sb.WriteString(" ")
		sb.WriteString(f.exprSQL(a.DeleteWhere))
	}
}

func writeDMLPartitionExtension(sb *strings.Builder, f *nodeFormatter, part *ast.PartitionExtension) {
	if part != nil {
		sb.WriteByte(' ')
		sb.WriteString(part.RenderSQL(f.ddlStyle()))
	}
}
