// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// translateDML looks only at the statement and its leading WITH. PostgreSQL
// permits data changes inside WITH. Other targets keep the existing refusal.
// https://www.postgresql.org/docs/current/queries-with.html#QUERIES-WITH-MODIFYING
func translateDML(stmt ast.Statement, from, to keywords.SQLDialect, index int, refused *refusals) ast.Statement {
	if to == dGeneric || to == "" || from == to || mysqlFamily(from) && mysqlFamily(to) {
		return stmt
	}
	if with := writeWith(stmt); with != nil {
		for _, c := range with.CTEs {
			if c == nil {
				continue
			}
			switch c.Statement.(type) {
			case *ast.UpdateStatement, *ast.DeleteStatement, *ast.InsertStatement:
				if to == dPostgres {
					c.Statement = translateWrite(c.Statement, from, to, index, refused)
				} else if !hazardKnown(to) || to == dSnowflake {
					refused.add(index, &UnsupportedConstructError{Construct: hzDMLInCTE.name, Pos: c.Pos, Target: to, Hint: hzDMLInCTE.hint})
				}
			}
		}
	}
	switch stmt.(type) {
	case *ast.UpdateStatement, *ast.DeleteStatement, *ast.InsertStatement:
		return translateWrite(stmt, from, to, index, refused)
	}
	return stmt
}

func writeWith(stmt ast.Statement) *ast.WithClause {
	switch s := stmt.(type) {
	case *ast.UpdateStatement:
		return s.With
	case *ast.DeleteStatement:
		return s.With
	case *ast.InsertStatement:
		return s.With
	case *ast.SelectStatement:
		return s.With
	case *ast.SetOperation:
		if first := firstSelect(s); first != nil {
			return first.With
		}
	}
	return nil
}

// Keep the earlier SQL Server checks on writes inside other statements,
// such as EXPLAIN, which the DML stage does not rewrite.
func directWrite(stmt, write ast.Statement, to keywords.SQLDialect) bool {
	if stmt == write {
		return true
	}
	if to == dPostgres {
		if with := writeWith(stmt); with != nil {
			for _, c := range with.CTEs {
				if c != nil && c.Statement == write {
					return true
				}
			}
		}
	}
	return false
}

// A change keeps the actual target apart from the other tables, even if
// the source names the target by an alias declared later in FROM.
type change struct {
	from, to  keywords.SQLDialect
	problems  []*UnsupportedConstructError
	hasOthers bool
	pos       models.Location
	verb      string
	target    ast.TableReference
	others    []ast.TableReference
	where     ast.Expression
	sets      []ast.UpdateExpression
	with      *ast.WithClause
	x         *ast.DMLTargetFields
	returning []ast.Expression
}

func (d *change) refuse(what, hint string) {
	d.problems = append(d.problems, &UnsupportedConstructError{Construct: what, Pos: d.pos, Target: d.to, Hint: hint})
}

func translateWrite(stmt ast.Statement, from, to keywords.SQLDialect, index int, refused *refusals) ast.Statement {
	d := change{from: from, to: to}
	switch s := stmt.(type) {
	case *ast.InsertStatement:
		if mysqlFamily(from) && s.EmptyColumnList {
			translateEmptyInsert(s, to, index, refused)
		}
		if len(s.Output) == 0 && len(s.Returning) == 0 {
			return stmt
		}
		d.verb, d.pos, d.target.Name, d.returning = "INSERT", s.Pos, s.TableName, s.Returning
		d.x = &ast.DMLTargetFields{Output: s.Output}
		if x := s.Extras; x != nil {
			d.target.Alias = x.TableAlias
			d.x.OutputInto, d.x.ReturningInto = x.OutputInto, x.ReturningInto
		}
		d.results()
		s.Returning, s.Output = d.returning, d.x.Output
		if s.Extras != nil {
			s.Extras.OutputInto = d.x.OutputInto
		}
		if to == dSQLServer && len(s.Output) > 0 {
			// SQL Server names the inserted row through INSERTED, without
			// a table alias, and takes a VALUES list for a single row.
			// https://learn.microsoft.com/en-us/sql/t-sql/statements/insert-transact-sql
			s.SetSyntax = false
			if s.Extras != nil {
				s.Extras.TableAlias = ""
			}
		}
		for _, e := range d.problems {
			refused.add(index, e)
		}
		return stmt
	case *ast.UpdateStatement:
		if len(s.From) == 0 && len(s.Returning) == 0 && s.Extras == nil && !qualifiedAssignment(s) {
			return stmt
		}
		d.verb, d.pos, d.sets, d.others = "UPDATE", s.Pos, s.Assignments, s.From
		d.target = ast.TableReference{Name: s.TableName, NameQuote: s.TableNameQuote, Alias: s.Alias, AliasQuote: s.AliasQuote}
		d.target.SetNameDots(s.TableNameDots())
		d.where, d.with, d.x, d.returning = s.Where, s.With, s.Extras, s.Returning
	case *ast.DeleteStatement:
		if len(s.From)+len(s.Using)+len(s.Returning) == 0 && s.Extras == nil {
			return stmt
		}
		if mysqlFamily(from) && mysqlFamily(to) && len(s.Using) > 0 && (s.Extras == nil || len(s.Extras.Tables) == 0) {
			return stmt
		}
		d.verb, d.pos, d.others = "DELETE", s.Pos, s.Using
		if len(s.From) > 0 {
			d.others = s.From
		}
		d.target = ast.TableReference{Name: s.TableName, NameQuote: s.TableNameQuote, Alias: s.Alias, AliasQuote: s.AliasQuote}
		d.target.SetNameDots(s.TableNameDots())
		d.where, d.with, d.x, d.returning = s.Where, s.With, s.Extras, s.Returning
	default:
		return stmt
	}
	if d.x == nil {
		d.x = &ast.DMLTargetFields{}
	}
	joined := len(d.others)+len(d.x.Joins)+len(d.x.Tables) > 0 && d.target.Name != ""
	var merge *ast.MergeStatement
	if joined {
		merge = d.joined()
	} else if len(d.sets) > 0 {
		d.assignments()
	}
	d.results()
	d.limit()
	if !joined && to == dSQLServer && d.target.Alias != "" {
		d.others = []ast.TableReference{d.target}
		d.target = ast.TableReference{Name: d.target.Alias, NameQuote: d.target.AliasQuote}
	}
	for _, e := range d.problems {
		refused.add(index, e)
	}
	if merge != nil {
		return merge
	}
	t := &d.target
	switch s := stmt.(type) {
	case *ast.UpdateStatement:
		s.TableName, s.TableNameQuote, s.Alias, s.AliasQuote = t.Name, t.NameQuote, t.Alias, t.AliasQuote
		s.SetTableNameDots(t.NameDots())
		s.Where, s.With, s.Extras, s.Returning, s.From = d.where, d.with, d.x, d.returning, d.others
	case *ast.DeleteStatement:
		s.TableName, s.TableNameQuote, s.Alias, s.AliasQuote = t.Name, t.NameQuote, t.Alias, t.AliasQuote
		s.SetTableNameDots(t.NameDots())
		s.Where, s.With, s.Extras, s.Returning = d.where, d.with, d.x, d.returning
		s.NoFrom = false
		if mysqlFamily(to) || to == dSQLServer {
			s.From, s.Using = d.others, nil
		} else {
			s.From, s.Using = nil, d.others
		}
	}
	return stmt
}

func qualifiedAssignment(s *ast.UpdateStatement) bool {
	for i := range s.Assignments {
		if id, ok := s.Assignments[i].Column.(*ast.Identifier); ok && id.Table != "" {
			return true
		}
	}
	return false
}

func dmlName(t *ast.TableReference) (string, ast.NameQuote) {
	if t.Alias != "" {
		return t.Alias, t.AliasQuote
	}
	_, name := splitTable(t.Name)
	if t.NameDots() != 0 || t.NameQuote.WholeFor(t.Name) {
		if parts, n := t.NameDots().Parts(t.Name, t.NameQuote); n > 0 && n <= len(parts) {
			name = parts[n-1]
		}
	}
	return name, t.NameQuote
}

func dmlQualifier(id *ast.Identifier, name string, q ast.NameQuote) {
	id.Table = name
	id.SetNameDots(0)
	id.Quotes = columnQuote(id)
	if q.Part(0) {
		if dots := strings.Count(name, "."); dots > 0 {
			parts, _ := ast.NameDots(0).AppendPart(dots, true)
			id.SetNameDots(parts)
		}
		id.Quotes = id.Quotes.WithPart(1).WithDefaultStyle(q.Style())
	}
}

func matchesDMLTable(t *ast.TableReference, qualifier string) bool {
	name, _ := dmlName(t)
	return strings.EqualFold(name, qualifier) || t.Alias == "" && strings.EqualFold(t.Name, qualifier)
}

// SQL Server binds the target to its one occurrence in FROM. MySQL and
// MariaDB require the DELETE target to appear in the source list.
// https://learn.microsoft.com/en-us/sql/t-sql/queries/update-transact-sql
// https://learn.microsoft.com/en-us/sql/t-sql/statements/delete-transact-sql
// https://dev.mysql.com/doc/refman/8.4/en/delete.html
// https://mariadb.com/kb/en/delete/
func (d *change) resolveTarget() int {
	if d.from != dSQLServer && !(mysqlFamily(d.from) && d.verb == "DELETE") {
		return -1
	}
	found := -1
	for i := range d.others {
		t := &d.others[i]
		if !namesTarget(t, d.target.Name, d.target.Alias) {
			continue
		}
		if found >= 0 || t.Name == "" || t.TableFunc != nil || len(t.TableHints) > 0 {
			d.refuse(d.verb+" with its target "+d.target.Name+" named again in FROM", "name the target once with a distinct alias")
			return -1
		}
		found = i
	}
	if found < 0 {
		if mysqlFamily(d.from) {
			d.refuse("DELETE target "+d.target.Name+" missing from FROM or USING", "use the alias declared in the source list")
		}
		return -1
	}
	t := d.others[found]
	if strings.Contains(d.target.Name, ".") && !strings.Contains(t.Name, ".") {
		t.Name, t.NameQuote = d.target.Name, d.target.NameQuote
		t.SetNameDots(d.target.NameDots())
	}
	d.target = t
	d.others = append(d.others[:found], d.others[found+1:]...)
	return found
}

// joined collects the inner joins in written order. Only an unchanged join
// tree can preserve the null extension of a LEFT JOIN from the target.
// https://dev.mysql.com/doc/refman/8.4/en/update.html
// https://learn.microsoft.com/en-us/sql/t-sql/queries/from-transact-sql
func (d *change) joined() *ast.MergeStatement {
	x := d.x
	what := d.verb + " ... FROM"
	if mysqlFamily(d.from) {
		what = d.verb + " ... JOIN"
	}
	if d.verb == "DELETE" && len(x.Tables) > 0 {
		d.refuse("DELETE from multiple tables", "delete from one table per statement")
		return nil
	}
	if x.Only {
		d.refuse(d.verb+" ONLY", "check inheritance before removing ONLY")
	}
	refs := make([]ast.TableReference, 0, len(d.others)+len(x.Tables)+len(x.Joins))
	refs = append(refs, d.others...)
	refs = append(refs, x.Tables...)
	base := len(refs)
	for i := range x.Joins {
		refs = append(refs, x.Joins[i].Right)
	}
	d.others = refs
	at := d.resolveTarget()
	d.hasOthers = len(d.others) > 0
	if len(x.Joins) == 1 && (at == 0 && base == 1 || base == 0 && mysqlFamily(d.from)) && d.antiJoin() {
		d.assignments()
		return nil
	}
	d.assignments()
	if !d.hasOthers && len(x.Joins) == 0 {
		return nil
	}
	inJoin := mysqlFamily(d.to) || d.to == dSQLServer
	keep := inJoin && (at == 0 && base == 1 || mysqlFamily(d.from) && base == 0)
	var conditions []ast.Expression
	for i := range x.Joins {
		j := &x.Joins[i]
		switch {
		case len(j.Using) > 0:
			d.refuse(what+" USING", "write an explicit ON condition with qualified columns")
		case j.Hint != "" || j.Strictness != "" || j.MatchCondition != nil || j.CloseParens != 0:
			d.refuse(what+" with join modifiers", "write a plain inner join with ON")
		case j.Type == "INNER" || j.Type == "" || j.Type == "CROSS":
			if keep {
				if j.Condition == nil {
					j.Type = "CROSS"
				} else {
					j.Type = "INNER"
				}
			} else if j.Condition != nil {
				// ON between other tables cannot see the implicit target.
				// Moving that condition to WHERE introduces a new binding.
				// https://www.postgresql.org/docs/current/queries-table-expressions.html
				if at < 0 && !mysqlFamily(d.from) || base > 1 || i+1 < len(x.Joins) {
					d.checkBareNames(j.Condition, what+" ON")
				}
				conditions = append(conditions, j.Condition)
			}
		case j.Type == "LEFT" && keep:
		default:
			d.refuse(d.verb+" with "+j.Type+" JOIN", "keep the outer join in a subquery and identify target rows by key")
		}
	}
	// ClickHouse updates one table without a joined source.
	// https://clickhouse.com/docs/sql-reference/statements/update
	// https://clickhouse.com/docs/sql-reference/statements/delete
	if d.to == dClickHouse {
		d.refuse(what, "select the affected keys in a separate query")
		return nil
	}
	// Without a target alias SQL Server can use the original FROM list.
	if d.to == dSQLServer && d.verb == "UPDATE" && d.target.Alias == "" && !mysqlFamily(d.from) && len(x.Joins) == 0 {
		return nil
	}
	if inJoin {
		if !keep {
			d.where = whereWithJoins(conditions, d.where)
			x.Joins = d.makeJoins()
		}
		x.Tables = nil
		if d.to == dSQLServer || d.verb == "DELETE" {
			d.others = []ast.TableReference{d.target}
			if d.target.Alias != "" {
				d.target = ast.TableReference{Name: d.target.Alias, NameQuote: d.target.AliasQuote}
			}
		} else {
			d.others = nil
		}
		return nil
	}
	// The target is implicit in FROM or USING. Each matching target row
	// is changed once even when it joins to several source rows.
	// https://www.postgresql.org/docs/current/sql-update.html
	// https://www.postgresql.org/docs/current/sql-delete.html
	// https://www.sqlite.org/lang_update.html#upfrom
	// https://docs.aws.amazon.com/redshift/latest/dg/r_UPDATE.html
	// https://docs.aws.amazon.com/redshift/latest/dg/r_DELETE.html
	// https://docs.snowflake.com/en/sql-reference/sql/update
	// https://docs.snowflake.com/en/sql-reference/sql/delete
	x.Tables, x.Joins = nil, nil
	d.where = whereWithJoins(conditions, d.where)
	if len(d.others) == 0 {
		return nil
	}
	if d.verb == "DELETE" {
		if d.to == dSQLite || d.to == dOracle || d.to == dBigQuery {
			d.deleteExists()
		}
		return nil
	}
	if d.to == dBigQuery || d.to == dOracle {
		return d.uniqueUpdate(what)
	}
	return nil
}

func whereWithJoins(on []ast.Expression, where ast.Expression) ast.Expression {
	if len(on) == 0 {
		return where
	}
	if where != nil {
		on = append(on, where)
	}
	if len(on) > 1 {
		for i, e := range on {
			if b, ok := e.(*ast.BinaryExpression); ok && (strings.EqualFold(b.Operator, "OR") || b.Operator == "||") {
				on[i] = paren(e)
			}
		}
	}
	return joinAnd(on)
}

// MySQL can assign columns of any joined table. The other forms name one
// writable table and use bare column names on the left of SET.
// https://dev.mysql.com/doc/refman/8.4/en/update.html
// https://www.postgresql.org/docs/current/sql-update.html
func (d *change) assignments() {
	name, q := dmlName(&d.target)
	for _, set := range d.sets {
		ast.Inspect(set.Column, func(n ast.Node) bool {
			id, ok := n.(*ast.Identifier)
			if !ok {
				return true
			}
			switch {
			case id.Table != "" && !matchesDMLTable(&d.target, id.Table):
				d.refuse("UPDATE ... SET "+id.Table+"."+id.Name+" on another table", "assign only columns of "+name)
			case id.Table == "" && mysqlFamily(d.from) && len(d.others) > 0 && !d.knownSources(id.Name):
				d.refuse("UPDATE ... SET "+id.Name+" without a table qualifier", "qualify the assigned column with "+name)
			case mysqlFamily(d.to):
				if d.hasOthers {
					dmlQualifier(id, name, q)
				}
			default:
				dmlQualifier(id, "", 0)
			}
			return false
		})
	}
}

// knownSources checks that every other column has a known name. When
// exclude is set, the named column must belong to the target alone.
func (d *change) knownSources(exclude string) bool {
	for i := range d.others {
		s := d.others[i].Subquery
		if s == nil {
			return false
		}
		for _, c := range s.Columns {
			name := columnNameOf(c)
			if name == "" || strings.EqualFold(name, exclude) {
				return false
			}
		}
	}
	return true
}

// makeJoins puts a comparison between two tables on the join that
// introduces the later table. Other filters stay in WHERE, where all
// names remain in scope.
func (d *change) makeJoins() []ast.JoinClause {
	joins := make([]ast.JoinClause, len(d.others))
	for i, t := range d.others {
		joins[i] = ast.JoinClause{Type: "CROSS", Right: t}
	}
	if d.where == nil {
		return joins
	}
	table := func(e ast.Expression) int {
		id, ok := e.(*ast.Identifier)
		if !ok || id.Table == "" {
			return -2
		}
		if matchesDMLTable(&d.target, id.Table) {
			return -1
		}
		for i := range d.others {
			if matchesDMLTable(&d.others[i], id.Table) {
				return i
			}
		}
		return -2
	}
	var rest []ast.Expression
	for _, e := range splitAnd(d.where, nil) {
		if b, ok := e.(*ast.BinaryExpression); ok && b.Operator == "=" && !b.Not {
			a, c := table(b.Left), table(b.Right)
			if a != -2 && c != -2 && a != c {
				j := &joins[max(a, c)]
				if j.Condition == nil {
					j.Type, j.Condition = "INNER", e
					continue
				}
			}
		}
		rest = append(rest, e)
	}
	d.where = joinAnd(rest)
	return joins
}

// The correlated EXISTS must not capture a bare outer name. The inner
// projection does not affect which target rows qualify.
// https://www.sqlite.org/lang_delete.html
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/DELETE.html
// https://cloud.google.com/bigquery/docs/reference/standard-sql/dml-syntax#delete_statement
func (d *change) deleteExists() {
	if !d.knownSources("") {
		d.checkBareNames(d.where, "DELETE")
	}
	q := &ast.SelectStatement{Columns: []ast.Expression{intLiteral("1")}, From: d.others, Where: d.where}
	d.others = nil
	d.where = &ast.ExistsExpression{Subquery: q}
}

func (d *change) checkBareNames(e ast.Expression, what string) {
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Identifier); ok && id.Table == "" && id.Name != "*" && !sessionName(id) {
			d.refuse(what+" with unqualified column "+id.Name, "qualify the column with its table or alias before changing its scope")
		}
		return true
	})
}

// A projection of constants without FROM supplies at most one row. A
// function in the projection could be set returning, even without FROM.
func singleSource(t *ast.TableReference) bool {
	s := t.Subquery
	if s == nil || len(s.From)+len(s.Joins)+len(s.GroupBy) > 0 || s.ArrayJoin != nil || s.StartWith != nil || s.ConnectBy != nil {
		return false
	}
	for _, e := range s.Columns {
		if a, ok := e.(*ast.AliasedExpression); ok {
			e = a.Expr
		}
		if _, ok := e.(*ast.LiteralValue); !ok {
			return false
		}
	}
	return true
}

// BigQuery rejects several matches for an UPDATE. Oracle MERGE cannot
// update a row twice or assign a column used in its ON condition.
// https://cloud.google.com/bigquery/docs/reference/standard-sql/dml-syntax#update_statement
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/MERGE.html
func (d *change) uniqueUpdate(what string) *ast.MergeStatement {
	if len(d.others) != 1 || !singleSource(&d.others[0]) {
		d.refuse(what+" with potentially multiple matches", "use a derived source that supplies at most one row")
		return nil
	}
	if d.to == dBigQuery {
		if d.where == nil {
			d.where = trueLiteral()
		}
		return nil
	}
	// Oracle treats an empty character literal as NULL.
	// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/Nulls.html
	ast.Inspect(d.others[0].Subquery, func(n ast.Node) bool {
		if lit, ok := n.(*ast.LiteralValue); ok && lit.Type == "string" && lit.Value == "" {
			d.refuse(what+" with an empty string", "use a source value distinct from NULL in Oracle")
		}
		return true
	})
	if d.with != nil || len(d.returning) > 0 || len(d.x.Output) > 0 || len(d.x.Modifiers) > 0 || d.x.Limit != nil || d.x.Top != nil {
		d.refuse(what+" with additional clauses", "write a separate MERGE after checking the affected rows")
		return nil
	}
	m := &ast.MergeStatement{TargetTable: d.target, SourceTable: d.others[0], OnCondition: d.where}
	m.TargetAlias, m.TargetAliasQuote = m.TargetTable.Alias, m.TargetTable.AliasQuote
	m.SourceAlias, m.SourceAliasQuote = m.SourceTable.Alias, m.SourceTable.AliasQuote
	m.TargetTable.Alias, m.SourceTable.Alias = "", ""
	if m.OnCondition == nil {
		m.OnCondition = &ast.BinaryExpression{Left: intLiteral("1"), Operator: "=", Right: intLiteral("1")}
	}
	act := &ast.MergeAction{ActionType: "UPDATE"}
	for _, set := range d.sets {
		col, ok := set.Column.(*ast.Identifier)
		if !ok {
			d.refuse(what+" with a row assignment", "assign one column at a time")
			return nil
		}
		ast.Inspect(m.OnCondition, func(n ast.Node) bool {
			if id, ok := n.(*ast.Identifier); ok && strings.EqualFold(id.Name, col.Name) && (id.Table == "" || matchesDMLTable(&d.target, id.Table)) {
				d.refuse(what+" assigning join column "+id.Name, "leave columns of the MERGE condition unchanged")
			}
			return true
		})
		act.SetClauses = append(act.SetClauses, ast.SetClause{Column: col.Name, ColumnQuote: columnQuote(col), Value: set.Value})
	}
	m.WhenClauses = []*ast.MergeWhenClause{{Type: "MATCHED", Action: act}}
	return m
}
