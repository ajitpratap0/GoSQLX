// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// Split rows before checkSetOrder so it sees dependencies within a row
// as well as those between rows. A subquery cannot be split this way.
// https://www.postgresql.org/docs/current/sql-update.html
// https://www.sqlite.org/lang_update.html
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/UPDATE.html
// https://docs.snowflake.com/en/sql-reference/sql/update
// https://dev.mysql.com/doc/refman/8.4/en/update.html
// https://mariadb.com/kb/en/update/
// https://learn.microsoft.com/en-us/sql/t-sql/queries/update-transact-sql
// https://clickhouse.com/docs/sql-reference/statements/update
// https://cloud.google.com/bigquery/docs/reference/standard-sql/dml-syntax#update_statement
// https://docs.aws.amazon.com/redshift/latest/dg/r_UPDATE.html
func splitUpdateRows(s *ast.UpdateStatement, from, to keywords.SQLDialect, index int, refused *refusals) {
	switch from {
	case dPostgres, dSQLite, dOracle, dSnowflake:
	default:
		return
	}
	switch to {
	case dMySQL, dMariaDB, dSQLServer, dClickHouse, dBigQuery, dRedshift:
	default:
		return
	}
	var sets []ast.UpdateExpression
	for i, set := range s.Assignments {
		cols, ok := set.Column.(*ast.TupleExpression)
		if !ok {
			if sets != nil {
				sets = append(sets, set)
			}
			continue
		}
		if sets == nil {
			sets = make([]ast.UpdateExpression, i, len(s.Assignments)+len(cols.Expressions))
			copy(sets, s.Assignments[:i])
		}
		vals, ok := set.Value.(*ast.TupleExpression)
		if !ok || len(cols.Expressions) != len(vals.Expressions) {
			refused.add(index, &UnsupportedConstructError{Construct: "UPDATE ... SET (a, b) = ...", Pos: s.Pos, Target: to, Hint: "supply a separate expression for each assigned column"})
			continue
		}
		for j, col := range cols.Expressions {
			sets = append(sets, ast.UpdateExpression{Column: col, Value: vals.Expressions[j]})
		}
	}
	if sets != nil {
		s.Assignments = sets
	}
}

// A LEFT JOIN extends unmatched rows with NULLs. An equality required
// by ON cannot match a NULL operand, so testing that operand for NULL
// selects exactly the rows for which the correlated query is empty.
// https://dev.mysql.com/doc/refman/8.4/en/join.html
// https://mariadb.com/kb/en/join-syntax/
// https://learn.microsoft.com/en-us/sql/relational-databases/performance/joins
// https://www.postgresql.org/docs/current/functions-subquery.html#FUNCTIONS-SUBQUERY-EXISTS
func (d *change) antiJoin() bool {
	if !(mysqlFamily(d.from) || d.from == dSQLServer) || mysqlFamily(d.to) || d.to == dSQLServer || len(d.others) != 1 || d.where == nil {
		return false
	}
	j := &d.x.Joins[0]
	if j.Type != "LEFT" || j.Condition == nil || j.Hint != "" || j.Strictness != "" || j.CloseParens != 0 || j.Right.Name == "" || j.Right.TableFunc != nil || len(j.Right.TableHints) > 0 {
		return false
	}
	if len(d.returning)+len(d.x.Output)+len(d.x.OrderBy) != 0 {
		return false
	}
	right, _ := dmlName(&j.Right)
	if matchesDMLTable(&d.target, right) || !qualifiedFor(j.Condition, &d.target, &j.Right) {
		return false
	}
	for _, set := range d.sets {
		if !qualifiedFor(set.Column, &d.target, nil) || !qualifiedFor(set.Value, &d.target, nil) {
			return false
		}
	}
	var rest []ast.Expression
	found := false
	for _, term := range requiredTerms(d.where, nil) {
		if !found && antiNullTest(term, j) {
			found = true
			continue
		}
		if !qualifiedFor(term, &d.target, nil) {
			return false
		}
		rest = append(rest, term)
	}
	if !found {
		return false
	}
	if d.to == dClickHouse && d.target.Alias != "" && !d.unaliasAntiJoin(j) {
		return false
	}
	query := &ast.SelectStatement{Columns: []ast.Expression{intLiteral("1")}, From: d.others, Where: j.Condition}
	missing := &ast.UnaryExpression{Operator: ast.Not, Expr: &ast.ExistsExpression{Subquery: query}}
	d.where = whereWithJoins([]ast.Expression{missing}, joinAnd(rest))
	d.x.Joins, d.others, d.hasOthers = nil, nil, false
	return true
}

// Only top-level conjunctions require each operand to hold. Preserve
// parentheses around a disjunction when rebuilding the outer WHERE.
func requiredTerms(e ast.Expression, terms []ast.Expression) []ast.Expression {
	if b, ok := withoutParens(e).(*ast.BinaryExpression); ok && !b.Not && b.Operator == "AND" {
		return requiredTerms(b.Right, requiredTerms(b.Left, terms))
	}
	return append(terms, e)
}

func antiNullTest(term ast.Expression, j *ast.JoinClause) bool {
	test, ok := withoutParens(term).(*ast.BinaryExpression)
	if !ok || test.Operator != "IS NULL" || test.Not {
		return false
	}
	id, ok := withoutParens(test.Left).(*ast.Identifier)
	if !ok || !matchesDMLTable(&j.Right, id.Table) {
		return false
	}
	for _, part := range requiredTerms(j.Condition, nil) {
		b, ok := withoutParens(part).(*ast.BinaryExpression)
		if !ok || b.Operator != "=" || b.Not || b.CustomOp != nil {
			continue
		}
		for _, side := range []ast.Expression{b.Left, b.Right} {
			if key, ok := withoutParens(side).(*ast.Identifier); ok && matchesDMLTable(&j.Right, key.Table) && key.Name == id.Name {
				return true
			}
		}
	}
	return false
}

// Moving ON into a subquery must not change the binding of any name.
func qualifiedFor(e ast.Expression, target, other *ast.TableReference) bool {
	valid := true
	ast.Inspect(e, func(n ast.Node) bool {
		if !valid {
			return false
		}
		switch x := n.(type) {
		case *ast.SelectStatement:
			valid = false
		case *ast.Identifier:
			valid = x.Table != "" && (matchesDMLTable(target, x.Table) || other != nil && matchesDMLTable(other, x.Table))
		}
		return valid
	})
	return valid
}

// ClickHouse writes name the target directly. Dropping its alias must
// not let the inner table capture the outer name.
// https://clickhouse.com/docs/sql-reference/statements/update
// https://clickhouse.com/docs/sql-reference/statements/delete
func (d *change) unaliasAntiJoin(j *ast.JoinClause) bool {
	table := d.target
	table.Alias, table.AliasQuote = "", 0
	name, q := dmlName(&table)
	if matchesDMLTable(&j.Right, name) {
		return false
	}
	rename := func(n ast.Node) bool {
		if id, ok := n.(*ast.Identifier); ok && matchesDMLTable(&d.target, id.Table) {
			dmlQualifier(id, name, q)
		}
		return true
	}
	ast.Inspect(j.Condition, rename)
	ast.Inspect(d.where, rename)
	for _, set := range d.sets {
		ast.Inspect(set.Column, rename)
		ast.Inspect(set.Value, rename)
	}
	d.target = table
	return true
}

// One empty row requests the defaults for every column. DEFAULT VALUES
// inserts exactly one row, so several empty rows cannot share this form.
// https://dev.mysql.com/doc/refman/8.4/en/insert.html
// https://mariadb.com/kb/en/insert/
// https://www.postgresql.org/docs/current/sql-insert.html
// https://www.sqlite.org/lang_insert.html
// https://learn.microsoft.com/en-us/sql/t-sql/statements/insert-transact-sql
// https://docs.aws.amazon.com/redshift/latest/dg/r_INSERT_30.html
func translateEmptyInsert(s *ast.InsertStatement, to keywords.SQLDialect, index int, refused *refusals) {
	switch to {
	case dPostgres, dSQLite, dSQLServer, dRedshift:
		if len(s.Values) == 1 && len(s.Values[0]) == 0 {
			s.EmptyColumnList, s.Values, s.DefaultValues = false, nil, true
			return
		}
	}
	refused.add(index, &UnsupportedConstructError{Construct: "INSERT INTO t () VALUES ()", Pos: s.Pos, Target: to, Hint: "list the columns and their default values explicitly"})
}

// SQL Server creates a table from the projected rows. A temporary table
// has a different lifetime, and ClickHouse needs a storage engine.
// https://learn.microsoft.com/en-us/sql/t-sql/queries/select-into-clause-transact-sql
// https://dev.mysql.com/doc/refman/8.4/en/create-table-select.html
// https://mariadb.com/kb/en/create-table/
// https://www.sqlite.org/lang_createtable.html#as_select
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/CREATE-TABLE.html
// https://docs.snowflake.com/en/sql-reference/sql/create-table
// https://cloud.google.com/bigquery/docs/reference/standard-sql/data-definition-language#create_table_statement
// https://clickhouse.com/docs/sql-reference/statements/create/table
func selectIntoTable(stmt ast.Statement, sql string, to keywords.SQLDialect, index int, refused *refusals) ast.Statement {
	s, plain := stmt.(*ast.SelectStatement)
	if set, ok := stmt.(*ast.SetOperation); ok {
		s = firstSelect(set)
	}
	if s == nil || s.Extras == nil || s.Extras.Into == nil {
		return stmt
	}
	in := s.Extras.Into
	if in.Kind != ast.SelectIntoTable {
		return stmt
	}
	table := &ast.CreateTableStatement{Name: in.Table}
	hint := ""
	switch {
	case strings.HasPrefix(in.Table, "#"):
		hint = "create a temporary table explicitly in the target session"
	case !plain:
		hint = "create the table separately and insert the result of the set operation"
	case len(s.From) == 0:
		hint = "write a CREATE TABLE statement with an explicit source query"
	case to == dClickHouse:
		hint = "choose an engine for the new ClickHouse table"
	case strings.ContainsAny(sql, "[\"") && !intoName(table, sql, s.Pos):
		hint = "write the new table name without embedded delimiters"
	}
	s.Extras.Into = nil
	if hint != "" {
		refused.add(index, &UnsupportedConstructError{Construct: "SELECT ... INTO " + in.Table, Pos: s.Pos, Target: to, Hint: hint})
		return stmt
	}
	table.AsQuery = s
	return table
}

// SelectInto stores the name without its delimiters. Recover the parts
// from the tokens so that [a.b] does not become a table b in schema a.
func intoName(table *ast.CreateTableStatement, sql string, pos models.Location) bool {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.SetDialect(dSQLServer)
	tokens, err := tkz.Tokenize([]byte(sql))
	if err != nil {
		return false
	}
	for i, tok := range tokens {
		if before(tok.Start, pos) || tok.Token.Type != models.TokenTypeInto {
			continue
		}
		lines := lineOffsets(sql)
		var dots ast.NameDots
		var name string
		for j := i + 1; j < len(tokens); j += 2 {
			t := tokens[j]
			if t.Start.Line < 1 || t.Start.Line > len(lines) {
				return false
			}
			off := lines[t.Start.Line-1] + t.Start.Column - 1
			if off < 0 || off >= len(sql) {
				return false
			}
			quoted := sql[off] == '[' || sql[off] == '"'
			table.NameQuote = table.NameQuote.AppendPart(quoted)
			if quoted {
				table.NameQuote = table.NameQuote.WithStyle('[')
			}
			var ok bool
			dots, ok = dots.AppendPart(strings.Count(t.Token.Value, "."), quoted)
			if !ok {
				return false
			}
			name += t.Token.Value
			if j+1 >= len(tokens) || tokens[j+1].Token.Type != models.TokenTypePeriod {
				break
			}
			name += "."
		}
		table.SetNameDots(dots)
		return name == table.Name
	}
	return false
}
