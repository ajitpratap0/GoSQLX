// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler/rules"
)

// Upserts (insert, or update the row that has the same unique key) are written
// in three ways:
//
//	PostgreSQL, SQLite   INSERT ... ON CONFLICT (key) DO UPDATE SET a = EXCLUDED.a
//	MySQL, MariaDB       INSERT ... ON DUPLICATE KEY UPDATE a = VALUES(a)
//	SQL Server, Oracle,  MERGE INTO t USING (...) excluded ON t.key = excluded.key
//	Snowflake, BigQuery  WHEN MATCHED ... WHEN NOT MATCHED ...
//
// ON DUPLICATE KEY UPDATE reacts to every unique key and does not name one, so
// a target that needs the key gets it only from the CREATE TABLE of the same
// script. The engines also differ in how they treat one statement that holds
// the same key twice: SQLite and MySQL update the row again, PostgreSQL, SQL
// Server and Oracle report an error, and Snowflake and BigQuery, which do not
// enforce keys, insert both rows. Where that would change the stored rows the
// upsert is refused unless its rows are literals with distinct keys.
//
//	https://www.postgresql.org/docs/current/sql-insert.html#SQL-ON-CONFLICT
//	https://www.sqlite.org/lang_upsert.html
//	https://dev.mysql.com/doc/refman/8.4/en/insert-on-duplicate.html
//	https://learn.microsoft.com/en-us/sql/t-sql/statements/merge-transact-sql

// newRow is the name of the row that was to be inserted. A MERGE names its
// source the same, so that EXCLUDED.a stays as written.
const newRow = "excluded"

// maxUpsertRows bounds the rows of an upsert written as MERGE, whose source is
// one UNION ALL operand per row.
const maxUpsertRows = 50

// upsert is an upsert in the terms all engines share.
type upsert struct {
	ins      *ast.InsertStatement
	from, to keywords.SQLDialect
	name     string   // the clause of the source
	key      []string // the unique key; nil when the source names none
	nothing  bool     // leave the present row alone
	updates  []ast.UpdateExpression
	where    ast.Expression
	columns  []*ast.Identifier // the insert's column list
}

func (u *upsert) refuse(what, hint string) error {
	return &UnsupportedConstructError{Construct: u.name + what, Pos: u.ins.Pos, Target: u.to, Hint: hint}
}

// translateUpsert writes the upsert of stmt in the form of target to. It
// returns stmt itself when there is none, when the target reads the clause as
// it is, or when the target has no upsert at all (checkTarget refuses it).
// before holds the statements of the script in front of stmt.
func translateUpsert(stmt ast.Statement, before []ast.Statement, from, to keywords.SQLDialect) (ast.Statement, error) {
	ins, ok := stmt.(*ast.InsertStatement)
	if ok && ins != nil && ins.SetSyntax && !mysqlFamily(to) {
		ins.SetSyntax = false // INSERT INTO t SET a = 1 is INSERT INTO t (a) VALUES (1)
	}
	if !ok || ins == nil || (ins.OnConflict == nil && ins.OnDuplicateKey == nil) || to == dClickHouse || to == keywords.DialectGeneric {
		return stmt, nil
	}
	u := &upsert{ins: ins, from: from, to: to}
	if ins.OnDuplicateKey != nil && ins.OnConflict == nil && !mysqlFamily(to) {
		u.name = "ON DUPLICATE KEY UPDATE"
	} else if ins.OnConflict != nil && ins.OnDuplicateKey == nil && to != dPostgres && to != dSQLite {
		u.name = "ON CONFLICT"
	} else {
		return stmt, nil
	}
	out, err := u.translate(before)
	if err != nil {
		// Refused once, here: a later check would name the clause again.
		ins.OnConflict, ins.OnDuplicateKey = nil, nil
		return stmt, err
	}
	return out, nil
}

func (u *upsert) translate(before []ast.Statement) (ast.Statement, error) {
	if u.to == dRedshift {
		return nil, u.refuse("", "load the rows into a staging table and use MERGE INTO t USING staging, which Redshift reads from a table only")
	}
	if err := u.read(); err != nil {
		return nil, err
	}
	keys, known := uniqueKeys(before, u.ins.TableName)
	if known {
		keys = slices.DeleteFunc(keys, func(k uniqueKey) bool { return !u.canClash(k) })
	}
	if mysqlFamily(u.to) {
		if u.key != nil && known {
			for _, k := range keys {
				if !sameColumns(k.columns, u.key) {
					return nil, u.refuse(" with another unique key on the table",
						"ON DUPLICATE KEY UPDATE reacts to every unique key, here also to ("+strings.Join(k.columns, ", ")+")")
				}
			}
		}
		return u.duplicateKey()
	}
	if u.to == dSQLite {
		return u.sqliteConflict()
	}
	if u.key == nil {
		if !known || len(keys) != 1 || keys[0].partial {
			return nil, u.refuse(" without a known unique key",
				"name the key, ON CONFLICT (key), or translate the CREATE TABLE in the same script; it must show exactly one unique key the insert can meet")
		}
		u.key = keys[0].columns
	}
	if u.to == dPostgres {
		return u.postgresConflict()
	}
	return u.merge()
}

// read takes the clause apart.
func (u *upsert) read() error {
	ins := u.ins
	for _, c := range ins.Columns {
		id, ok := c.(*ast.Identifier)
		if !ok || id == nil || id.Table != "" {
			return u.refuse(" with a column list that holds expressions", "")
		}
		u.columns = append(u.columns, id)
	}
	if ins.Extras != nil {
		x := *ins.Extras
		x.TableAlias, x.TableAliasQuote, x.TableNameQuote, x.RowAlias, x.RowAliasColumns = "", 0, 0, "", nil
		probe := ast.InsertStatement{Extras: &x}
		probe.SetTableNameDots(0)
		if len(x.Modifiers) == 0 {
			x.Modifiers = nil
		}
		if !reflect.ValueOf(x).IsZero() {
			return u.refuse(" together with other INSERT clauses", "write the statement for the target by hand")
		}
	}
	if len(ins.Values) == 0 && ins.Query == nil {
		return u.refuse(" with DEFAULT VALUES", "list the columns and values")
	}
	if c := ins.OnConflict; c != nil {
		if c.TargetWhere != nil {
			return u.refuse(" (key) WHERE, a partial unique index", "the other engines have no upsert on part of the rows")
		}
		for _, t := range c.Target {
			id, ok := t.(*ast.Identifier)
			if !ok || id == nil {
				return u.refuse(" on an expression", "name the columns of a unique key")
			}
			u.key = append(u.key, id.Name)
		}
		if len(u.key) == 0 && c.Constraint != "" && !(mysqlFamily(u.to) || c.Action.DoNothing) {
			u.name += " ON CONSTRAINT"
		}
		u.nothing, u.updates, u.where = c.Action.DoNothing, c.Action.DoUpdate, c.Action.Where
	} else {
		u.updates = ins.OnDuplicateKey.Updates
		if err := u.readNewRow(); err != nil {
			return err
		}
	}
	for i := range u.updates {
		id, ok := u.updates[i].Column.(*ast.Identifier)
		if !ok || id == nil {
			return u.refuse(" that assigns several columns at once", "assign them one by one")
		}
		u.updates[i].Column = &ast.Identifier{Name: id.Name, Quoted: id.Quoted, Quotes: id.Quotes & columnQuoteMask, QuoteStyle: id.QuoteStyle, Pos: id.Pos}
	}
	if u.from == dMySQL || u.from == dMariaDB {
		return u.checkOrder()
	}
	return nil
}

// columnQuoteMask keeps the delimiter of the name itself and the style.
const columnQuoteMask = ast.NameQuote(0x61)

// readNewRow writes MySQL's VALUES(a) and new.a, with the row alias of 8.0.19,
// as excluded.a.
func (u *upsert) readNewRow() error {
	alias, names := "", []string(nil)
	if x := u.ins.Extras; x != nil {
		alias, names = x.RowAlias, x.RowAliasColumns
		x.RowAlias, x.RowAliasColumns = "", nil
	}
	if len(names) > 0 && len(names) != len(u.columns) {
		return u.refuse(" with a row alias that names columns", "list the columns of the INSERT")
	}
	return u.eachValue(func(e ast.Expression) (ast.Expression, error) {
		switch x := e.(type) {
		case *ast.FunctionCall:
			if strings.EqualFold(x.Name, "VALUES") && len(x.Arguments) == 1 {
				if id, ok := x.Arguments[0].(*ast.Identifier); ok {
					return newRowColumn(id), nil
				}
			}
		case *ast.Identifier:
			if alias == "" {
				return e, nil
			}
			if i := slices.IndexFunc(names, func(n string) bool { return strings.EqualFold(n, x.Name) }); i >= 0 {
				if x.Table == "" || strings.EqualFold(x.Table, alias) {
					return newRowColumn(u.columns[i]), nil
				}
			}
			if strings.EqualFold(x.Table, alias) {
				return newRowColumn(x), nil
			}
		}
		return e, nil
	})
}

func newRowColumn(id *ast.Identifier) *ast.Identifier {
	return &ast.Identifier{Table: newRow, Name: id.Name, Quoted: id.Quoted, Quotes: id.Quotes & columnQuoteMask, QuoteStyle: id.QuoteStyle, Pos: id.Pos}
}

// eachValue rewrites the expressions of the assigned values and the condition.
func (u *upsert) eachValue(fn func(ast.Expression) (ast.Expression, error)) error {
	apply := func(e *ast.Expression) error {
		if *e == nil {
			return nil
		}
		slot := &ast.SelectStatement{Columns: []ast.Expression{*e}}
		if err := rules.RewriteExpressions(slot, fn); err != nil {
			return err
		}
		*e = slot.Columns[0]
		return nil
	}
	for i := range u.updates {
		if err := apply(&u.updates[i].Value); err != nil {
			return err
		}
	}
	return apply(&u.where)
}

func (u *upsert) column(i int) string { return u.updates[i].Column.(*ast.Identifier).Name }

// isNewRow reports a reference to the row to insert.
func isNewRow(id *ast.Identifier) bool { return strings.EqualFold(id.Table, newRow) }

// reads reports whether e reads the present value of column name. A name
// inside a subquery counts when it is not qualified with another table.
func (u *upsert) reads(e ast.Expression, name string) bool {
	found := false
	if e == nil {
		return false
	}
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Identifier); ok && id != nil && strings.EqualFold(id.Name, name) && !isNewRow(id) &&
			(id.Table == "" || u.namesTarget(id.Table)) {
			found = true
		}
		return !found
	})
	return found
}

// namesTarget reports whether qualifier q names the table inserted into.
func (u *upsert) namesTarget(q string) bool {
	if x := u.ins.Extras; x != nil && x.TableAlias != "" {
		return strings.EqualFold(q, x.TableAlias)
	}
	_, table := splitTable(u.ins.TableName)
	return strings.EqualFold(q, u.ins.TableName) || strings.EqualFold(q, table)
}

// checkOrder refuses a MySQL value that reads a column assigned before it: it
// sees the new value there and the old one elsewhere.
func (u *upsert) checkOrder() error {
	for i := range u.updates {
		for j := range i {
			if name := u.column(j); u.reads(u.updates[i].Value, name) {
				return u.refuse(" that reads "+name+" after assigning it",
					"MySQL and MariaDB assign from left to right, so the value is the new one there and the old one elsewhere; order the assignments so that no value reads an earlier column")
			}
		}
	}
	return nil
}

// orderForMySQL puts every assignment behind those whose values read its
// column, so that assigning from left to right gives them the old values.
func (u *upsert) orderForMySQL() error {
	rest, out := u.updates, make([]ast.UpdateExpression, 0, len(u.updates))
	for len(rest) > 0 {
		next := -1
		for i := range rest {
			name := rest[i].Column.(*ast.Identifier).Name
			if !slices.ContainsFunc(rest, func(o ast.UpdateExpression) bool {
				return o.Column != rest[i].Column && (u.reads(o.Value, name) || u.reads(u.where, name))
			}) {
				next = i
				break
			}
		}
		if next < 0 {
			return u.refuse(" whose assignments read each other's columns",
				"MySQL and MariaDB assign from left to right, so a later value sees the new column")
		}
		out = append(out, rest[next])
		rest = slices.Delete(slices.Clone(rest), next, next+1)
	}
	u.updates = out
	return nil
}

// duplicateKey writes the upsert for MySQL and MariaDB.
func (u *upsert) duplicateKey() (ast.Statement, error) {
	ins := u.ins
	if len(ins.Returning) > 0 && (u.nothing || u.where != nil) {
		return nil, u.refuse(" DO NOTHING or WHERE with RETURNING",
			"MariaDB returns the rows left alone as well; read the changed rows in a separate query")
	}
	_, table := splitTable(ins.TableName)
	quoted := false
	if x := ins.Extras; x != nil {
		quoted = x.TableNameQuote != 0
	}
	target := func(id *ast.Identifier) (*ast.Identifier, error) {
		if quoted {
			return nil, u.refuse(" on a table whose name needs quotes", "qualify the columns with the table's name")
		}
		return &ast.Identifier{Table: table, Name: id.Name, Quoted: id.Quoted, Quotes: id.Quotes & columnQuoteMask, QuoteStyle: id.QuoteStyle, Pos: id.Pos}, nil
	}
	if u.nothing {
		if len(u.columns) == 0 {
			return nil, u.refuse(" DO NOTHING without a column list", "list the columns of the INSERT")
		}
		col := u.columns[0]
		for _, c := range u.columns {
			if slices.ContainsFunc(u.key, func(k string) bool { return strings.EqualFold(k, c.Name) }) {
				col = c
				break
			}
		}
		same, err := target(col)
		if err != nil {
			same = &ast.Identifier{Name: col.Name, Quoted: col.Quoted, Quotes: col.Quotes, QuoteStyle: col.QuoteStyle}
			if ins.Query != nil {
				return nil, err
			}
		}
		u.updates = []ast.UpdateExpression{{Column: col, Value: same}}
	}
	if err := u.orderForMySQL(); err != nil {
		return nil, err
	}
	if u.where != nil {
		for i := range u.updates {
			cond := u.where
			if i > 0 {
				var ok bool
				if cond, ok = cloneExpression(u.where); !ok || holdsParameter(u.where) {
					return nil, u.refuse(" DO UPDATE ... WHERE with a parameter in the condition",
						"MySQL has no condition there, and repeating it for every column would repeat the parameter")
				}
			}
			col := u.updates[i].Column.(*ast.Identifier)
			old := &ast.Identifier{Name: col.Name, Quoted: col.Quoted, Quotes: col.Quotes, QuoteStyle: col.QuoteStyle}
			u.updates[i].Value = &ast.CaseExpression{WhenClauses: []ast.WhenClause{{Condition: cond, Result: u.updates[i].Value}}, ElseClause: old}
		}
		u.where = nil
	}
	aliased := ins.Extras != nil && ins.Extras.TableAlias != ""
	if err := u.eachOutside(func(id *ast.Identifier) (ast.Expression, error) {
		switch {
		case isNewRow(id):
			return &ast.FunctionCall{Name: "VALUES", Arguments: []ast.Expression{
				&ast.Identifier{Name: id.Name, Quoted: id.Quoted, Quotes: id.Quotes & columnQuoteMask, QuoteStyle: id.QuoteStyle}}}, nil
		case id.Table == "" && ins.Query != nil && !sessionName(id), id.Table != "" && aliased:
			return target(id)
		}
		return id, nil
	}); err != nil {
		return nil, err
	}
	if aliased {
		ins.Extras.TableAlias, ins.Extras.TableAliasQuote = "", 0
	}
	ins.OnConflict, ins.OnDuplicateKey = nil, &ast.UpsertClause{Updates: u.updates}
	return ins, nil
}

// eachOutside rewrites every column reference of the values and the condition,
// but for unqualified names inside a subquery, which may be its own columns.
func (u *upsert) eachOutside(fn func(*ast.Identifier) (ast.Expression, error)) error {
	inner := map[*ast.Identifier]bool{}
	collect := func(e ast.Expression) {
		if e == nil {
			return
		}
		ast.Inspect(e, func(n ast.Node) bool {
			q, ok := n.(ast.QueryExpression)
			if !ok {
				return true
			}
			ast.Inspect(q, func(n ast.Node) bool {
				if id, ok := n.(*ast.Identifier); ok && id != nil && id.Table == "" {
					inner[id] = true
				}
				return true
			})
			return false
		})
	}
	for i := range u.updates {
		collect(u.updates[i].Value)
	}
	collect(u.where)
	return u.eachValue(func(e ast.Expression) (ast.Expression, error) {
		id, ok := e.(*ast.Identifier)
		if !ok || id == nil || inner[id] {
			return e, nil
		}
		return fn(id)
	})
}

// sessionName reports a name that reads the session or a parameter, such as
// CURRENT_DATE, not a column.
func sessionName(id *ast.Identifier) bool {
	if id.Quoted || id.QuoteStyle != 0 {
		return false
	}
	if id.Pseudo != 0 || isParameter(id) {
		return true
	}
	switch strings.ToUpper(id.Name) {
	case "CURRENT_DATE", "CURRENT_TIME", "CURRENT_TIMESTAMP", "LOCALTIME", "LOCALTIMESTAMP", "CURRENT_USER", "SESSION_USER",
		"SYSDATE", "SYSTIMESTAMP", "USER", "UTC_DATE", "UTC_TIME", "UTC_TIMESTAMP":
		return true
	}
	return false
}

func holdsParameter(e ast.Expression) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if x, ok := n.(ast.Expression); ok && isParameter(x) {
			found = true
		}
		return !found
	})
	return found
}

// checkSelectColumns refuses a MySQL value that may read a column of the
// INSERT's own SELECT, which no other engine can see there.
func (u *upsert) checkSelectColumns() error {
	if u.ins.Query == nil {
		return nil
	}
	return u.eachOutside(func(id *ast.Identifier) (ast.Expression, error) {
		listed := slices.ContainsFunc(u.columns, func(c *ast.Identifier) bool { return strings.EqualFold(c.Name, id.Name) })
		if isNewRow(id) || u.namesTarget(id.Table) || sessionName(id) || id.Table == "" && listed {
			return id, nil
		}
		return nil, u.refuse(" that reads "+id.Name+", maybe a column of the SELECT", "use VALUES(column), or qualify the name with the table inserted into")
	})
}

// sqliteConflict writes a MySQL upsert for SQLite, whose ON CONFLICT DO UPDATE
// without a key also reacts to every unique key.
func (u *upsert) sqliteConflict() (ast.Statement, error) {
	if err := u.checkSelectColumns(); err != nil {
		return nil, err
	}
	// SQLite reads the ON after a bare FROM as a join condition.
	q := u.ins.Query
	for {
		op, ok := q.(*ast.SetOperation)
		if !ok {
			break
		}
		right, ok := op.Right.(ast.QueryExpression)
		if !ok {
			break
		}
		q = right
	}
	if s, ok := q.(*ast.SelectStatement); ok && s.Where == nil && len(s.From) > 0 {
		s.Where = &ast.LiteralValue{Type: "bool", Value: "TRUE"}
	}
	u.ins.OnDuplicateKey = nil
	u.ins.OnConflict = &ast.OnConflict{Action: ast.OnConflictAction{DoUpdate: u.updates}}
	return u.ins, nil
}

// postgresConflict writes a MySQL upsert for PostgreSQL.
func (u *upsert) postgresConflict() (ast.Statement, error) {
	if err := u.checkSelectColumns(); err != nil {
		return nil, err
	}
	if err := u.checkRepeatedKeys(); err != nil {
		return nil, err
	}
	if err := u.qualify(u.targetName()); err != nil {
		return nil, err
	}
	c := &ast.OnConflict{Action: ast.OnConflictAction{DoUpdate: u.updates}}
	for _, k := range u.key {
		c.Target = append(c.Target, u.keyColumn(k))
	}
	u.ins.OnDuplicateKey, u.ins.OnConflict = nil, c
	return u.ins, nil
}

// keyColumn returns key column k as the insert writes it.
func (u *upsert) keyColumn(k string) *ast.Identifier {
	for _, c := range u.columns {
		if strings.EqualFold(c.Name, k) {
			return &ast.Identifier{Name: c.Name, Quoted: c.Quoted, Quotes: c.Quotes, QuoteStyle: c.QuoteStyle}
		}
	}
	return &ast.Identifier{Name: k}
}

// targetName returns an unquoted name for the row that is present: the alias
// or the table's own name, or "" when both need quotes.
func (u *upsert) targetName() string {
	_, table := splitTable(u.ins.TableName)
	if x := u.ins.Extras; x != nil {
		if x.TableAlias != "" && x.TableAliasQuote == 0 {
			return x.TableAlias
		}
		if x.TableAlias != "" || x.TableNameQuote != 0 {
			return ""
		}
	}
	return table
}

// qualify writes every reference to the present row as target.column.
func (u *upsert) qualify(target string) error {
	if target == "" {
		return u.refuse(" on a table whose name needs quotes", "give the table a plain alias")
	}
	return u.eachOutside(func(id *ast.Identifier) (ast.Expression, error) {
		if isNewRow(id) || sessionName(id) || id.Table != "" && !u.namesTarget(id.Table) {
			return id, nil
		}
		return &ast.Identifier{Table: target, Name: id.Name, Quoted: id.Quoted, Quotes: id.Quotes & columnQuoteMask, QuoteStyle: id.QuoteStyle, Pos: id.Pos}, nil
	})
}

// merge writes the upsert as MERGE.
func (u *upsert) merge() (ast.Statement, error) {
	ins := u.ins
	if len(u.columns) == 0 {
		return nil, u.refuse(" without a column list", "list the columns of the INSERT")
	}
	if ins.With != nil && u.to != dSQLServer {
		return nil, u.refuse(" after a WITH clause", "MERGE takes no WITH clause there; put the query into the INSERT's SELECT")
	}
	if len(ins.Returning) > 0 {
		return nil, u.refuse(" with RETURNING", "read the changed rows in a separate query")
	}
	if err := u.checkSelectColumns(); err != nil {
		return nil, err
	}
	for _, k := range u.key {
		if !slices.ContainsFunc(u.columns, func(c *ast.Identifier) bool { return strings.EqualFold(c.Name, k) }) {
			return nil, u.refuse(" whose key column "+k+" is not in the column list", "insert the key column as well")
		}
	}
	var missing string
	if err := u.eachValue(func(e ast.Expression) (ast.Expression, error) {
		if id, ok := e.(*ast.Identifier); ok && isNewRow(id) &&
			!slices.ContainsFunc(u.columns, func(c *ast.Identifier) bool { return strings.EqualFold(c.Name, id.Name) }) {
			missing = id.Name
		}
		return e, nil
	}); err != nil {
		return nil, err
	}
	if missing != "" {
		return nil, u.refuse(" that reads the new value of "+missing+", a column not in the column list", "insert the column as well")
	}
	if err := u.checkRepeatedKeys(); err != nil {
		return nil, err
	}
	m := &ast.MergeStatement{With: ins.With, SourceAlias: newRow}
	m.TargetTable.Name = ins.TableName
	if x := ins.Extras; x != nil {
		m.TargetTable.NameQuote = x.TableNameQuote
		m.TargetAlias, m.TargetAliasQuote = x.TableAlias, x.TableAliasQuote
	}
	m.TargetTable.SetNameDots(ins.TableNameDots())
	if u.to == dSQLServer {
		// MERGE alone does not lock the key it looks for.
		m.TargetTable.TableHints = []string{"HOLDLOCK"}
	}
	target := u.targetName()
	if target == "" {
		target = "present"
		m.TargetAlias, m.TargetAliasQuote = target, 0
	}
	if err := u.qualify(target); err != nil {
		return nil, err
	}
	columns, err := u.source(m)
	if err != nil {
		return nil, err
	}
	for _, k := range u.key {
		col := u.keyColumn(k)
		left := *col
		left.Table = target
		var eq ast.Expression = &ast.BinaryExpression{Left: &left, Operator: "=", Right: newRowColumn(col)}
		if m.OnCondition != nil {
			eq = &ast.BinaryExpression{Left: m.OnCondition, Operator: "AND", Right: eq}
		}
		m.OnCondition = eq
	}
	if !u.nothing {
		act := &ast.MergeAction{ActionType: "UPDATE"}
		for i := range u.updates {
			col := u.updates[i].Column.(*ast.Identifier)
			// Oracle updates no column of the ON condition (ORA-38104).
			if u.to == dOracle && slices.ContainsFunc(u.key, func(k string) bool { return strings.EqualFold(k, col.Name) }) {
				if v, ok := u.updates[i].Value.(*ast.Identifier); ok && strings.EqualFold(v.Name, col.Name) {
					continue // the same value
				}
				return nil, u.refuse(" that changes the key column "+col.Name, "Oracle's MERGE cannot update a column of its ON condition")
			}
			act.SetClauses = append(act.SetClauses, ast.SetClause{Column: col.Name, ColumnQuote: columnQuote(col), Value: u.updates[i].Value})
		}
		if len(act.SetClauses) > 0 {
			m.WhenClauses = append(m.WhenClauses, &ast.MergeWhenClause{Type: "MATCHED", Condition: u.where, Action: act})
		}
	}
	act := &ast.MergeAction{ActionType: "INSERT"}
	for _, c := range columns {
		act.Columns = append(act.Columns, c.Name)
		act.ColumnQuotes = append(act.ColumnQuotes, columnQuote(c))
		act.Values = append(act.Values, newRowColumn(c))
	}
	m.WhenClauses = append(m.WhenClauses, &ast.MergeWhenClause{Type: "NOT_MATCHED", Action: act})
	return m, nil
}

func columnQuote(id *ast.Identifier) ast.NameQuote { return id.Quotes & columnQuoteMask }

// source sets the USING query of m and returns the columns it holds: the
// column list without the columns that are DEFAULT on every row.
func (u *upsert) source(m *ast.MergeStatement) ([]*ast.Identifier, error) {
	alias := func(e ast.Expression, c *ast.Identifier) ast.Expression {
		return &ast.AliasedExpression{Expr: e, Alias: c.Name, AliasQuote: columnQuote(c)}
	}
	if u.ins.Query != nil {
		s, ok := u.ins.Query.(*ast.SelectStatement)
		if !ok || len(s.Columns) != len(u.columns) || len(s.OrderBy) > 0 {
			return nil, u.refuse(" from a query whose columns are not listed one by one", "write one SELECT with one item for each inserted column and no ORDER BY")
		}
		for i, e := range s.Columns {
			old := ""
			switch x := e.(type) {
			case *ast.AliasedExpression:
				e, old = x.Expr, x.Alias
			case *ast.Identifier:
				if x.Name == "*" {
					return nil, u.refuse(" from SELECT *", "list the columns of the SELECT")
				}
			case *ast.StarExpression:
				return nil, u.refuse(" from SELECT *", "list the columns of the SELECT")
			}
			if old != "" && !strings.EqualFold(old, u.columns[i].Name) && (len(s.GroupBy) > 0 || s.Having != nil) {
				return nil, u.refuse(" from a grouped query with its own column aliases", "name the SELECT's columns as in the column list")
			}
			s.Columns[i] = alias(e, u.columns[i])
		}
		m.SourceTable.Subquery = s
		return u.columns, nil
	}
	if len(u.ins.Values) > maxUpsertRows {
		return nil, u.refuse(fmt.Sprintf(" of more than %d rows", maxUpsertRows), "split the statement")
	}
	var columns []*ast.Identifier
	var picked []int
	for i, c := range u.columns {
		defaults := 0
		for _, row := range u.ins.Values {
			if len(row) != len(u.columns) {
				return nil, u.refuse(" with a row that does not match the column list", "")
			}
			if _, ok := row[i].(*ast.DefaultExpr); ok {
				defaults++
			}
		}
		if defaults == 0 {
			columns, picked = append(columns, c), append(picked, i)
			continue
		}
		read := slices.ContainsFunc(u.key, func(k string) bool { return strings.EqualFold(k, c.Name) })
		_ = u.eachValue(func(e ast.Expression) (ast.Expression, error) {
			if id, ok := e.(*ast.Identifier); ok && isNewRow(id) && strings.EqualFold(id.Name, c.Name) {
				read = true
			}
			return e, nil
		})
		if defaults < len(u.ins.Values) || read {
			return nil, u.refuse(" with DEFAULT among the values", "write the default value")
		}
	}
	var q ast.Statement
	for _, row := range u.ins.Values {
		s := &ast.SelectStatement{}
		for k, i := range picked {
			s.Columns = append(s.Columns, alias(row[i], columns[k]))
		}
		if q == nil {
			q = s
			continue
		}
		q = &ast.SetOperation{Left: q, Operator: "UNION", All: true, Right: s}
	}
	switch q := q.(type) {
	case *ast.SelectStatement:
		m.SourceTable.Subquery = q
	case *ast.SetOperation:
		m.SourceTable.SetSubquery = q
	}
	return columns, nil
}

// checkRepeatedKeys refuses an upsert whose rows may hold one key twice where
// the source and the target then store different rows.
func (u *upsert) checkRepeatedKeys() error {
	distinct, repeated := u.keysOfRows()
	if distinct {
		return nil
	}
	if u.to == dPostgres && !repeated {
		// PostgreSQL reports an error for a repeated key, so nothing is
		// stored wrongly.
		return nil
	}
	// PostgreSQL's DO UPDATE reports an error for a repeated key, and so do
	// the MERGE of SQL Server and Oracle or the key they enforce.
	if u.from == dPostgres && !u.nothing && (u.to == dSQLServer || u.to == dOracle) {
		return nil
	}
	return u.refuse(" of rows that may repeat a key",
		"the target does not see the rows the statement has just inserted; insert one row at a time, or make the keys distinct (GROUP BY the key)")
}

// keysOfRows reports whether every row of the insert has its own key, or
// whether two rows surely share one. Neither holds when the text does not tell.
func (u *upsert) keysOfRows() (distinct, repeated bool) {
	at := func(k string) int {
		return slices.IndexFunc(u.columns, func(c *ast.Identifier) bool { return strings.EqualFold(c.Name, k) })
	}
	if u.ins.Query != nil {
		return u.groupedByKey(at), false
	}
	if len(u.ins.Values) == 1 {
		return true, false
	}
	seen := map[string]bool{}
	for _, row := range u.ins.Values {
		var b strings.Builder
		for _, k := range u.key {
			i := at(k)
			if i < 0 || i >= len(row) {
				return false, false
			}
			l, ok := row[i].(*ast.LiteralValue)
			if !ok || l.Type != "string" && l.Type != "int" || !sameTypeInAll(u.ins.Values, i, l.Type) {
				return false, false
			}
			// Collations may ignore case and trailing blanks.
			fmt.Fprintf(&b, "%q,", strings.ToLower(strings.TrimRight(fmt.Sprint(l.Value), " ")))
		}
		if seen[b.String()] {
			return false, true
		}
		seen[b.String()] = true
	}
	return true, false
}

// groupedByKey reports whether the insert's SELECT returns one row for each
// key: every expression it groups by is one of the key columns.
func (u *upsert) groupedByKey(at func(string) int) bool {
	s, ok := u.ins.Query.(*ast.SelectStatement)
	if !ok || len(s.GroupBy) == 0 || len(s.Columns) != len(u.columns) {
		return false
	}
	for _, g := range s.GroupBy {
		text := formatter.FormatExpression(g, ast.CompactStyle())
		if !slices.ContainsFunc(u.key, func(k string) bool {
			i := at(k)
			if i < 0 {
				return false
			}
			e, alias := s.Columns[i], ""
			if a, ok := e.(*ast.AliasedExpression); ok {
				e, alias = a.Expr, a.Alias
			}
			return text == strconv.Itoa(i+1) || alias != "" && strings.EqualFold(alias, text) ||
				strings.EqualFold(text, formatter.FormatExpression(e, ast.CompactStyle()))
		}) {
			return false
		}
	}
	return true
}

func sameTypeInAll(rows [][]ast.Expression, i int, typ string) bool {
	for _, row := range rows {
		if i >= len(row) {
			return false
		}
		if l, ok := row[i].(*ast.LiteralValue); !ok || l.Type != typ {
			return false
		}
	}
	return true
}

// uniqueKey is a primary or unique key of a table.
type uniqueKey struct {
	columns []string
	partial bool // an index on expressions, prefixes or part of the rows
	fixed   bool // a column has a default, so a row that leaves it out may clash
}

// canClash reports whether a row of the insert can meet key k. A key whose
// columns are all left out is generated or NULL, unless it has a default.
func (u *upsert) canClash(k uniqueKey) bool {
	if k.partial || k.fixed || len(u.columns) == 0 {
		return true
	}
	return slices.ContainsFunc(k.columns, func(c string) bool {
		return slices.ContainsFunc(u.columns, func(id *ast.Identifier) bool { return strings.EqualFold(id.Name, c) })
	})
}

func sameColumns(a, b []string) bool {
	return len(a) == len(b) && !slices.ContainsFunc(a, func(x string) bool {
		return !slices.ContainsFunc(b, func(y string) bool { return strings.EqualFold(x, y) })
	})
}

// uniqueKeys returns the keys the script gives table name before the insert,
// and whether it shows them all.
func uniqueKeys(before []ast.Statement, name string) (keys []uniqueKey, known bool) {
	defaults := map[string]bool{}
	add := func(partial bool, columns ...string) {
		k := uniqueKey{columns: columns, partial: partial}
		for _, c := range columns {
			k.fixed = k.fixed || defaults[strings.ToLower(c)]
		}
		if !slices.ContainsFunc(keys, func(o uniqueKey) bool { return o.partial == partial && sameColumns(o.columns, columns) }) {
			keys = append(keys, k)
		}
	}
	column := func(c *ast.ColumnDef) {
		for _, x := range c.Constraints {
			if x.Default != nil {
				defaults[strings.ToLower(c.Name)] = true
			}
		}
		for _, x := range c.Constraints {
			if x.Type == "PRIMARY KEY" || x.Type == "UNIQUE" {
				add(false, c.Name)
			}
		}
	}
	constraint := func(c *ast.TableConstraint) {
		if c.Type == "PRIMARY KEY" || c.Type == "UNIQUE" {
			prefix := slices.ContainsFunc(c.ColumnSuffix, func(s string) bool { return strings.HasPrefix(s, "(") })
			add(prefix || len(c.Exprs) > 0 || len(c.Columns) == 0, c.Columns...)
		}
	}
	for _, stmt := range before {
		switch s := stmt.(type) {
		case *ast.CreateTableStatement:
			if !strings.EqualFold(s.Name, name) {
				continue
			}
			clear(defaults)
			keys, known = nil, s.Like == "" && s.Clone == nil && s.PartitionOf == "" && s.AsTable == "" && len(s.Inherits) == 0
			for i := range s.Columns {
				column(&s.Columns[i])
			}
			for i := range s.Constraints {
				if s.Constraints[i].LikeTable != "" {
					known = false
				}
				constraint(&s.Constraints[i])
			}
		case *ast.CreateIndexStatement:
			if !s.Unique || !strings.EqualFold(s.Table, name) {
				continue
			}
			partial := s.Where != nil
			var columns []string
			for _, c := range s.Columns {
				partial = partial || c.Expr != nil
				columns = append(columns, c.Column)
			}
			add(partial, columns...)
		case *ast.AlterStatement:
			if s.Type != ast.AlterTypeTable || !strings.EqualFold(s.Name, name) {
				continue
			}
			ops := s.Operations
			if len(ops) == 0 {
				ops = []ast.AlterOperation{s.Operation}
			}
			for _, o := range ops {
				op, ok := o.(*ast.AlterTableOperation)
				switch {
				case ok && op.Type == ast.AddConstraint && op.Constraint != nil:
					constraint(op.Constraint)
				case ok && op.Type == ast.AddColumn && op.ColumnDef != nil && len(op.ColumnDefs) == 0:
					column(op.ColumnDef)
				default:
					known = false
				}
			}
		case *ast.DropStatement:
			known = false
		}
	}
	return keys, known
}
