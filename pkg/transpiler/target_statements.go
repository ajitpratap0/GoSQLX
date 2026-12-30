// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package transpiler

import (
	"reflect"
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler/rules"
)

// Statement and clause forms the target engine rejects (#1149), beside those
// of target_gaps.go: rewritten where the target has an exact form, refused
// elsewhere.

var (
	explainGapType  = reflect.TypeFor[ast.ExplainStatement]()
	setGapType      = reflect.TypeFor[ast.SetStatement]()
	callGapType     = reflect.TypeFor[ast.CallStatement]()
	tryCatchGapType = reflect.TypeFor[ast.TryCatchStatement]()
	triggerGapType  = reflect.TypeFor[ast.CreateTriggerStatement]()
	typedLitGapType = reflect.TypeFor[ast.TypedLiteral]()
	systemTimeType  = reflect.TypeFor[ast.ForSystemTimeClause]()
)

// catalogTables are the names of one engine's catalog. Another engine reads
// them as ordinary tables that do not exist.
func (w *hazardWalk) catalogTable(name string) bool {
	switch {
	case w.from == dSQLite && hasPrefixFold(name, "sqlite"):
		n := strings.ToLower(name)
		return n == "sqlite_schema" || n == "sqlite_master" || n == "sqlite_temp_master" || n == "sqlite_sequence"
	case mysqlFamily(w.from) && !mysqlFamily(w.to):
		return hasPrefixFold(name, "mysql.")
	}
	return false
}

// checkMoreGaps checks the node types that checkGap does not, and the parts of
// some it does, before checkGap.
func (w *hazardWalk) checkMoreGaps(t reflect.Type, v reflect.Value, pos models.Location) {
	switch t {
	case castType:
		if c := addr[ast.CastExpression](v); c != nil && !c.TypeAsString {
			w.gapType(&c.Type, typeCast, pos)
		}
	case intervalType:
		if i := addr[ast.IntervalExpression](v); i != nil && mysqlFamily(w.to) && strings.Contains(strings.ToUpper(i.Qualifier), " TO ") {
			w.refuseGap("INTERVAL ... "+strings.ToUpper(i.Qualifier), "write YEAR_MONTH or DAY_SECOND in date arithmetic", pos)
		}
	case extractType:
		if x := addr[ast.ExtractExpression](v); x != nil && strings.EqualFold(x.Field, "EPOCH") && w.to != dPostgres {
			w.refuseGap("EXTRACT(EPOCH)", "use the target's Unix time function, and check time zones and fractions", pos)
		}
	case collateType:
		if c := addr[ast.CollateExpression](v); c != nil && c.Quoted && w.from == dPostgres && w.to != dClickHouse {
			w.refuseGap("COLLATE \""+c.Collation+"\"", "name a collation of the target", pos)
		}
	case typedLitGapType:
		if l := addr[ast.TypedLiteral](v); l != nil && w.to == dClickHouse && strings.EqualFold(l.TypeName, "TIME") {
			w.refuseGap("TIME literal", "ClickHouse writes toTime('12:00:00')", pos)
		}
	case systemTimeType:
		if c := addr[ast.ForSystemTimeClause](v); c != nil && w.to == dSQLServer && w.from != dSQLServer {
			w.refuseGap("FOR SYSTEM_TIME", "SQL Server takes the time in UTC and as a string without TIMESTAMP", pos)
		}
	case insertType:
		if s := addr[ast.InsertStatement](v); s != nil && s.Extras != nil && s.Extras.RowAlias != "" && w.to != dMySQL {
			w.refuseGap("INSERT ... AS alias ON DUPLICATE KEY", "use VALUES(column) in MariaDB", pos)
		}
	case alterStmtType:
		if s := addr[ast.AlterStatement](v); s != nil && s.Type == ast.AlterTypeTable {
			w.gapAlterForms(s, pos)
		}
	case alterSeqType:
		if s := addr[ast.AlterSequenceStatement](v); s != nil {
			if s.IfExists && w.to != dMariaDB && w.to != dPostgres {
				w.refuseGap("ALTER SEQUENCE IF EXISTS", "check the catalog before changing the sequence", pos)
			}
			if w.to == dOracle && w.from != dOracle && s.Options.RestartWith != nil {
				w.refuseGap("ALTER SEQUENCE ... RESTART WITH", "Oracle writes RESTART START WITH n", pos)
			}
		}
	case explainGapType:
		if s := addr[ast.ExplainStatement](v); s != nil {
			w.gapExplain(s, pos)
		}
	case setGapType:
		if s := addr[ast.SetStatement](v); s != nil && w.to != dMariaDB && strings.EqualFold(s.Name, "STATEMENT") {
			w.refuseGap("SET STATEMENT ... FOR", "set the variable for the session, or use an optimizer hint", s.Pos)
		}
	case callGapType:
		if s := addr[ast.CallStatement](v); s != nil && strings.Count(s.Name, ".") > 1 && mysqlFamily(w.to) {
			w.refuseGap("CALL database.schema.name", "MySQL and MariaDB have databases and no schemas: write database.name", s.Pos)
		}
	case tryCatchGapType:
		if w.to != dSQLServer {
			w.refuseGap("BEGIN TRY ... END CATCH", "write an exception handler of the target's procedural language", pos)
		}
	case triggerGapType:
		if s := addr[ast.CreateTriggerStatement](v); s != nil && s.OrReplace && w.to == dMySQL {
			w.refuseGap("CREATE OR REPLACE TRIGGER", "drop the trigger first", pos)
		}
	}
}

// gapBareName refuses the words that are a value in the source and an unknown
// column, or a syntax error, in the target.
func (w *hazardWalk) gapBareName(id *ast.Identifier, pos models.Location) {
	if w.to != dSQLServer && w.to != dOracle && w.from != dOracle || w.to == dSnowflake || w.from == w.to {
		return
	}
	if id.Pos.Line > 0 {
		pos = id.Pos
	}
	if len(id.Name) < len("LOCALTIME") || len(id.Name) > len("LOCALTIMESTAMP") {
		return // most names: no copy in upper case
	}
	if !writtenBare(id.Quotes) {
		return
	}
	switch strings.ToUpper(id.Name) {
	case "CURRENT_TIME", "LOCALTIME":
		if w.to == dSQLServer || w.to == dOracle {
			w.refuseGap(strings.ToUpper(id.Name), "cast the target's current date and time to the type you need", pos)
		}
	case "SYSTIMESTAMP":
		if w.from == dOracle && w.to != dOracle {
			w.refuseGap("SYSTIMESTAMP", "use the target's current time function; Oracle's keeps the server's time zone", pos)
		}
	case "LOCALTIMESTAMP":
		if w.to == dSQLServer {
			w.refuseGap("LOCALTIMESTAMP", "use SYSDATETIME()", pos)
		}
	}
}

func (w *hazardWalk) gapSelect(s *ast.SelectStatement, pos models.Location) {
	if x := s.Extras; x != nil && x.Into != nil && x.Into.Kind == "TABLE" && w.from == dSQLServer &&
		w.to != dSQLServer && w.to != dPostgres {
		w.refuseGap("SELECT ... INTO table", "use CREATE TABLE ... AS SELECT", pos)
	}
	for _, c := range s.Columns {
		if a, ok := c.(*ast.AliasedExpression); ok {
			c = a.Expr
		}
		switch x := c.(type) {
		case *ast.IntervalExpression:
			if mysqlFamily(w.to) {
				w.gapInterval(pos)
			}
		case *ast.TupleExpression:
			if len(x.Expressions) > 1 && !w.readsTuples() {
				w.refuseGap("row value in the select list", "select each column on its own", pos)
			}
		}
	}
}

// gapIntervalOperand refuses an interval compared, multiplied or added to
// another one: MySQL and MariaDB read INTERVAL only as part of date + or -.
func (w *hazardWalk) gapIntervalOperand(b *ast.BinaryExpression, pos models.Location) {
	_, left := b.Left.(*ast.IntervalExpression)
	_, right := b.Right.(*ast.IntervalExpression)
	if left && right || (left || right) && b.Operator != "+" && b.Operator != "-" {
		w.gapInterval(pos)
	}
}

// gapJSONPath refuses the -> and ->> MySQL does not read: it takes a column
// on the left and a path that starts with $ on the right.
func (w *hazardWalk) gapJSONPath(b *ast.BinaryExpression, pos models.Location) {
	if b.Operator != "->" && b.Operator != "->>" || w.to != dMySQL || w.from == dMySQL || b.CustomOp != nil {
		return
	}
	l, ok := b.Right.(*ast.LiteralValue)
	path, isString := pathString(l, ok)
	if _, column := b.Left.(*ast.Identifier); !column || !isString || !strings.HasPrefix(path, "$") {
		w.refuseGap("JSON operator "+b.Operator, "write JSON_EXTRACT(value, '$.key'), and JSON_UNQUOTE for text", pos)
	}
}

func (w *hazardWalk) gapTable(r *ast.TableReference, pos models.Location) {
	if r.Name != "" && r.TableFunc == nil && r.Subquery == nil {
		if w.catalogTable(r.Name) {
			w.refuseGap("catalog table "+r.Name, "query the target's catalog", pos)
		}
		w.gapPublic(r.Name, r.NameQuote, pos)
	}
	if m := r.Modifiers; m != nil {
		if m.Values != nil && r.Alias == "" && w.from == dSnowflake && (mysqlFamily(w.to) || w.to == dOracle) {
			w.refuseGap("VALUES in FROM without an alias", "select the rows with UNION ALL and name the columns", pos)
		}
		if len(m.Partitions) > 1 && w.to == dOracle {
			w.refuseGap("PARTITION (a, b)", "Oracle reads one partition at a time; combine them with UNION ALL", pos)
		}
	}
	if r.ColumnAliases != nil && w.to == dOracle && r.Subquery != nil {
		w.refuseGap("column names after a table alias", "name the columns inside the subquery", pos)
	}
}

// gapPublic refuses the schema name public, a role name in Oracle that cannot
// qualify a table.
func (w *hazardWalk) gapPublic(name string, q ast.NameQuote, pos models.Location) {
	schema, _, ok := strings.Cut(name, ".")
	if ok && w.to == dOracle && w.from != dOracle && strings.EqualFold(schema, "PUBLIC") && (writtenBare(q) || schema == "PUBLIC") {
		w.refuseGap("schema "+schema, "PUBLIC is reserved in Oracle; name the schema (user) that owns the table", pos)
	}
}

// gapColumnForms checks the clauses of columns and constraints.
func (w *hazardWalk) gapColumnForms(s *ast.CreateTableStatement, pos models.Location) {
	refuse := func(construct, hint string) { w.refuseGap(construct, hint, pos) }
	identities := 0
	for i := range s.Columns {
		for j := range s.Columns[i].Constraints {
			k := &s.Columns[i].Constraints[j]
			typ := strings.ToUpper(k.Type)
			if isIdentityGeneration(k.Type) || typ == "IDENTITY" || k.AutoIncrement {
				identities++
			}
			switch {
			case typ == "AS" && (w.to == dSQLServer || w.to == dClickHouse || w.to == dPostgres):
				refuse("column AS (expression)", "SQL Server writes name AS (expr) [PERSISTED], ClickHouse MATERIALIZED or ALIAS, PostgreSQL GENERATED ALWAYS AS (expr) STORED")
			case typ == "AS" && w.to == dOracle && (strings.EqualFold(k.Keyword, "PERSISTENT") || strings.EqualFold(k.Keyword, "STORED")):
				refuse(strings.ToUpper(k.Keyword)+" generated column", "Oracle computes the column when it is read: write VIRTUAL")
			case strings.EqualFold(k.Keyword, "PERSISTENT") && w.to == dMySQL:
				k.Keyword = "STORED"
			case w.to == dClickHouse && w.from != dClickHouse && strings.HasPrefix(typ, "UNIQUE"):
				refuse("UNIQUE column", "ClickHouse does not enforce unique values")
			case typ == "SRID" && w.to != dMySQL:
				refuse("column SRID", "MariaDB writes REF_SYSTEM_ID = n")
			}
		}
	}
	if identities > 1 && w.from != w.to && (w.to == dOracle || w.to == dSQLServer || mysqlFamily(w.to)) {
		refuse("several identity columns", "the target allows one in a table; fill the others from a sequence")
	}
	for i := range s.Constraints {
		c := &s.Constraints[i]
		if typ := strings.ToUpper(c.Type); w.to == dClickHouse && w.from != dClickHouse {
			switch {
			case strings.HasPrefix(typ, "UNIQUE"):
				refuse("UNIQUE constraint", "ClickHouse does not enforce unique values")
			case strings.HasPrefix(typ, "PRIMARY"):
				c.Name = "" // CONSTRAINT names a CHECK or ASSUME only
			}
		}
		if len(c.Exprs) > 0 && w.to == dMariaDB && w.from == dMySQL {
			refuse("index on an expression", "add a generated column and index it")
		}
		if len(c.LikeOptions) == 0 || w.to == dPostgres {
			continue
		}
		// LIKE copies the defaults, checks and indexes in MySQL and MariaDB.
		if mysqlFamily(w.to) && len(c.LikeOptions) == 1 && strings.EqualFold(c.LikeOptions[0], "INCLUDING ALL") {
			c.LikeOptions = nil
			continue
		}
		refuse("LIKE ... "+strings.Join(c.LikeOptions, " "), "copy the table definition in the target's form")
	}
}

// gapAlterForms checks ALTER TABLE actions, beside gapAlter.
func (w *hazardWalk) gapAlterForms(s *ast.AlterStatement, pos models.Location) {
	refuse := func(construct, hint string) { w.refuseGap(construct, hint, pos) }
	ops := s.Operations
	if len(ops) == 0 && s.Operation != nil {
		ops = []ast.AlterOperation{s.Operation}
	}
	split := make([]ast.AlterOperation, 0, len(ops))
	for _, o := range ops {
		op, ok := o.(*ast.AlterTableOperation)
		if !ok || op == nil {
			split = append(split, o)
			continue
		}
		w.gapType(&op.DataType, typeColumn, pos)
		defs := op.ColumnDefs
		if len(defs) == 0 && op.ColumnDef != nil {
			defs = []*ast.ColumnDef{op.ColumnDef}
		}
		for _, d := range defs {
			w.gapType(&d.Type, typeColumn, pos)
			if w.to == dOracle && w.from != dOracle {
				defaultFirst(d)
			}
		}
		if len(op.ColumnDefs) > 0 && op.ColumnDef != nil {
			op.ColumnDef.Type = op.ColumnDefs[0].Type
		}
		var words []string
		if op.Keyword != "" || op.Text != "" {
			words = sqlWords(op.Keyword + " " + op.Text)
		}
		switch {
		case op.Type == ast.AddColumn && op.Parenthesized && (w.to == dClickHouse || w.to == dPostgres):
			// ADD (a, b) is one action for each column.
			for _, d := range op.ColumnDefs {
				split = append(split, &ast.AlterTableOperation{Type: ast.AddColumn, ColumnDef: d, ColumnKeyword: true, Pos: op.Pos})
			}
			continue
		case (op.Type == ast.AddColumn || op.Type == ast.ModifyColumn) && w.to == dClickHouse && op.AlterColumnOp == nil && op.Text == "":
			op.NoColumnKeyword, op.ColumnKeyword = false, true
		case op.Type == ast.AlterColumn && op.ColumnDef != nil && op.AlterColumnOp == nil && w.from == dSQLServer && w.to != dSQLServer:
			refuse("ALTER COLUMN name type", "restate the column's full definition in the target's form")
		case slices.Contains(words, "MASKING"):
			refuse("SET MASKING POLICY", "the target has no masking policies in this form")
		case op.Type == ast.AlterTableOther && w.to == dMariaDB && w.from == dMySQL && len(ops) > 1 && op.Keyword == "" && len(words) > 0 &&
			(strings.HasPrefix(words[0], "ALGORITHM") || strings.HasPrefix(words[0], "LOCK")) && hasPartitionAction(ops):
			refuse("partition action with ALGORITHM or LOCK", "leave the options out")
		case op.Type == ast.AlterTableOther && len(words) > 1 && words[1] == "PARTITION" && !sameFamily(w.from, w.to) &&
			(words[0] == "DROP" || words[0] == "MOVE") && (w.from == dClickHouse || w.to == dClickHouse):
			refuse(words[0]+" PARTITION", "ClickHouse names partitions by value; write the target's form")
		}
		split = append(split, op)
	}
	if len(split) != len(ops) {
		s.Operations = split
		s.Operation = split[0]
	}
}

func hasPartitionAction(ops []ast.AlterOperation) bool {
	return slices.ContainsFunc(ops, func(o ast.AlterOperation) bool {
		op, ok := o.(*ast.AlterTableOperation)
		return ok && op != nil && (op.Type == ast.DropPartition || op.Type == ast.AlterPartitioning)
	})
}

func (w *hazardWalk) gapExplain(s *ast.ExplainStatement, pos models.Location) {
	if w.from == dMariaDB && w.to == dMySQL && strings.EqualFold(strings.TrimSpace(s.Options), "EXTENDED") {
		// MySQL always adds the extended information.
		s.Options = ""
	}
	if w.from == dMySQL && w.to == dMariaDB && strings.Contains(strings.ToUpper(s.Options), "ANALYZE") {
		w.refuseGap("EXPLAIN ANALYZE", "MariaDB writes ANALYZE FORMAT=JSON SELECT ...", pos)
	}
	if w.to == dClickHouse {
		switch s.Statement.(type) {
		case *ast.DeleteStatement, *ast.UpdateStatement, *ast.MergeStatement:
			w.refuseGap("EXPLAIN of a data change", "ClickHouse explains queries and INSERT only", pos)
		}
	}
}

func (w *hazardWalk) gapMoreUtility(u *ast.UtilityStatement, words []string) {
	switch {
	case words[0] == "RESET" && w.from == dPostgres && w.to != dPostgres:
		w.refuseGap("RESET", "session settings are engine-specific", u.Pos)
	case words[0] == "TABLE" && w.to == dMariaDB:
		w.refuseGap("TABLE name with these clauses", "write SELECT * FROM name", u.Pos)
	case w.from == dMariaDB && w.to == dMySQL && strings.HasPrefix(strings.Join(words, " "), "CREATE OR REPLACE ") &&
		slices.Contains([]string{"CREATE FUNCTION", "CREATE PROCEDURE", "CREATE EVENT"}, strings.ToUpper(u.Kind)):
		w.refuseGap("CREATE OR REPLACE "+strings.TrimPrefix(strings.ToUpper(u.Kind), "CREATE "), "drop the routine first", u.Pos)
	}
}

// adaptForm rewrites the clause forms of one node before the target checks.
func (w *hazardWalk) adaptForm(n ast.Node) {
	switch s := n.(type) {
	case *ast.SelectStatement:
		w.adaptSelectForms(s)
	case *ast.UpdateStatement:
		w.adaptUpdateFrom(s)
	case *ast.InsertStatement:
		w.adaptRowAlias(s)
	case *ast.FunctionCall:
		w.adaptWindowOrder(s)
	case *ast.TableReference:
		w.adaptTableForms(s)
	case *ast.UnaryExpression:
		if inner, ok := s.Expr.(*ast.UnaryExpression); ok && w.to == dOracle && inner.Operator != ast.Not {
			// Oracle reads one sign: -(-1).
			s.Expr = paren(inner)
		}
	case *ast.InExpression:
		w.nestedWith(s.Subquery)
	case *ast.ExistsExpression:
		w.nestedWith(s.Subquery)
	case *ast.SubqueryExpression:
		w.nestedWith(s.Subquery)
	case *ast.CommonTableExpr:
		w.nestedWith(s.Statement)
	}
}

// adaptForms rewrites statements before the target checks.
func (w *hazardWalk) adaptForms(stmt ast.Statement) {
	if w.from == w.to || w.to == dGeneric {
		return
	}
	switch s := stmt.(type) {
	case *ast.DropStatement:
		if w.to == dClickHouse && strings.EqualFold(s.ObjectType, "MATERIALIZED VIEW") {
			s.ObjectType = "VIEW" // drops both kinds
		}
	case *ast.UseStatement:
		if name, ok := strings.CutPrefix(s.Text, "USE ["); ok && w.to != dSQLServer && plainName(strings.ToLower(s.Name)) &&
			strings.TrimSuffix(strings.TrimRight(name, "; "), "]") == s.Name {
			s.Text = "USE " + s.Name
		}
	case *ast.UtilityStatement:
		// TABLE t is SELECT * FROM t. PostgreSQL sorts NULL elsewhere, so
		// only the bare form is written from it.
		if words := sqlWords(s.Text); w.to == dMariaDB && len(words) > 1 && words[0] == "TABLE" && (w.from == dMySQL || len(words) == 2) {
			s.Kind, s.Text = "SELECT", "SELECT * FROM"+strings.TrimSpace(s.Text)[len("TABLE"):]
		}
	}
}

// nestedWith refuses two clauses of a subquery SQL Server does not read there:
// WITH, which starts a statement, and ORDER BY without a row limit.
func (w *hazardWalk) nestedWith(stmt ast.Statement) {
	if w.to != dSQLServer || w.from == dSQLServer {
		return
	}
	query := stmt
	for {
		set, ok := stmt.(*ast.SetOperation)
		if !ok || set == nil {
			break
		}
		stmt = set.Left
	}
	if s, ok := stmt.(*ast.SelectStatement); ok && s != nil && s.With != nil {
		w.refuseGap("WITH inside a subquery", "move the CTE to the start of the statement", s.Pos)
	}
	if s, ok := query.(*ast.SelectStatement); ok && s != nil && len(s.OrderBy) > 0 &&
		s.Top == nil && !s.HasLimit() && !s.HasOffset() && s.Fetch == nil {
		w.refuseGap("ORDER BY in a subquery without a row limit", "sort the outer query", s.Pos)
	}
}

func (w *hazardWalk) adaptSelectForms(s *ast.SelectStatement) {
	if w.to == dClickHouse && s.Extras != nil {
		s.Extras.LimitAll, s.Extras.OffsetRows = false, false
	}
	if mysqlFamily(w.to) {
		w.qualifyStar(s)
	}
}

// qualifyStar writes SELECT a, * as SELECT a, t.*: MySQL and MariaDB read a
// bare * only as the first column.
func (w *hazardWalk) qualifyStar(s *ast.SelectStatement) {
	for i, c := range s.Columns {
		id, ok := c.(*ast.Identifier)
		if i == 0 || !ok || id.Name != "*" || id.Table != "" {
			continue
		}
		if len(s.From) != 1 || len(s.Joins) > 0 {
			w.refuseGap("* after another column", "write table.* for each table", s.Pos)
			return
		}
		r := &s.From[0]
		name, quote := r.Alias, r.AliasQuote
		if name == "" && r.Subquery == nil && r.TableFunc == nil {
			name, quote = r.Name, r.NameQuote
		}
		if name == "" {
			w.refuseGap("* after another column", "write table.* with a table alias", s.Pos)
			return
		}
		s.Columns[i] = &ast.Identifier{Table: name, Name: "*", Quotes: quote, Pos: id.Pos}
	}
}

// adaptUpdateFrom writes UPDATE t SET ... FROM u for the engines that name
// the joined tables elsewhere. Each updates a row of the target once, from
// one of its matches.
//
// PostgreSQL: UPDATE t x SET v = y.v FROM u y WHERE x.id = y.id
// MySQL:      UPDATE t x, u y SET x.v = y.v WHERE x.id = y.id
// SQL Server: UPDATE x SET v = y.v FROM t x, u y WHERE x.id = y.id
func (w *hazardWalk) adaptUpdateFrom(s *ast.UpdateStatement) {
	if !updatesFrom(w.from) || len(s.From) == 0 {
		return
	}
	extras := s.Extras
	if extras == nil {
		extras = &ast.DMLTargetFields{}
	}
	plain := len(extras.Tables) == 0 && !extras.Only && len(extras.OrderBy) == 0 && extras.Limit == nil && len(extras.Modifiers) == 0
	switch {
	case w.to == dClickHouse:
		w.refuseGap("UPDATE ... FROM", "ClickHouse updates from one table: read the values with a dictionary or a join engine table", s.Pos)
	case w.to == dSQLServer && s.Alias != "" && plain:
		target := ast.TableReference{Name: s.TableName, NameQuote: s.TableNameQuote, Alias: s.Alias, AliasQuote: s.AliasQuote}
		s.From = append([]ast.TableReference{target}, s.From...)
		s.TableName, s.TableNameQuote, s.Alias, s.AliasQuote = s.Alias, s.AliasQuote, "", 0
	case mysqlFamily(w.to):
		if !plain || len(s.Returning) > 0 || len(extras.Joins) > 0 && len(s.From) > 1 {
			w.refuseGap("UPDATE ... FROM with these clauses", "write UPDATE t JOIN u ON ... SET ...", s.Pos)
			return
		}
		target, quote := s.Alias, s.AliasQuote
		if target == "" {
			target, quote = s.TableName, s.TableNameQuote
		}
		for i := range s.Assignments {
			// The column is the target's; without a qualifier MySQL would
			// look in every table.
			if id, ok := s.Assignments[i].Column.(*ast.Identifier); ok && id.Table == "" {
				if id.Quotes != 0 && !writtenBare(id.Quotes) || quote != 0 && !writtenBare(quote) || id.Quoted || id.QuoteStyle != 0 {
					w.refuseGap("UPDATE ... FROM with quoted names", "write UPDATE t JOIN u ON ... SET ...", s.Pos)
					return
				}
				id.Table = target
			}
		}
		extras.Tables, s.From = s.From, nil
		if len(extras.Joins) > 0 {
			w.refuseGap("UPDATE ... FROM with JOIN", "write UPDATE t JOIN u ON ... SET ...", s.Pos)
			return
		}
		s.Extras = extras
	}
}

// adaptRowAlias writes the row alias of MySQL 8.0.19 as VALUES(column), which
// MariaDB reads.
func (w *hazardWalk) adaptRowAlias(s *ast.InsertStatement) {
	if w.to != dMariaDB || w.from != dMySQL || s.Extras == nil || s.Extras.RowAlias == "" ||
		len(s.Extras.RowAliasColumns) > 0 || s.OnDuplicateKey == nil {
		return
	}
	for i := range s.OnDuplicateKey.Updates {
		u := &s.OnDuplicateKey.Updates[i]
		slot := &ast.SelectStatement{Columns: []ast.Expression{u.Value}}
		if err := rewriteNewRow(slot, s.Extras.RowAlias); err != nil {
			return
		}
		u.Value = slot.Columns[0]
	}
	s.Extras.RowAlias = ""
}

// adaptWindowOrder gives a ranking or offset function the ORDER BY that SQL
// Server and Oracle require. Without one the source numbers the rows in any
// order, as a constant key does.
func (w *hazardWalk) adaptWindowOrder(f *ast.FunctionCall) {
	if w.to != dSQLServer && w.to != dOracle || f.Over == nil || len(f.Over.OrderBy) > 0 || f.Over.Name != "" || f.Over.BaseWindow != "" {
		return
	}
	switch strings.ToUpper(f.Name) {
	case "ROW_NUMBER", "RANK", "DENSE_RANK", "PERCENT_RANK", "CUME_DIST", "NTILE", "LAG", "LEAD":
	case "FIRST_VALUE", "LAST_VALUE":
		if w.to == dOracle {
			return
		}
	default:
		return
	}
	var key ast.Expression = &ast.LiteralValue{Type: "null"}
	if w.to == dSQLServer {
		key = &ast.SubqueryExpression{Subquery: &ast.SelectStatement{Columns: []ast.Expression{key}}}
	}
	f.Over.OrderBy = []ast.OrderByExpression{{Expression: key, Ascending: true}}
}

func (w *hazardWalk) adaptTableForms(r *ast.TableReference) {
	w.nestedWithTable(r)
	if m := r.Modifiers; m != nil && m.Group != nil && len(m.Group.Tables) > 1 && !mysqlFamily(w.to) && readsJoinedList(w.from) {
		// (a, b) in a join is a CROSS JOIN b.
		g := m.Group
		joins := make([]ast.JoinClause, 0, len(g.Tables)-1+len(g.Joins))
		if len(g.Joins) == 0 {
			for _, t := range g.Tables[1:] {
				joins = append(joins, ast.JoinClause{Type: "CROSS", Right: t})
			}
			g.Tables, g.Joins = g.Tables[:1], joins
		}
	}
	if c := r.ColumnAliases; c != nil && w.to == dOracle && r.Subquery != nil {
		if names, _, ok := outputNames(r.Subquery); ok && slices.EqualFunc(names, c.Names, strings.EqualFold) {
			r.ColumnAliases = nil // the subquery names them already
		}
	}
}

func (w *hazardWalk) nestedWithTable(r *ast.TableReference) {
	if r.Subquery != nil {
		w.nestedWith(r.Subquery)
	}
}

// rewriteNewRow replaces alias.column with VALUES(column) below stmt.
func rewriteNewRow(stmt ast.Statement, alias string) error {
	return rules.RewriteExpressions(stmt, func(e ast.Expression) (ast.Expression, error) {
		id, ok := e.(*ast.Identifier)
		if !ok || !strings.EqualFold(id.Table, alias) {
			return e, nil
		}
		return &ast.FunctionCall{Name: "VALUES", Arguments: []ast.Expression{&ast.Identifier{Name: id.Name, Quoted: id.Quoted, QuoteStyle: id.QuoteStyle}}}, nil
	})
}
