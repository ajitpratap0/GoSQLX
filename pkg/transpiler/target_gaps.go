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

package transpiler

import (
	"reflect"
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Forms the target engine rejects (#1149). Each refusal is reported after
// those of the other checks, so their messages stay as they were. A few forms
// with an exact spelling are rewritten on the way.

var (
	showType        = reflect.TypeFor[ast.ShowStatement]()
	withClauseType  = reflect.TypeFor[ast.WithClause]()
	setOpGapType    = reflect.TypeFor[ast.SetOperation]()
	windowFrameType = reflect.TypeFor[ast.WindowFrame]()
	collateType     = reflect.TypeFor[ast.CollateExpression]()
	subscriptType   = reflect.TypeFor[ast.ArraySubscriptExpression]()
	sliceType       = reflect.TypeFor[ast.ArraySliceExpression]()
	extractType     = reflect.TypeFor[ast.ExtractExpression]()
	tableModType    = reflect.TypeFor[ast.TableModifiers]()
	alterStmtType   = reflect.TypeFor[ast.AlterStatement]()
	utilityGapType  = reflect.TypeFor[ast.UtilityStatement]()
	useType         = reflect.TypeFor[ast.UseStatement]()
	txType          = reflect.TypeFor[ast.TransactionStatement]()
)

// tableFunctions lists the functions read in FROM that only some engines
// have. A name not listed is not checked: it may be a user's own function.
var tableFunctions = map[string][]keywords.SQLDialect{
	"NUMBERS": {dClickHouse}, "URL": {dClickHouse}, "FILE": {dClickHouse}, "S3": {dClickHouse},
	"REMOTE": {dClickHouse}, "CLUSTER": {dClickHouse}, "CLUSTERALLREPLICAS": {dClickHouse},
	"GENERATERANDOM":    {dClickHouse},
	"GENERATE_SERIES":   {dPostgres, dSQLite, dSQLServer},
	"PRAGMA_TABLE_INFO": {dSQLite}, "JSON_TREE": {dSQLite},
	"JSON_EACH":            {dSQLite, dPostgres},
	"UNNEST":               {dPostgres},
	"JSONB_ARRAY_ELEMENTS": {dPostgres}, "JSONB_ARRAY_ELEMENTS_TEXT": {dPostgres},
	"JSONB_EACH": {dPostgres}, "JSONB_EACH_TEXT": {dPostgres},
	"STRING_SPLIT": {dSQLServer}, "OPENQUERY": {dSQLServer}, "SYS.DM_DB_INDEX_PHYSICAL_STATS": {dSQLServer},
	"SPLIT_TO_TABLE": {}, "FLATTEN": {}, "IDENTIFIER": {},
}

// gapTypes says which of the two checks read a node type, so that the walk
// skips the call for every other node.
var gapTypes = map[reflect.Type]uint8{
	truncateType:    gapBase,
	showType:        gapBase,
	selectType:      gapBase,
	tableRefType:    gapBase,
	tableModType:    gapBase,
	withClauseType:  gapBase,
	setOpGapType:    gapBase,
	funcCallType:    gapBase,
	binaryType:      gapBase,
	inExprType:      gapBase,
	windowFrameType: gapBase,
	collateType:     gapBase | gapMore,
	subscriptType:   gapBase,
	sliceType:       gapBase,
	extractType:     gapBase | gapMore,
	updateType:      gapBase,
	deleteType:      gapBase,
	insertType:      gapBase | gapMore,
	createTableT:    gapBase,
	createViewT:     gapBase,
	createIndexT:    gapBase,
	dropType:        gapBase,
	alterStmtType:   gapBase | gapMore,
	utilityGapType:  gapBase,
	useType:         gapBase,
	txType:          gapBase,
	castType:        gapMore,
	intervalType:    gapMore,
	typedLitGapType: gapMore,
	systemTimeType:  gapMore,
	alterSeqType:    gapMore,
	explainGapType:  gapMore,
	setGapType:      gapMore,
	callGapType:     gapMore,
	tryCatchGapType: gapMore,
	triggerGapType:  gapMore,
}

const (
	gapBase uint8 = 1 << iota // checkGap
	gapMore                   // checkMoreGaps
)

// checkGap checks one node of the target-side walk. A type added here or in
// checkMoreGaps belongs in gapTypes too.
func (w *hazardWalk) checkGap(checks uint8, t reflect.Type, v reflect.Value, pos models.Location) {
	if w.groupingOnly || w.to == dSnowflake || w.from == w.to {
		return
	}
	if checks&gapMore != 0 {
		w.checkMoreGaps(t, v, pos)
	}
	if checks&gapBase == 0 {
		return
	}
	switch t {
	case truncateType:
		if s := addr[ast.TruncateStatement](v); s != nil {
			w.gapTruncate(s, pos)
		}
	case showType:
		if s := addr[ast.ShowStatement](v); s != nil {
			w.gapShow(s, pos)
		}
	case selectType:
		if s := addr[ast.SelectStatement](v); s != nil {
			w.gapSelect(s, pos)
			w.gapLocking(s, pos)
			w.gapJoins(s, pos)
		}
	case tableRefType:
		if r := addr[ast.TableReference](v); r != nil {
			w.gapTable(r, pos)
			w.gapTableRef(r, pos)
		}
	case tableModType:
		if m := addr[ast.TableModifiers](v); m != nil {
			w.gapTableModifiers(m, pos)
		}
	case withClauseType:
		if x := addr[ast.WithClause](v); x != nil && x.Recursive && (w.to == dSQLServer || w.to == dOracle) {
			w.plainRecursion(x, pos)
		}
	case setOpGapType:
		if s := addr[ast.SetOperation](v); s != nil && s.All && w.to == dSQLServer && !strings.EqualFold(s.Operator, "UNION") {
			w.refuseGap(strings.ToUpper(s.Operator)+" ALL", "SQL Server has "+strings.ToUpper(s.Operator)+" without ALL only", s.Pos)
		}
	case funcCallType:
		if f := addr[ast.FunctionCall](v); f != nil && f.NameQuote == 0 {
			w.gapCall(f, pos)
		}
	case binaryType:
		if b := addr[ast.BinaryExpression](v); b != nil {
			w.gapOperator(b, pos)
			if mysqlFamily(w.to) {
				w.gapIntervalOperand(b, pos)
			}
		}
	case inExprType:
		if in := addr[ast.InExpression](v); in != nil && w.to == dSQLServer && isRow(in.Expr) {
			w.refuseGap("row value IN", "compare the columns one by one, or use EXISTS", pos)
		}
	case windowFrameType:
		if f := addr[ast.WindowFrame](v); f != nil {
			w.gapFrame(f, pos)
		}
	case collateType:
		if w.to == dClickHouse {
			w.refuseGap("COLLATE in an expression", "ClickHouse takes COLLATE in ORDER BY only", pos)
		}
	case subscriptType, sliceType:
		if mysqlFamily(w.to) || w.to == dSQLServer || w.to == dOracle || t == sliceType && w.to == dClickHouse {
			w.refuseGap("array subscript or slice", "use the target's JSON or array functions", pos)
		}
	case extractType:
		if x := addr[ast.ExtractExpression](v); x != nil && !mysqlFamily(w.to) && strings.Contains(x.Field, "_") &&
			mysqlFamily(w.from) {
			w.refuseGap("EXTRACT("+strings.ToUpper(x.Field)+")", "extract each field and combine them", pos)
		}
	case updateType:
		if s := addr[ast.UpdateStatement](v); s != nil {
			w.gapUpdate(s, pos)
		}
	case deleteType:
		if s := addr[ast.DeleteStatement](v); s != nil {
			w.gapDMLWith(s.With, "DELETE", pos)
			if s.Alias != "" && (w.to == dSQLServer || w.to == dClickHouse) && len(s.Using) == 0 {
				w.refuseGap("DELETE FROM with a table alias", "name the table without an alias", pos)
			}
		}
	case insertType:
		if s := addr[ast.InsertStatement](v); s != nil && s.DefaultValues && (w.to == dOracle || w.to == dClickHouse) {
			w.refuseGap("INSERT ... DEFAULT VALUES", "list at least one column with VALUES (DEFAULT)", pos)
		}
	case createTableT:
		if s := addr[ast.CreateTableStatement](v); s != nil {
			w.gapColumnTypes(s, pos)
			w.gapColumnForms(s, pos)
			w.gapIdentity(s, pos)
			w.gapCreateTable(s, pos)
		}
	case createViewT:
		if s := addr[ast.CreateViewStatement](v); s != nil && s.Temporary && w.to != dPostgres && w.to != dSQLite {
			w.refuseGap("CREATE TEMPORARY VIEW", "create a view and drop it when done, or use a WITH clause", pos)
		}
	case createIndexT:
		if s := addr[ast.CreateIndexStatement](v); s != nil {
			for _, c := range s.Columns {
				w.sqliteCollation(c.Collate, pos)
			}
			w.gapCreateIndex(s, pos)
		}
	case dropType:
		if s := addr[ast.DropStatement](v); s != nil {
			w.gapDrop(s, pos)
		}
	case alterStmtType:
		if s := addr[ast.AlterStatement](v); s != nil && s.Type == ast.AlterTypeTable {
			w.gapAlter(s, pos)
		}
	case utilityGapType:
		if u := addr[ast.UtilityStatement](v); u != nil {
			w.gapUtility(u)
		}
	case useType:
		if u := addr[ast.UseStatement](v); u != nil {
			w.gapUse(u)
		}
	case txType:
		if s := addr[ast.TransactionStatement](v); s != nil {
			w.gapTransaction(s)
		}
	}
}

func (w *hazardWalk) gapJoins(s *ast.SelectStatement, pos models.Location) {
	if s.ConnectBy != nil && w.to == dMariaDB && w.from != dMariaDB {
		w.refuseGap("CONNECT BY / START WITH", "use WITH RECURSIVE", pos)
	}
	for i := range s.Joins {
		j := &s.Joins[i]
		typ := strings.ToUpper(j.Type)
		switch {
		case w.to == dSQLServer && len(j.Using) > 0:
			w.refuseGap("JOIN ... USING", "write ON with qualified columns", pos)
		case w.to == dSQLServer && strings.Contains(typ, "NATURAL"):
			w.refuseGap("NATURAL JOIN", "write ON with the columns to match", pos)
		case mysqlFamily(w.to) && strings.Contains(typ, "FULL"):
			w.refuseGap("FULL OUTER JOIN", "combine a LEFT JOIN and a RIGHT JOIN with UNION ALL", pos)
		}
	}
}

func (w *hazardWalk) gapTableRef(r *ast.TableReference, pos models.Location) {
	if p := r.Pivot; p != nil && (w.to == dSQLServer && w.from != dSQLServer && slices.ContainsFunc(p.InValues, func(v string) bool { return strings.HasPrefix(v, "'") || strings.HasPrefix(strings.ToUpper(v), "ANY") }) ||
		w.to == dOracle && w.from == dSnowflake || p.InAny) {
		w.refuseGap("PIVOT in this form", "write the PIVOT of the target, or aggregate CASE expressions", pos)
	}
	if u := r.Unpivot; u != nil && w.to == dSQLServer && w.from != dSQLServer && r.Alias == "" {
		w.refuseGap("UNPIVOT without an alias", "give the UNPIVOT result an alias", pos)
	}
	f := r.TableFunc
	if f == nil || f.NameQuote != 0 {
		return
	}
	if strings.EqualFold(f.Name, "numbers") && w.from != dClickHouse ||
		strings.EqualFold(f.Name, "generate_series") && !slices.Contains(tableFunctions["GENERATE_SERIES"], w.from) {
		return
	}
	if accepts, ok := tableFunctions[strings.ToUpper(f.Name)]; ok && !slices.Contains(accepts, w.to) {
		w.refuseGap(strings.ToUpper(f.Name)+"() in FROM", "the target has no such table function; load or generate the rows another way", pos)
	}
}

func (w *hazardWalk) gapTableModifiers(m *ast.TableModifiers, pos models.Location) {
	if (m.TableSample != nil || m.Sample != nil) && (w.to == dSQLServer || w.to == dOracle || w.to == dClickHouse) {
		w.refuseGap("TABLESAMPLE / SAMPLE", "write the sample clause of the target", pos)
	}
	if len(m.IndexHints) > 0 && !mysqlFamily(w.to) {
		w.refuseGap("MySQL index hint", "remove the hint", pos)
	}
}

// plainRecursion drops RECURSIVE, which SQL Server and Oracle do not read.
// Both allow UNION ALL only, and Oracle requires the column list.
func (w *hazardWalk) plainRecursion(x *ast.WithClause, pos models.Location) {
	x.Recursive = false
	for _, c := range x.CTEs {
		set, ok := c.Statement.(*ast.SetOperation)
		if !ok {
			continue
		}
		if !set.All {
			w.refuseGap("recursive CTE with UNION", "use UNION ALL and remove duplicates in the outer query", pos)
		}
		if w.to != dOracle || len(c.Columns) > 0 {
			continue
		}
		names, quotes, ok := outputNames(set)
		if !ok {
			w.refuseGap("recursive CTE without a column list", "write the column names after the CTE name", pos)
			continue
		}
		c.Columns, c.ColumnQuotes = names, quotes
	}
}

// outputNames returns the column names of a set operation, which are those of
// its first SELECT.
func outputNames(stmt ast.Statement) ([]string, []ast.NameQuote, bool) {
	for {
		set, ok := stmt.(*ast.SetOperation)
		if !ok {
			break
		}
		stmt = set.Left
	}
	s, ok := stmt.(*ast.SelectStatement)
	if !ok || len(s.Columns) == 0 {
		return nil, nil, false
	}
	names := make([]string, len(s.Columns))
	quotes := make([]ast.NameQuote, len(s.Columns))
	for i, col := range s.Columns {
		switch x := col.(type) {
		case *ast.AliasedExpression:
			names[i], quotes[i] = x.Alias, x.AliasQuote
		case *ast.Identifier:
			if x.Name == "*" {
				return nil, nil, false
			}
			names[i], quotes[i] = x.Name, x.Quotes
		default:
			return nil, nil, false
		}
	}
	return names, quotes, true
}

func isRow(e ast.Expression) bool {
	switch x := e.(type) {
	case *ast.TupleExpression:
		return len(x.Expressions) > 1
	case *ast.ParenthesizedExpression:
		return isRow(x.Expr)
	case *ast.FunctionCall:
		return strings.EqualFold(x.Name, "ROW")
	}
	return false
}

func (w *hazardWalk) gapCall(f *ast.FunctionCall, pos models.Location) {
	if f.Pos.Line > 0 {
		pos = f.Pos
	}
	name := strings.ToUpper(f.Name)
	if f.NameQuote != 0 && dateFunction(name) {
		return
	}
	w.gapHome(f, name, pos)
	refuse := func(hint string) { w.refuseGap(name+"()", hint, pos) }
	if len(f.WithinGroup) > 0 {
		percentile := name == "PERCENTILE_CONT" || name == "PERCENTILE_DISC"
		switch {
		case percentile && f.Over == nil && (w.to == dSQLServer || w.to == dMariaDB):
			w.refuseGap(name+"() WITHIN GROUP without OVER", "the target has it as a window function only: add OVER and select distinct rows", pos)
		case !percentile && w.to == dSQLServer && name != "STRING_AGG",
			!percentile && w.to == dMariaDB,
			name == "STRING_AGG" && w.to == dOracle:
			w.refuseGap(name+"() WITHIN GROUP", "use the target's string or array aggregate", pos)
		}
	}
	w.gapForms(f, name, pos)
	switch name {
	case "MEDIAN":
		if w.to == dMariaDB && f.Over == nil || w.to == dMySQL {
			refuse("number the rows with ROW_NUMBER() and average the middle ones")
		}
	case "RATIO_TO_REPORT":
		if mysqlFamily(w.to) {
			refuse("divide by SUM(x) OVER (...)")
		}
	case "SUMIF", "AVGIF", "MINIF", "MAXIF", "UNIQIF":
		// Over no matching rows ClickHouse gives 0 or the type's default,
		// where the CASE form gives NULL.
		if w.from == dClickHouse && w.to != dClickHouse {
			refuse("write the aggregate of CASE WHEN condition THEN value END and check the result for no matching rows")
		}
	case "DATABASE", "CURRENTDATABASE":
		if w.to == dSQLServer || w.to == dOracle && len(f.Arguments) == 0 {
			refuse("name the schema, or use the target's current-schema function")
		}
	case "JSON_OBJECT":
		if w.to == dSQLServer && len(f.Arguments) > 0 && w.from != dSQLServer {
			refuse("SQL Server 2022 writes JSON_OBJECT('key': value)")
		}
	case "ROW":
		if w.to == dSQLServer || w.to == dOracle {
			refuse("compare the columns one by one")
		}
	case "COUNT":
		if f.Distinct && (w.to == dSQLServer && len(f.Arguments) > 1 ||
			(w.to == dSQLServer || w.to == dOracle) && len(f.Arguments) == 1 && isRow(f.Arguments[0])) {
			w.refuseGap("COUNT(DISTINCT) of several columns", "count the rows of a SELECT DISTINCT subquery", pos)
		}
	}
}

func (w *hazardWalk) gapOperator(b *ast.BinaryExpression, pos models.Location) {
	if b.Pos.Line > 0 {
		pos = b.Pos
	}
	op := strings.ToUpper(b.Operator)
	if op == "REGEXP" || op == "RLIKE" {
		if w.to == dClickHouse {
			w.refuseGap(op+" operator", "use match(), and check its pattern and case rules", pos)
		}
		return
	}
	if (isRow(b.Left) || isRow(b.Right)) && w.to == dSQLServer {
		w.refuseGap("row value comparison", "compare the columns one by one", pos)
	}
}

func (w *hazardWalk) gapFrame(f *ast.WindowFrame, pos models.Location) {
	if strings.EqualFold(f.Exclude, "NO OTHERS") && w.to != dOracle {
		// It is the default, which every engine has without the words.
		f.Exclude = ""
	}
	others := mysqlFamily(w.to) || w.to == dSQLServer || w.to == dClickHouse
	if f.Exclude != "" && others {
		w.refuseGap("window frame EXCLUDE", "compute the excluded rows separately", pos)
	}
	if strings.EqualFold(f.Type, "GROUPS") && others {
		w.refuseGap("GROUPS window frame", "rank the peer groups with DENSE_RANK() and use RANGE over the rank", pos)
	}
}

func (w *hazardWalk) gapDMLWith(with *ast.WithClause, verb string, pos models.Location) {
	if with != nil && (w.to == dMariaDB || w.to == dOracle || w.to == dClickHouse) {
		w.refuseGap("WITH before "+verb, "move the query into a subquery of the WHERE clause", pos)
	}
}

func (w *hazardWalk) gapUpdate(s *ast.UpdateStatement, pos models.Location) {
	w.gapDMLWith(s.With, "UPDATE", pos)
	joined := len(s.From) > 0 || s.Extras != nil && (len(s.Extras.Tables) > 0 || len(s.Extras.Joins) > 0)
	if s.Alias != "" && !joined && (w.to == dSQLServer || w.to == dClickHouse) {
		w.refuseGap("UPDATE with a table alias", "name the table without an alias", pos)
	}
	for i := range s.Assignments {
		if isRow(s.Assignments[i].Column) && (mysqlFamily(w.to) || w.to == dSQLServer || w.to == dClickHouse) {
			w.refuseGap("UPDATE ... SET (a, b) = ...", "assign each column on its own", pos)
			break
		}
	}
	if len(s.Returning) > 0 && w.to == dMariaDB {
		w.refuseGap("UPDATE ... RETURNING", "select the rows in a separate statement", pos)
	}
}

func (w *hazardWalk) gapCreateTable(s *ast.CreateTableStatement, pos models.Location) {
	if w.to == dSQLServer && w.from != dSQLServer {
		if s.IfNotExists {
			w.refuseGap("CREATE TABLE IF NOT EXISTS", "test OBJECT_ID() before CREATE TABLE", pos)
		}
		if s.AsQuery != nil {
			w.refuseGap("CREATE TABLE ... AS SELECT", "use SELECT ... INTO, and check identity and constraints", pos)
		}
	}
	for i := range s.Columns {
		c := &s.Columns[i]
		for j := range c.Constraints {
			k := &c.Constraints[j]
			w.plainRestrict(k.References)
			if strings.EqualFold(k.Type, "COLLATE") {
				w.sqliteCollation(k.Value, pos)
			}
			if w.to == dClickHouse && w.from != dClickHouse {
				switch {
				case k.References != nil:
					w.refuseGap("FOREIGN KEY column", "ClickHouse has no foreign keys", pos)
				case k.Check != nil:
					w.refuseGap("column CHECK constraint", "declare a table CONSTRAINT ... CHECK", pos)
				case strings.EqualFold(k.Type, "COLLATE"):
					w.refuseGap("column COLLATE", "collate in ORDER BY", pos)
				}
			}
			if k.Expr != nil && (w.to == dSQLServer && w.from != dSQLServer || w.to == dClickHouse) &&
				strings.HasPrefix(strings.ToUpper(k.Type), "GENERATED") {
				w.refuseGap("GENERATED ALWAYS AS column", "SQL Server writes name AS (expr) [PERSISTED]; ClickHouse MATERIALIZED or ALIAS", pos)
			}
		}
		if w.to == dOracle && w.from != dOracle {
			defaultFirst(c)
		}
	}
	for i := range s.Constraints {
		c := &s.Constraints[i]
		w.plainRestrict(c.References)
		if w.to == dClickHouse && w.from != dClickHouse && c.References != nil {
			w.refuseGap("FOREIGN KEY constraint", "ClickHouse has no foreign keys", pos)
		}
	}
}

// plainRestrict writes ON DELETE | UPDATE RESTRICT for SQL Server and Oracle,
// which have no such word. Neither defers foreign keys by default, so NO
// ACTION, and Oracle's default without the clause, mean the same.
func (w *hazardWalk) plainRestrict(r *ast.ReferenceDefinition) {
	if r == nil || w.from == w.to {
		return
	}
	if w.to == dOracle && w.from != dOracle {
		// Oracle has ON DELETE CASCADE | SET NULL and nothing else.
		if u := strings.ToUpper(r.OnUpdate); u == "CASCADE" || strings.HasPrefix(u, "SET") {
			w.refuseGap("FOREIGN KEY ON UPDATE "+u, "Oracle has no ON UPDATE action; update the child rows in a trigger", models.Location{})
		} else {
			r.OnUpdate = ""
		}
		if strings.EqualFold(r.OnDelete, "SET DEFAULT") {
			w.refuseGap("FOREIGN KEY ON DELETE SET DEFAULT", "Oracle has CASCADE and SET NULL only", models.Location{})
		}
		if strings.EqualFold(r.OnDelete, "NO ACTION") {
			r.OnDelete = ""
		}
	}
	for _, action := range []*string{&r.OnDelete, &r.OnUpdate} {
		if !strings.EqualFold(*action, "RESTRICT") {
			continue
		}
		switch w.to {
		case dSQLServer:
			*action = "NO ACTION"
		case dOracle:
			*action = ""
		}
	}
}

// defaultFirst moves DEFAULT and identity clauses before the constraints,
// where Oracle's column definition has them.
func defaultFirst(c *ast.ColumnDef) {
	rank := func(k ast.ColumnConstraint) int {
		switch t := strings.ToUpper(k.Type); {
		case strings.Contains(t, "COLLAT"):
			return 0
		case t == "DEFAULT" || isIdentityGeneration(k.Type):
			return 1
		}
		return 2
	}
	slices.SortStableFunc(c.Constraints, func(a, b ast.ColumnConstraint) int { return rank(a) - rank(b) })
}

func (w *hazardWalk) gapCreateIndex(s *ast.CreateIndexStatement, pos models.Location) {
	if s.Where != nil && (mysqlFamily(w.to) || w.to == dOracle || w.to == dClickHouse) {
		w.refuseGap("partial index (CREATE INDEX ... WHERE)", "index the whole table, or index a generated expression", pos)
	}
	for i := range s.Columns {
		c := &s.Columns[i]
		if (c.NullsFirst || c.NullsLast) && (mysqlFamily(w.to) || w.to == dSQLServer || w.to == dOracle) {
			w.refuseGap("NULLS FIRST | LAST in an index", "leave the NULL order out", pos)
		}
		switch x := c.Expr.(type) {
		case nil, *ast.ParenthesizedExpression, *ast.Identifier:
			continue
		case *ast.FunctionCall:
			// name(10) is a MySQL prefix index, not a call.
			if mysqlFamily(w.from) && isPrefixKey(x) {
				if w.to == dSQLServer || w.to == dOracle {
					w.refuseGap("prefix index "+x.Name+"(n)", "index the whole column or a computed column", pos)
				}
				continue
			}
		}
		switch {
		case mysqlFamily(w.from):
		case w.to == dMySQL:
			// MySQL writes an expression key in its own parentheses.
			c.Expr = paren(c.Expr)
		case w.to == dMariaDB || w.to == dSQLServer:
			w.refuseGap("expression index", "add a generated (computed) column and index it", pos)
		}
	}
}

func isPrefixKey(f *ast.FunctionCall) bool {
	if len(f.Arguments) != 1 {
		return false
	}
	l, ok := f.Arguments[0].(*ast.LiteralValue)
	return ok && strings.EqualFold(l.Type, "int")
}

func (w *hazardWalk) gapDrop(s *ast.DropStatement, pos models.Location) {
	kind := strings.ToUpper(s.ObjectType)
	if kind == "INDEX" {
		if s.OnTable == "" && (mysqlFamily(w.to) || w.to == dSQLServer || w.to == dClickHouse) {
			w.refuseGap("DROP INDEX without ON table", "write DROP INDEX name ON table", pos)
		}
		if s.IfExists && w.to == dMySQL {
			w.refuseGap("DROP INDEX IF EXISTS", "check the catalog before dropping the index", pos)
		}
	}
	if strings.EqualFold(s.CascadeType, "CASCADE") && (w.to == dSQLServer || w.to == dClickHouse || w.to == dOracle) {
		w.refuseGap("DROP ... CASCADE", "drop the dependent objects first", pos)
	}
}

func (w *hazardWalk) gapUse(u *ast.UseStatement) {
	if !mysqlFamily(w.to) && w.to != dClickHouse && w.to != dSQLServer {
		return
	}
	words := sqlWords(u.Text)
	kind := u.ObjectKind
	if kind == "" && len(words) > 2 {
		kind = words[1]
	}
	switch {
	case kind != "" && kind != "DATABASE":
		w.refuseGap("USE "+kind, "the target's USE names a database only", u.Pos)
	case strings.Contains(u.Name, "."):
		w.refuseGap("USE database.schema", "name the database only", u.Pos)
	}
}

func (w *hazardWalk) gapTransaction(s *ast.TransactionStatement) {
	words := sqlWords(s.Text)
	if len(words) == 0 || words[0] != "BEGIN" {
		return
	}
	switch {
	case w.to == dOracle && w.from != dOracle:
		w.refuseGap("BEGIN transaction", "Oracle starts a transaction with the first statement; use SET TRANSACTION for its mode", s.Pos)
	case w.to == dSQLServer && w.from != dSQLServer && strings.Join(words, " ") != "BEGIN TRANSACTION":
		w.refuseGap(s.Text, "write BEGIN TRANSACTION and SET TRANSACTION ISOLATION LEVEL", s.Pos)
	case w.to == dClickHouse && strings.Join(words, " ") != "BEGIN TRANSACTION":
		w.refuseGap(s.Text, "ClickHouse has BEGIN TRANSACTION, and only as an experimental feature", s.Pos)
	}
}

func (w *hazardWalk) gapUtility(u *ast.UtilityStatement) {
	words := sqlWords(u.Text)
	if len(words) == 0 {
		return
	}
	w.gapMoreUtility(u, words)
	at := func(i int) string {
		if i < len(words) {
			return words[i]
		}
		return ""
	}
	refuse := func(construct, hint string) { w.refuseGap(construct, hint, u.Pos) }
	switch words[0] {
	case "SHOW":
		if w.from == dMariaDB && w.to == dMySQL && at(2) == "STATUS" && (at(1) == "MASTER" || at(1) == "SLAVE") {
			refuse("SHOW "+at(1)+" STATUS", "MySQL 8.4 writes SHOW BINARY LOG STATUS and SHOW REPLICA STATUS")
		}
	case "KILL":
		clickHouseForm := slices.Contains(words, "WHERE") || at(1) == "MUTATION"
		switch {
		case clickHouseForm && w.to != dClickHouse:
			refuse("ClickHouse KILL ... WHERE", "look up the id and use the target's KILL")
		case !clickHouseForm && w.to == dClickHouse:
			refuse("KILL id", "write KILL QUERY WHERE query_id = '...'")
		case at(1) == "QUERY" && w.to == dSQLServer:
			refuse("KILL QUERY", "SQL Server kills a session: KILL session_id")
		}
	case "OPTIMIZE":
		if w.from == dClickHouse && w.to != dClickHouse {
			refuse("ClickHouse OPTIMIZE TABLE", "use the target's maintenance command")
		}
	case "ANALYZE":
		switch {
		case mysqlFamily(w.to) && !mysqlFamily(w.from) && (at(1) != "TABLE" || len(words) != 3):
			refuse("this ANALYZE form", "write ANALYZE TABLE name")
		case w.to == dOracle && w.from != dOracle:
			refuse("ANALYZE", "gather statistics with DBMS_STATS")
		}
	case "RENAME":
		if at(1) == "TABLE" && (w.to == dOracle || w.to == dSQLServer) {
			refuse("RENAME TABLE", "Oracle writes ALTER TABLE a RENAME TO b; SQL Server uses sp_rename")
		}
	case "ATTACH":
		if w.to == dClickHouse {
			refuse("ATTACH DATABASE 'file'", "ClickHouse attaches its own databases only")
		}
	case "BACKUP":
		if at(1) == "STAGE" && w.to != dMariaDB {
			refuse("MariaDB BACKUP STAGE", "use the target's backup tools")
		}
	}
}
