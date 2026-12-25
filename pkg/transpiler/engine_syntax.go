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

// Clauses and operators the target engine rejects as a syntax error although
// its parser here accepts them (#1149). Checked on PostgreSQL 16 and 17, MySQL
// 8.4, MariaDB 11.8, SQLite 3.55, SQL Server 2019 and 2022, ClickHouse 26.12
// and Oracle 26ai (19c, the documented version, was not available).

// engineNode numbers the node types checkEngineSyntax looks at. The walk
// table of a struct type holds its number (structFlags.engine), so the other
// types cost one comparison per node and these one jump.
type engineNode uint8

const (
	engineNone engineNode = iota
	engineMerge
	engineMatchAgainst
	engineQuantified
	engineAnyAll
	engineNextValue
	engineAtTimeZone
	engineExtract
	engineTruncate
	engineRefreshView
	engineCreateMatView
	engineAlter
	engineAlterTableOp
	engineCreateTable
	engineCreateView
	engineDrop
	engineTableRef
	engineTableModifiers
	engineFunctionCall
	engineBinary
	engineInterval
	engineSetOperation
	engineCTE
	engineDefault
	engineUnary
	engineCast
	engineCollate
	engineFetch
	engineForClause
	engineOnConflict
	engineInsertDialect
	engineUpdate
	engineDelete
	engineReplace
	engineCreateIndex
	engineWindowFrame
)

var engineNodes = map[reflect.Type]engineNode{
	reflect.TypeFor[ast.MergeStatement]():                   engineMerge,
	reflect.TypeFor[ast.MatchAgainstExpression]():           engineMatchAgainst,
	reflect.TypeFor[ast.AnyExpression]():                    engineQuantified,
	reflect.TypeFor[ast.AllExpression]():                    engineQuantified,
	reflect.TypeFor[ast.AnyAllExpression]():                 engineAnyAll,
	reflect.TypeFor[ast.NextValueForExpression]():           engineNextValue,
	reflect.TypeFor[ast.AtTimeZoneExpression]():             engineAtTimeZone,
	reflect.TypeFor[ast.ExtractExpression]():                engineExtract,
	truncateType:                                            engineTruncate,
	reflect.TypeFor[ast.RefreshMaterializedViewStatement](): engineRefreshView,
	createMatViewT:                           engineCreateMatView,
	reflect.TypeFor[ast.AlterStatement]():    engineAlter,
	alterTableOpT:                            engineAlterTableOp,
	createTableT:                             engineCreateTable,
	createViewT:                              engineCreateView,
	dropType:                                 engineDrop,
	tableRefType:                             engineTableRef,
	reflect.TypeFor[ast.TableModifiers]():    engineTableModifiers,
	funcCallType:                             engineFunctionCall,
	binaryType:                               engineBinary,
	intervalType:                             engineInterval,
	setOpType:                                engineSetOperation,
	reflect.TypeFor[ast.CommonTableExpr]():   engineCTE,
	reflect.TypeFor[ast.DefaultExpr]():       engineDefault,
	reflect.TypeFor[ast.UnaryExpression]():   engineUnary,
	castType:                                 engineCast,
	reflect.TypeFor[ast.CollateExpression](): engineCollate,
	reflect.TypeFor[ast.FetchClause]():       engineFetch,
	reflect.TypeFor[ast.ForClause]():         engineForClause,
	reflect.TypeFor[ast.OnConflict]():        engineOnConflict,
	insertDialectT:                           engineInsertDialect,
	updateType:                               engineUpdate,
	deleteType:                               engineDelete,
	replaceType:                              engineReplace,
	createIndexT:                             engineCreateIndex,
	reflect.TypeFor[ast.WindowFrame]():       engineWindowFrame,
}

var (
	hzMerge = &hazard{name: "MERGE", accepts: []keywords.SQLDialect{dPostgres, dSQLServer, dOracle, dSnowflake},
		hint: "write an INSERT with the target's conflict clause, or separate UPDATE and INSERT statements"}
	hzMatchAgainst = &hazard{name: "MATCH ... AGAINST full-text search", accepts: []keywords.SQLDialect{dMySQL, dMariaDB},
		hint: "use the target's full-text search"}
	hzQuantified = &hazard{name: "ANY / SOME / ALL (subquery)", accepts: []keywords.SQLDialect{dPostgres, dMySQL, dMariaDB, dSQLServer, dOracle, dSnowflake, dClickHouse},
		hint: "use IN, EXISTS, or compare with MIN / MAX in a subquery"}
	hzLateral = &hazard{name: "LATERAL", accepts: []keywords.SQLDialect{dPostgres, dMySQL, dOracle, dSnowflake},
		hint: "use a correlated subquery or a window function"}
	hzTruncate = &hazard{name: "TRUNCATE TABLE", accepts: []keywords.SQLDialect{dPostgres, dMySQL, dMariaDB, dSQLServer, dOracle, dSnowflake, dClickHouse},
		hint: "use DELETE FROM without WHERE", manual: true}
	hzNextValue = &hazard{name: "NEXT VALUE FOR", accepts: []keywords.SQLDialect{dSQLServer, dMariaDB},
		hint: "use the target's sequence function"}
	hzAtTimeZone = &hazard{name: "AT TIME ZONE", accepts: []keywords.SQLDialect{dPostgres, dSQLServer, dOracle, dSnowflake, dClickHouse},
		hint: "use the target's time-zone function"}
	hzExtract = &hazard{name: "EXTRACT(field FROM value)", accepts: []keywords.SQLDialect{dPostgres, dMySQL, dMariaDB, dSQLServer, dOracle, dSnowflake, dClickHouse},
		hint: "use strftime()"}
	hzMatView = &hazard{name: "materialized view", accepts: []keywords.SQLDialect{dPostgres, dOracle, dSnowflake, dClickHouse}}
	hzRefresh = &hazard{name: "REFRESH MATERIALIZED VIEW", accepts: []keywords.SQLDialect{dPostgres},
		hint: "refresh it with the target's own command"}
	hzWithinGroup = &hazard{name: "WITHIN GROUP (ORDER BY ...)", accepts: []keywords.SQLDialect{dPostgres, dSQLServer, dOracle, dSnowflake, dMariaDB, dClickHouse}}
	hzKeep        = &hazard{name: "Oracle KEEP (DENSE_RANK FIRST | LAST)", accepts: []keywords.SQLDialect{dOracle},
		hint: "use a window function in a subquery"}
	hzNullTreatment = &hazard{name: "IGNORE NULLS / RESPECT NULLS", accepts: []keywords.SQLDialect{dSQLServer, dOracle, dSnowflake, dClickHouse}}
	hzTableFunc     = &hazard{name: "TABLE(function)", accepts: []keywords.SQLDialect{dOracle, dSnowflake},
		hint: "call the function in FROM without TABLE()"}
	hzDMLInCTE = &hazard{name: "INSERT / UPDATE / DELETE inside WITH", accepts: []keywords.SQLDialect{dPostgres},
		hint: "run the statements separately in one transaction"}
	hzSearchCycle = &hazard{name: "recursive CTE SEARCH / CYCLE clause", accepts: []keywords.SQLDialect{dPostgres, dOracle}}
)

// checkEngineSyntax checks one node of the target-side walk.
func (w *hazardWalk) checkEngineSyntax(n engineNode, v reflect.Value, pos models.Location) {
	switch n {
	case engineMerge:
		if m := addr[ast.MergeStatement](v); m != nil {
			w.checkMerge(m, pos)
		}
	case engineMatchAgainst:
		w.requireChecked(hzMatchAgainst, pos)
	case engineQuantified:
		w.requireChecked(hzQuantified, pos)
	case engineNextValue:
		w.requireChecked(hzNextValue, pos)
	case engineAtTimeZone:
		w.requireChecked(hzAtTimeZone, pos)
	case engineExtract:
		w.requireChecked(hzExtract, pos)
	case engineTruncate:
		w.requireChecked(hzTruncate, pos)
		if s := addr[ast.TruncateStatement](v); s != nil && s.Storage != "" {
			w.requireChecked(hzTruncateStorage, pos)
		}
	case engineRefreshView:
		w.requireChecked(hzRefresh, pos)
	case engineCreateMatView:
		w.requireChecked(hzMatView, pos)
		if s := addr[ast.CreateMaterializedViewStatement](v); s != nil && s.ViewExtras.Refresh != "" {
			w.requireChecked(hzRefreshOptions, pos)
		}
	case engineAlter:
		if s := addr[ast.AlterStatement](v); s != nil {
			w.checkAlterStatement(s, pos)
		}
	case engineAlterTableOp:
		if op := addr[ast.AlterTableOperation](v); op != nil {
			w.checkAlterSyntax(op, pos)
		}
	case engineCreateTable:
		if s := addr[ast.CreateTableStatement](v); s != nil {
			w.checkCreateTableSyntax(s, pos)
		}
	case engineCreateView:
		if s := addr[ast.CreateViewStatement](v); s != nil {
			w.checkCreateViewSyntax(s, pos)
		}
	case engineDrop:
		if s := addr[ast.DropStatement](v); s != nil {
			w.checkDropSyntax(s, pos)
		}
	case engineTableRef:
		if r := addr[ast.TableReference](v); r != nil {
			if r.Lateral {
				w.requireChecked(hzLateral, pos)
			}
			if f := r.TableFunc; f != nil && f.NameQuote == 0 && strings.EqualFold(f.Name, "TABLE") {
				w.requireChecked(hzTableFunc, pos)
			}
			if w.to == dSQLite && r.ColumnAliases != nil && len(r.ColumnAliases.Names) > 0 {
				w.syntaxError("column names after a table alias", "name the columns inside the subquery", pos)
			}
		}
	case engineTableModifiers:
		if m := addr[ast.TableModifiers](v); m != nil && m.TableSample != nil {
			w.checkTableSample(m.TableSample, pos)
		}
	case engineFunctionCall:
		if f := addr[ast.FunctionCall](v); f != nil {
			w.checkCallSyntax(f, pos)
		}
	case engineBinary:
		if b := addr[ast.BinaryExpression](v); b != nil {
			w.checkOperatorSyntax(b, pos)
		}
	case engineInterval:
		if iv := addr[ast.IntervalExpression](v); iv != nil {
			w.checkIntervalSyntax(iv, pos)
		}
	case engineSetOperation:
		if s := addr[ast.SetOperation](v); s != nil && s.All && w.to == dSQLite && !strings.EqualFold(s.Operator, "UNION") {
			w.syntaxError(s.Operator+" ALL", "SQLite has "+s.Operator+" without ALL only", s.Pos)
		}
	case engineCTE:
		if c := addr[ast.CommonTableExpr](v); c != nil {
			switch c.Statement.(type) {
			case *ast.InsertStatement, *ast.UpdateStatement, *ast.DeleteStatement, *ast.MergeStatement:
				w.requireChecked(hzDMLInCTE, pos)
			}
			if c.Search != nil || c.Cycle != nil {
				w.requireChecked(hzSearchCycle, pos)
			}
		}
	case engineWindowFrame:
		// MySQL reads RANGE BETWEEN INTERVAL ...; MariaDB, which it shares
		// the parser with here, reads a number there only, and SQL Server
		// neither (Msg 4194).
		f := addr[ast.WindowFrame](v)
		if w.to == dSQLServer && offsetRange(f) {
			w.syntaxError("RANGE window frame with an offset",
				"SQL Server ranges take UNBOUNDED and CURRENT ROW only; use ROWS, or a correlated subquery", pos)
		}
		if f != nil && w.to == dMariaDB && intervalFrame(f) {
			w.syntaxError("window frame with an INTERVAL bound", "MariaDB window ranges take numbers only; use a correlated subquery", pos)
		}
	default:
		w.checkEngineForms(n, v, pos)
	}
}

// intervalFrame reports whether a bound of the window frame f is an interval.
func intervalFrame(f *ast.WindowFrame) bool {
	is := func(b *ast.WindowFrameBound) bool {
		if b == nil {
			return false
		}
		_, ok := b.Value.(*ast.IntervalExpression)
		return ok
	}
	return is(&f.Start) || is(f.End)
}

// syntaxError records a refusal for a target with a support table.
func (w *hazardWalk) syntaxError(construct, hint string, pos models.Location) {
	if !w.checksTarget() {
		return
	}
	w.found = append(w.found, &UnsupportedConstructError{Construct: construct, Pos: pos, Target: w.to, Hint: hint})
}

// lateSyntaxError is syntaxError for a refusal that names a whole action: it
// is reported only when no check names the part of it the target rejects.
func (w *hazardWalk) lateSyntaxError(construct, hint string, pos models.Location) {
	if w.checksTarget() {
		w.late = append(w.late, &UnsupportedConstructError{Construct: construct, Pos: pos, Target: w.to, Hint: hint})
	}
}

// checkMerge refuses MERGE where the target has none, and the parts of it
// only some engines read. SQL Server's WHEN NOT MATCHED BY TARGET is written
// as the standard WHEN NOT MATCHED, which means the same.
func (w *hazardWalk) checkMerge(m *ast.MergeStatement, pos models.Location) {
	w.requireChecked(hzMerge, pos)
	if !w.checksTarget() || !hzMerge.allows(w.to) {
		return
	}
	// Oracle requires the parentheses around the ON condition (ORA-00969).
	if _, ok := m.OnCondition.(*ast.ParenthesizedExpression); !ok && w.to == dOracle && m.OnCondition != nil {
		m.OnCondition = &ast.ParenthesizedExpression{Expr: m.OnCondition}
	}
	if w.to != dPostgres {
		w.dropMergeNothing(m, pos)
		if len(m.Returning) > 0 {
			w.syntaxError("MERGE ... RETURNING", "read the changed rows in a separate query", pos)
		}
	}
	target := m.TargetAlias
	if target == "" && m.TargetTable.NameQuote == 0 {
		target = m.TargetTable.Name
	}
	for _, c := range m.WhenClauses {
		if c == nil || c.Action == nil {
			continue
		}
		if w.to == dPostgres {
			unqualifyMergeTargets(c.Action, target)
		}
		if w.to != dSQLServer && c.Type == "NOT_MATCHED_BY_TARGET" {
			c.Type = "NOT_MATCHED"
		}
		if c.Type == "NOT_MATCHED_BY_SOURCE" && w.to == dOracle {
			w.syntaxError("MERGE ... WHEN NOT MATCHED BY SOURCE", "delete or update those rows in a separate statement", pos)
		} else if w.to == dOracle {
			w.oracleMergeClause(m, c, pos)
		}
		if w.to != dOracle && (c.Action.Where != nil || c.Action.DeleteWhere != nil) {
			w.syntaxError("Oracle MERGE action with WHERE", "move the condition to WHEN [NOT] MATCHED AND ...", pos)
		}
	}
}

// dropMergeNothing removes the WHEN ... THEN DO NOTHING clauses of m, which
// only PostgreSQL has. Rows no clause takes are left alone anyway, so the last
// clause of its kind can go; an earlier one keeps its rows from the clauses
// after it, and is refused.
func (w *hazardWalk) dropMergeNothing(m *ast.MergeStatement, pos models.Location) {
	isNothing := func(c *ast.MergeWhenClause) bool {
		return c != nil && c.Action != nil && c.Action.ActionType == "DO NOTHING"
	}
	if !slices.ContainsFunc(m.WhenClauses, isNothing) {
		return
	}
	last := map[string]bool{} // kinds with a clause that acts, from the end
	var kept []*ast.MergeWhenClause
	for _, c := range slices.Backward(m.WhenClauses) {
		if isNothing(c) && !last[mergeKind(c)] {
			continue
		}
		if isNothing(c) {
			w.syntaxError("MERGE ... THEN DO NOTHING before another action", "add the opposite condition to the clauses after it", pos)
			return
		}
		if c != nil {
			last[mergeKind(c)] = true
		}
		kept = append(kept, c)
	}
	if len(kept) == 0 {
		w.syntaxError("MERGE with DO NOTHING only", "remove the statement", pos)
		return
	}
	slices.Reverse(kept)
	m.WhenClauses = kept
}

// mergeKind is the kind of rows a WHEN clause takes. NOT MATCHED BY TARGET is
// the long form of NOT MATCHED.
func mergeKind(c *ast.MergeWhenClause) string {
	if c.Type == "NOT_MATCHED_BY_TARGET" {
		return "NOT_MATCHED"
	}
	return c.Type
}

// oracleMergeClause fits clause c of m to Oracle, which reads one WHEN MATCHED
// and one WHEN NOT MATCHED, has no AND after them (ORA-02000) and puts the
// condition in a WHERE after the action. DELETE there only follows an UPDATE
// of the same rows and sees the updated values, so it is not a translation of
// WHEN MATCHED AND ... THEN DELETE.
func (w *hazardWalk) oracleMergeClause(m *ast.MergeStatement, c *ast.MergeWhenClause, pos models.Location) {
	same := 0
	for _, o := range m.WhenClauses {
		if o != nil && mergeKind(o) == mergeKind(c) {
			same++
		}
	}
	a := c.Action
	switch {
	case a.ActionType == "DELETE":
		w.syntaxError("MERGE ... THEN DELETE", "delete those rows in a separate statement", pos)
	case same > 1:
		w.syntaxError("MERGE with several WHEN clauses of one kind", "use CASE in one UPDATE, or separate statements", pos)
	case a.DefaultValues:
		w.syntaxError("MERGE ... INSERT DEFAULT VALUES", "list the columns with DEFAULT as each value", pos)
	case c.Condition != nil && a.Where == nil && a.DeleteWhere == nil:
		a.Where, c.Condition = c.Condition, nil
	}
}

// unqualifyMergeTargets writes UPDATE SET t.a = 1 as SET a = 1 for
// PostgreSQL, which reads t.a there as field a of a column t. A SET target
// is always a column of the MERGE target, so the two mean the same.
func unqualifyMergeTargets(a *ast.MergeAction, target string) {
	for i := range a.SetClauses {
		c := &a.SetClauses[i]
		if c.ColumnQuote != 0 || c.ColumnDots() != 0 {
			continue
		}
		if q, col, ok := strings.Cut(c.Column, "."); ok && target != "" && strings.EqualFold(q, target) && !strings.Contains(col, ".") {
			c.Column = col
		}
	}
}

// checkAlterStatement checks what an ALTER TABLE says outside its actions.
func (w *hazardWalk) checkAlterStatement(s *ast.AlterStatement, pos models.Location) {
	if s.Type != ast.AlterTypeTable {
		return
	}
	if len(s.Operations) > 1 && w.to == dSQLite {
		w.syntaxError("ALTER TABLE with several actions", "write one ALTER TABLE statement for each action", pos)
	}
	if s.IfExists && w.to != dPostgres && w.to != dMariaDB && w.to != dSQLServer && w.to != dOracle {
		w.syntaxError("ALTER TABLE IF EXISTS", "", pos)
	}
}

// checkAlterSyntax checks one ALTER TABLE action.
func (w *hazardWalk) checkAlterSyntax(op *ast.AlterTableOperation, pos models.Location) {
	switch w.to {
	case dSQLite:
		w.checkSQLiteAlter(op, pos)
	case dPostgres:
		w.checkPostgresAlter(op, pos)
	}
}

// checkSQLiteAlter allows what SQLite's ALTER TABLE has: RENAME TO, RENAME
// COLUMN, ADD COLUMN, DROP COLUMN and, since 3.53, CHECK constraints and SET
// or DROP NOT NULL.
func (w *hazardWalk) checkSQLiteAlter(op *ast.AlterTableOperation, pos models.Location) {
	const rebuild = "create a new table with the wanted definition and copy the rows"
	switch op.Type {
	case ast.RenameTable, ast.RenameColumn:
	case ast.AddColumn:
		if op.Parenthesized || len(op.ColumnDefs) > 1 {
			w.syntaxError("ALTER TABLE ADD of several columns", "write one ALTER TABLE ... ADD COLUMN statement for each column", pos)
		}
		if op.IfNotExists {
			w.syntaxError("ALTER TABLE ADD COLUMN IF NOT EXISTS", "", pos)
		}
		if op.ColumnPosition != nil {
			w.syntaxError("ALTER TABLE ADD COLUMN ... FIRST | AFTER", "SQLite adds columns at the end", pos)
		}
	case ast.DropColumn:
		if op.IfExists || len(op.ExtraNames) > 0 || op.CascadeDrops || op.Restrict {
			w.syntaxError("ALTER TABLE DROP COLUMN with IF EXISTS, CASCADE or several columns",
				"write plain DROP COLUMN statements, one for each column", pos)
		}
	case ast.AddConstraint:
		if c := op.Constraint; c == nil || !strings.EqualFold(c.Type, "CHECK") || op.ConstraintSuffix != "" {
			w.syntaxError("ALTER TABLE ADD constraint", rebuild, pos)
		}
	case ast.DropConstraint:
		if op.IfExists || op.ConstraintKind != "" || op.CascadeDrops {
			w.syntaxError("ALTER TABLE DROP constraint", rebuild, pos)
		}
	case ast.AddIndex:
		w.syntaxError("ALTER TABLE ADD INDEX", "use CREATE INDEX", pos)
	case ast.DropIndex:
		w.syntaxError("ALTER TABLE DROP INDEX", "use DROP INDEX", pos)
	case ast.AlterColumn:
		// SQLite 3.53 added SET NOT NULL and DROP NOT NULL.
		if a := op.AlterColumnOp; a == nil || *a != ast.AlterColumnSetNotNull && *a != ast.AlterColumnDropNotNull {
			w.syntaxError("this ALTER TABLE ALTER COLUMN action", rebuild, pos)
		}
	default:
		w.lateSyntaxError("this ALTER TABLE action", rebuild, pos)
	}
}

// checkPostgresAlter refuses the actions PostgreSQL spells differently.
func (w *hazardWalk) checkPostgresAlter(op *ast.AlterTableOperation, pos models.Location) {
	switch op.Type {
	case ast.AddColumn:
		if op.Parenthesized || len(op.ColumnDefs) > 1 {
			w.syntaxError("ALTER TABLE ADD of a column list", "write ADD COLUMN for each column", pos)
		}
		if op.ColumnPosition != nil {
			w.syntaxError("ALTER TABLE ADD COLUMN ... FIRST | AFTER", "PostgreSQL adds columns at the end", pos)
		}
	case ast.AddConstraint:
		if op.Clustering != "" {
			w.syntaxError("SQL Server "+op.Clustering+" constraint", "", pos)
		}
	case ast.DropConstraint:
		if op.ConstraintKind != "" {
			w.syntaxError("ALTER TABLE DROP "+op.ConstraintKind, "drop the constraint by its name", pos)
		}
	case ast.AlterColumn:
		if op.ColumnDef != nil {
			w.syntaxError("ALTER COLUMN with a new column definition", "write ALTER COLUMN ... TYPE and SET / DROP NOT NULL", pos)
		}
	case ast.AddIndex:
		w.syntaxError("ALTER TABLE ADD INDEX", "use CREATE INDEX", pos)
	case ast.DropIndex:
		w.syntaxError("ALTER TABLE DROP INDEX", "use DROP INDEX", pos)
	case ast.ChangeColumn, ast.ModifyColumn:
		w.syntaxError("ALTER TABLE CHANGE / MODIFY COLUMN", "write ALTER COLUMN ... TYPE and RENAME COLUMN", pos)
	case ast.AddProjection, ast.ClearProjection, ast.DropProjection, ast.MaterializeProjection, ast.UpdateMutation, ast.DeleteMutation:
		w.syntaxError("this ClickHouse ALTER TABLE action", "", pos)
	case ast.AlterTableOther:
		w.lateSyntaxError(strings.TrimSpace(dialectName(w.from)+" ALTER TABLE "+op.Keyword), "this action is engine-specific", pos)
	}
}

func (w *hazardWalk) checkCreateTableSyntax(s *ast.CreateTableStatement, pos models.Location) {
	if s.OrReplace && w.to != dMariaDB && w.to != dClickHouse {
		w.syntaxError("CREATE OR REPLACE TABLE", "write DROP TABLE IF EXISTS before CREATE TABLE", pos)
	}
	if s.Like != "" && !mysqlFamily(w.to) {
		hint := "write the column definitions"
		if w.to == dPostgres {
			hint = "PostgreSQL writes CREATE TABLE t (LIKE source INCLUDING ALL); choose what to copy"
		}
		w.syntaxError("CREATE TABLE ... LIKE", hint, pos)
	}
	for i := range s.Columns {
		c := &s.Columns[i]
		for j := range c.Constraints {
			k := &c.Constraints[j]
			switch {
			case strings.EqualFold(k.Keyword, "VIRTUAL") && k.Expr != nil && w.to == dPostgres:
				// PostgreSQL 18 has VIRTUAL; 17 and older read STORED only.
				w.syntaxError("VIRTUAL generated column", "use STORED, which PostgreSQL computes when the row is written", pos)
			case isIdentityGeneration(k.Type) && w.to == dSQLite:
				w.syntaxError("GENERATED ... AS IDENTITY column", "use INTEGER PRIMARY KEY AUTOINCREMENT", pos)
			}
		}
	}
}

func (w *hazardWalk) checkCreateViewSyntax(s *ast.CreateViewStatement, pos models.Location) {
	switch {
	case s.OrReplace && (w.to == dSQLite || w.to == dSQLServer):
		w.syntaxError("CREATE OR REPLACE VIEW", "write DROP VIEW IF EXISTS before CREATE VIEW (SQL Server also has CREATE OR ALTER VIEW)", pos)
	case s.OrAlter && w.to != dSQLServer:
		w.syntaxError("CREATE OR ALTER VIEW", "write CREATE OR REPLACE VIEW where the target has it", pos)
	}
	if s.IfNotExists && w.to != dSQLite && w.to != dMariaDB && w.to != dClickHouse && w.to != dOracle {
		w.syntaxError("CREATE VIEW IF NOT EXISTS", "", pos)
	}
	if s.ReadOnly && w.to != dOracle {
		w.syntaxError("Oracle view WITH READ ONLY", "use the target's privileges", pos)
	}
	for _, m := range strings.Fields(strings.ToUpper(s.Modifiers)) {
		if m == "SECURE" || m == "FORCE" {
			w.syntaxError("CREATE "+strings.ToUpper(s.Modifiers)+" VIEW", "", pos)
			break
		}
	}
}

func (w *hazardWalk) checkDropSyntax(s *ast.DropStatement, pos models.Location) {
	if s.OnTable != "" && !mysqlFamily(w.to) && w.to != dSQLServer && w.to != dClickHouse {
		w.syntaxError("DROP INDEX ... ON table", "the target drops an index by its schema-wide name: DROP INDEX name", pos)
	}
	if len(s.Names) > 1 && (w.to == dSQLite || w.to == dOracle) {
		w.syntaxError("DROP of several objects", "write one DROP statement for each object", pos)
	}
	if s.CascadeType != "" && w.to == dSQLite {
		w.syntaxError("DROP ... "+strings.ToUpper(s.CascadeType), "", pos)
	}
	if strings.EqualFold(s.CascadeType, "CASCADE CONSTRAINTS") && w.to != dOracle || s.Purge && w.to != dOracle {
		w.syntaxError("Oracle DROP TABLE ... CASCADE CONSTRAINTS / PURGE", "", pos)
	}
	if strings.EqualFold(s.ObjectType, "MATERIALIZED VIEW") {
		w.requireChecked(hzMatView, pos)
	}
}

// checkTableSample refuses table sampling for engines without it, and the
// forms PostgreSQL does not read: it needs a method and a bare percentage.
func (w *hazardWalk) checkTableSample(s *ast.TableSampleClause, pos models.Location) {
	switch w.to {
	case dMySQL, dMariaDB, dSQLite:
		w.syntaxError("TABLESAMPLE / SAMPLE", "select rows with ORDER BY a random value and LIMIT", pos)
	case dPostgres:
		if !strings.EqualFold(s.Keyword, "TABLESAMPLE") || s.Method == "" || s.Unit != "" {
			w.syntaxError(s.Keyword+" without a PostgreSQL sampling method", "write TABLESAMPLE BERNOULLI (percent) or SYSTEM (percent)", pos)
		}
	}
}

func (w *hazardWalk) checkCallSyntax(f *ast.FunctionCall, pos models.Location) {
	if f.Pos.Line > 0 {
		pos = f.Pos
	}
	if x := f.Extras; x != nil && x.Keep != nil {
		w.requireChecked(hzKeep, pos)
	}
	w.checkCallName(f, pos)
	if f.NullTreatment != "" {
		w.requireChecked(hzNullTreatment, pos)
	}
	if len(f.WithinGroup) > 0 {
		w.requireChecked(hzWithinGroup, pos)
	}
	// SQL Server (error 10752) and Oracle (ORA-03097) reject a frame on these
	// functions, and MariaDB (error 4017) on all but LAG and LEAD. The engines
	// that read one ignore it.
	if f.Over != nil && f.Over.FrameClause != nil && ignoresFrame(f.Name) && (w.to == dMariaDB || w.to == dSQLServer || w.to == dOracle) {
		f.Over.FrameClause = nil
	}
	if w.to == dSQLite {
		for _, a := range f.Arguments {
			if k, ok := a.(*ast.KeywordArgument); ok && k != nil && !k.Comma {
				w.syntaxError(strings.ToUpper(f.Name)+"(... "+k.Keyword+" ...)",
					"SQLite functions take comma-separated arguments", pos)
				return
			}
		}
	}
}

// checkOperatorSyntax checks operators spelled with a word.
func (w *hazardWalk) checkOperatorSyntax(b *ast.BinaryExpression, pos models.Location) {
	if b.Pos.Line > 0 {
		pos = b.Pos
	}
	op := strings.ToUpper(b.Operator)
	switch op {
	case "REGEXP", "RLIKE":
		// SQLite reads REGEXP (the application supplies the function).
		if w.to == dPostgres || w.to == dSQLServer || w.to == dOracle || w.to == dSQLite && op == "RLIKE" {
			w.syntaxError(op+" operator", "use the target's regular-expression operator or function, and check its case rules", pos)
		}
	case "LIKE ANY", "LIKE ALL", "ILIKE ANY", "ILIKE ALL":
		w.syntaxError(op+" (list)", "write one LIKE for each pattern, joined with OR or AND", pos)
	case "SIMILAR TO":
		// ClickHouse matches the same patterns (checked on 26.12).
		if w.to != dPostgres && w.to != dClickHouse {
			w.syntaxError("SIMILAR TO", "use the target's regular-expression function", pos)
		}
	}
}

// checkIntervalSyntax refuses the intervals intervalSpellingStep (rules)
// could not write in the target's spelling.
func (w *hazardWalk) checkIntervalSyntax(iv *ast.IntervalExpression, pos models.Location) {
	const hint = "write one INTERVAL with a whole number for each unit"
	switch {
	case w.to == dPostgres && (iv.ValueExpr != nil || strings.Contains(iv.Qualifier, "_")):
		w.syntaxError("INTERVAL with an unquoted value or a MySQL compound unit", hint, pos)
	case mysqlFamily(w.to) && iv.ValueExpr == nil && iv.Qualifier == "":
		w.syntaxError("INTERVAL string without a separate unit", hint, pos)
	}
}
