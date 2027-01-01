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
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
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
	enginePipeQuery
	engineColumnMatch
	engineMatchRecognize
	engineColumnConstraint
	engineTableConstraint
	enginePartitionDefinition
	engineInsert
	engineKeywordArgument
	engineDMLTarget
	engineSelectInto
	engineSQLServerSelectAssignment
	engineSQLServerGraphMatch
	engineOutputInto
	engineConversationTimer
	engineCopyInto
)

var engineNodes = map[reflect.Type]engineNode{
	reflect.TypeFor[ast.ColumnConstraint]():           engineColumnConstraint,
	reflect.TypeFor[ast.TableConstraint]():            engineTableConstraint,
	reflect.TypeFor[ast.PartitionDefinition]():        enginePartitionDefinition,
	reflect.TypeFor[ast.InsertStatement]():            engineInsert,
	reflect.TypeFor[ast.KeywordArgument]():            engineKeywordArgument,
	reflect.TypeFor[ast.DMLTargetFields]():            engineDMLTarget,
	reflect.TypeFor[ast.SelectInto]():                 engineSelectInto,
	reflect.TypeFor[ast.SQLServerSelectAssignment]():  engineSQLServerSelectAssignment,
	reflect.TypeFor[ast.SQLServerGraphMatch]():        engineSQLServerGraphMatch,
	reflect.TypeFor[ast.OutputInto]():                 engineOutputInto,
	reflect.TypeFor[ast.ConversationTimerStatement](): engineConversationTimer,
	reflect.TypeFor[ast.CopyIntoStatement]():          engineCopyInto,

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
	reflect.TypeFor[ast.PipeQuery]():         enginePipeQuery,
	reflect.TypeFor[ast.SetColumnMatch]():    engineColumnMatch,

	reflect.TypeFor[ast.MatchRecognizeClause](): engineMatchRecognize,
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
	hzPipe = &hazard{name: "BigQuery pipe syntax (|>)", accepts: []keywords.SQLDialect{dBigQuery},
		hint: "write the steps as a SELECT with subqueries or common table expressions"}
	hzSearchCycle = &hazard{name: "recursive CTE SEARCH / CYCLE clause", accepts: []keywords.SQLDialect{dPostgres, dOracle}}
)

// administrativeRefusal names an engine-specific statement before any rewrite
// can interpret words in its verbatim text as portable syntax.
func administrativeRefusal(u *ast.UtilityStatement, from, to keywords.SQLDialect) error {
	if !u.Unchecked && pgFamily(from) && pgFamily(to) {
		switch u.Kind {
		case "ALTER GROUP":
			return nil
		case "CREATE GROUP":
			if plain, _ := plainObject(u.Text); plain {
				return nil
			}
		case "DECLARE":
			words := sqlWords(u.Text)
			if len(words) >= 5 && words[2] == "CURSOR" && words[3] == "FOR" {
				return nil
			}
		case "DROP GROUP":
			if from == dRedshift {
				return nil
			}
			if plain, guarded := plainObject(u.Text); plain && !guarded {
				return nil
			}
		}
	}
	if !u.Unchecked && mysqlFamily(from) && mysqlFamily(to) {
		switch u.Kind {
		case "ALTER PROCEDURE", "ALTER FUNCTION":
			return nil
		case "ALTER EVENT":
			if to == dMySQL || !slices.Contains(sqlWords(u.Text), "REPLICA") {
				return nil
			}
		}
	}
	return &UnsupportedConstructError{Construct: u.Kind, Pos: u.Pos, Target: to}
}

// administrativeVendorCandidate limits the SQL prefilter to statement types
// that can carry the structured administrative options.
func administrativeVendorCandidate(stmt ast.Statement, from keywords.SQLDialect) bool {
	switch from {
	case dRedshift:
		switch s := stmt.(type) {
		case *ast.RefreshMaterializedViewStatement:
			return s.DependencyMode != ast.RefreshDefault
		case *ast.DatashareStatement:
			return s.IfExists || s.Verb == "DESC"
		}
	case dSnowflake:
		switch s := stmt.(type) {
		case *ast.DescribeStatement:
			return s.Details != nil || s.ObjectKind == "TRANSACTION"
		case *ast.TruncateStatement:
			return s.MaterializedView
		}
	case dOracle:
		if s, ok := stmt.(*ast.AlterStatement); ok {
			for _, op := range s.Operations {
				if o, ok := op.(*ast.AlterTableOperation); ok && o.Oracle != nil {
					return true
				}
			}
		}
	case dMySQL, dMariaDB:
		switch s := stmt.(type) {
		case *ast.ExplainStatement:
			return s.ConnectionID != nil
		case *ast.SignalStatement:
			return s.Resignal
		}
	}
	return false
}

func administrativeVendorConstruct(node ast.Node, from, to keywords.SQLDialect) string {
	switch from {
	case dRedshift:
		switch s := node.(type) {
		case *ast.RefreshMaterializedViewStatement:
			if mode := s.DependencyMode.String(); mode != "" {
				return s.TokenLiteral() + " " + mode
			}
		case *ast.DatashareStatement:
			if s.IfExists {
				return "DROP DATASHARE IF EXISTS"
			}
			if s.Verb == "DESC" {
				return "DESC DATASHARE"
			}
		}
	case dSnowflake:
		switch s := node.(type) {
		case *ast.DescribeStatement:
			if s.Details != nil || s.ObjectKind == "TRANSACTION" {
				return s.Prefix()
			}
		case *ast.TruncateStatement:
			if s.MaterializedView {
				return s.TokenLiteral()
			}
		}
	case dOracle:
		if op, ok := node.(*ast.AlterTableOperation); ok && op.Oracle != nil {
			switch op.Type {
			case ast.AlterInMemory:
				if len(op.Oracle.InMemory) != 0 && op.Oracle.InMemory[0].Disabled {
					return "ALTER TABLE NO INMEMORY"
				}
				return "ALTER TABLE INMEMORY"
			case ast.AlterFlashbackArchive:
				if op.Oracle.NoFlashbackArchive {
					return "ALTER TABLE NO FLASHBACK ARCHIVE"
				}
				return "ALTER TABLE FLASHBACK ARCHIVE"
			}
		}
	case dMySQL, dMariaDB:
		switch s := node.(type) {
		case *ast.ExplainStatement:
			if s.ConnectionID != nil && (!mysqlFamily(to) || to == dMariaDB && s.ConnectionFormat != "JSON") {
				return s.Keyword + " FOR CONNECTION"
			}
		case *ast.SignalStatement:
			if s.Resignal && !mysqlFamily(to) {
				return "RESIGNAL"
			}
		}
	}
	return ""
}

// checkOpenSourceSyntax covers forms with no cross-engine rewrite, including
// targets that have no general support table. Keep this in the existing walk
// so ordinary queries need no additional traversal.
func (w *hazardWalk) checkOpenSourceSyntax(n engineNode, v reflect.Value, pos models.Location) {
	refuse := func(name string) {
		w.found = append(w.found, &UnsupportedConstructError{Construct: name, Target: w.to, Pos: pos})
	}
	checkKey := func(kind, keyword string, r *ast.ReferenceDefinition, tail *ast.ConstraintTail) {
		if w.to == dPostgres {
			return
		}
		if keyword == "NULLS NOT DISTINCT" || keyword == "NULLS DISTINCT" {
			refuse("UNIQUE " + keyword)
		}
		if r != nil && len(r.DeleteColumns) > 0 {
			refuse("ON DELETE " + r.OnDelete + " (columns)")
		}
		if kind == "CHECK" && tail != nil && tail.NotValid {
			refuse("constraint NOT VALID")
		}
	}
	switch n {
	case engineColumnConstraint:
		if c := addr[ast.ColumnConstraint](v); c != nil {
			checkKey(c.Type, c.Keyword, c.References, c.Tail)
			switch {
			case c.Type == "COMPRESSION" && w.to != dPostgres:
				refuse("column COMPRESSION")
			case c.Type == "COMPRESSED" && w.to != dMariaDB:
				refuse("COMPRESSED column")
			case c.Keyword == "VIRTUAL" && c.Expr != nil && w.from == dPostgres && !mysqlFamily(w.to) && w.to != dSQLite && w.to != dOracle:
				refuse("VIRTUAL generated column")
			}
		}
	case engineTableConstraint:
		if c := addr[ast.TableConstraint](v); c != nil {
			checkKey(c.Type, c.Keyword, c.References, c.Tail)
			if c.Cluster != "" && w.from == dSQLServer && mysqlFamily(w.to) {
				// MySQL reads UNIQUE NONCLUSTERED (a) as an index of that name.
				w.found = append(w.found, &UnsupportedConstructError{Construct: "SQL Server " + c.Cluster + " constraint", Target: w.to, Pos: pos, Hint: "leave the word out"})
			}
			if c.Exclude != nil && w.to != dPostgres {
				refuse("EXCLUDE constraint")
			}
			if c.Type == "VECTOR" && w.to != dMariaDB {
				refuse("VECTOR INDEX")
			}
			// MariaDB names an application-time period. PostgreSQL names a range.
			if w.from != w.to && slices.Contains(c.ColumnSuffix, "WITHOUT OVERLAPS") {
				refuse("WITHOUT OVERLAPS")
			}
		}
	case engineAlterTableOp:
		op := addr[ast.AlterTableOperation](v)
		// MySQL ADD CHECK (...) [NOT] ENFORCED. Other engines with the words
		// take them for keys only, or not at all.
		if op != nil && op.Constraint != nil && op.Constraint.Type == "CHECK" && w.from == dMySQL && w.to != dMySQL && w.to != dGeneric {
			state := strings.ToUpper(op.ConstraintSuffix)
			if t := op.Constraint.Tail; t != nil && t.State != "" {
				state = t.State
			}
			if strings.Contains(state, "ENFORCED") {
				refuse("CHECK constraint " + state)
			}
		}
		// gapAlter already names NOT VALID on targets with a support table,
		// except SQLite, where it stops at the unsupported ADD action.
		if (!w.checksTarget() || w.to == dSQLite) && op != nil && op.Constraint != nil &&
			op.Constraint.Type == "CHECK" && strings.Contains(strings.ToUpper(op.ConstraintSuffix), "NOT VALID") {
			refuse("constraint NOT VALID")
		}
	case engineCreateTable:
		if c := addr[ast.CreateTableStatement](v); c != nil {
			if c.OfType != "" && w.to != dPostgres {
				refuse("CREATE TABLE OF")
			}
			if c.AsConflict != "" && !mysqlFamily(w.to) {
				refuse("CREATE TABLE " + c.AsConflict + " AS SELECT")
			}
		}
	case engineCreateView:
		if c := addr[ast.CreateViewStatement](v); c != nil && w.from == dPostgres && len(c.Options) > 0 {
			refuse("CREATE VIEW WITH (options)")
		}
	case enginePartitionDefinition:
		if d := addr[ast.PartitionDefinition](v); d != nil && d.Engine != ast.PartitionEngineDefault && !mysqlFamily(w.to) {
			refuse("PARTITION ENGINE")
		}
	case engineCast:
		if c := addr[ast.CastExpression](v); c != nil && c.Array && w.to != dMySQL {
			refuse("CAST AS ... ARRAY")
		} else if c != nil && c.Safe && w.from == dBigQuery && w.to == dClickHouse {
			w.syntaxError("SAFE_CAST", "use accurateCastOrNull with the target's type name", pos)
		}
	case engineTableModifiers:
		if m := addr[ast.TableModifiers](v); m != nil && len(m.RowsFrom) > 0 && w.to == dClickHouse {
			// ClickHouse reads ROWS FROM (...) as a table named rows.
			w.syntaxError("ROWS FROM", "join the generated rows by ordinality", pos)
		}
		if m := addr[ast.TableModifiers](v); m != nil && m.Group != nil && m.Group.ODBC && !dialect.Dialect(w.to).ODBCEscapes() {
			refuse("{ OJ ... } outer join")
		}
	case engineTableRef:
		if w.to == dPostgres {
			return
		}
		if r := addr[ast.TableReference](v); r != nil && r.ColumnAliases != nil && r.ColumnAliases.UsingAlias != "" {
			refuse("JOIN USING (...) AS")
		}
	case engineKeywordArgument:
		if k := addr[ast.KeywordArgument](v); k != nil && k.Keyword == "VARIADIC" && w.to != dPostgres {
			refuse("VARIADIC argument")
		}
	case engineFunctionCall:
		if w.from == dBigQuery && w.to == dClickHouse {
			if f := addr[ast.FunctionCall](v); f != nil && f.NameQuote == 0 && strings.EqualFold(f.Name, "STRUCT") {
				w.syntaxError("STRUCT()", "use tuple() and read the fields by position", pos)
			}
		}
		if w.from != dMariaDB && w.from != dPostgres {
			return
		}
		if f := addr[ast.FunctionCall](v); f != nil {
			if w.from == dMariaDB && f.Extras != nil && f.Extras.Limit != nil {
				refuse(f.Name + " LIMIT")
			}
			if w.from == dPostgres && f.Extras != nil && len(f.Extras.Tail) > 0 && (strings.EqualFold(f.Name, "JSON_OBJECT") || strings.EqualFold(f.Name, "JSON_ARRAY") || strings.EqualFold(f.Name, "JSON")) {
				refuse(f.Name + " constructor options")
			} else if w.from == dPostgres && f.NameQuote == 0 && strings.EqualFold(f.Name, "JSON") && w.to != dSQLite && w.to != dOracle {
				refuse("JSON() constructor")
			}
		}
	case engineInterval:
		if iv := addr[ast.IntervalExpression](v); iv != nil && iv.Precision != "" && w.to != dPostgres {
			refuse("INTERVAL(precision)")
		}
	case engineInsertDialect:
		if x := addr[ast.InsertDialectFields](v); x != nil {
			if len(x.MoreConflicts) > 0 && w.to != dSQLite {
				refuse("multiple ON CONFLICT clauses")
			}
			if len(x.ReturningAliases) > 0 && w.to != dPostgres {
				refuse("RETURNING WITH")
			}
		}
	case engineDMLTarget:
		if x := addr[ast.DMLTargetFields](v); x != nil {
			if len(x.ReturningAliases) > 0 && w.to != dPostgres {
				refuse("RETURNING WITH")
			}
			if x.IndexedBy != "" && w.to != dSQLite {
				refuse("DELETE INDEXED BY")
			}
		}
	case engineMerge:
		if m := addr[ast.MergeStatement](v); m != nil && len(m.ReturningAliases) > 0 && w.to != dPostgres {
			refuse("RETURNING WITH")
		}
	case engineInsert:
		if i := addr[ast.InsertStatement](v); i != nil && w.from == dPostgres {
			for _, col := range i.Columns {
				if name := postgresAssignmentForm(col); name != "" {
					refuse(name)
				}
			}
		}
	}
}

// PostgreSQL dotted assignment targets are fields even when a column
// name matches the table name. Inspect tuple elements without recursing
// into arbitrary (possibly cyclic) expression trees.
func postgresAssignmentForm(e ast.Expression) string {
	if tuple, ok := e.(*ast.TupleExpression); ok && tuple != nil {
		for _, item := range tuple.Expressions {
			if name := postgresTargetPart(item); name != "" {
				return name
			}
		}
		return ""
	}
	return postgresTargetPart(e)
}

func postgresTargetPart(e ast.Expression) string {
	switch x := e.(type) {
	case *ast.Identifier:
		if x != nil && x.Table != "" {
			return "composite field assignment target"
		}
	case *ast.ArraySubscriptExpression, *ast.ArraySliceExpression:
		return "array subscript assignment target"
	case *ast.FieldAccessExpression:
		return "composite field assignment target"
	}
	return ""
}

// clickHouseStatementSyntax names statement clauses that have no other
// target spelling. The vendor walk checks them before any rewrites.
func clickHouseStatementSyntax(n ast.Node) string {
	switch s := n.(type) {
	case *ast.CreateWorkloadStatement, *ast.CreateResourceStatement, *ast.ClickHouseExecuteAsStatement:
		return n.TokenLiteral()
	case *ast.AlterRoleOperation:
		if s.ClickHouse != nil {
			if len(s.ClickHouse.Changes) > 0 {
				return "ALTER ROLE SETTINGS"
			}
			return "ClickHouse ALTER ROLE"
		}
	case *ast.InsertStatement:
		if clickHouseQueryHasSettings(s.Query) {
			return "ClickHouse query SETTINGS"
		}
	case *ast.DropStatement:
		if len(s.Settings) > 0 {
			return "DROP SETTINGS"
		}
		if len(s.ParameterizedNames) > 0 {
			return "DROP identifier parameter"
		}
		if s.NoDelay {
			return "DROP NO DELAY"
		}
		if s.OutputFormat != nil {
			return "DROP FORMAT"
		}
	case *ast.AlterStatement:
		if len(s.Settings) > 0 {
			return "ALTER TABLE SETTINGS"
		}
		if s.OutputFormat != nil {
			return "ALTER TABLE FORMAT"
		}
	case *ast.AlterTableOperation:
		if x := s.ClickHouse; x != nil {
			name := "ALTER TABLE "
			if x.Column != nil && x.Command != ast.CHDropNestedColumn {
				name += "MODIFY COLUMN "
			}
			return name + x.Command.SQL(x.PluralSettings)
		}
		if s.ColumnDef != nil && s.ColumnDef.NamePath {
			if s.Type == ast.ModifyColumn {
				return "ALTER TABLE MODIFY COLUMN Nested column path"
			}
			return "ALTER TABLE ADD COLUMN Nested column path"
		}
		if s.ColumnPosition != nil && s.ColumnPosition.AfterPath != nil {
			return "ALTER TABLE AFTER Nested column path"
		}
		if s.ActionParens {
			return "parenthesized ALTER TABLE action"
		}
		if s.PartitionMode == ast.CHPartitionID {
			return "ALTER TABLE IN PARTITION ID"
		}
	case *ast.DeleteStatement:
		if s.Extras != nil && s.Extras.ClickHouseDelete != nil {
			opts := s.Extras.ClickHouseDelete
			if len(opts.Settings) > 0 {
				return "DELETE SETTINGS"
			}
			if opts.OnCluster != nil {
				return "DELETE ON CLUSTER"
			}
			if opts.PartitionExpr != nil || opts.PartitionMode == ast.CHPartitionAll {
				return "DELETE IN PARTITION"
			}
		}
	case *ast.CreateTableStatement:
		if ch := s.ClickHouse; ch != nil {
			switch {
			case ch.Name != nil:
				return "CREATE TABLE identifier parameter"
			case ch.Empty:
				return "CREATE TABLE EMPTY AS"
			case ch.AsFunction != nil:
				return "CREATE TABLE AS table function"
			case ch.ImplicitSchema:
				return "CREATE TABLE with implicit TimeSeries schema"
			case ch.TrailingComma:
				return "CREATE TABLE trailing column comma"
			}
		}
		if s.Engine != nil && s.Engine.StorageOrder != nil {
			if len(s.Engine.StorageOrder.Keys) == 0 {
				return "CREATE TABLE ORDER BY ()"
			}
			return "CREATE TABLE storage ORDER BY keys"
		}
	case *ast.ClickHouseProjection:
		if len(s.Settings) > 0 {
			return "PROJECTION WITH SETTINGS"
		}
	case *ast.SetOperation:
		if s.Tail != nil && (len(s.Tail.Settings) > 0 || s.Tail.OutputFormat != "") {
			return "SETTINGS or FORMAT after a set operation"
		}
	case *ast.ColumnConstraint:
		if s.Type == "STATISTICS" {
			return "column STATISTICS"
		}
	case *ast.CreateViewStatement:
		if len(s.QuerySettings) > 0 || clickHouseQueryHasSettings(s.Query) {
			return "ClickHouse query SETTINGS"
		}
	case *ast.CreateMaterializedViewStatement:
		if len(s.QuerySettings) > 0 || clickHouseQueryHasSettings(s.Query) {
			return "ClickHouse query SETTINGS"
		}
	case *ast.DescribeStatement:
		if len(s.Settings) > 0 {
			return "DESCRIBE SETTINGS"
		}
		if s.OutputFormat != nil {
			return "DESCRIBE FORMAT"
		}
	}
	return ""
}

func clickHouseQueryHasSettings(stmt ast.Statement) bool {
	for {
		switch q := stmt.(type) {
		case *ast.SelectStatement:
			return len(q.Settings) > 0
		case *ast.SetOperation:
			if q.Tail != nil && len(q.Tail.Settings) > 0 {
				return true
			}
			stmt = q.Right
		default:
			return false
		}
	}
}

// checkEngineSyntax checks one node of the target-side walk.
func (w *hazardWalk) checkEngineSyntax(n engineNode, v reflect.Value, pos models.Location) {
	switch n {
	case enginePipeQuery:
		if w.from == dClickHouse {
			// The ClickHouse source walk checks whether its steps can be
			// written in the target dialect.
			return
		}
		if w.to == dClickHouse {
			if q := addr[ast.PipeQuery](v); q != nil {
				if name := clickHousePipeTargetSyntax(q); name != "" {
					w.syntaxError(name, "", pos)
				}
			}
			return
		}
		w.require(hzPipe, pos)
	case engineColumnMatch:
		if w.from != w.to {
			w.found = append(w.found, setByNameRefusal(pos, w.to))
		}
	case engineMatchRecognize:
		if w.from != w.to && w.from == dBigQuery {
			w.found = append(w.found, matchRecognizeRefusal(pos, w.to))
		}
	case engineMerge:
		if m := addr[ast.MergeStatement](v); m != nil {
			w.mergeSource = &m.SourceTable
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
		if s := addr[ast.CreateMaterializedViewStatement](v); s != nil && w.from == dRedshift && w.to != dRedshift {
			for i := range s.Options {
				w.found = append(w.found, &UnsupportedConstructError{Construct: "Redshift materialized view " + s.Options[i].Name, Pos: pos,
					Target: w.to, Hint: "leave it out and use the target's own refresh and storage settings"})
			}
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
			w.checkPivot(r, pos)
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
		if m := addr[ast.TableModifiers](v); m != nil {
			if m.TableSample != nil {
				w.checkTableSample(m.TableSample, pos)
			}
			if w.to == dPostgres && mysqlFamily(w.from) && commaJoinGroup(m.Group) {
				w.syntaxError("parenthesized table list", "use explicit CROSS JOIN inside the parentheses and check the scope of each ON clause", pos)
			}
		}
	case engineFunctionCall:
		if f := addr[ast.FunctionCall](v); f != nil {
			w.checkCallSyntax(f, pos)
		}
	case engineBinary:
		if b := addr[ast.BinaryExpression](v); b != nil {
			w.checkNamedOperator(b, pos)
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
			if w.to == dPostgres && w.from == dOracle && c.Cycle != nil && c.Cycle.Using == "" {
				w.syntaxError("Oracle CYCLE without USING", "choose a unique path column for USING and check the recursive query's output columns", c.Cycle.Pos)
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

// clickHouseQueryExpressionSyntax checks forms that look like ordinary aliases
// or rows once the source dialect is taken away.
func clickHouseQueryExpressionSyntax(n ast.Node, to keywords.SQLDialect) string {
	switch e := n.(type) {
	case *ast.FunctionSettingsArgument:
		return "ClickHouse table function SETTINGS argument"
	case *ast.JSONArrayPathExpression:
		return "ClickHouse JSON [] path access"
	case *ast.WithFillClause:
		if e.Staleness != nil {
			return "ClickHouse WITH FILL STALENESS"
		}
	case *ast.AliasedExpression:
		if e.Nested {
			return "ClickHouse AS alias inside an expression"
		}
	case *ast.TupleExpression:
		if e.EmptyLiteral {
			return "ClickHouse empty tuple literal"
		}
		if e.Single && to != keywords.DialectDuckDB {
			return "ClickHouse single-element tuple literal"
		}
		if e.TrailingComma {
			return "ClickHouse tuple trailing comma"
		}
	}
	return ""
}

// A comma before the first explicit JOIN adds a table. A later comma is
// recorded on the join itself. Explicit joins can stay parenthesized.
func commaJoinGroup(g *ast.JoinGroup) bool {
	if g == nil {
		return false
	}
	if len(g.Tables) > 1 {
		return true
	}
	for i := range g.Joins {
		if g.Joins[i].Comma {
			return true
		}
	}
	return false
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

// Oracle permits an explicit length unit inside a character type's
// parentheses. The column type contains no constraints.
func oracleLengthUnit(typ string) bool {
	name, args, ok := strings.Cut(typ, "(")
	if !ok {
		return false
	}
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "CHAR", "NCHAR", "VARCHAR", "VARCHAR2", "NVARCHAR2":
		fields := strings.Fields(strings.TrimSuffix(args, ")"))
		return len(fields) == 2 && (strings.EqualFold(fields[1], "CHAR") || strings.EqualFold(fields[1], "BYTE"))
	}
	return false
}

// checkPostgresColumnType runs after the type rewrites, so e.g. a TINYINT(1)
// already translated to BOOLEAN passes unchanged.
func (w *hazardWalk) checkPostgresColumnType(typ string, pos models.Location) {
	switch w.from {
	case dMySQL, dMariaDB:
		if name, _, width := strings.Cut(typ, "("); width {
			switch strings.ToUpper(strings.TrimSpace(name)) {
			case "INT", "INTEGER", "SMALLINT", "BIGINT":
				w.syntaxError("integer display width", "choose a PostgreSQL integer type without a display width", pos)
			}
		}
	case dOracle:
		if oracleLengthUnit(typ) {
			w.syntaxError("Oracle character length unit", "choose a character limit or enforce a byte limit with a check constraint", pos)
		}
	case dSQLite:
		if strings.HasSuffix(strings.ToUpper(typ), " UNSIGNED") {
			w.syntaxError("UNSIGNED column type", "choose a signed type with sufficient range and check the allowed values", pos)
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

// Both CREATE TABLE and ALTER TABLE ADD carry column definitions.
func (w *hazardWalk) checkSQLiteColumn(c *ast.ColumnDef, pos models.Location) {
	for i := range c.Constraints {
		k := &c.Constraints[i]
		if k.Expr != nil && strings.EqualFold(k.Keyword, "PERSISTENT") {
			w.syntaxError("PERSISTENT generated column", "use STORED with a deterministic expression when creating the table, or rebuild a populated table to add the column", pos)
		}
		// SQLite needs parentheses here. Adding them cannot guarantee the
		// same function or cast semantics. Prefer more specific refusals.
		switch k.Default.(type) {
		case *ast.FunctionCall, *ast.CastExpression, *ast.BinaryExpression:
			w.lateSyntaxError("unparenthesized DEFAULT expression", "use a literal or a parenthesized constant expression supported by SQLite", pos)
		}
	}

	switch w.from {
	case dMySQL, dMariaDB:
		if name, _, ok := strings.Cut(c.Type, "("); ok && strings.EqualFold(strings.TrimSpace(name), "ENUM") {
			w.lateSyntaxError("ENUM column", "use TEXT with a CHECK constraint and review ordering and collation", pos)
		}
	case dOracle:
		if oracleLengthUnit(c.Type) {
			w.lateSyntaxError("Oracle character length unit", "use TEXT with an explicit CHECK on the character or byte length", pos)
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
	if f.NullTreatment != "" && !(w.to == dMySQL && f.NullTreatment == "RESPECT NULLS" &&
		f.Extras != nil && f.Extras.NthValueFrom == ast.NthValueFirst) {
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
			if sqliteQualifiedStar(a) {
				w.syntaxError("qualified star in a function argument", "pass explicit columns or construct a JSON object from the required fields", pos)
				return
			}
			if k, ok := a.(*ast.KeywordArgument); ok && k != nil && !k.Comma {
				hint := "SQLite functions take comma-separated arguments"
				if (w.from == dMySQL || w.from == dMariaDB) && strings.EqualFold(f.Name, "TRIM") {
					hint = "SQLite TRIM always returns text; trim one literal character from a string literal, or from CAST(value AS CHAR) when the value is text"
				}
				w.syntaxError(strings.ToUpper(f.Name)+"(... "+k.Keyword+" ...)", hint, pos)
				return
			}
		}
	}
}

// Parentheses do not turn a qualified star into a scalar argument.
// Bound the walk even for cyclic trees. Only the last name part matters.
func sqliteQualifiedStar(arg ast.Expression) bool {
	for range parser.MaxRecursionDepth {
		p, ok := arg.(*ast.ParenthesizedExpression)
		if !ok || p == nil {
			break
		}
		arg = p.Expr
	}
	id, ok := arg.(*ast.Identifier)
	return ok && id != nil && id.Table != "" && id.Name == "*" && !id.Quoted && !id.Quotes.Part(0)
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

// warehouseCheckNeeded covers the targets with only grouping rules. Other
// engines already run the target walk. The screen only skips statements
// that cannot contain any of the source-specific forms below.
func warehouseCheckNeeded(sql string, from, to keywords.SQLDialect) bool {
	if from == to || (to != dBigQuery && to != dRedshift) {
		return false
	}
	switch from {
	case dOracle, dMariaDB:
		return to == dRedshift && containsFold(sql, "connect")
	case dSnowflake:
		return strings.ContainsAny(sql, "{>") || strings.Count(sql, ".") >= 2 ||
			containsFold(sql, "connect") || containsFold(sql, "merge") ||
			containsFold(sql, "construct") || containsFold(sql, "semantic") ||
			containsFold(sql, "create") || containsFold(sql, "alter") ||
			containsFold(sql, "desc") || containsFold(sql, "comment") || containsFold(sql, "procedure")
	case dRedshift:
		return strings.ContainsAny(sql, "#]") || containsFold(sql, "at") ||
			containsFold(sql, "unpivot") || containsFold(sql, "approximate") ||
			containsFold(sql, "merge") || containsFold(sql, "minus") ||
			containsFold(sql, "alter") || containsFold(sql, "create") ||
			containsFold(sql, "cancel") || containsFold(sql, "use") || containsFold(sql, "policy")
	}
	return false
}

// checkWarehouseSyntax runs on the same target walk as checkEngineSyntax.
// Inspect the actual node, since many of these words are legal aliases.
func (w *hazardWalk) checkWarehouseSyntax(node any, pos models.Location) {
	if w.from == w.to {
		return
	}
	var name string
	switch x := node.(type) {
	case *ast.FlowStatement:
		name = "Snowflake flow operator ->>"
	case *ast.AnonymousProcedureStatement:
		name = "Snowflake WITH ... AS PROCEDURE"
	case *ast.CommentStatement:
		name = "COMMENT IF EXISTS ON"
	case *ast.DescribeStatement:
		if x.Source != nil {
			name = "DESC RESULT"
		}
	case *ast.ObjectLiteral:
		if x.Wildcard != nil {
			name = "Snowflake object wildcard {*}"
		}
	case *ast.LambdaParameter:
		name = "Snowflake typed lambda parameter"
	case *ast.FunctionCall:
		switch {
		case x.Extras != nil && x.Extras.Approximate && strings.EqualFold(x.Name, "PERCENTILE_DISC"):
			name = "Redshift APPROXIMATE PERCENTILE_DISC"
		case strings.EqualFold(x.Name, "OBJECT_CONSTRUCT") && len(x.Arguments) > 0:
			if _, ok := x.Arguments[0].(*ast.StarExpression); ok {
				name = "Snowflake OBJECT_CONSTRUCT(* EXCLUDE)"
			}
		}
	case *ast.SelectStatement:
		if x.ConnectBy != nil && w.to == dBigQuery {
			name = "CONNECT BY / START WITH"
		}
		if w.from == dRedshift && x.Extras != nil && x.Extras.Into != nil && strings.HasPrefix(x.Extras.Into.Table, "#") && w.to != dSQLServer {
			name = "Redshift SELECT INTO #temporary table"
		}
	case *ast.FieldAccessExpression:
		if w.from == dRedshift && x.Bare {
			name = "Redshift SUPER navigation"
		}
	case *ast.SetOperation:
		if x.Minus && w.from == dRedshift && w.to != dOracle && w.to != dSnowflake {
			name = "Redshift MINUS"
		}
	case *ast.InsertStatement:
		var q ast.NameQuote
		if x.Extras != nil {
			q = x.Extras.TableNameQuote
		}
		name = w.warehouseObject(x.TableName, q, x.TableNameDots())
	case *ast.UpdateStatement:
		name = w.warehouseObject(x.TableName, x.TableNameQuote, x.TableNameDots())
	case *ast.DeleteStatement:
		name = w.warehouseObject(x.TableName, x.TableNameQuote, x.TableNameDots())
	case *ast.AlterStatement:
		name = w.warehouseObject(x.Name, x.NameQuote, x.NameDots())
	case *ast.DropStatement:
		for i, n := range x.Names {
			if name = w.warehouseObject(n, quoteAt(x.NameQuotes, i), x.NameDots(i)); name != "" {
				break
			}
		}
	case *ast.TruncateStatement:
		for i, n := range x.Tables {
			if name = w.warehouseObject(n, quoteAt(x.TableQuotes, i), x.TableDots(i)); name != "" {
				break
			}
		}
	case *ast.TableReference:
		switch {
		case w.from == dSnowflake && x.TableFunc != nil && strings.EqualFold(x.Name, "SEMANTIC_VIEW"):
			name = "Snowflake SEMANTIC_VIEW"
		case x.Modifiers != nil && x.Modifiers.UnpivotObject:
			name = "Redshift UNPIVOT object AT"
		case x.Modifiers != nil && x.Modifiers.WithOffset != nil && x.Modifiers.WithOffset.At:
			name = "Redshift array iteration AT"
		default:
			name = w.warehouseObject(x.Name, x.NameQuote, x.NameDots())
		}
	case *ast.CreateIndexStatement:
		name = w.warehouseObject(x.Table, x.TableQuote, x.TableDots())
	case *ast.MergeStatement:
		if x.RemoveDuplicates {
			name = "Redshift MERGE REMOVE DUPLICATES"
		}
		for _, cl := range x.WhenClauses {
			if cl != nil && cl.Action != nil && cl.Action.AllColumns {
				name = "Snowflake MERGE " + cl.Action.ActionType + " ALL BY NAME"
				break
			}
		}
	case *ast.CreateTableStatement:
		switch {
		case x.OrAlter:
			name = "Snowflake CREATE OR ALTER TABLE"
		case x.UsingTemplate:
			name = "Snowflake CREATE TABLE USING TEMPLATE"
		case x.RowAccess != nil:
			name = "Snowflake ROW ACCESS POLICY"
		case x.Tags != nil:
			name = "Snowflake " + x.Tags.Type
		default:
			name = w.warehouseObject(x.Name, x.NameQuote, x.NameDots())
		}
	case *ast.ColumnConstraint:
		if x.Type == "WITH MASKING POLICY" || x.Type == "WITH TAG" || x.Type == "MASKING POLICY" || x.Type == "TAG" {
			name = "Snowflake column " + x.Type
		}
	case *ast.CreateViewStatement:
		name = w.warehouseObject(x.Name, x.NameQuote, x.NameDots())
		switch {
		case x.RowAccess != nil:
			name = "Snowflake ROW ACCESS POLICY"
		case x.Tags != nil:
			name = "Snowflake " + x.Tags.Type
		case len(x.ColumnPolicies) > 0:
			for i := range x.Columns {
				if policies := x.ColumnPolicies[i]; len(policies) > 0 {
					name = "Snowflake view column " + policies[0].Type
					break
				}
			}
		case len(x.ColumnComments) > 0:
			name = "Snowflake view column COMMENT"
		default:
			for _, o := range x.Options {
				if o.Name == "COPY GRANTS" {
					name = "Snowflake view COPY GRANTS"
				}
			}
		}
	case *ast.AlterTableOperation:
		switch {
		case x.Encoding != "":
			name = "Redshift ALTER COLUMN ENCODE"
		case x.Type == ast.AddExternalPartition:
			name = "Redshift ADD PARTITION LOCATION"
		case x.Keyword == "ROW LEVEL SECURITY ON" || x.Keyword == "ROW LEVEL SECURITY OFF":
			name = "Redshift ROW LEVEL SECURITY"
		case x.Keyword == "DROP CLUSTERING KEY" || x.Keyword == "SUSPEND RECLUSTER" || x.Keyword == "RESUME RECLUSTER":
			name = "Snowflake " + x.Keyword
		case w.from == dSnowflake && x.Type == ast.AddColumn && len(x.ColumnDefs) > 1 && !x.Parenthesized:
			name = "Snowflake ADD COLUMN with multiple columns"
		}
	case *ast.RedshiftPolicyStatement:
		name = "Redshift " + x.TokenLiteral() + " " + x.Kind + " POLICY"
	case *ast.DatashareStatement:
		name = "Redshift " + x.Verb + " DATASHARE"
	case *ast.CancelStatement:
		name = "Redshift CANCEL"
	case *ast.CreateGroupStatement:
		name = "Redshift CREATE GROUP"
	case *ast.UseStatement:
		if w.from == dRedshift && !mysqlFamily(w.to) && w.to != dSQLServer && w.to != dSnowflake && w.to != dClickHouse {
			name = "Redshift USE"
		}
	}
	if name != "" {
		w.found = append(w.found, &UnsupportedConstructError{Construct: name, Pos: pos, Target: w.to})
	}
}

// warehouseObject checks names in both table references and DDL/DML targets.
// Quoted names can contain literal dots or a leading hash in any dialect.
func (w *hazardWalk) warehouseObject(name string, q ast.NameQuote, dots ast.NameDots) string {
	if w.to == dSQLServer {
		return ""
	}
	if w.from == dSnowflake && dots == 0 && !q.WholeFor(name) && strings.Contains(name, "..") {
		return "Snowflake database..table"
	}
	if w.from == dSQLServer && w.to == dSnowflake && dots == 0 && !q.WholeFor(name) && strings.Contains(name, "..") {
		return "SQL Server database..table" // the caller's default schema, in Snowflake PUBLIC
	}
	if w.from == dRedshift && strings.HasPrefix(name, "#") && !q.Part(0) {
		return "Redshift #temporary table"
	}
	return ""
}

// snowflakeCoverageSyntax checks source forms before any retargeting can
// change their spelling or remove a clause.
func snowflakeCoverageSyntax(n ast.Node, to keywords.SQLDialect) string {
	switch s := n.(type) {
	case *ast.BinaryExpression:
		if s.Extras != nil && s.Extras.Escape != nil {
			switch op := strings.ToUpper(s.Operator); op {
			case "LIKE ANY", "LIKE ALL", "ILIKE ANY", "ILIKE ALL":
				return op + " ESCAPE"
			}
		}
	case *ast.TimeTravelClause:
		if s.Kind == "END" {
			return "CHANGES ... END"
		}
	case *ast.CastExpression:
		switch s.ObjectFields {
		case ast.CastRenameFields:
			return "CAST ... RENAME FIELDS"
		case ast.CastAddFields:
			return "CAST ... ADD FIELDS"
		}
	case *ast.SnowflakeIdentityOptions:
		return "IDENTITY START WITH / INCREMENT BY"
	case *ast.ColumnDef:
		if s.IfNotExists {
			return "ADD COLUMN with per-column IF NOT EXISTS"
		}
	case *ast.ColumnConstraint:
		if s.Type == "REFERENCES" && s.Keyword == "FOREIGN KEY" && !dialect.Dialect(to).SupportsInlineForeignKey() {
			return "inline FOREIGN KEY REFERENCES"
		}
	case *ast.CreateMaterializedViewStatement:
		if s.CopyGrantsBeforeColumns {
			return "COPY GRANTS before materialized view columns"
		}
	case *ast.CreateTableStatement:
		for _, option := range s.Options {
			if option.Name == "COPY TAGS" {
				return "CREATE TABLE LIKE ... COPY TAGS"
			}
		}
	case *ast.CreateSemanticViewStatement:
		return "CREATE SEMANTIC VIEW"
	case *ast.SnowflakeShowTablesStatement:
		return "Snowflake SHOW TABLES clauses"
	case *ast.StageLocation:
		return "Snowflake stage reference"
	case *ast.ModelMethodCall:
		return "Snowflake model method (!)"
	case *ast.ObjectLiteral:
		switch star := s.Wildcard.(type) {
		case *ast.Identifier:
			if star.Table != "" {
				return "Snowflake qualified object wildcard"
			}
		case *ast.ObjectWildcardExclusion:
			return "Snowflake object wildcard filter"
		case *ast.StarExpression:
			if star.Ilike != nil {
				return "Snowflake object wildcard filter"
			}
		}
	case *ast.FunctionCall:
		if s.Extras != nil && s.Extras.DynamicIdentifier {
			return "IDENTIFIER(...)(...)"
		}
		if s.Extras != nil && s.Extras.NamedObjectBinding {
			return strings.ToUpper(s.Name) + "(:name)"
		}
	}
	return ""
}

// checkHierarchy sets the scope for pseudo-columns in the current SELECT.
// A nested SELECT starts its own scope, even in a hierarchical query.
func (w *hazardWalk) checkHierarchy(s *ast.SelectStatement) bool {
	if s == nil || s.ConnectBy == nil {
		return false
	}
	if s.ConnectBy.NoCycle {
		w.found = append(w.found, &UnsupportedConstructError{Construct: "CONNECT BY NOCYCLE", Pos: s.ConnectBy.Pos, Target: w.to})
	}
	return true
}

func (w *hazardWalk) checkHierarchyColumn(id *ast.Identifier) {
	if id == nil || id.Table != "" || id.Quoted || id.QuoteStyle != 0 || id.Quotes.Part(0) {
		return
	}
	if strings.EqualFold(id.Name, "CONNECT_BY_ISLEAF") || strings.EqualFold(id.Name, "CONNECT_BY_ISCYCLE") {
		w.found = append(w.found, &UnsupportedConstructError{Construct: strings.ToUpper(id.Name), Pos: id.Pos, Target: w.to})
	}
}

// postgresSymbolSyntax checks the source spelling before any bitwise
// rewrites, including when the target has no operator support table.
func postgresSymbolSyntax(n ast.Node, to keywords.SQLDialect) string {
	if b, ok := n.(*ast.BinaryExpression); ok && b.CustomOp == nil {
		if to == dRedshift && likeOperator(b) {
			return ""
		}
		switch b.Operator {
		case "~~", "~~*", "!~~", "!~~*", "?-", "?-|", "?||", "?#":
			return "PostgreSQL " + b.Operator + " operator"
		}
	}
	return ""
}

// likeOperator writes a plain a ~~ b, which means a LIKE b, with the word.
func likeOperator(b *ast.BinaryExpression) bool {
	op, not := strings.CutPrefix(b.Operator, "!")
	if op != "~~" && op != "~~*" || b.Not {
		return false
	}
	for _, e := range [...]ast.Expression{b.Left, b.Right} {
		switch e.(type) {
		case *ast.Identifier, *ast.LiteralValue, *ast.FunctionCall, *ast.ParenthesizedExpression:
		default:
			return false
		}
	}
	b.Operator, b.Not = "LIKE", not
	if op == "~~*" {
		b.Operator = "ILIKE"
	}
	return true
}

// Check these before rewrites that can discard distribution, the
// parameter group or the order of column transformations.
func clickHouseOrderedSyntax(n ast.Node, to keywords.SQLDialect) string {
	switch x := n.(type) {
	case *ast.ParallelWithStatement:
		return "ClickHouse PARALLEL WITH"
	case *ast.TableOption:
		if x.ValueKind == ast.TableOptionCall && to != dGeneric {
			return "ClickHouse ENGINE " + x.Value + "(...)"
		}

	case *ast.FunctionCall:
		if x.Parameters != nil && len(x.Parameters) == 0 {
			return "ClickHouse parametric function " + x.Name + "()"
		}
	case *ast.InExpression:
		if x.Global && len(x.List) == 0 && x.Subquery == nil {
			if x.Not {
				return "GLOBAL NOT IN ()"
			}
			return "GLOBAL IN ()"
		}
	case *ast.StarExpression:
		if _, ok := x.Star.(*ast.StarExpression); ok && !x.MergeExclude() {
			return "ClickHouse ordered * modifiers (EXCEPT, REPLACE, APPLY)"
		}
	}
	return ""
}

// Check both bare and delimited character sets before type rewriting.
// The original bare syntax uses CastExpression.Type and KeywordArgument.TypeName.
func mysqlLiteralSyntax(n ast.Node, to keywords.SQLDialect) string {
	switch x := n.(type) {
	case *ast.ColumnConstraint:
		if x.Type == "SRID" && to != dMySQL && len(x.Value) > 2 && x.Value[0] == '0' && (x.Value[1]|32 == 'x' || x.Value[1]|32 == 'b') {
			return "column SRID"
		}
	case *ast.CastExpression:
		if !mysqlFamily(to) {
			if x.CharsetShort || containsFold(x.Type, " charset ") {
				return "CAST CHARSET"
			}
			if x.Charset != nil || containsFold(x.Type, " character set ") {
				return "CAST CHARACTER SET"
			}
		}
	case *ast.FunctionCall:
		if len(x.Arguments) == 2 && strings.EqualFold(x.Name, "CONVERT") && !mysqlFamily(to) {
			if k, ok := x.Arguments[1].(*ast.KeywordArgument); ok && k.Keyword == "USING" {
				return "CONVERT USING"
			}
		}
	}
	return ""
}

// GoogleSQL routines and script statements must be rewritten as a unit.
// Even where a target has the same opener, its body grammar differs.
func googleSQLScriptSyntax(n ast.Node) string {
	if r, ok := n.(*ast.CreateRoutineStatement); ok && r.Kind == "PROCEDURE" {
		// Preserve the procedural-unit refusal for a body that cannot be
		// carried into a different procedural language as written.
		return r.TokenLiteral() + " (procedural body kept as written)"
	}
	return "BigQuery " + n.TokenLiteral()
}

// bindingSyntax names source forms which could otherwise be mistaken for
// portable expressions. Check them before variable and parameter rewrites.
func bindingSyntax(n ast.Node, to keywords.SQLDialect) string {
	switch x := n.(type) {
	case *ast.IndexColumn:
		if x.PrefixLength != 0 && !mysqlFamily(to) {
			return "index column prefix length"
		}
	case *ast.TableReference:
		if x.Modifiers != nil && x.Modifiers.Dialect != nil && x.Modifiers.Dialect.Subpartition && to != dOracle {
			return "Oracle SUBPARTITION"
		}
	case *ast.KeywordArgument:
		if (x.Keyword == "OLD" || x.Keyword == "NEW") && to != dOracle {
			return "Oracle RETURNING " + x.Keyword
		}
	case *ast.AlterTableOperation:
		if x.Type == ast.ModifyColumn && to != dOracle {
			if x.ColumnDef != nil && x.ColumnDef.Type == "" {
				return "Oracle MODIFY without a data type"
			}
			for _, def := range x.ColumnDefs {
				if def != nil && def.Type == "" {
					return "Oracle MODIFY without a data type"
				}
			}
		}
	case *ast.AssignmentExpression:
		if x.SelectEquals && to != dSQLServer {
			return "SQL Server SELECT variable assignment"
		}
	}
	return ""
}

func tupleFieldSyntax(s *ast.FieldAccessExpression) string {
	if s.Quoted || s.DynamicType || s.Subobject || s.Field == "" {
		return ""
	}
	for i := range len(s.Field) {
		if s.Field[i] < '0' || s.Field[i] > '9' {
			return ""
		}
	}
	return "ClickHouse tuple field ." + s.Field
}

// oracleCoverageSyntax checks Oracle clauses whose meaning is tied to the
// source engine, even for targets without a general hazard table.
func oracleCoverageSyntax(n ast.Node, to keywords.SQLDialect) string {
	if to == dOracle {
		return ""
	}
	switch s := n.(type) {
	case *ast.MergeAction:
		if len(s.InsertColumnRefs) != 0 {
			return "Oracle MERGE INSERT qualified columns"
		}
	case *ast.CreateTableStatement:
		if s.Blockchain != nil {
			return "Oracle CREATE BLOCKCHAIN TABLE"
		}
	case *ast.AnnotationsClause:
		return "Oracle ANNOTATIONS"
	case *ast.PartitionBy:
		if s.Automatic {
			return "Oracle PARTITION BY LIST AUTOMATIC"
		}
	case *ast.PartitionExtension:
		return "Oracle DML " + s.TokenLiteral()
	case *ast.DatetimeDifference:
		return "Oracle datetime difference " + s.TokenLiteral()
	case *ast.TableReference:
		if f := s.TableFunc; f != nil && f.NameQuote == 0 && len(f.Arguments) == 1 &&
			strings.EqualFold(f.Name, "TABLE") {
			if q, ok := f.Arguments[0].(*ast.SubqueryExpression); ok && q.Bare {
				return "Oracle TABLE(subquery)"
			}
		}
	case *ast.FunctionCall:
		return nthValueOriginSyntax(s, to)
	case *ast.CreateIndexStatement:
		if s.Partitioning != nil && s.Partitioning.Type == "HASH" {
			return "Oracle GLOBAL PARTITION BY HASH index"
		}
		for i := range s.Options {
			o := &s.Options[i]
			switch o.Name {
			case "PCTFREE", "INITRANS", "MAXTRANS", "STORAGE", "STORE IN", "NOSORT",
				"COMPRESS ADVANCED", "COMPRESS ADVANCED LOW", "COMPRESS ADVANCED HIGH",
				"COMPUTE STATISTICS", "UNUSABLE":
				return "Oracle CREATE INDEX " + o.Name
			case "COMPRESS", "PARALLEL":
				if o.Name == "COMPRESS" && o.Form == ast.TableOptionSpaced ||
					o.Name == "PARALLEL" && o.Form == ast.TableOptionFlag {
					return "Oracle CREATE INDEX " + o.Name
				}
			}
		}
	case *ast.AlterTableOperation:
		switch s.Type {
		case ast.RenamePartition:
			return "Oracle ALTER TABLE RENAME " + s.Keyword
		case ast.ModifyColumn:
			if s.ColumnDef != nil && s.ColumnDef.Type == "" {
				return "Oracle ALTER TABLE MODIFY column without a data type"
			}
			for _, def := range s.ColumnDefs {
				if def.Type == "" {
					return "Oracle ALTER TABLE MODIFY column without a data type"
				}
			}
		}
	case *ast.ColumnConstraint:
		return oracleCoverageUsingIndex(s.Tail)
	case *ast.TableConstraint:
		return oracleCoverageUsingIndex(s.Tail)
	}
	return ""
}

func oracleCoverageUsingIndex(tail *ast.ConstraintTail) string {
	if tail == nil || tail.UsingIndex == nil {
		return ""
	}
	u := tail.UsingIndex
	if u.Index != nil {
		return "Oracle USING INDEX (CREATE INDEX)"
	}
	for i := range u.Options {
		if u.Options[i].Name != "TABLESPACE" {
			return "Oracle USING INDEX " + u.Options[i].Name
		}
	}
	return ""
}

func nthValueOriginSyntax(f *ast.FunctionCall, to keywords.SQLDialect) string {
	if f.Extras == nil || f.Extras.NthValueFrom == ast.NthValueDefault {
		return ""
	}
	origin := f.Extras.NthValueFrom
	if !dialect.Dialect(to).SupportsNthValueOrigin(origin == ast.NthValueLast) {
		return "NTH_VALUE " + origin.String()
	}
	if to == dSnowflake && f.Over != nil && f.Over.FrameClause == nil && (len(f.Over.OrderBy) > 0 || f.Over.Name != "" || f.Over.BaseWindow != "") {
		// Snowflake's default frame is the whole partition.
		return "NTH_VALUE " + origin.String() + " without a window frame"
	}
	if to == dMySQL && f.NullTreatment == "IGNORE NULLS" {
		return "NTH_VALUE IGNORE NULLS"
	}
	return ""
}

// sharedQuerySyntax checks forms that must survive rewriting as a unit.
func sharedQuerySyntax(n ast.Node, from, to dialect.Dialect) string {
	switch s := n.(type) {
	case *ast.Identifier:
		if from == dialect.ClickHouse && s.Table == "" && !s.Quotes.BareHash() && strings.EqualFold(s.Name, "ALL") {
			return "" // ORDER BY ALL has its own named refusal.
		}
		if !s.Quoted && s.QuoteStyle == 0 && !s.Quotes.HasParts() {
			return sharedColumnSyntax(s.Name, from, to)
		}
	case *ast.FunctionCall:
		if s.NameQuote == 0 {
			return sharedCallSyntax(s.Name, from, to)
		}
	case *ast.ExistsExpression:
		if !to.WrappedExists() && wrappedQuery(s.Subquery) {
			return "EXISTS with parenthesized subquery"
		}
	case *ast.ArrayConstructorExpression:
		if !to.WrappedArrayQuery() && (s.Subquery != nil && wrappedQuery(s.Subquery) || wrappedQuery(s.Query)) {
			return "ARRAY with parenthesized subquery"
		}
	case *ast.FieldAccessExpression:
		if s.Bare && s.AfterPosition() && to != dialect.Snowflake {
			return "Snowflake positional column field"
		}
		if s.AfterSubscript() && (!to.SubscriptField() || from.ZeroBasedSubscripts() != to.ZeroBasedSubscripts()) {
			if name := tupleFieldSyntax(s); name != "" {
				return name
			}
			return "field after array subscript"
		}
	case *ast.TableReference:
		if s.Pivot != nil && len(s.Pivot.Columns) > 0 {
			switch s.Pivot.Columns[0].Column.(type) {
			case *ast.TupleExpression, *ast.ParenthesizedExpression:
				if to != dialect.Oracle {
					return "PIVOT FOR (column list)"
				}
			case *ast.Identifier:
				if !to.QualifiedPivot() {
					return "PIVOT FOR qualified column"
				}
			}
		}
		if g := ast.TableRefJoinGroup(s); g != nil {
			if g.Unwrapped && to != dialect.Oracle {
				return "PIVOT or UNPIVOT after JOIN"
			}
			if s.Alias != "" && !to.JoinAlias() {
				return "alias after a parenthesized join group"
			}
			if g.ODBC && !to.ODBCEscapes() {
				return "{ OJ ... } outer join"
			}
			if g.ODBC && to.IsMySQLFamily() && slices.ContainsFunc(g.Joins, func(j ast.JoinClause) bool { return strings.HasPrefix(j.Type, "FULL") }) {
				return "{ OJ ... FULL OUTER JOIN }"
			}
		}
	case *ast.SelectStatement:
		if to == dialect.SQLite {
			for i := range s.From {
				if joinAliasStar(s, &s.From[i]) {
					return "alias.* of a parenthesized join group"
				}
			}
			for i := range s.Joins {
				if joinAliasStar(s, &s.Joins[i].Right) {
					return "alias.* of a parenthesized join group"
				}
			}
		}
		if from == dialect.SQLite && readsInsideJoinAlias(s) {
			return "table name inside a join group with an alias"
		}
	case *ast.ODBCEscape:
		if !to.ODBCEscapes() {
			return "{" + s.Kind + " ...} ODBC escape"
		}
	}
	return ""
}

// joinAliasStar reports j.* for the join group j, which SQLite can't expand.
func joinAliasStar(s *ast.SelectStatement, r *ast.TableReference) bool {
	if r.Alias == "" || ast.TableRefJoinGroup(r) == nil {
		return false
	}
	return slices.ContainsFunc(s.Columns, func(c ast.Expression) bool {
		id, ok := c.(*ast.Identifier)
		return ok && id.Name == "*" && strings.EqualFold(id.Table, r.Alias)
	})
}

// readsInsideJoinAlias reports a column a.id read beside (a JOIN b ...) AS j.
// Only SQLite still finds a there.
func readsInsideJoinAlias(s *ast.SelectStatement) bool {
	var names []string
	add := func(r *ast.TableReference) {
		g := ast.TableRefJoinGroup(r)
		if g == nil || r.Alias == "" {
			return
		}
		for i := range g.Tables {
			names = append(names, tableRefName(&g.Tables[i]))
		}
		for i := range g.Joins {
			names = append(names, tableRefName(&g.Joins[i].Right))
		}
	}
	for i := range s.From {
		add(&s.From[i])
	}
	for i := range s.Joins {
		add(&s.Joins[i].Right)
	}
	if names == nil {
		return false
	}
	found := false
	ast.Inspect(s, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.TableReference:
			return !found && ast.TableRefJoinGroup(x) == nil
		case ast.TableReference:
			return !found && ast.TableRefJoinGroup(&x) == nil
		case *ast.Identifier:
			if x != nil && x.Table != "" {
				found = found || slices.ContainsFunc(names, func(name string) bool { return strings.EqualFold(name, x.Table) })
			}
		}
		return !found
	})
	return found
}

func tableRefName(r *ast.TableReference) string {
	if r.Alias != "" {
		return r.Alias
	}
	return r.Name[strings.LastIndexByte(r.Name, '.')+1:]
}

func wrappedQuery(q ast.Statement) bool {
	switch s := q.(type) {
	case *ast.SelectStatement:
		return s.Extras != nil && (s.Extras.Parens > 0 || s.Extras.OuterParens > 0)
	case *ast.SetOperation:
		return s.Parens > 0 || s.OuterParens > 0 || s.LeftParenthesized
	}
	return false
}

// These names are operators or constructors on other engines. A call
// cannot be copied to a target that only accepts the operator spelling.
func sharedCallSyntax(name string, from, to dialect.Dialect) string {
	switch from {
	case dialect.ClickHouse:
		switch {
		case strings.EqualFold(name, "AND"), strings.EqualFold(name, "OR"), strings.EqualFold(name, "XOR"):
			return "ClickHouse " + strings.ToUpper(name) + "() function"
		case strings.EqualFold(name, "ARRAY") && to != dialect.Redshift:
			return "ARRAY() function"
		}
	case dialect.Redshift:
		if strings.EqualFold(name, "ARRAY") && to != dialect.ClickHouse {
			return "ARRAY() function"
		}
	case dialect.Snowflake, dialect.SQLite:
		if strings.EqualFold(name, "LIKE") && (from == dialect.SQLite || to != dialect.ClickHouse) {
			return "LIKE() function" // SQLite takes the pattern first
		}
		if strings.EqualFold(name, "ILIKE") && to != dialect.ClickHouse {
			return "ILIKE() function"
		}
	}
	return ""
}

// sharedColumnSyntax checks only bare identifiers. In clause positions
// the same words are represented by their respective clause nodes.
func sharedColumnSyntax(name string, from, to dialect.Dialect) string {
	switch from {
	case dialect.BigQuery, dialect.ClickHouse:
		if strings.EqualFold(name, "offset") || strings.EqualFold(name, "values") {
			if to == dialect.ClickHouse || to == dialect.BigQuery {
				return ""
			}
		} else if from != dialect.ClickHouse || !(strings.EqualFold(name, "all") || strings.EqualFold(name, "ties") || strings.EqualFold(name, "interval")) {
			return ""
		}
	case dialect.Oracle, dialect.SQLite:
		if strings.EqualFold(name, "over") {
			if to == dialect.SQLite || to == dialect.Oracle {
				return ""
			}
		} else if from == dialect.SQLite {
			if !strings.EqualFold(name, "some") {
				return ""
			}
		} else if !strings.EqualFold(name, "top") || to == dialect.Snowflake || to == dialect.Redshift || to == dialect.ClickHouse || to == dialect.BigQuery {
			return ""
		}
	case dialect.Snowflake:
		if !strings.EqualFold(name, "exclude") && !strings.EqualFold(name, "rename") {
			return ""
		}
	default:
		return ""
	}
	return "bare column name " + strings.ToUpper(name)
}

// postgresCoverageSyntax checks PostgreSQL forms before target-specific
// rewrites can change their operator spelling or drop sort modifiers.
func postgresCoverageSyntax(n ast.Node, to keywords.SQLDialect) string {
	switch s := n.(type) {
	case *ast.BinaryExpression:
		if s.CustomOp != nil {
			return s.CustomOp.String() + " operator"
		}
		if postgresNewOperator(s.Operator) {
			if to == keywords.DialectDuckDB && (s.Operator == "^@" || s.Operator == "~~" || s.Operator == "~~*" || s.Operator == "~~~") {
				return ""
			}
			return s.Operator + " operator"
		}
	case *ast.PrefixOperatorExpression:
		return s.TokenLiteral() + " prefix operator"
	case *ast.LiteralValue:
		if v, ok := s.Value.(string); ok && s.Type == "int" && len(v) > 2 && v[0] == '0' {
			switch {
			case v[1]|0x20 == 'o':
				return "octal integer literal"
			case v[2] == '_' && v[1] > '9':
				return "integer literal with an underscore after the base prefix"
			}
		}
	case *ast.QualifiedSortExpression:
		if s.Operator != nil {
			return "ORDER BY USING " + s.Operator.String()
		}
	case *ast.AnyExpression:
		if ast.IsSymbolicQuantified(s.Operator) {
			return s.Operator + " ANY operator"
		}
	case *ast.AllExpression:
		if ast.IsSymbolicQuantified(s.Operator) {
			return s.Operator + " ALL operator"
		}
	case *ast.AnyAllExpression:
		if ast.IsSymbolicQuantified(s.Operator) {
			return s.Operator + " " + s.Quantifier + " operator"
		}
	case *ast.SelectStatement:
		if len(s.Columns) == 0 {
			return "SELECT with an empty target list"
		}
	case *ast.TableReference:
		if s.Only {
			return "FROM ONLY"
		}
		if s.HasRecordDefinition() {
			return "table function record column definitions"
		}
		if s.Alias != "" && ast.TableRefJoinGroup(s) != nil && !dialect.Parse(string(to)).JoinAlias() {
			return "alias after a parenthesized join group"
		}
	case *ast.IndexColumn:
		if s.OpClassDetails != nil {
			return "CREATE INDEX operator class " + s.OpClassDetails.Name
		}
	case *ast.IndexKeyExpression:
		if s.OperatorClass != nil {
			return "operator class " + s.OperatorClass.Name
		}
	case *ast.MergeStatement:
		if s.TargetTable.Only {
			return "MERGE INTO ONLY"
		}
		if s.TargetTable.Modifiers != nil && s.TargetTable.Modifiers.InheritStar {
			return "MERGE target inheritance marker *"
		}
		if ast.TableRefJoinGroup(&s.SourceTable) != nil {
			return "MERGE USING joined table"
		}
	case *ast.MergeAction:
		if mode := s.Overriding.String(); mode != "" {
			return "MERGE INSERT OVERRIDING " + mode + " VALUE"
		}
	case *ast.UpdateStatement:
		if s.Extras != nil && s.Extras.Only {
			return "UPDATE ONLY"
		}
	case *ast.DeleteStatement:
		if s.Extras != nil && s.Extras.Only {
			return "DELETE FROM ONLY"
		}
	case *ast.TruncateStatement:
		if slices.Contains(s.Only, true) {
			return "TRUNCATE ONLY"
		}
	case *ast.CreateIndexStatement:
		if s.Only {
			return "CREATE INDEX ON ONLY"
		}
	case *ast.AlterStatement:
		if s.Type == ast.AlterTypeTable && s.Only {
			return "ALTER TABLE ONLY"
		}
		if s.Type == ast.AlterTypeTable && s.InheritStar {
			return "ALTER TABLE inheritance marker *"
		}
	case *ast.AlterTableOperation:
		switch s.Type {
		case ast.AlterTableOf:
			return "ALTER TABLE OF"
		case ast.AlterTableNotOf:
			return "ALTER TABLE NOT OF"
		}
	case *ast.ExplainStatement:
		if s.StructuredOptions != nil {
			switch s.Statement.(type) {
			case *ast.PreparedExecuteStatement:
				return "EXPLAIN EXECUTE"
			case *ast.CreateTableStatement:
				return "EXPLAIN CREATE TABLE AS"
			case *ast.CreateMaterializedViewStatement:
				return "EXPLAIN CREATE MATERIALIZED VIEW"
			}
		}
	case *ast.CreateMaterializedViewStatement:
		if s.AccessMethod != nil {
			return "CREATE MATERIALIZED VIEW USING"
		}
		if len(s.Options) != 0 && s.Options[0].Name == "WITH" {
			return "CREATE MATERIALIZED VIEW WITH storage parameters"
		}
	case *ast.CreateTableStatement:
		if _, ok := s.AsQuery.(*ast.PreparedExecuteStatement); ok {
			return "CREATE TABLE AS EXECUTE"
		}
		if s.EmptyColumns {
			return "CREATE TABLE with an empty column list"
		}
		if s.PartitionOf != "" && (len(s.Columns) != 0 || len(s.Constraints) != 0) {
			return "PARTITION OF with column or constraint overrides"
		}
		for _, o := range s.Options {
			for _, param := range o.Sub {
				if param.ValueKind == ast.TableOptionNumeric {
					return "PostgreSQL storage parameter " + param.Name
				}
			}
		}
	case *ast.ColumnConstraint:
		if s.Type == "STORAGE" {
			return "column STORAGE " + s.Value
		}
	case *ast.CollationForExpression:
		return "COLLATION FOR"
	case *ast.CastExpression:
		if s.Interval != nil {
			return "INTERVAL cast with a field qualifier"
		}
	case *ast.IntervalExpression:
		if s.Precision != "" && s.Qualifier != "" {
			return "INTERVAL SECOND precision"
		}
	case *ast.Values:
		if s.With != nil {
			return "WITH ... VALUES"
		}
	case *ast.OrderByExpression:
		if s.UsingOperator != "" {
			return "ORDER BY USING " + s.UsingOperator
		}
	}
	return ""
}

// jsonXMLSyntax runs on the source tree, including arguments which may
// otherwise turn into plain calls or disappear during a rewrite.
func jsonXMLSyntax(n ast.Node, from, to keywords.SQLDialect) string {
	if pred, ok := n.(*ast.IsPredicateExpression); ok && pred.Predicate == "DOCUMENT" {
		return "IS DOCUMENT"
	}
	if r, ok := n.(*ast.TableReference); ok && from == dSQLServer && r.Modifiers != nil {
		for _, col := range r.Modifiers.WithSchema {
			if col.Collation != "" {
				return "OPENJSON WITH ... COLLATE"
			}
		}
	}
	f, ok := n.(*ast.FunctionCall)
	if !ok || f.NameQuote != 0 || len(f.Name) < 4 {
		return ""
	}
	name := strings.ToUpper(f.Name)
	switch name {
	case "XMLROOT", "XMLPI", "XMLSERIALIZE", "XMLPARSE", "VALIDATE_CONVERSION", "TO_NUMBER", "TO_DATE", "TO_TIMESTAMP", "TO_TIMESTAMP_TZ", "TO_BINARY_FLOAT", "TO_BINARY_DOUBLE", "TO_DSINTERVAL", "TO_YMINTERVAL":
		for _, a := range f.Arguments {
			if k, ok := a.(*ast.KeywordArgument); ok {
				if strings.HasPrefix(name, "TO_") {
					return name + " DEFAULT ON CONVERSION ERROR"
				}
				return name + " " + k.Keyword
			}
		}
	case "JSON_TABLE":
		// Ordinary MySQL and Oracle tables already have a named refusal
		// in the table-function translator.
		if len(f.Arguments) != 0 {
			_, formatted := f.Arguments[0].(*ast.JSONFormat)
			arg, ok := f.Arguments[len(f.Arguments)-1].(*ast.ClauseArgument)
			if ok && arg.Table != nil && (from == dPostgres && !(mysqlFamily(to) && plainJSONTable(f, arg.Table)) || from == dOracle &&
				(len(f.Arguments) == 1 || formatted || len(arg.Table.Tail) > 0 || len(arg.Table.Passing) > 0)) {
				return "JSON_TABLE ... COLUMNS"
			}
		}
	case "JSON_SCALAR":
		if from == dPostgres {
			return name + "()"
		}
	case "JSON_QUERY", "JSON_VALUE", "JSON_EXISTS", "JSON_SERIALIZE", "JSON_OBJECT", "JSON_ARRAY", "JSON_OBJECTAGG", "JSON_ARRAYAGG", "JSON":
		if x := f.Extras; x != nil {
			if len(x.Passing) > 0 {
				return name + " PASSING"
			}
			if len(x.Tail) > 0 {
				if b, ok := x.Tail[0].(*ast.JSONBehavior); ok {
					if (name == "JSON_OBJECT" || name == "JSON_ARRAY") && b.Target == "NULL" && len(x.Tail) == 1 {
						if from != dPostgres && (to == dOracle || to == dSQLServer || to == dPostgres) {
							return "" // the three read NULL|ABSENT ON NULL alike
						}
						return name + " constructor options"
					}
					return name + " " + b.Action + " ON " + b.Target
				}
				return name + " " + x.Tail[0].TokenLiteral()
			}
		}
		for _, a := range f.Arguments {
			switch arg := a.(type) {
			case *ast.JSONFormat:
				return name + " FORMAT JSON"
			case *ast.JSONObjectEntry:
				if _, encoded := arg.Value.(*ast.JSONFormat); arg.FormatJSON || encoded {
					return name + " FORMAT JSON"
				}
			case *ast.SubqueryExpression:
				if arg.Bare && name == "JSON_ARRAY" {
					return name + "(SELECT ...)"
				}
			}
		}
	}
	return ""
}

// plainJSONTable reports whether f is a PostgreSQL JSON_TABLE that MySQL and
// MariaDB read alike: a path and columns with a type and a path.
func plainJSONTable(f *ast.FunctionCall, t *ast.JSONTable) bool {
	if len(f.Arguments) < 2 || t.PathName != nil || len(t.Passing) > 0 || len(t.Tail) > 0 {
		return false
	}
	if _, formatted := f.Arguments[0].(*ast.JSONFormat); formatted {
		return false
	}
	for _, c := range t.Columns {
		if c.Ordinality {
			continue
		}
		if c.Type == "" || c.Path == nil || c.Exists || c.Nested != nil || len(c.Options.Tail) > 0 || len(c.Options.Passing) > 0 {
			return false
		}
		for _, h := range c.Handlers.Tail {
			if b, ok := h.(*ast.JSONBehavior); !ok || b.Action != "NULL" && b.Action != "ERROR" && b.Action != "DEFAULT" {
				return false
			}
		}
	}
	return true
}

// mysqlMariaDBSyntax identifies source syntax that cannot be carried to the
// target unchanged. It runs before the transpiler rewrites the source tree.
func mysqlMariaDBSyntax(n ast.Node, to keywords.SQLDialect) string {
	switch s := n.(type) {
	case *ast.TableQuery:
		if to != dMySQL && !(to == dGeneric && s.Standalone) && !(to == dPostgres && !s.Standalone) {
			return "TABLE query"
		}
	case *ast.ParenthesizedQuery:
		if !mysqlFamily(to) {
			return "parenthesized query with an outer query tail"
		}
	case *ast.Values:
		if to != dMySQL && s.Tail != nil && s.Tail.Into != nil {
			return "VALUES ROW ... INTO " + s.Tail.Into.Kind
		}
	case *ast.QueryTail:
		if !mysqlFamily(to) && s.Into != nil {
			return "query INTO " + s.Into.Kind
		}
	case *ast.CharacterSetType:
		if !mysqlFamily(to) {
			return "CHAR " + s.Keyword
		}
	case *ast.FunctionCall:
		if mysqlFamily(to) || s.NameQuote != 0 {
			return ""
		}
		if s.Distinct && s.Extras != nil && s.Extras.All {
			return s.Name + "(DISTINCT ALL)"
		}
		if s.Distinct && len(s.Arguments) > 1 && strings.EqualFold(s.Name, "COUNT") {
			switch to {
			case dPostgres, dSQLite, dOracle, dBigQuery, dRedshift:
				return "COUNT(DISTINCT multiple expressions)"
			}
		}
		if s.Extras != nil && len(s.Extras.Tail) > 0 && strings.EqualFold(s.Name, "CHAR") {
			return "CHAR(... USING charset)"
		}
	case *ast.LiteralValue:
		x := s.DialectExtras()
		if !mysqlFamily(to) && x.Pieces != nil && (x.Prefix == "N" || len(x.Pieces.DoubleQuoted) > 0) {
			return "adjacent MySQL string literals"
		}
	case *ast.InsertStatement:
		if x := s.Extras; x != nil {
			switch {
			case x.SingularValue && !mysqlFamily(to):
				return "INSERT VALUE"
			case len(x.SetColons) > 0 && !mysqlFamily(to):
				return "INSERT SET :="
			}
		}
		if !mysqlFamily(to) {
			for _, c := range s.Columns {
				if id, ok := c.(*ast.Identifier); ok && id.Table != "" {
					return "qualified INSERT column"
				}
			}
		}
	case *ast.MySQLReplaceStatement:
		switch {
		case s.SingularValue && !mysqlFamily(to):
			return "REPLACE VALUE"
		case len(s.SetColons) > 0 && !mysqlFamily(to):
			return "REPLACE SET :="
		case len(s.Partitions) > 0 && !mysqlFamily(to):
			return "REPLACE PARTITION"
		case s.Modifier != "" && !mysqlFamily(to):
			return "REPLACE " + s.Modifier
		}
	case *ast.ReplaceStatement:
		if !mysqlFamily(to) {
			for _, c := range s.Columns {
				if id, ok := c.(*ast.Identifier); ok && id.Table != "" {
					return "qualified REPLACE column"
				}
			}
		}
	case *ast.DeleteStatement:
		if !mysqlFamily(to) && s.Extras != nil && s.Extras.MySQL != nil && len(s.Extras.MySQL.Stars) > 0 {
			return "DELETE target .*"
		}
	case *ast.UpdateStatement:
		if !mysqlFamily(to) && s.Extras != nil {
			if len(s.Extras.FirstIndexHints()) > 0 {
				return "UPDATE index hint"
			}
			for _, t := range s.Extras.Tables {
				if t.Modifiers != nil && len(t.Modifiers.IndexHints) > 0 {
					return "UPDATE index hint"
				}
			}
		}
	case *ast.AlterStatement:
		if !mysqlFamily(to) && s.Type == ast.AlterTypeTable && s.Operation == nil && len(s.Operations) == 0 {
			return "ALTER TABLE without an action"
		}
	case *ast.AlterTableOperation:
		if s.AlterColumnOp != nil && to != dMySQL {
			switch *s.AlterColumnOp {
			case ast.AlterColumnSetVisible:
				return "ALTER COLUMN SET VISIBLE"
			case ast.AlterColumnSetInvisible:
				return "ALTER COLUMN SET INVISIBLE"
			}
		}
		if !mysqlFamily(to) {
			switch {
			case s.NoComma && s.Type == ast.AlterPartitioning:
				return "ALTER TABLE " + s.Keyword
			case s.RenameEquals:
				return "ALTER TABLE RENAME ="
			case s.Type == ast.SetTableOption && s.TableOption != nil:
				return "ALTER TABLE " + s.TableOption.Name
			case len(s.AddedConstraints) > 0:
				return "ALTER TABLE ADD (columns and constraints)"
			}
		}
	case *ast.TableOption:
		switch s.Name {
		case "ENGINE_ATTRIBUTE", "SECONDARY_ENGINE_ATTRIBUTE":
			if to != dMySQL {
				return s.Name
			}
		case "WITH PARSER", "CHAR SET", "DEFAULT CHAR SET", "CONNECTION", "SECONDARY_ENGINE", "STORAGE ENGINE":
			if !mysqlFamily(to) {
				return s.Name
			}
		}
	case *ast.PartitionDefinition:
		if opts := s.TableOptions(); !mysqlFamily(to) && len(opts) > 0 {
			return "PARTITION " + opts[0].Name
		}
	case *ast.CreateIndexStatement:
		if s.UsingBeforeOn {
			if !mysqlFamily(to) {
				return "CREATE INDEX USING before ON"
			}
			if to == dMySQL && strings.EqualFold(s.Using, "RTREE") {
				return "CREATE INDEX USING RTREE"
			}
		}
	case *ast.DropStatement:
		if len(s.IndexOptions) > 0 && to != dMySQL {
			return "DROP INDEX " + s.IndexOptions[0].Name
		}
		if s.PluralTables && !mysqlFamily(to) {
			return "DROP TABLES"
		}
	case *ast.ColumnConstraint:
		if s.Type == "COLUMN_FORMAT" && to != dMySQL {
			return "column COLUMN_FORMAT"
		}
		if mysqlFamily(to) {
			return ""
		}
		switch s.Type {
		case "KEY", "BINARY", "ASCII", "UNICODE", "STORAGE":
			return "column " + s.Type
		case "UNIQUE":
			if s.Keyword == "KEY" {
				return "column UNIQUE KEY"
			}
		}
	case *ast.TableConstraint:
		if mysqlFamily(to) {
			return ""
		}
		if s.IndexName != "" && (s.Type == "PRIMARY KEY" || s.Type == "FOREIGN KEY" || s.Type == "UNIQUE" && s.Keyword == "") {
			return s.Type + " index name"
		}
		if (s.Type == "INDEX" || s.Type == "KEY") && s.IndexName == "" && s.Using != "" {
			return s.Type + " USING " + s.Using
		}
		if s.ExplicitConstraint {
			return "CONSTRAINT without a name"
		}
	}
	return ""
}

// sqlServerSyntax checks structured clauses before any cross-engine rewrite.
func sqlServerSyntax(n engineNode, v reflect.Value) string {
	switch n {
	case engineColumnConstraint:
		if c := addr[ast.ColumnConstraint](v); c != nil {
			switch c.Type {
			case "ROWGUIDCOL", "FILESTREAM", "SPARSE", "COLUMN_SET", "MASKED":
				return c.Type
			case "GENERATED ALWAYS AS TRANSACTION_ID START", "GENERATED ALWAYS AS TRANSACTION_ID END",
				"GENERATED ALWAYS AS SEQUENCE_NUMBER START", "GENERATED ALWAYS AS SEQUENCE_NUMBER END",
				"GENERATED ALWAYS AS SUSER_SID START", "GENERATED ALWAYS AS SUSER_SID END",
				"GENERATED ALWAYS AS SUSER_SNAME START", "GENERATED ALWAYS AS SUSER_SNAME END":
				return c.Type
			}
			if c.Tail != nil && c.Tail.SQLServer != nil && c.Tail.SQLServer.Hash {
				return "SQL Server HASH index"
			}
			return sqlServerKeyOptions(c.Tail)
		}
	case engineTableConstraint:
		if c := addr[ast.TableConstraint](v); c != nil {
			if c.Type == "CONNECTION" {
				return "SQL Server CONNECTION constraint"
			}
			if c.Tail != nil && c.Tail.SQLServer != nil && c.Tail.SQLServer.InlineIndex {
				if c.Tail.SQLServer.Columnstore {
					return "SQL Server inline COLUMNSTORE index"
				}
				return "SQL Server inline INDEX"
			}
			if c.Tail != nil && c.Tail.SQLServer != nil && c.Tail.SQLServer.Hash {
				return "SQL Server HASH index"
			}
			return sqlServerKeyOptions(c.Tail)
		}
	case engineAlterTableOp:
		if op := addr[ast.AlterTableOperation](v); op != nil {
			if x := op.SQLServer; x != nil {
				switch {
				case op.Type == ast.SetConstraintChecking && !x.Check:
					return "SQL Server NOCHECK CONSTRAINT"
				case op.Type == ast.SetConstraintChecking:
					return "SQL Server CHECK CONSTRAINT"
				case x.Property != "" && x.Add:
					return "SQL Server ALTER COLUMN ADD " + x.Property
				case x.Property != "":
					return "SQL Server ALTER COLUMN DROP " + x.Property
				case len(x.With) > 0:
					return "SQL Server ALTER COLUMN WITH (ONLINE)"
				}
			}
			if c := op.Constraint; op.Clustering != "" && c != nil {
				if c.Tail != nil && c.Tail.SQLServer != nil && c.Tail.SQLServer.Hash {
					return "SQL Server HASH index"
				}
				if len(c.ColumnSuffix) > 0 || c.Tail != nil && c.Tail.SQLServer != nil {
					return "SQL Server " + op.Clustering + " constraint"
				}
			}
		}
	case engineDrop:
		if s := addr[ast.DropStatement](v); s != nil && s.SQLServerIndexes != nil {
			for _, index := range s.SQLServerIndexes.Targets {
				if len(index.Options) > 0 {
					return "SQL Server DROP INDEX WITH (" + index.Options[0].Name + ")"
				}
			}
			return "SQL Server DROP INDEX list with ON tables"
		}
	case engineCreateTable:
		if s := addr[ast.CreateTableStatement](v); s != nil {
			for i := range s.Options {
				for _, opt := range s.Options[i].Sub {
					if strings.EqualFold(opt.Name, "MEMORY_OPTIMIZED") || strings.EqualFold(opt.Name, "DURABILITY") {
						return "SQL Server " + opt.Name + " table option"
					}
				}
			}
		}
	case engineDMLTarget:
		if d := addr[ast.DMLTargetFields](v); d != nil && d.SQLServerHints != nil && len(d.SQLServerHints.Items) > 0 {
			return "SQL Server table hint " + d.SQLServerHints.Items[0]
		}
	case engineTableRef:
		if r := addr[ast.TableReference](v); r != nil {
			if x := r.SQLServerSource(); x != nil {
				switch {
				case x.HintsBeforeAlias && len(r.TableHints) > 0:
					return "SQL Server table hint " + r.TableHints[0] + " before table alias"
				case x.Method != nil:
					return "SQL Server XML nodes() rowset"
				case x.Predict != nil:
					return "SQL Server PREDICT"
				case len(x.Schema) > 0:
					return "SQL Server OPENROWSET WITH column schema"
				}
			}
		}
	case engineSelectInto:
		if i := addr[ast.SelectInto](v); i != nil && i.Filegroup != nil {
			return "SQL Server SELECT INTO ON filegroup"
		}
	case engineCreateIndex:
		if s := addr[ast.CreateIndexStatement](v); s != nil && s.SQLServer != nil {
			switch s.Kind {
			case "PRIMARY XML", "XML":
				return "SQL Server " + s.Kind + " INDEX"
			case "SPATIAL":
				return "SQL Server SPATIAL INDEX"
			}
		}
	case engineCopyInto:
		if c := addr[ast.CopyIntoStatement](v); c != nil && c.SQLServer != nil {
			return "SQL Server COPY INTO"
		}
	case engineConversationTimer:
		return "SQL Server BEGIN CONVERSATION TIMER"
	case engineOutputInto:
		if o := addr[ast.OutputInto](v); o != nil && o.Following != nil {
			return "SQL Server OUTPUT INTO followed by OUTPUT"
		}
	case engineSQLServerGraphMatch:
		if m := addr[ast.SQLServerGraphMatch](v); m != nil {
			for _, p := range m.Patterns {
				if p.Shortest != nil {
					return "SQL Server MATCH(SHORTEST_PATH)"
				}
			}
			return "SQL Server MATCH(LAST_NODE)"
		}
	case engineSQLServerSelectAssignment:
		if a := addr[ast.SQLServerSelectAssignment](v); a != nil {
			return "SQL Server SELECT variable assignment " + a.Operator + "="
		}
	}
	return ""
}

func sqlServerKeyOptions(t *ast.ConstraintTail) string {
	if t == nil || t.SQLServer == nil {
		return ""
	}
	if t.SQLServer.Hash {
		return "SQL Server HASH index"
	}
	if t.SQLServer.WithValues {
		return "SQL Server DEFAULT WITH VALUES"
	}
	if len(t.SQLServer.With) > 0 {
		return "SQL Server key option " + t.SQLServer.With[0].Name
	}
	if t.SQLServer.On != nil {
		return "SQL Server constraint ON filegroup or partition scheme"
	}
	return ""
}
func sqliteWarehouseSyntax(n ast.Node, to keywords.SQLDialect) string {
	switch x := n.(type) {
	case *ast.ConflictIndexTerm:
		return "SQLite ON CONFLICT target " + x.Direction()
	case *ast.BinaryExpression:
		if x.Operator == "->" || x.Operator == "->>" {
			_, collatedLeft := x.Left.(*ast.CollateExpression)
			_, collatedRight := x.Right.(*ast.CollateExpression)
			if to != dPostgres && (collatedLeft || collatedRight) {
				return "SQLite COLLATE with JSON " + x.Operator
			}
		}
	}
	return ""
}

func duckDBWarehouseSyntax(n ast.Node) string {
	switch x := n.(type) {
	case *ast.OrderByAll:
		return "DuckDB aggregate ORDER BY ALL"
	case *ast.CreateViewStatement:
		for _, opt := range x.Options {
			if opt.Name == "WITH" {
				return "DuckDB CREATE VIEW WITH (options)"
			}
		}
	}
	return ""
}

func bigQueryAggregateSyntax(f *ast.FunctionCall) string {
	if x := f.Extras; x != nil {
		switch {
		case x.Limit != nil && (strings.EqualFold(f.Name, "ARRAY_AGG") ||
			strings.EqualFold(f.Name, "ARRAY_CONCAT_AGG") || strings.EqualFold(f.Name, "STRING_AGG")):
			return "BigQuery " + f.Name + " aggregate LIMIT"
		case x.Having != nil && strings.EqualFold(f.Name, "ANY_VALUE"):
			return "BigQuery " + f.Name + " aggregate HAVING " + x.HavingKind
		case x.NullsInside != "" && strings.EqualFold(f.Name, "ARRAY_AGG"):
			return "BigQuery " + f.Name + " aggregate " + x.NullsInside
		}
	}
	return ""
}

func bigQueryWarehouseSyntax(n ast.Node) string {
	var escapedName bool
	switch x := n.(type) {
	case *ast.ColumnConstraint:
		if x.Type == ast.BigQueryColumnTypeClause {
			return "BigQuery STRUCT field OPTIONS, NOT NULL or COLLATE"
		}
	case *ast.LiteralValue:
		if p := x.DialectExtras().Pieces; p != nil && p.BigQueryPrefixes != nil {
			return "BigQuery adjacent STRING or BYTES literals"
		}
	case *ast.Identifier:
		escapedName = x.Quotes.Style() == models.QuoteBigQueryBacktick
	case *ast.AliasedExpression:
		escapedName = x.AliasQuote.Style() == models.QuoteBigQueryBacktick
	case *ast.TableReference:
		escapedName = x.NameQuote.Style() == models.QuoteBigQueryBacktick || x.AliasQuote.Style() == models.QuoteBigQueryBacktick
	case *ast.FunctionCall:
		escapedName = x.NameQuote.Style() == models.QuoteBigQueryBacktick
	case *ast.ColumnDef:
		escapedName = x.NameQuote.Style() == models.QuoteBigQueryBacktick
	case *ast.CreateTableStatement:
		escapedName = x.NameQuote.Style() == models.QuoteBigQueryBacktick
	case *ast.CreateViewStatement:
		escapedName = x.NameQuote.Style() == models.QuoteBigQueryBacktick
	case *ast.CommonTableExpr:
		escapedName = x.NameQuote.Style() == models.QuoteBigQueryBacktick
	}
	if escapedName {
		return "BigQuery backslash escape in a backtick-quoted identifier"
	}
	return ""
}

func redshiftWarehouseSyntax(n ast.Node) string {
	switch x := n.(type) {
	case *ast.AlterTableOperation:
		switch x.Type {
		case ast.RedshiftAlterDistStyle:
			return "Redshift ALTER DISTSTYLE"
		case ast.RedshiftAlterDistKey:
			return "Redshift ALTER DISTKEY"
		case ast.RedshiftAlterSortKey:
			return "Redshift ALTER SORTKEY"
		case ast.DropExternalPartition:
			return "Redshift DROP PARTITION (values)"
		}
	case *ast.RedshiftUnpivotSource:
		return "Redshift UNPIVOT SUPER path"
	case *ast.RedshiftCreateModelStatement:
		return "Redshift CREATE MODEL"
	case *ast.RedshiftIAMGrantStatement:
		return "Redshift " + x.TokenLiteral() + " IAM_ROLE"
	}
	return ""
}
