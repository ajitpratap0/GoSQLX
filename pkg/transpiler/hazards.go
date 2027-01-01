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
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/internal/credmask"
	gerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/internal/reflplan"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler/rules"
)

// UnsupportedConstructError reports a construct that Transpile cannot carry
// to the target dialect: the target has no equivalent, or an equivalent exists
// but no safe rewrite is registered. Transpile returns this error instead of
// emitting SQL the target rejects or reads differently, for every construct in
// its tables; a function the tables do not list is not checked.
//
// Use errors.As to inspect it:
//
//	var uc *transpiler.UnsupportedConstructError
//	if errors.As(err, &uc) { ... uc.Construct, uc.Target ... }
type UnsupportedConstructError struct {
	// Construct names the construct, for example "ClickHouse FINAL" or
	// "ON DUPLICATE KEY UPDATE".
	Construct string
	// Pos is the construct's position in the source SQL; the zero value means
	// unknown. The position of a construct without its own location is that
	// of the enclosing statement, clause or expression that has one.
	Pos models.Location
	// Target is the dialect that cannot represent the construct.
	Target keywords.SQLDialect
	// Output marks an error of the target's parser about the rendered SQL.
	// Transpile names the source construct behind it before it returns, so
	// Output is false in the errors a caller sees.
	Output bool
	// Hint suggests an alternative, when there is one.
	Hint string
	// Statement is the 1-based number of the source statement that holds the
	// construct. It is set in an UnsupportedConstructsError only.
	Statement int
	// Cause is the target parser's error when the source construct behind it
	// has no name (Construct then quotes the source), or the error a rewrite
	// rule returned.
	Cause error
	// Reason, when set, is the complete refusal sentence of a rewrite rule
	// (it names the construct and the target); Error writes it in place of
	// the generic "... is not supported in ..." sentence.
	Reason string
}

// Error implements error.
func (e *UnsupportedConstructError) Error() string {
	var b strings.Builder
	if e.Output {
		fmt.Fprintf(&b, "the rendered SQL is not valid %s: %s", e.Target, e.Construct)
		if e.Pos.Line > 0 {
			fmt.Fprintf(&b, " (output line %d, column %d)", e.Pos.Line, e.Pos.Column)
		}
	} else if e.Reason != "" {
		b.WriteString(e.Reason)
		if e.Pos.Line > 0 {
			fmt.Fprintf(&b, " (line %d, column %d)", e.Pos.Line, e.Pos.Column)
		}
	} else {
		fmt.Fprintf(&b, "%s is not supported in %s and has no safe equivalent", e.Construct, e.Target)
		if e.Pos.Line > 0 {
			fmt.Fprintf(&b, " (line %d, column %d)", e.Pos.Line, e.Pos.Column)
		}
	}
	if e.Hint != "" {
		b.WriteString("; ")
		b.WriteString(e.Hint)
	}
	return b.String()
}

// Unwrap returns Cause.
func (e *UnsupportedConstructError) Unwrap() error { return e.Cause }

// dialects used by the support tables below.
const (
	dMySQL      = keywords.DialectMySQL
	dMariaDB    = keywords.DialectMariaDB
	dPostgres   = keywords.DialectPostgreSQL
	dSQLite     = keywords.DialectSQLite
	dSQLServer  = keywords.DialectSQLServer
	dOracle     = keywords.DialectOracle
	dSnowflake  = keywords.DialectSnowflake
	dClickHouse = keywords.DialectClickHouse
	dBigQuery   = keywords.DialectBigQuery
)

// hazard describes a construct and the dialects that accept it. Every target
// outside accepts is refused. The tables are the single list of what the
// transpiler refuses; add a row, not a code path, to cover a new construct.
type hazard struct {
	name    string
	accepts []keywords.SQLDialect
	hint    string
	// manual marks a construct that has an equivalent the transpiler does
	// not write for the user (hint names it); the refusal says so instead of
	// claiming there is no safe equivalent.
	manual bool
}

func (h *hazard) allows(to keywords.SQLDialect) bool { return slices.Contains(h.accepts, to) }

var (
	hzFinal     = &hazard{name: "ClickHouse FINAL", accepts: []keywords.SQLDialect{dClickHouse}}
	hzPrewhere  = &hazard{name: "ClickHouse PREWHERE", accepts: []keywords.SQLDialect{dClickHouse}, hint: "use WHERE"}
	hzSample    = &hazard{name: "ClickHouse SAMPLE", accepts: []keywords.SQLDialect{dClickHouse}}
	hzArrayJoin = &hazard{name: "ClickHouse ARRAY JOIN", accepts: []keywords.SQLDialect{dClickHouse}}
	hzLimitBy   = &hazard{name: "ClickHouse LIMIT .. BY", hint: "filter ROW_NUMBER() over each group in an outer query", accepts: []keywords.SQLDialect{dClickHouse}}
	hzSettings  = &hazard{name: "ClickHouse SETTINGS", hint: "set the corresponding query options on the connection", accepts: []keywords.SQLDialect{dClickHouse}}
	hzFormat    = &hazard{name: "ClickHouse FORMAT", hint: "format the result rows in the client", accepts: []keywords.SQLDialect{dClickHouse}}
	// hzCHColumnMatcher covers the ClickHouse-only wildcard modifiers:
	// * LIKE, EXCEPT STRICT, EXCEPT ('regexp'), REPLACE STRICT and APPLY.
	hzCHColumnMatcher = &hazard{name: "ClickHouse column matcher (* LIKE, EXCEPT STRICT, EXCEPT (regexp), REPLACE STRICT, APPLY)", accepts: []keywords.SQLDialect{dClickHouse}}
	hzWithFill        = &hazard{name: "ClickHouse ORDER BY .. WITH FILL", accepts: []keywords.SQLDialect{dClickHouse}}
	hzInterpolate     = &hazard{name: "ClickHouse INTERPOLATE", accepts: []keywords.SQLDialect{dClickHouse}}
	hzInsertFunc      = &hazard{name: "ClickHouse INSERT INTO FUNCTION", accepts: []keywords.SQLDialect{dClickHouse}}
	hzTableHints      = &hazard{name: "SQL Server table hint (WITH (...))", accepts: []keywords.SQLDialect{dSQLServer}}
	hzQueryHints      = &hazard{name: "SQL Server OPTION (...) query hint", accepts: []keywords.SQLDialect{dSQLServer}}
	hzOutput          = &hazard{name: "SQL Server OUTPUT clause", accepts: []keywords.SQLDialect{dSQLServer}, hint: "use RETURNING where the target supports it"}
	// QUALIFY: ClickHouse filters after the window functions as Snowflake
	// does (checked on a live server). Oracle stays refused: the supported
	// Oracle target is 19c, and QUALIFY needs 23ai.
	hzQualify   = &hazard{name: "QUALIFY", accepts: []keywords.SQLDialect{dSnowflake, dClickHouse}, hint: "filter on the window function in an enclosing SELECT"}
	hzConnectBy = &hazard{name: "CONNECT BY / START WITH", accepts: []keywords.SQLDialect{dOracle, dMariaDB, dSnowflake, dRedshift}, hint: "use WITH RECURSIVE"}
	hzSiblings  = &hazard{name: "ORDER SIBLINGS BY", accepts: []keywords.SQLDialect{dOracle}}
	hzOuterJoin = &hazard{name: "Oracle outer join operator (+)", accepts: []keywords.SQLDialect{dOracle}, hint: "use LEFT/RIGHT JOIN"}
	hzSysdate   = &hazard{name: "Oracle SYSDATE", accepts: []keywords.SQLDialect{dOracle}, hint: "use CURRENT_TIMESTAMP and check any date arithmetic: Oracle adds days as numbers"}
	hzRownum    = &hazard{name: "Oracle ROWNUM", accepts: []keywords.SQLDialect{dOracle}, hint: "use a row limit or ROW_NUMBER()"}
	// DISTINCT ON: ClickHouse sorts before it keeps the first row of each
	// group, as PostgreSQL does (checked on a live server).
	hzDistinctOn   = &hazard{name: "DISTINCT ON", accepts: []keywords.SQLDialect{dPostgres, dClickHouse}}
	hzOnDuplicate  = &hazard{name: "ON DUPLICATE KEY UPDATE", accepts: []keywords.SQLDialect{dMySQL, dMariaDB}, hint: "use ON CONFLICT or MERGE with an explicit conflict target"}
	hzOnConflict   = &hazard{name: "ON CONFLICT", accepts: []keywords.SQLDialect{dPostgres, dSQLite}, hint: "use ON DUPLICATE KEY UPDATE or MERGE"}
	hzReturning    = &hazard{name: "RETURNING", accepts: []keywords.SQLDialect{dPostgres, dSQLite, dOracle, dMariaDB}}
	hzReturnNoInto = &hazard{name: "RETURNING without INTO", accepts: []keywords.SQLDialect{dPostgres, dSQLite, dMariaDB}, hint: "Oracle requires RETURNING .. INTO"}
	hzReplace      = &hazard{name: "REPLACE INTO", accepts: []keywords.SQLDialect{dMySQL, dMariaDB, dSQLite}}
	hzDMLOrder     = &hazard{name: "ORDER BY / LIMIT in UPDATE or DELETE", accepts: []keywords.SQLDialect{dMySQL, dMariaDB}}
	hzSystemTime   = &hazard{name: "FOR SYSTEM_TIME", accepts: []keywords.SQLDialect{dMariaDB, dSQLServer}}
	hzVersioning   = &hazard{name: "WITH SYSTEM VERSIONING / PERIOD FOR", accepts: []keywords.SQLDialect{dMariaDB}}
	hzCallDBLink   = &hazard{name: "Oracle function call over a database link (f@link(...))", accepts: []keywords.SQLDialect{dOracle}}
	hzBQAggClause  = &hazard{name: "BigQuery aggregate clause (IGNORE NULLS inside the call, HAVING MAX / MIN, LIMIT)", accepts: []keywords.SQLDialect{dBigQuery}}
	hzInsertRow    = &hazard{name: "BigQuery MERGE ... INSERT ROW", accepts: []keywords.SQLDialect{dBigQuery}, hint: "list the columns: INSERT (a, b) VALUES (s.a, s.b)"}
	hzCastFormat   = &hazard{name: "BigQuery CAST ... FORMAT", accepts: []keywords.SQLDialect{dBigQuery}}
	hzRelationArg  = &hazard{name: "BigQuery MODEL / TABLE function argument", accepts: []keywords.SQLDialect{dBigQuery}}
	hzModel        = &hazard{name: "Oracle MODEL clause", hint: "express the cell rules as joins and window calculations", accepts: []keywords.SQLDialect{dOracle}}
	// hzCharsetHex is a MySQL character-set introducer before a hex or bit
	// value (_latin1 X'41', _binary 0x41): elsewhere the value has no
	// character set, and X'..' / 0x.. mean other types.
	hzCharsetHex   = &hazard{name: "MySQL character-set introducer on a hex or bit literal", accepts: []keywords.SQLDialect{dMySQL, dMariaDB}}
	hzSequence     = &hazard{name: "sequence DDL", accepts: []keywords.SQLDialect{dPostgres, dSQLServer, dOracle, dMariaDB, dSnowflake}}
	hzArrayCtor    = &hazard{name: "ARRAY[...] constructor", accepts: []keywords.SQLDialect{dPostgres}}
	hzLocking      = &hazard{name: "FOR UPDATE / FOR SHARE locking clause", accepts: []keywords.SQLDialect{dPostgres, dMySQL, dMariaDB, dOracle}}
	hzTableOptions = &hazard{name: "MySQL table option (ENGINE, CHARSET, ...)", accepts: []keywords.SQLDialect{dMySQL, dMariaDB}}
	hzCHTableOpts  = &hazard{name: "ClickHouse table engine clause (ENGINE=...)", accepts: []keywords.SQLDialect{dClickHouse}}
	hzUnsigned     = &hazard{name: "MySQL UNSIGNED / ZEROFILL / SIGNED type", accepts: []keywords.SQLDialect{dMySQL, dMariaDB},
		hint: "write CAST(x AS BIGINT) for SIGNED; UNSIGNED needs a wider type, such as DECIMAL(20,0) for BIGINT UNSIGNED"}
	hzPipesConcat = &hazard{name: "|| string concatenation", accepts: []keywords.SQLDialect{dPostgres, dSQLite, dOracle, dSnowflake, dClickHouse}, hint: "use CONCAT() (note it treats NULL differently)"}
	hzInterval    = &hazard{name: "INTERVAL expression", accepts: []keywords.SQLDialect{dPostgres, dMySQL, dMariaDB, dSnowflake, dClickHouse}, hint: "use the target's date arithmetic functions"}
	// Bind parameters and variables (?, $1, :name, @name, @@name, ...) are
	// translated or refused by the parameter stage (params.go), which sees
	// the source token order.
	// GROUP BY ALL: Oracle stays refused for the same reason as QUALIFY
	// (the supported Oracle target is 19c; GROUP BY ALL needs 23ai). The
	// other checked engines have no such form (#1041).
	hzGroupByAll = &hazard{name: "GROUP BY ALL", accepts: []keywords.SQLDialect{dSnowflake, dClickHouse}, hint: "list the grouping expressions", manual: true}

	// Redshift's approximate count; other engines spell it as a function.
	hzApproximate = &hazard{name: "Redshift APPROXIMATE COUNT(DISTINCT ..)", accepts: []keywords.SQLDialect{dRedshift}, hint: "use the target's approximate distinct count function, or COUNT(DISTINCT ..) for an exact one"}
)

// insertModifiers maps an INSERT/UPDATE/DELETE modifier keyword to its hazard.
func modifierHazard(m string) *hazard {
	switch strings.ToUpper(m) {
	case "IGNORE", "LOW_PRIORITY", "HIGH_PRIORITY", "DELAYED", "QUICK":
		return &hazard{name: "MySQL statement modifier " + strings.ToUpper(m), accepts: []keywords.SQLDialect{dMySQL, dMariaDB}}
	case "OVERWRITE":
		return &hazard{name: "INSERT OVERWRITE", accepts: []keywords.SQLDialect{dSnowflake}}
	}
	if strings.HasPrefix(strings.ToUpper(m), "OR ") {
		return &hazard{name: "SQLite conflict clause INSERT " + strings.ToUpper(m), accepts: []keywords.SQLDialect{dSQLite}}
	}
	return nil
}

// mysqlFuncHazards are the MySQL and MariaDB functions with no same-named,
// same-meaning function in other dialects.
var mysqlFuncHazards = []funcHazard{
	{"DATE_FORMAT", -1, []keywords.SQLDialect{dMySQL, dMariaDB}},
	{"TIME_FORMAT", -1, []keywords.SQLDialect{dMySQL, dMariaDB}},
	{"STR_TO_DATE", -1, []keywords.SQLDialect{dMySQL, dMariaDB}},
	{"UNIX_TIMESTAMP", -1, []keywords.SQLDialect{dMySQL, dMariaDB}},
	{"FROM_UNIXTIME", -1, []keywords.SQLDialect{dMySQL, dMariaDB}},
	{"DATE_SUB", -1, []keywords.SQLDialect{dMySQL, dMariaDB}},
	{"DATE_ADD", -1, []keywords.SQLDialect{dMySQL, dMariaDB}},
	{"ADDDATE", -1, []keywords.SQLDialect{dMySQL, dMariaDB}},
	{"SUBDATE", -1, []keywords.SQLDialect{dMySQL, dMariaDB}},
	{"FIND_IN_SET", -1, []keywords.SQLDialect{dMySQL, dMariaDB}},
	{"LAST_INSERT_ID", -1, []keywords.SQLDialect{dMySQL, dMariaDB}},
	{"SYSDATE", -1, []keywords.SQLDialect{dMySQL, dMariaDB}},
}

// funcHazard is one row of funcHazards.
type funcHazard = struct {
	name    string
	argc    int
	accepts []keywords.SQLDialect
}

// funcHazards lists source-dialect functions that other dialects lack or read
// differently, with the targets that spell them the same way. Functions with
// a safe equivalent are translated instead (translateFunction). Names match
// case-insensitively. argc is the required argument count, or -1 for any.
var funcHazards = map[keywords.SQLDialect][]funcHazard{
	dMySQL:   mysqlFuncHazards,
	dMariaDB: mysqlFuncHazards,
	dPostgres: {
		{"DATE_TRUNC", -1, []keywords.SQLDialect{dPostgres, dSnowflake, dClickHouse}},
		{"ARRAY_AGG", -1, []keywords.SQLDialect{dPostgres, dSnowflake}},
		{"TO_CHAR", -1, []keywords.SQLDialect{dPostgres, dOracle, dSnowflake}},
		{"AGE", -1, []keywords.SQLDialect{dPostgres}},
	},
	dOracle: {
		{"MONTHS_BETWEEN", -1, []keywords.SQLDialect{dOracle, dSnowflake}},
		{"LAST_DAY", -1, []keywords.SQLDialect{dOracle, dSnowflake, dMySQL, dMariaDB}},
		{"NEXT_DAY", -1, []keywords.SQLDialect{dOracle, dSnowflake}},
		{"SYSTIMESTAMP", -1, []keywords.SQLDialect{dOracle}},
	},
	dSnowflake: {
		{"DIV0NULL", -1, []keywords.SQLDialect{dSnowflake}},
		{"TRY_TO_*", -1, []keywords.SQLDialect{dSnowflake}},
		{"DATEADD", -1, []keywords.SQLDialect{dSnowflake, dSQLServer}},
		{"TIMESTAMPADD", -1, []keywords.SQLDialect{dSnowflake}},
		{"TIMESTAMPDIFF", 3, []keywords.SQLDialect{dSnowflake, dMySQL, dMariaDB}},
		{"PARSE_JSON", -1, []keywords.SQLDialect{dSnowflake}},
		{"OBJECT_CONSTRUCT", -1, []keywords.SQLDialect{dSnowflake}},
		{"ARRAY_CONSTRUCT", -1, []keywords.SQLDialect{dSnowflake}},
		{"TO_VARIANT", -1, []keywords.SQLDialect{dSnowflake}},
		{"TO_VARCHAR", -1, []keywords.SQLDialect{dSnowflake}},
		{"SYSDATE", -1, []keywords.SQLDialect{dSnowflake}},
	},
	dSQLServer: {
		{"GETDATE", 0, []keywords.SQLDialect{dSQLServer}},
		{"DATEADD", -1, []keywords.SQLDialect{dSQLServer, dSnowflake}},
		{"LEN", -1, []keywords.SQLDialect{dSQLServer, dSnowflake}},
		{"NEWID", -1, []keywords.SQLDialect{dSQLServer}},
		{"GETUTCDATE", -1, []keywords.SQLDialect{dSQLServer}},
		{"SYSDATETIME", -1, []keywords.SQLDialect{dSQLServer}},
	},
}

// hazardKnown reports whether d has a support table. Other targets (BigQuery,
// Redshift, generic) are not checked, except for the grouping forms of
// BigQuery and Redshift (groupingKnown).
func hazardKnown(d keywords.SQLDialect) bool {
	switch d {
	case dMySQL, dMariaDB, dPostgres, dSQLite, dSQLServer, dOracle, dSnowflake, dClickHouse:
		return true
	}
	return false
}

func mysqlFamily(d keywords.SQLDialect) bool { return d == dMySQL || d == dMariaDB }

// stringDoubleQuotes reports whether "text" is a string literal in d (MySQL
// and MariaDB without ANSI_QUOTES, BigQuery) rather than a delimited name.
func stringDoubleQuotes(d keywords.SQLDialect) bool {
	return mysqlFamily(d) || d == keywords.DialectBigQuery
}

// hazardWalk is one pass over a statement. It visits every node reachable
// through exported fields by reflection (like forEachLiteral) so a node held
// by a field that Node.Children omits is still checked.
type hazardWalk struct {
	from, to     keywords.SQLDialect
	vendorOnly   bool          // source syntax that must be checked before any rewrites
	vendor       vendorSources // the flag of vendorSource, set by run
	translate    bool          // true: source-side rewrites; false: target-side checks
	found        []*UnsupportedConstructError
	late         []*UnsupportedConstructError // reported only when found is empty
	changed      bool
	mergeSource  *ast.TableReference // the USING query of the MERGE being checked; its alias is SourceAlias
	derived      int                 // aliases given to derived tables
	plusToConcat bool                // a T-SQL + chain became ||
	dqOnly       bool                // only the double-quoted string translation (from == to or unchecked target)
	groupingOnly bool                // a target with no support table but a grouping row (BigQuery, Redshift)
	// groupingCalls: the source may hold a GROUPING() call (its text has
	// "grouping" in some letter case), so a SELECT is searched for one.
	groupingCalls bool
	arithSeen     map[ast.Node]struct{}
	concats       map[*ast.BinaryExpression]struct{}
	arith         map[ast.Expression]string // current-time operands of + or - ("date arithmetic") or of Oracle TRUNC / ROUND
	seen          *seenSet
	valuesAt      map[*ast.Values]valuesPlace // where each VALUES query sits (values_hazards.go)
}

func (w *hazardWalk) require(h *hazard, pos models.Location) {
	if h == nil || h.allows(w.to) {
		return
	}
	e := &UnsupportedConstructError{Construct: h.name, Pos: pos, Target: w.to, Hint: h.hint}
	if h.manual {
		e.Reason = fmt.Sprintf("%s is not supported in %s and is not translated automatically", h.name, w.to)
	}
	w.found = append(w.found, e)
}

type hazardFrame struct {
	v         reflect.Value
	p         *reflplan.Plan
	pos       models.Location
	hierarchy bool // innermost SELECT has CONNECT BY
	slotOK    bool // an Identifier stored here is a value, not a name
	konst     bool // ORDER BY / GROUP BY key: a string here is a constant
}

var (
	locationType = reflect.TypeFor[models.Location]()
	// structFlagCache maps a struct type to its *structFlags.
	structFlagCache reflplan.TypeCache[structFlags]
	// nameFields lists the expression-typed fields whose Identifier children
	// are names (columns, assignment targets), never values. Everything else
	// is a value position, where a MySQL "text" is a string.
	nameFields = map[string]bool{
		"UpdateExpression.Column": true, "JoinClause.Using": true, "InsertStatement.Columns": true,
		"ReplaceStatement.Columns": true, "OnConflict.Target": true, "OutputInto.Columns": true,
		"MultiInsertInto.Columns": true, "MatchAgainstExpression.Columns": true,
		"AssignmentExpression.Target": true, "SelectInto.Targets": true, "Insert.Columns": true,
		"TableEngineClauses.PrimaryKey": true, "SelectStatement.DistinctOnColumns": true,
		"AlterTableOperation.Using": true, "AlterPolicyOperation.Using": true,
	}
	// constFields lists the fields where a double-quoted Identifier read as a
	// string would be a constant sort or group key: refused unless the target
	// reads "text" the same way.
	constFields = map[string]bool{"OrderByExpression.Expression": true, "SelectStatement.GroupBy": true}
)

// locLine and locColumn are the field indices of models.Location
// {Line, Column int}, so a position is read with Field(i).Int() instead of
// boxing the struct through Interface() on every node.
// TestReadLocationMatchesInterface pins them to the struct's layout.
const (
	locLine   = 0
	locColumn = 1
)

// readLocation reads a models.Location field value without boxing it.
func readLocation(v reflect.Value) models.Location {
	return models.Location{Line: int(v.Field(locLine).Int()), Column: int(v.Field(locColumn).Int())}
}

// fieldFlags are the per-field walk flags of one struct field in
// reflplan.Plan.Fields: slotOK is !nameFields[key] and konst is
// constFields[key], for key "Type.Field".
type fieldFlags struct{ slotOK, konst bool }

// structFlags is the walk table of one struct plan, computed once from
// nameFields and constFields (which stay the source of truth).
type structFlags struct {
	pos    int           // field index of a models.Location Pos field, or -1
	engine engineNode    // the type's number for checkEngineSyntax
	vendor vendorSources // the sources whose vendor check looks at the type
	gap    uint8         // checkGap looks at the type
	fields []fieldFlags  // parallel to Plan.Fields
}

// structFlagsOf returns the walk table of the struct plan p, building it on
// first use. Tables are immutable once published.
func structFlagsOf(p *reflplan.Plan) *structFlags {
	t := p.Type
	if sf := structFlagCache.Load(t); sf != nil {
		return sf
	}
	sf := &structFlags{pos: -1, engine: engineNodes[t], vendor: vendorTypes[t], gap: gapTypes[t], fields: make([]fieldFlags, len(p.Fields))}
	if f, ok := t.FieldByName("Pos"); ok && f.Type == locationType && len(f.Index) == 1 {
		sf.pos = f.Index[0]
	}
	name := t.Name()
	for i, fp := range p.Fields {
		key := name + "." + t.Field(fp.Index).Name
		sf.fields[i] = fieldFlags{slotOK: !nameFields[key], konst: constFields[key]}
	}
	return structFlagCache.LoadOrStore(t, sf)
}

func (w *hazardWalk) run(root reflect.Value) {
	w.vendor = w.vendorSource()
	w.seen = getSeen()
	defer func() {
		putSeen(w.seen)
		w.seen = nil
	}()
	checkHierarchy := !w.translate && (w.from == dOracle || w.from == dMariaDB) && (w.to == dSnowflake || w.to == dRedshift)
	var small [64]hazardFrame
	stack := append(small[:0], hazardFrame{v: root, p: reflplan.Of(root.Type())})
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		v := f.v
		switch v.Kind() {
		case reflect.Interface:
			if v.IsNil() {
				continue
			}
			e := v.Elem()
			if w.translate && f.slotOK && v.CanSet() && e.Kind() == reflect.Pointer && !e.IsNil() {
				if repl := w.replaceSlot(e, f.konst, f.pos); repl != nil {
					if rv := reflect.ValueOf(repl); rv.Type().AssignableTo(v.Type()) {
						v.Set(rv)
						w.changed = true
						continue
					}
				}
			}
			stack = append(stack, hazardFrame{v: e, p: reflplan.Of(e.Type()), pos: f.pos, hierarchy: f.hierarchy, slotOK: f.slotOK})
		case reflect.Pointer:
			if v.IsNil() {
				continue
			}
			if !w.seen.add(seenPtr{f.p.Type, v.Pointer()}) {
				continue
			}
			stack = append(stack, hazardFrame{v: v.Elem(), p: f.p.Elem, pos: f.pos, hierarchy: f.hierarchy})
		case reflect.Struct:
			sf := structFlagsOf(f.p)
			if sf.pos >= 0 {
				if loc := readLocation(v.Field(sf.pos)); loc.Line > 0 {
					f.pos = loc
				}
			}
			if checkHierarchy {
				switch f.p.Type {
				case selectType:
					f.hierarchy = w.checkHierarchy(addr[ast.SelectStatement](v))
				case identType:
					if f.hierarchy {
						w.checkHierarchyColumn(addr[ast.Identifier](v))
					}
				}
			}
			w.visit(f.p.Type, sf, v, f.pos)
			for i := len(f.p.Fields) - 1; i >= 0; i-- {
				fp, ff := f.p.Fields[i], sf.fields[i]
				stack = append(stack, hazardFrame{v: v.Field(fp.Index), p: fp.Plan, pos: f.pos,
					hierarchy: f.hierarchy, slotOK: ff.slotOK, konst: ff.konst})
			}
		case reflect.Slice, reflect.Array:
			if !f.p.Elem.Reach {
				continue
			}
			for i := v.Len() - 1; i >= 0; i-- {
				stack = append(stack, hazardFrame{v: v.Index(i), p: f.p.Elem, pos: f.pos, hierarchy: f.hierarchy, slotOK: f.slotOK, konst: f.konst})
			}
		case reflect.Map:
			if !f.p.Elem.Reach {
				continue
			}
			iter := v.MapRange()
			for iter.Next() {
				stack = append(stack, hazardFrame{v: iter.Value(), p: f.p.Elem, pos: f.pos, hierarchy: f.hierarchy})
			}
		}
	}
}

// replaceSlot returns the node that should replace the expression held in a
// value slot, or nil to keep it. It is the only place a node is swapped.
func (w *hazardWalk) replaceSlot(e reflect.Value, konst bool, pos models.Location) ast.Expression {
	// MySQL and MariaDB read "text" as a string literal unless ANSI_QUOTES is
	// set; everywhere else it is a delimited name. Carried over as an
	// identifier it would silently become a column.
	if n, ok := e.Interface().(*ast.Identifier); ok && stringDoubleQuotes(w.from) && n.QuoteStyle == '"' && n.Table == "" {
		if konst && !mysqlFamily(w.to) {
			if n.Pos.Line > 0 {
				pos = n.Pos
			}
			w.found = append(w.found, &UnsupportedConstructError{
				Construct: `double-quoted string "` + n.Name + `" as an ORDER BY / GROUP BY key`, Pos: pos, Target: w.to,
				Hint: "MySQL reads it as a constant, not a column; write the column name with backticks",
			})
			return nil
		}
		return &ast.LiteralValue{Value: n.Name, Type: "string"}
	}
	if w.dqOnly {
		return nil
	}
	x, ok := e.Interface().(ast.Expression)
	if !ok {
		return nil
	}
	if w.from == dOracle {
		if w.deferSysdate(x) {
			return x
		}
		if repl, today := w.oracleToday(x); today {
			return repl
		}
	}
	if isCurrentTime(x, w.from) {
		name := currentTimeName(x, w.from)
		if where, inArith := w.arith[x]; inArith {
			hint := "Oracle and T-SQL add and subtract days or date parts here; use the target's interval arithmetic"
			switch {
			case where == dateArithmetic:
			case name == "Oracle SYSDATE":
				hint = "SYSDATE is the time in the Oracle server's operating-system time zone, which no target's current date follows; " +
					"use the target's current date (it follows the session time zone, like Oracle CURRENT_DATE)"
			default:
				hint = "Oracle " + where + " of a date works to the day or to a format unit; use the target's date truncation"
			}
			w.found = append(w.found, &UnsupportedConstructError{
				Construct: name + " in " + where, Pos: currentTimePos(x), Target: w.to,
				Hint: hint,
			})
			return nil
		}
		if name == "Oracle CURRENT_DATE" {
			if hint := noSessionDate(w.to); hint != "" {
				w.found = append(w.found, &UnsupportedConstructError{
					Construct: name, Pos: currentTimePos(x), Target: w.to, Hint: hint,
				})
				return nil
			}
		}
		return &ast.Identifier{Name: "CURRENT_TIMESTAMP"}
	}
	return nil
}

// oracleToday handles Oracle TRUNC(CURRENT_DATE) (or with a day unit), today
// in the session time zone: written as the target's current date, or refused
// where the target has no date in the session time zone. today is false when
// x is not that call, or when it is an operand of date arithmetic, which is
// refused on its CURRENT_DATE instead.
func (w *hazardWalk) oracleToday(x ast.Expression) (repl ast.Expression, today bool) {
	r, ok := rules.OracleToday(x, w.to)
	if !ok {
		return nil, false
	}
	f, _ := x.(*ast.FunctionCall)
	if where, marked := w.arith[f.Arguments[0]]; marked && where == dateArithmetic {
		return nil, false
	}
	if r != nil {
		return r, true
	}
	w.found = append(w.found, &UnsupportedConstructError{
		Construct: "Oracle TRUNC(CURRENT_DATE)", Pos: f.Pos, Target: w.to, Hint: noSessionDate(w.to),
	})
	// The call itself is kept, so its CURRENT_DATE is not reported again.
	return x, true
}

// noSessionDate explains why a target has no current date in the session
// time zone, which Oracle CURRENT_DATE follows, or returns "".
func noSessionDate(to keywords.SQLDialect) string {
	switch to {
	case dSQLServer:
		return "Oracle CURRENT_DATE is the date and time in the session time zone; SQL Server has none (GETDATE() is the server's local time); write CAST(GETDATE() AS DATE) or GETDATE() if the server's date or time is meant"
	case dSQLite:
		return "Oracle CURRENT_DATE is the date and time in the session time zone; SQLite has none ('now' is UTC); write DATE('now') or DATETIME('now') if the UTC date or time is meant"
	}
	return ""
}

// isCurrentTime reports whether e is the source dialect's "now" without
// arguments: Oracle SYSDATE and CURRENT_DATE (both a DATE with the time of
// day), T-SQL GETDATE().
func isCurrentTime(e ast.Expression, from keywords.SQLDialect) bool {
	switch x := e.(type) {
	case *ast.Identifier:
		return from == dOracle && x != nil && (strings.EqualFold(x.Name, "SYSDATE") || strings.EqualFold(x.Name, "CURRENT_DATE")) &&
			x.Table == "" && x.QuoteStyle == 0 && !x.Quoted
	case *ast.FunctionCall:
		return from == dSQLServer && x != nil && x.NameQuote == 0 && strings.EqualFold(x.Name, "GETDATE") && len(x.Arguments) == 0 &&
			x.Over == nil && x.Filter == nil && !x.Distinct
	}
	return false
}

func currentTimeName(e ast.Expression, from keywords.SQLDialect) string {
	if id, ok := e.(*ast.Identifier); ok && id != nil && from == dOracle {
		return "Oracle " + strings.ToUpper(id.Name)
	}
	return "GETDATE()"
}

func currentTimePos(e ast.Expression) models.Location {
	switch x := e.(type) {
	case *ast.Identifier:
		return x.Pos
	case *ast.FunctionCall:
		return x.Pos
	}
	return models.Location{}
}

// markArithmetic records every current-time node below a + or - (at any
// depth, through parentheses, casts and calls): SYSDATE - 1 means one day in
// Oracle, TRUNC(SYSDATE) - 1 depends on TRUNC, and no target reads these the
// same way, so those operands are refused instead of translated. Each node is
// visited once, so deeply nested chains stay linear.
func (w *hazardWalk) markArithmetic(b *ast.BinaryExpression) {
	if b.Operator != "+" && b.Operator != "-" {
		return
	}
	w.markCurrentTimeBelow(b, dateArithmetic)
}

// dateArithmetic names a current-time operand of + or - in a refusal.
const dateArithmetic = "date arithmetic"

// markCurrentTimeBelow marks the current-time nodes in the subtree of root as
// used in where (date arithmetic, TRUNC, ROUND).
func (w *hazardWalk) markCurrentTimeBelow(root ast.Node, where string) {
	if w.arithSeen == nil {
		w.arithSeen = map[ast.Node]struct{}{}
	}
	stack := []ast.Node{root}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n == nil {
			continue
		}
		// Only pointers are comparable map keys for every node type; a node
		// held by value is walked without the visited check.
		if rv := reflect.ValueOf(n); rv.Kind() == reflect.Pointer {
			if rv.IsNil() {
				continue
			}
			if _, done := w.arithSeen[n]; done {
				continue
			}
			w.arithSeen[n] = struct{}{}
		}
		if x, ok := n.(ast.Expression); ok && isCurrentTime(x, w.from) {
			if w.arith == nil {
				w.arith = map[ast.Expression]string{}
			}
			w.arith[x] = where
			continue
		}
		stack = append(stack, n.Children()...)
	}
}

// dropDual removes Oracle's dummy FROM DUAL when the target allows SELECT
// without FROM, and refuses it when dropping would change the query.
func (w *hazardWalk) dropDual(s *ast.SelectStatement) {
	for i := range s.From {
		r := &s.From[i]
		if !strings.EqualFold(r.Name, "DUAL") || r.Subquery != nil || r.TableFunc != nil {
			continue
		}
		switch {
		case mysqlFamily(w.to):
			// DUAL is valid as written.
		case w.to == dSnowflake && s.ConnectBy != nil:
			// CONNECT BY needs a FROM clause, and Snowflake reads DUAL too.
		case len(s.From) == 1 && len(s.Joins) == 0 && r.Alias == "" && len(r.TableHints) == 0:
			s.From = nil
			s.TableName = ""
			w.changed = true
		default:
			w.found = append(w.found, &UnsupportedConstructError{
				Construct: "Oracle DUAL with a join or alias", Pos: s.Pos, Target: w.to,
				Hint: "use SELECT without FROM",
			})
		}
		return
	}
}

// addDual gives a SELECT without FROM Oracle's dummy FROM DUAL: before 23ai
// Oracle requires a FROM clause (ORA-00923). The walk reaches every SELECT
// of the statement, so subqueries, CTE bodies and set-operation branches are
// covered. It runs only for a source other than Oracle (checkTarget skips
// from == to), so Oracle SQL is written as the source has it.
func addDual(s *ast.SelectStatement) {
	if len(s.From) > 0 || len(s.Joins) > 0 || s.TableName != "" {
		return
	}
	s.From = append(s.From, ast.TableReference{Name: "DUAL"})
	s.TableName = "DUAL"
}

func addr[T any](v reflect.Value) *T {
	if v.CanAddr() {
		if p, ok := v.Addr().Interface().(*T); ok {
			return p
		}
	}
	if x, ok := v.Interface().(T); ok {
		return &x
	}
	return nil
}

var (
	selectType     = reflect.TypeFor[ast.SelectStatement]()
	tableRefType   = reflect.TypeFor[ast.TableReference]()
	insertType     = reflect.TypeFor[ast.InsertStatement]()
	updateType     = reflect.TypeFor[ast.UpdateStatement]()
	deleteType     = reflect.TypeFor[ast.DeleteStatement]()
	replaceType    = reflect.TypeFor[ast.ReplaceStatement]()
	dmlTargetType  = reflect.TypeFor[ast.DMLTargetFields]()
	insertDialectT = reflect.TypeFor[ast.InsertDialectFields]()
	selectExtrasT  = reflect.TypeFor[ast.SelectExtras]()
	orderByType    = reflect.TypeFor[ast.OrderByExpression]()
	createTableT   = reflect.TypeFor[ast.CreateTableStatement]()
	createViewT    = reflect.TypeFor[ast.CreateViewStatement]()
	createMatViewT = reflect.TypeFor[ast.CreateMaterializedViewStatement]()
	dropType       = reflect.TypeFor[ast.DropStatement]()
	truncateType   = reflect.TypeFor[ast.TruncateStatement]()
	columnDefType  = reflect.TypeFor[ast.ColumnDef]()
	castType       = reflect.TypeFor[ast.CastExpression]()
	binaryType     = reflect.TypeFor[ast.BinaryExpression]()
	funcCallType   = reflect.TypeFor[ast.FunctionCall]()
	identType      = reflect.TypeFor[ast.Identifier]()
	intervalType   = reflect.TypeFor[ast.IntervalExpression]()
	outerJoinType  = reflect.TypeFor[ast.OuterJoinMarker]()
	arrayCtorType  = reflect.TypeFor[ast.ArrayConstructorExpression]()
	utilityType    = reflect.TypeFor[ast.UtilityStatement]()
	createSeqType  = reflect.TypeFor[ast.CreateSequenceStatement]()
	alterSeqType   = reflect.TypeFor[ast.AlterSequenceStatement]()
	dropSeqType    = reflect.TypeFor[ast.DropSequenceStatement]()
	createIndexT   = reflect.TypeFor[ast.CreateIndexStatement]()
	alterTableOpT  = reflect.TypeFor[ast.AlterTableOperation]()
	inExprType     = reflect.TypeFor[ast.InExpression]()
	starExprType   = reflect.TypeFor[ast.StarExpression]()
	mergeActionT   = reflect.TypeFor[ast.MergeAction]()
	keywordArgT    = reflect.TypeFor[ast.KeywordArgument]()
)

// visit dispatches on the node type. Source-side rewrites (w.translate) run
// before the rewrite rules; target-side checks run after them, so a rule that
// fixes a construct (LIMIT, ILIKE, ARRAY for SQLite) is never second-guessed.
func (w *hazardWalk) visit(t reflect.Type, sf *structFlags, v reflect.Value, pos models.Location) {
	if w.vendorOnly {
		w.checkVendorNode(v, pos)
		return
	}
	if w.translate {
		if sf.vendor&w.vendor != 0 && v.CanAddr() && v.Addr().CanInterface() {
			if name := w.vendorConstruct(v.Addr().Interface()); name != "" {
				w.found = append(w.found, &UnsupportedConstructError{Construct: name, Pos: pos, Target: w.to})
			}
		}
		w.visitSource(t, v)
		return
	}
	// These clauses must also be checked for targets without a full support table.
	if sf.vendor&w.vendor != 0 && v.CanAddr() && v.CanInterface() {
		w.checkWarehouseSyntax(v.Addr().Interface(), pos)
	}
	if sf.engine != engineNone {
		w.checkOpenSourceSyntax(sf.engine, v, pos)
	}
	if w.groupingOnly {
		w.checkSharedSyntax(t, v, pos)
		if t == selectType {
			if s := addr[ast.SelectStatement](v); s != nil {
				w.checkGrouping(s, pos)
			}
		}
		return
	}
	w.visitValues(t, v, pos)
	if sf.gap != 0 {
		w.checkGap(sf.gap, t, v, pos)
	}
	if sf.engine != engineNone {
		w.checkEngineSyntax(sf.engine, v, pos)
	}
	switch t {
	// The cases are compared in order: the most frequent nodes come first.
	case binaryType:
		if b := addr[ast.BinaryExpression](v); b != nil && b.Operator == "||" && !b.PipesOr && b.CustomOp == nil {
			w.require(hzPipesConcat, pos)
		}
	case identType:
		id := addr[ast.Identifier](v)
		if id == nil {
			break
		}
		if id.Table != "" {
			break
		}
		if id.QuoteStyle != 0 || id.Quoted {
			break
		}
		w.gapBareName(id, pos)
		if w.from == dOracle {
			switch {
			case id.Pseudo == ast.PseudoColumnRownum || strings.EqualFold(id.Name, "ROWNUM") || strings.EqualFold(id.Name, "ROWID"):
				w.require(hzRownum, pos)
			case strings.EqualFold(id.Name, "SYSDATE"):
				w.require(hzSysdate, pos)
			}
		}
	case literalType:
		// Placeholders are classified by the parameter stage (params.go).
		if l := addr[ast.LiteralValue](v); l != nil && l.DialectExtras().Charset != "" {
			w.require(hzCharsetHex, pos)
		}
	case selectType:
		if s := addr[ast.SelectStatement](v); s != nil {
			w.checkSelect(s, pos)
		}
	case selectExtrasT:
		if x := addr[ast.SelectExtras](v); x != nil {
			w.checkSelectExtras(x, pos)
		}
	case tableRefType:
		if r := addr[ast.TableReference](v); r != nil {
			if r.Subquery == nil && r.TableFunc == nil {
				w.checkObjectName(r.Name, r.NameQuote, r.NameDots(), pos)
			}
			if r.Final {
				w.require(hzFinal, pos)
			}
			// MySQL, MariaDB and SQL Server reject a derived table without
			// an alias (MySQL error 1248, a syntax error in the others);
			// Oracle, PostgreSQL 16+, SQLite, Snowflake and ClickHouse
			// accept it.
			if (r.Subquery != nil || r.SetSubquery != nil) && r.Alias == "" && r != w.mergeSource &&
				(mysqlFamily(w.to) || w.to == dSQLServer) {
				w.nameDerivedTable(r, pos)
			}
			if len(r.TableHints) > 0 {
				w.require(hzTableHints, pos)
			}
			if r.ForSystemTime != nil {
				w.require(hzSystemTime, pos)
			}
			if m := r.Modifiers; m != nil {
				// FROM t * (PostgreSQL: include descendant tables) and FOR
				// PATH (SQL Server graph) belong to one engine each.
				if m.InheritStar && w.to != dPostgres {
					w.found = append(w.found, &UnsupportedConstructError{Construct: "PostgreSQL FROM t * (descendant tables)", Pos: pos, Target: w.to,
						Hint: "list the tables, or drop the * if the table has no children"})
				}
				if m.ForPath && w.to != dSQLServer {
					w.found = append(w.found, &UnsupportedConstructError{Construct: "SQL Server graph FOR PATH", Pos: pos, Target: w.to})
				}
			}
		}
	case orderByType:
		if o := addr[ast.OrderByExpression](v); o != nil && o.WithFill != nil {
			w.require(hzWithFill, pos)
		}
	case insertType:
		if s := addr[ast.InsertStatement](v); s != nil {
			var q ast.NameQuote
			if s.Extras != nil {
				q = s.Extras.TableNameQuote
			}
			w.checkObjectName(s.TableName, q, s.TableNameDots(), pos)
			w.checkInsert(s, pos)
		}
	case insertDialectT:
		if x := addr[ast.InsertDialectFields](v); x != nil {
			w.checkInsertExtras(x, pos)
		}
	case updateType:
		if s := addr[ast.UpdateStatement](v); s != nil {
			w.checkObjectName(s.TableName, s.TableNameQuote, s.TableNameDots(), pos)
			w.checkReturning(len(s.Returning) > 0, s.Extras != nil && len(s.Extras.ReturningInto) > 0, pos)
		}
	case deleteType:
		if s := addr[ast.DeleteStatement](v); s != nil {
			w.checkObjectName(s.TableName, s.TableNameQuote, s.TableNameDots(), pos)
			w.checkReturning(len(s.Returning) > 0, s.Extras != nil && len(s.Extras.ReturningInto) > 0, pos)
		}
	case replaceType:
		w.require(hzReplace, pos)
		if s := addr[ast.ReplaceStatement](v); s != nil {
			w.checkReturning(len(s.Returning) > 0, false, pos)
		}
	case dmlTargetType:
		if x := addr[ast.DMLTargetFields](v); x != nil {
			for _, m := range x.Modifiers {
				w.require(modifierHazard(m), pos)
			}
			if len(x.OrderBy) > 0 || x.Limit != nil {
				w.require(hzDMLOrder, pos)
			}
			if len(x.Output) > 0 || x.OutputInto != nil {
				w.require(hzOutput, pos)
			}
		}
	case createTableT:
		if s := addr[ast.CreateTableStatement](v); s != nil {
			w.checkObjectName(s.Name, s.NameQuote, s.NameDots(), pos)
			if s.WithSystemVersioning || len(s.PeriodDefinitions) > 0 {
				w.require(hzVersioning, pos)
			}
			if len(s.Options) > 0 {
				switch {
				case mysqlFamily(w.from) && !mysqlFamily(w.to):
					w.require(hzTableOptions, optionPos(&s.Options[0], pos))
				case w.from == dClickHouse && !(mysqlFamily(w.to) && memoryEngineOnly(s)):
					w.require(hzCHTableOpts, pos)
				case w.from != dClickHouse:
					w.checkOptions("table option", s.Options, tableOptionRules, false, pos)
				}
			}
			w.checkCreateTableClauses(s, pos)
			if len(s.AsColumns) > 0 && s.AsQuery != nil {
				w.requireChecked(hzCTASColumns, pos)
			}
			w.checkBigQueryTable(s, pos)
		}
	case createIndexT:
		if s := addr[ast.CreateIndexStatement](v); s != nil {
			w.checkCreateIndex(s, pos)
		}
	case alterTableOpT:
		if op := addr[ast.AlterTableOperation](v); op != nil {
			w.checkAlterTableOp(op, pos)
		}
	case keywordArgT:
		if k := addr[ast.KeywordArgument](v); k != nil && (k.Keyword == "MODEL" || k.Keyword == "TABLE") {
			w.require(hzRelationArg, pos)
		}
	case mergeActionT:
		if a := addr[ast.MergeAction](v); a != nil && a.InsertRow {
			w.require(hzInsertRow, pos)
		}
	case starExprType:
		if s := addr[ast.StarExpression](v); s != nil &&
			(s.Like || s.ExcludeStrict || s.ExceptPattern != nil || s.ReplaceStrict || len(s.Apply) > 0) {
			w.require(hzCHColumnMatcher, pos)
		}
	case inExprType:
		if in := addr[ast.InExpression](v); in != nil && isValuesQuery(in.Subquery) {
			w.requireChecked(hzInValues, pos)
		}
	case columnDefType:
		if c := addr[ast.ColumnDef](v); c != nil {
			w.checkBigQueryColumn(c, pos)
			switch w.to {
			case dPostgres:
				w.checkPostgresColumnType(c.Type, pos)
			case dSQLite:
				w.checkSQLiteColumn(c, pos)
			}
		}
		if c := addr[ast.ColumnDef](v); c != nil && mysqlFamily(w.from) && hasUnsigned(c.Type) &&
			!(w.to == dClickHouse && clickHouseIntegerType(c.Type)) {
			w.require(hzUnsigned, pos)
		}
		// ClickHouse has no auto-increment column (Code 62: AUTO_INCREMENT
		// is not supported); the other targets get their own spelling from
		// the AutoIncrementTo rule before this check runs.
		if c := addr[ast.ColumnDef](v); c != nil && w.to == dClickHouse && hasAutoIncrement(c) {
			w.found = append(w.found, &UnsupportedConstructError{Construct: "auto-increment column", Pos: pos, Target: w.to,
				Hint: "generate the key in the application or with a function such as generateSerialID"})
		}
	case createViewT:
		if s := addr[ast.CreateViewStatement](v); s != nil {
			w.checkObjectName(s.Name, s.NameQuote, s.NameDots(), pos)
			w.checkView(s, pos)
			w.checkBigQueryOptions(s.Options, pos)
		}
	case createMatViewT:
		if s := addr[ast.CreateMaterializedViewStatement](v); s != nil {
			w.checkBigQueryOptions(s.Options, pos)
		}
	case dropType:
		if s := addr[ast.DropStatement](v); s != nil {
			for i, n := range s.Names {
				w.checkObjectName(n, quoteAt(s.NameQuotes, i), s.NameDots(i), pos)
			}
			if s.Temporary {
				w.requireChecked(hzDropTemporary, pos)
			}
			if s.Concurrently {
				w.requireChecked(hzDropConcurrently, pos)
			}
		}
	case truncateType:
		if s := addr[ast.TruncateStatement](v); s != nil {
			for i, n := range s.Tables {
				w.checkObjectName(n, quoteAt(s.TableQuotes, i), s.TableDots(i), pos)
			}
		}
	case castType:
		if c := addr[ast.CastExpression](v); c != nil && mysqlFamily(w.from) && hasUnsigned(c.Type) {
			w.require(hzUnsigned, pos)
		}
		if c := addr[ast.CastExpression](v); c != nil && c.Format != nil {
			w.require(hzCastFormat, pos)
		}
	case funcCallType:
		if f := addr[ast.FunctionCall](v); f != nil && f.Extras != nil && f.Extras.Approximate && !strings.EqualFold(f.Name, "PERCENTILE_DISC") {
			w.require(hzApproximate, pos)
		}
		if f := addr[ast.FunctionCall](v); f != nil {
			w.checkFunction(f, pos)
			if x := f.Extras; x != nil && (x.NullsInside != "" || x.Having != nil || x.Limit != nil && w.from != dMariaDB) {
				w.require(hzBQAggClause, pos)
			}
			if x := f.Extras; x != nil && x.DBLink != "" {
				w.require(hzCallDBLink, pos)
			}
		}
	case outerJoinType:
		w.require(hzOuterJoin, pos)
	case intervalType:
		// Oracle has the ANSI qualified form INTERVAL '3' MONTH only.
		if iv := addr[ast.IntervalExpression](v); iv != nil && !(w.to == dOracle && iv.Qualifier != "" && iv.ValueExpr == nil) {
			w.require(hzInterval, pos)
		}
	case arrayCtorType:
		if a := addr[ast.ArrayConstructorExpression](v); a != nil {
			w.checkArray(a, pos)
		}
	case createSeqType, alterSeqType, dropSeqType:
		w.require(hzSequence, pos)
		if !hzSequence.allows(w.to) {
			break
		}
		switch t {
		case createSeqType:
			if s := addr[ast.CreateSequenceStatement](v); s != nil {
				w.checkSequenceOptions(modelledSequenceOptions(&s.Options), pos)
			}
		case alterSeqType:
			if s := addr[ast.AlterSequenceStatement](v); s != nil {
				w.checkSequenceOptions(modelledSequenceOptions(&s.Options), pos)
			}
		}
	case utilityType:
		// Only MariaDB models sequences; elsewhere CREATE/ALTER/DROP SEQUENCE
		// is carried as written with Kind "CREATE SEQUENCE".
		u := addr[ast.UtilityStatement](v)
		if u != nil && slices.Contains(strings.Fields(strings.ToUpper(u.Kind)), "SEQUENCE") {
			w.require(hzSequence, pos)
			if hzSequence.allows(w.to) {
				if w.to == dMariaDB {
					// MariaDB sequences are BIGINT; it reads the type since 11.5.
					u.Text = sequenceAsBigint().ReplaceAllString(u.Text, "")
				}
				w.checkSequenceOptions(sequenceTextOptions(u.Text), pos)
			}
		}
		// ALTER SYSTEM is kept as written; its parameters and clauses
		// (Oracle SCOPE, KILL SESSION, ClickHouse SYSTEM commands) belong
		// to one engine, so it never crosses dialects.
		if u != nil && w.from != w.to && strings.EqualFold(u.Kind, "ALTER SYSTEM") {
			w.found = append(w.found, &UnsupportedConstructError{Construct: "ALTER SYSTEM", Pos: pos, Target: w.to,
				Hint: "system parameters and commands are engine-specific"})
		}
		// A routine, trigger, type or anonymous block is kept as written:
		// its body is procedural code of the source dialect, which no other
		// dialect family runs (MySQL and MariaDB share theirs).
		if u != nil {
			if e := proceduralUnitError(u, w.from, w.to, pos); e != nil {
				w.found = append(w.found, e)
			}
		}
	}
}

// hasAutoIncrement reports whether the column carries an auto-increment
// constraint in any source spelling: MySQL AUTO_INCREMENT, SQLite
// AUTOINCREMENT, T-SQL / Snowflake IDENTITY, the SQL-standard
// GENERATED ... AS IDENTITY (PostgreSQL, Oracle) and the PostgreSQL SERIAL
// type family. ClickHouse has none of them.
func hasAutoIncrement(c *ast.ColumnDef) bool {
	if isSerialType(c.Type) {
		return true
	}
	for i := range c.Constraints {
		k := &c.Constraints[i]
		if k.AutoIncrement || strings.EqualFold(k.Type, "AUTO_INCREMENT") ||
			strings.EqualFold(k.Type, "AUTOINCREMENT") || strings.EqualFold(k.Type, "IDENTITY") ||
			isIdentityGeneration(k.Type) {
			return true
		}
	}
	return false
}

// isIdentityGeneration reports a GENERATED ... AS IDENTITY constraint
// (ALWAYS, BY DEFAULT, BY DEFAULT ON NULL), but not a computed column
// (GENERATED ALWAYS AS (expr)).
func isIdentityGeneration(typ string) bool {
	const suffix = " AS IDENTITY"
	return len(typ) > len(suffix) && strings.EqualFold(typ[:9], "GENERATED") &&
		strings.EqualFold(typ[len(typ)-len(suffix):], suffix)
}

// isSerialType reports the PostgreSQL auto-increment pseudo-types SERIAL,
// SMALLSERIAL, BIGSERIAL and their SERIAL2/4/8 spellings.
func isSerialType(typ string) bool {
	switch strings.ToUpper(strings.TrimSpace(typ)) {
	case "SERIAL", "SMALLSERIAL", "BIGSERIAL", "SERIAL2", "SERIAL4", "SERIAL8":
		return true
	}
	return false
}

// checkObjectName refuses a table or object name of three or more parts
// (db.schema.table) for ClickHouse, whose names have at most two
// (database.table): the engine rejects the third part with Code 62 although
// our ClickHouse parser accepts it. A name written as one delimited token
// containing dots (BigQuery `project.dataset.table`) is one part, and a
// Snowflake @stage path is not a table name. The name carries the position
// of its statement, so it is reported only when nothing else in the
// statement is refused: a statement refused before keeps its message.
func (w *hazardWalk) checkObjectName(name string, q ast.NameQuote, dots ast.NameDots, pos models.Location) {
	w.checkNameParts(name, dots.PartCount(name, q), pos)
}

// checkNameParts is checkObjectName for a name known to have parts parts.
func (w *hazardWalk) checkNameParts(name string, parts int, pos models.Location) {
	limit, form := 0, ""
	switch w.to {
	case dClickHouse:
		limit, form = 2, "ClickHouse names have at most two parts (database.table)"
	case dMySQL, dMariaDB:
		limit, form = 2, "MySQL and MariaDB names have at most two parts (database.table)"
	case dSQLite:
		limit, form = 2, "SQLite names have at most two parts (schema.table)"
	case dOracle:
		limit, form = 2, "Oracle names have at most two parts (schema.table); use a database link for another database"
	case dPostgres:
		// PostgreSQL reads three parts when the first is the current database.
		limit, form = 3, "PostgreSQL names have at most three parts (database.schema.table)"
	}
	if limit == 0 || parts <= limit || strings.HasPrefix(name, "@") {
		return
	}
	w.late = append(w.late, &UnsupportedConstructError{Construct: fmt.Sprintf("%d-part name %s", parts, name), Pos: pos, Target: w.to,
		Hint: form})
}

func quoteAt(qs []ast.NameQuote, i int) ast.NameQuote {
	if i < len(qs) {
		return qs[i]
	}
	return 0
}

func hasUnsigned(typ string) bool {
	for _, f := range strings.Fields(typ) {
		switch strings.ToUpper(f) {
		case "UNSIGNED", "ZEROFILL", "SIGNED":
			return true
		}
	}
	return false
}

func (w *hazardWalk) checkSelect(s *ast.SelectStatement, pos models.Location) {
	if w.to == dOracle {
		addDual(s)
	}
	if w.from == dSQLite && w.to == dPostgres && len(s.OrderBy) > 0 {
		w.checkCaseOrder(s)
	}
	w.checkGrouping(s, pos)
	if s.ArrayJoin != nil {
		w.require(hzArrayJoin, pos)
	}
	if s.PrewhereClause != nil {
		w.require(hzPrewhere, pos)
	}
	if s.Sample != nil {
		w.require(hzSample, pos)
	}
	if s.Qualify != nil {
		w.require(hzQualify, pos)
	}
	if s.ConnectBy != nil || s.StartWith != nil {
		w.require(hzConnectBy, pos)
	}
	if len(s.Settings) > 0 {
		w.require(hzSettings, pos)
	}
	if len(s.DistinctOnColumns) > 0 {
		w.require(hzDistinctOn, pos)
	}
	if s.For != nil {
		w.require(hzLocking, pos)
	}
}

// PostgreSQL can name an unaliased CASE after a column in its ELSE arm.
// A bare ORDER BY can then sort the CASE result instead of the input column
// SQLite sorts. This includes CASE expressions produced by rewriting IIF.
func (w *hazardWalk) checkCaseOrder(s *ast.SelectStatement) {
	names := make(map[string]bool)
	for _, col := range s.Columns {
		if id := caseOrderColumn(col, true); id != nil {
			names[pgOrderName(id)] = true
		}
	}
	if len(names) == 0 {
		return
	}
	for _, key := range s.OrderBy {
		id := caseOrderColumn(key.Expression, false)
		if id != nil && id.Table == "" && names[pgOrderName(id)] {
			w.found = append(w.found, &UnsupportedConstructError{
				Construct: "ORDER BY matching a CASE output", Target: w.to, Pos: id.Pos,
				Reason: "PostgreSQL can sort the CASE output instead of the SQLite input column",
				Hint:   "qualify the ORDER BY column or give the CASE or IIF expression a distinct alias",
			})
			return
		}
	}
}

// On the projection side, PostgreSQL's FigureColnameInternal carries a
// column name through casts, collations and nested ELSE arms. On the sort
// side, only a bare (possibly parenthesized) name can bind to the output.
func caseOrderColumn(e ast.Expression, projection bool) *ast.Identifier {
	sawCase := false
	for range parser.MaxRecursionDepth {
		switch x := e.(type) {
		case *ast.Identifier:
			if !projection || sawCase {
				return x
			}
			return nil
		case *ast.ParenthesizedExpression:
			if x == nil {
				return nil
			}
			e = x.Expr
		case *ast.CaseExpression:
			if !projection || x == nil {
				return nil
			}
			sawCase = true
			e = x.ElseClause
		case *ast.CastExpression:
			if !projection || x == nil {
				return nil
			}
			e = x.Expr
		case *ast.CollateExpression:
			if !projection || x == nil {
				return nil
			}
			e = x.Expr
		default:
			return nil
		}
	}
	return nil
}

// PostgreSQL folds ASCII capitals in unquoted identifiers.
func pgOrderName(id *ast.Identifier) string {
	if id.Quotes.Part(0) {
		return id.Name
	}
	return foldOrderName(id.Name)
}

// SQLite also folds ASCII capitals when matching quoted ORDER BY names.
func foldOrderName(name string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, name)
}

func (w *hazardWalk) checkSelectExtras(x *ast.SelectExtras, pos models.Location) {
	w.checkSelectShape(x, pos)
	if x.GroupByModifiers.All {
		w.require(hzGroupByAll, pos)
	}
	if in := x.Into; in != nil && in.Kind == ast.SelectIntoTable && w.to == dOracle {
		// Oracle has SELECT ... INTO only for PL/SQL variables; as SQL it is
		// ORA-00905.
		w.found = append(w.found, &UnsupportedConstructError{Construct: "SELECT ... INTO a new table", Pos: pos, Target: w.to,
			Hint: "use CREATE TABLE ... AS SELECT"})
	}
	if in := x.Into; in != nil && (in.Kind == ast.SelectIntoOutfile || in.Kind == ast.SelectIntoDumpfile) &&
		w.from != w.to && !(mysqlFamily(w.from) && mysqlFamily(w.to)) {
		// MySQL and MariaDB write the file on the server with FIELDS/LINES
		// options; ClickHouse writes it on the client with a FORMAT. Only
		// the MySQL family shares the meaning.
		w.found = append(w.found, &UnsupportedConstructError{Construct: "INTO " + in.Kind, Pos: pos, Target: w.to,
			Hint: "file export is engine-specific"})
	}
	if x.OrderSiblings {
		w.require(hzSiblings, pos)
	}
	if x.LimitBy != nil {
		w.require(hzLimitBy, pos)
	}
	if x.Interpolate != nil {
		w.require(hzInterpolate, pos)
	}
	if x.OutputFormat != "" {
		w.require(hzFormat, pos)
	}
	if len(x.QueryHints) > 0 {
		w.require(hzQueryHints, pos)
	}
}

// nameDerivedTable gives derived table r the alias the target requires. No
// name of the source can refer to it, since it had none. SQL Server also needs
// a name for each of its columns (Msg 8155), which is refused where missing.
func (w *hazardWalk) nameDerivedTable(r *ast.TableReference, pos models.Location) {
	if w.to == dSQLServer {
		q := ast.Statement(r.SetSubquery)
		if r.Subquery != nil {
			q = r.Subquery
		}
		if !namesColumns(q) {
			w.found = append(w.found, &UnsupportedConstructError{Construct: "derived table with a column that has no name", Pos: pos, Target: w.to,
				Hint: "give every expression of the subquery in FROM an alias"})
			return
		}
	}
	w.derived++
	r.Alias = "derived_" + strconv.Itoa(w.derived)
}

// namesColumns reports whether every column of query q has a name.
func namesColumns(q ast.Statement) bool {
	for {
		op, ok := q.(*ast.SetOperation)
		if !ok || op == nil {
			break
		}
		q = op.Left
	}
	s, ok := q.(*ast.SelectStatement)
	if !ok || s == nil {
		return false
	}
	for _, c := range s.Columns {
		switch c.(type) {
		case *ast.Identifier, *ast.AliasedExpression, *ast.StarExpression:
		default:
			return false
		}
	}
	return true
}

func (w *hazardWalk) checkInsert(s *ast.InsertStatement, pos models.Location) {
	if s.OnDuplicateKey != nil {
		w.require(hzOnDuplicate, pos)
	}
	if s.OnConflict != nil {
		w.require(hzOnConflict, pos)
	}
	if len(s.Output) > 0 {
		w.require(hzOutput, pos)
	}
	w.checkReturning(len(s.Returning) > 0, s.Extras != nil && len(s.Extras.ReturningInto) > 0, pos)
}

func (w *hazardWalk) checkInsertExtras(x *ast.InsertDialectFields, pos models.Location) {
	for _, m := range x.Modifiers {
		w.require(modifierHazard(m), pos)
	}
	if len(x.Settings) > 0 || x.DataFormat != "" {
		w.require(hzSettings, pos)
	}
	if x.TableFunction != nil {
		w.require(hzInsertFunc, pos)
	}
	if x.OutputInto != nil {
		w.require(hzOutput, pos)
	}
}

// checkReturning refuses RETURNING where the target has none, and, for
// Oracle, RETURNING without the INTO list its syntax requires.
func (w *hazardWalk) checkReturning(has, hasInto bool, pos models.Location) {
	if !has {
		return
	}
	w.require(hzReturning, pos)
	if w.to == dOracle && !hasInto {
		w.require(hzReturnNoInto, pos)
	}
}

func (w *hazardWalk) checkFunction(f *ast.FunctionCall, pos models.Location) {
	if f.Pos.Line > 0 {
		pos = f.Pos
	}
	// ClickHouse has no ORDER BY inside an aggregate call (a syntax error),
	// and its groupConcat / groupArray cannot be ordered there: the ordered
	// form is refused whatever the function, the unordered one checked below.
	if w.to == dClickHouse && len(f.OrderBy) > 0 {
		w.found = append(w.found, &UnsupportedConstructError{Construct: "ORDER BY inside " + strings.ToUpper(f.Name) + "()", Pos: pos, Target: w.to,
			Hint: "ClickHouse aggregates take no ordering; drop the ORDER BY if the order does not matter, or aggregate a sorted subquery and check the result"})
		return
	}
	if f.NameQuote != 0 && (dateFunction(strings.ToUpper(f.Name)) || smallFunction(strings.ToUpper(f.Name), w.from)) || w.checkValuesCall(f, pos) {
		return
	}
	refused := false
	for _, h := range funcHazards[w.from] {
		if (h.argc < 0 || h.argc == len(f.Arguments)) && funcNameMatches(f.Name, h.name) &&
			!slices.Contains(h.accepts, w.to) && !sameMeaningCall(f, w.from, w.to) {
			w.found = append(w.found, &UnsupportedConstructError{
				Construct: strings.ToUpper(f.Name) + "() (" + string(w.from) + " function)", Pos: pos, Target: w.to,
				Hint: sysdateHint(f.Name, w.from),
			})
			refused = true
		}
	}
	// Our ClickHouse parser accepts an ordered-set aggregate's WITHIN GROUP
	// (ORDER BY ...), but the engine does not (Code 62). A function the
	// table above already refuses keeps that message.
	if w.to == dClickHouse && len(f.WithinGroup) > 0 && !refused {
		w.found = append(w.found, &UnsupportedConstructError{Construct: strings.ToUpper(f.Name) + "() WITHIN GROUP", Pos: pos, Target: w.to,
			Hint: "rewrite it with a ClickHouse aggregate (a quantile* function, or groupArray over a sorted subquery)"})
	}
}

// sysdateHint says what SYSDATE() returns in the source, or returns "" for any
// other function. MySQL and Snowflake share the name, not the time zone.
func sysdateHint(name string, from keywords.SQLDialect) string {
	switch {
	case !strings.EqualFold(name, "SYSDATE"):
		return ""
	case from == dSnowflake:
		return "Snowflake SYSDATE() is the current time in UTC; use the target's function for the current UTC time"
	}
	return "SYSDATE() is the time in the session time zone when the call runs; use NOW() if the time the statement started will do"
}

// funcNameMatches compares a call name with a table entry; a trailing * in
// the entry matches any name with that prefix (TRY_TO_*).
func funcNameMatches(name, entry string) bool {
	if prefix, ok := strings.CutSuffix(entry, "*"); ok {
		return len(name) >= len(prefix) && strings.EqualFold(name[:len(prefix)], prefix)
	}
	return strings.EqualFold(name, entry)
}

// checkArray refuses ARRAY[...] outside PostgreSQL. ClickHouse and Snowflake
// spell the same literal [...]; the rewrite is made here because the walk
// already holds the node.
func (w *hazardWalk) checkArray(a *ast.ArrayConstructorExpression, pos models.Location) {
	if a.Bracket || w.to == dPostgres {
		return
	}
	if (w.to == dClickHouse || w.to == dSnowflake) && a.Subquery == nil && a.Query == nil {
		a.Bracket = true
		return
	}
	w.require(hzArrayCtor, pos)
}

// visitSource applies the source-dialect rewrites that must see the tree as
// parsed (before the rewrite rules re-quote identifiers or touch operators).
func (w *hazardWalk) visitSource(t reflect.Type, v reflect.Value) {
	if w.dqOnly {
		return
	}
	switch t {
	case selectType:
		if w.from == dOracle {
			if sel := addr[ast.SelectStatement](v); sel != nil {
				w.dropDual(sel)
			}
		}
	case binaryType:
		if b := addr[ast.BinaryExpression](v); b != nil {
			w.markArithmetic(b)
		}
		// SQL Server + concatenates when an operand is a string literal.
		// Written unchanged for another dialect it adds (or fails to parse).
		if w.from != dSQLServer {
			return
		}
		if b := addr[ast.BinaryExpression](v); b != nil && b.Operator == "+" {
			w.retargetPlus(b)
		}
	case funcCallType:
		if f := addr[ast.FunctionCall](v); f != nil {
			if w.from == dOracle && f.NameQuote == 0 && (strings.EqualFold(f.Name, "TRUNC") || strings.EqualFold(f.Name, "ROUND")) {
				// TRUNC/ROUND of a date shift to day precision in Oracle only.
				for _, a := range f.Arguments {
					w.markCurrentTimeBelow(a, strings.ToUpper(f.Name))
				}
			}
			w.translateFunction(f)
		}
	}
}

// retargetPlus turns every + of a chain whose operands include a string into
// ||. Such a chain is valid in T-SQL only if all its operands are strings, so
// the whole chain is concatenation. Strings are recognised by what the tree
// proves: a string literal, a CAST or CONVERT to a character type, or a
// string function. Operands of unknown type (a bare column) prove nothing, so
// a + b over two varchar columns stays an addition; that needs a schema.
func (w *hazardWalk) retargetPlus(b *ast.BinaryExpression) {
	if _, done := w.concats[b]; done {
		return
	}
	var nodes []*ast.BinaryExpression
	hasString, allLiteral := false, true
	stack := []*ast.BinaryExpression{b}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		nodes = append(nodes, n)
		for _, side := range [...]ast.Expression{n.Right, n.Left} {
			for {
				p, ok := side.(*ast.ParenthesizedExpression)
				if !ok || p == nil {
					break
				}
				side = p.Expr
			}
			if e, ok := side.(*ast.BinaryExpression); ok && e != nil && e.Operator == "+" && e.CustomOp == nil && !e.Not {
				stack = append(stack, e)
				continue
			}
			if isStringLiteral(side) {
				hasString = true
			} else {
				allLiteral = false
				if isStringTyped(side) {
					hasString = true
				}
			}
		}
	}
	for _, n := range nodes {
		w.concats[n] = struct{}{}
	}
	if !hasString {
		return
	}
	if w.to == dOracle && !allLiteral {
		// Oracle's || treats NULL as an empty string; T-SQL + yields NULL.
		w.found = append(w.found, &UnsupportedConstructError{
			Construct: "T-SQL string + with a non-literal operand (NULL handling differs from ||)", Pos: b.Pos, Target: w.to,
			Hint: "use CONCAT() with explicit NULL handling",
		})
		return
	}
	for _, n := range nodes {
		n.Operator = "||"
	}
	w.changed = true
	w.plusToConcat = true
}

func isStringLiteral(e ast.Expression) bool {
	l, ok := e.(*ast.LiteralValue)
	return ok && l != nil && strings.EqualFold(l.Type, "string")
}

// charType reports whether a type name (CHAR, NVARCHAR(10), TEXT ...) is a
// character type.
func charType(t string) bool {
	t = strings.ToUpper(strings.TrimSpace(t))
	if i := strings.IndexAny(t, "( "); i >= 0 {
		t = t[:i]
	}
	switch t {
	case "CHAR", "VARCHAR", "NCHAR", "NVARCHAR", "TEXT", "NTEXT", "CHARACTER", "STRING":
		return true
	}
	return false
}

// stringFuncs are T-SQL functions that return a character string.
var stringFuncs = map[string]bool{
	"UPPER": true, "LOWER": true, "LTRIM": true, "RTRIM": true, "TRIM": true, "REPLACE": true,
	"SUBSTRING": true, "LEFT": true, "RIGHT": true, "STR": true, "CONCAT": true, "CONCAT_WS": true,
	"CHAR": true, "NCHAR": true, "REVERSE": true, "SPACE": true, "REPLICATE": true, "FORMAT": true,
	"STUFF": true, "QUOTENAME": true, "UNICODE_STRING": true,
}

// isStringTyped reports whether the tree proves e is a character string.
func isStringTyped(e ast.Expression) bool {
	switch x := e.(type) {
	case *ast.CastExpression:
		return x != nil && charType(x.Type)
	case *ast.FunctionCall:
		if x == nil {
			return false
		}
		if strings.EqualFold(x.Name, "CONVERT") && len(x.Arguments) > 0 {
			switch t := x.Arguments[0].(type) {
			case *ast.FunctionCall:
				return t != nil && charType(t.Name)
			case *ast.Identifier:
				return t != nil && charType(t.Name)
			}
			return false
		}
		return stringFuncs[strings.ToUpper(x.Name)]
	}
	return false
}

// translateFunction renames functions that have a standard spelling.
func (w *hazardWalk) translateFunction(f *ast.FunctionCall) {
	switch {
	case w.from == dSQLServer && w.to != dSQLServer && strings.EqualFold(f.Name, "ISNULL") && len(f.Arguments) == 2:
		f.Name = "COALESCE"
	case w.from == dOracle && strings.EqualFold(f.Name, "NVL") && len(f.Arguments) == 2 &&
		w.to != dOracle && w.to != dSnowflake && w.to != dMariaDB:
		f.Name = "COALESCE"
	}
}

// translateSource rewrites the constructs of the source dialect that have an
// exact equivalent in the target (see hazardWalk.visitSource and replaceSlot).
func translateSource(stmt ast.Statement, from, to keywords.SQLDialect, oracleClocks bool) error {
	if stmt == nil {
		return nil
	}
	// A "text" string of MySQL, MariaDB and BigQuery is translated for every
	// target, including the source dialect itself: written back as an
	// identifier it would become a column.
	full := from != to && hazardKnown(to) && (from == dSQLServer || from == dOracle || stringDoubleQuotes(from))
	full = full || oracleClocks
	// The source walk also checks vendor-only syntax for targets without
	// a hazard table. Keep rewrites off for those targets.
	if !full && !stringDoubleQuotes(from) && (from == to || from != dSQLServer && from != dOracle) {
		return nil
	}
	w := &hazardWalk{from: from, to: to, translate: true, dqOnly: !full, concats: map[*ast.BinaryExpression]struct{}{}}
	w.run(reflect.ValueOf(stmt))
	if w.plusToConcat && mysqlFamily(to) {
		// || is logical OR there: the concatenation becomes CONCAT().
		if err := rules.PgConcatToConcatFor(to)(stmt); err != nil && len(w.found) == 0 {
			return err
		}
	}
	return allFound(w.found)
}

// checkTarget returns the constructs the target cannot represent, as one
// UnsupportedConstructError or an UnsupportedConstructsError. groupingCalls is false
// only when the source text cannot hold a GROUPING() call.
func checkTarget(stmt ast.Statement, from, to keywords.SQLDialect, groupingCalls bool, gaps gapScreen) error {
	if from == to || stmt == nil || !(hazardKnown(to) || groupingKnown(to)) {
		return nil
	}
	w := &hazardWalk{from: from, to: to, groupingOnly: !hazardKnown(to), groupingCalls: groupingCalls}
	w.placeValues(stmt, valuesStatement)
	w.adapt(stmt, gaps)
	w.run(reflect.ValueOf(stmt))
	if len(w.found) > 0 {
		return allFound(w.found)
	}
	// A refusal that names the statement as a whole comes after the ones
	// that name the part of it the target rejects.
	if e := checkEngineStatement(stmt, from, to); e != nil {
		return e
	}
	return allFound(w.late)
}

// before orders locations; an unknown (zero) location sorts last.
func before(a, b models.Location) bool {
	switch {
	case a.Line == 0:
		return false
	case b.Line == 0:
		return true
	}
	return a.Line < b.Line || (a.Line == b.Line && a.Column < b.Column)
}

// verifyTarget is the catch-all: the rendered SQL must parse with the target
// dialect's own parser. A construct no table above knows about, and that the
// target parser rejects, fails the transpile naming the offending text
// instead of being emitted.
func verifyTarget(out string, to keywords.SQLDialect) error {
	tree, err := parser.ParseWithDialect(out, to)
	if err == nil {
		ast.ReleaseAST(tree)
		return nil
	}
	uc := &UnsupportedConstructError{Target: to, Output: true, Cause: err, Construct: err.Error()}
	var pe *gerrors.Error
	if errors.As(err, &pe) {
		uc.Pos = pe.Location
		uc.Construct = pe.Message
		if start, end := outputWordSpan(out, pe.Location); start < end {
			uc.Construct = fmt.Sprintf("%s near %q", pe.Message, credmask.Mask(out, start, end))
		}
	}
	return uc
}

// outputWordAt returns the run of non-space bytes starting at loc in s.
func outputWordAt(s string, loc models.Location) string {
	start, end := outputWordSpan(s, loc)
	return s[start:end]
}

func outputWordSpan(s string, loc models.Location) (start, end int) {
	if loc.Line < 1 || loc.Column < 1 {
		return 0, 0
	}
	line := 1
	i := 0
	for line < loc.Line {
		n := strings.IndexByte(s[i:], '\n')
		if n < 0 {
			return 0, 0
		}
		i += n + 1
		line++
	}
	i += loc.Column - 1
	if i >= len(s) {
		return 0, 0
	}
	end = i
	for end < len(s) && s[end] != ' ' && s[end] != '\n' && s[end] != '\t' && s[end] != ';' && s[end] != ',' && s[end] != '(' && s[end] != ')' {
		end++
	}
	if end == i {
		end = i + 1
	}
	return i, end
}
