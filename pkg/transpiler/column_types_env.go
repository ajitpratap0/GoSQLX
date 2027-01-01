// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/internal/emptyinput"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler/rules"
)

// Options supplies optional information about the input to TranspileWithOptions.
type Options struct {
	// Schema contains table definitions in the source dialect. An empty string disables inference.
	Schema string
}

type columnKind uint8

const (
	unknownKind columnKind = iota
	wholeKind
	bigintKind     // PostgreSQL SUM returns numeric for bigint inputs.
	decimalSumKind // SUM of integers can have a decimal result in the source alone.
	decimalKind
	floatKind
	dateKind
	datetimeKind
	textKind
	boolKind
)

func (k columnKind) whole() bool { return k == wholeKind || k == bigintKind }

func (k columnKind) number() bool { return k >= wholeKind && k <= floatKind }

type typedColumn struct {
	name string
	kind columnKind
}

// A nil column list means the relation may contain any column. Keep the
// projection order for CTE column lists and duplicate names for ambiguity.
type columns []typedColumn

type columnTypesEnv struct {
	from       keywords.SQLDialect
	tables     map[string]columns
	tree       *ast.AST
	ddl        []ast.Statement
	arithmetic bool
	defined    bool // a CREATE TABLE or CREATE VIEW was read
}

func readColumnTypes(sql string, from keywords.SQLDialect) (*columnTypesEnv, error) {
	sql = withoutPsqlLines(sql, from)
	tree, err := parser.ParseWithDialectKeepingExecutableComments(sql, from)
	if err != nil && !emptyinput.HoldsNoStatements(sql, from) {
		return nil, fmt.Errorf("schema: %w", err)
	}
	env := &columnTypesEnv{from: from, tables: make(map[string]columns), tree: tree}
	if tree != nil {
		for _, stmt := range tree.Statements {
			if env.define(stmt) {
				env.ddl = append(env.ddl, stmt)
			}
		}
	}
	if !env.defined {
		if tree != nil {
			ast.ReleaseAST(tree)
		}
		return nil, errNoTables
	}
	return env, nil
}

// before includes schema keys only for statements that can consult uniqueKeys.
func (env *columnTypesEnv) before(stmt ast.Statement, script []ast.Statement) []ast.Statement {
	if ins, ok := stmt.(*ast.InsertStatement); ok && (ins.OnDuplicateKey != nil || ins.OnConflict != nil) {
		return slices.Concat(env.ddl, script)
	}
	return script
}

func (env *columnTypesEnv) column(c *ast.ColumnDef) typedColumn {
	return typedColumn{strings.ToLower(c.Name), declaredKind(c.Type, env.from)}
}

func declaredKind(typ string, from keywords.SQLDialect) columnKind {
	typ = strings.ToUpper(strings.TrimSpace(typ))
	// SQLite tests substrings in this order. NUMERIC affinity can hold both integers and reals.
	// https://www.sqlite.org/datatype3.html#determination_of_column_affinity
	if from == dSQLite {
		switch {
		case strings.Contains(typ, "INT"):
			return wholeKind
		case strings.Contains(typ, "CHAR"), strings.Contains(typ, "CLOB"), strings.Contains(typ, "TEXT"):
			return textKind
		case typ == "", strings.Contains(typ, "BLOB"):
			return unknownKind
		case strings.Contains(typ, "REAL"), strings.Contains(typ, "FLOA"), strings.Contains(typ, "DOUB"): //nolint:misspell // SQLite tests these four letters
			return floatKind
		case strings.Contains(typ, "NUMERIC"), strings.Contains(typ, "DECIMAL"):
			return decimalKind
		default:
			return unknownKind
		}
	}
	if from == dClickHouse {
		typ = rules.UnwrapClickHouse(typ)
	}
	if from == dSQLServer {
		typ = strings.ReplaceAll(strings.ReplaceAll(typ, "[", ""), "]", "")
	}
	word, arg := typeName(typ)
	// Oracle DATE includes seconds. An unconstrained NUMBER has no fixed scale.
	// https://docs.oracle.com/en/database/oracle/oracle-database/23/sqlrf/Data-Types.html
	if from == dOracle {
		switch word {
		case "DATE":
			return datetimeKind
		case "NUMBER":
			p, scale, hasScale := strings.Cut(arg, ",")
			if _, err := strconv.Atoi(strings.TrimSpace(p)); err != nil {
				return unknownKind
			}
			if !hasScale || strings.TrimSpace(scale) == "0" {
				return wholeKind
			}
			return decimalKind
		}
	}
	// Snowflake defaults the scale of fixed point numbers to zero.
	// https://docs.snowflake.com/en/sql-reference/data-types-numeric
	if from == dSnowflake && (word == "NUMBER" || word == "NUMERIC" || word == "DECIMAL" || word == "DEC") {
		if _, scale, ok := strings.Cut(arg, ","); !ok || strings.TrimSpace(scale) == "0" {
			return wholeKind
		}
		return decimalKind
	}
	// MySQL display widths do not change the range of an integer, even for TINYINT(1).
	// https://dev.mysql.com/doc/refman/8.4/en/numeric-type-syntax.html
	// https://mariadb.com/docs/server/reference/data-types/numeric-data-types/tinyint
	if mysqlFamily(from) {
		word = strings.TrimSuffix(word, " ZEROFILL")
		word = strings.TrimSuffix(strings.TrimSuffix(word, " UNSIGNED"), " SIGNED")
	}
	// SQL Server TIMESTAMP is a row version.
	// https://learn.microsoft.com/en-us/sql/t-sql/data-types/rowversion-transact-sql
	if from == dSQLServer && word == "TIMESTAMP" {
		return unknownKind
	}
	// https://www.postgresql.org/docs/current/datatype-numeric.html
	// https://docs.aws.amazon.com/redshift/latest/dg/c_Supported_data_types.html
	// https://cloud.google.com/bigquery/docs/reference/standard-sql/data-types
	// https://clickhouse.com/docs/sql-reference/data-types/int-uint
	switch word {
	case "INT", "INTEGER", "SMALLINT", "INT2", "INT4", "TINYINT", "MEDIUMINT", "BYTEINT", "INT16", "INT32",
		"INT128", "INT256", "UINT8", "UINT16", "UINT32", "UINT64", "UINT128", "UINT256", "SIGNED", "SIGNED INTEGER", "UNSIGNED", "UNSIGNED INTEGER",
		"SERIAL", "SERIAL2", "SERIAL4", "SMALLSERIAL":
		return wholeKind
	case "BIGINT", "INT8", "INT64", "BIGSERIAL", "SERIAL8":
		return bigintKind
	case "NUMERIC", "DECIMAL", "DEC", "FIXED", "BIGNUMERIC", "BIGDECIMAL", "DECIMAL32", "DECIMAL64", "DECIMAL128", "DECIMAL256", "MONEY", "SMALLMONEY":
		return decimalKind
	case "REAL", "FLOAT", "FLOAT4", "FLOAT8", "FLOAT32", "FLOAT64", "DOUBLE", "DOUBLE PRECISION", "BINARY_FLOAT", "BINARY_DOUBLE":
		return floatKind
	case "DATE", "DATE32":
		return dateKind
	case "TIMESTAMP", "TIMESTAMPTZ", "TIMESTAMP WITH TIME ZONE", "TIMESTAMP WITHOUT TIME ZONE", "TIMESTAMP WITH LOCAL TIME ZONE",
		"DATETIME", "DATETIME2", "DATETIME64", "DATETIMEOFFSET", "SMALLDATETIME", "TIMESTAMP_NTZ", "TIMESTAMP_TZ", "TIMESTAMP_LTZ":
		return datetimeKind
	case "TEXT", "TINYTEXT", "MEDIUMTEXT", "LONGTEXT", "CHAR", "CHARACTER", "VARCHAR", "CHARACTER VARYING", "VARCHAR2", "NVARCHAR2", "NVARCHAR", "NCHAR", "CLOB", "NCLOB", "STRING", "FIXEDSTRING":
		return textKind
	case "BOOL", "BOOLEAN":
		return boolKind
	case "BIT":
		if from == dSQLServer {
			return boolKind
		}
	}
	return unknownKind
}

type columnSource struct {
	name string
	cols columns
}

type columnScope struct {
	*statementTypes
	outer   *columnScope
	sources []columnSource
	ctes    map[string]columns
}

// statementTypes records the types before rewriting any child expressions.
// A target call introduced by a rewrite says nothing about the source type.
type statementTypes struct {
	*columnTypesEnv
	kinds    map[ast.Expression]columnKind
	queries  map[*ast.SelectStatement]columns
	operands map[*ast.BinaryExpression][2]columnKind
	casts    map[*ast.CastExpression]struct{} // casts of a fraction to a whole number
}

func newStatementTypes(env *columnTypesEnv) *statementTypes {
	return &statementTypes{
		columnTypesEnv: env,
		kinds:          make(map[ast.Expression]columnKind),
		queries:        make(map[*ast.SelectStatement]columns),
		operands:       make(map[*ast.BinaryExpression][2]columnKind),
		casts:          make(map[*ast.CastExpression]struct{}),
	}
}

func (s *columnScope) lookup(id *ast.Identifier) columnKind {
	name, table := strings.ToLower(id.Name), strings.ToLower(id.Table)
	for scope := s; scope != nil; scope = scope.outer {
		var k columnKind
		found, qualified := false, false
		for _, src := range scope.sources {
			if table != "" {
				_, base := splitTable(src.name)
				if src.name != table && base != table {
					continue
				}
				if qualified {
					return unknownKind
				}
				qualified = true
			}
			if src.cols == nil {
				return unknownKind
			}
			for _, c := range src.cols {
				if c.name == name {
					if found {
						return unknownKind
					}
					found, k = true, c.kind
				}
			}
		}
		if found || qualified {
			return k
		}
	}
	return unknownKind
}

func (s *columnScope) table(name string) columns {
	for scope := s; scope != nil; scope = scope.outer {
		if cols, ok := scope.ctes[name]; ok {
			return cols
		}
	}
	return s.tables[s.tableKey(name)]
}

func (s *columnScope) bind(ref *ast.TableReference) {
	name := strings.ToLower(ref.Name)
	var cols columns
	switch {
	case ref.Pivot != nil || ref.Unpivot != nil || ref.TableFunc != nil:
	// These sources can introduce names outside the table definition.
	case ref.SetSubquery != nil:
		cols = s.query(ref.SetSubquery)
	case ref.Subquery != nil:
		cols = s.query(ref.Subquery)
	default:
		cols = s.table(name)
	}
	if ref.Alias != "" {
		name = strings.ToLower(ref.Alias)
	}
	if ref.ColumnAliases != nil {
		cols = renamedColumns(cols, ref.ColumnAliases.Names)
	}
	s.sources = append(s.sources, columnSource{name, cols})
}

func renamedColumns(cols columns, names []string) columns {
	if len(names) > len(cols) {
		return nil
	}
	if len(names) > 0 {
		cols = slices.Clone(cols)
		for i, name := range names {
			cols[i].name = strings.ToLower(name)
		}
	}
	return cols
}

func (s *columnScope) project(list []ast.Expression) columns {
	var cols columns
	for _, e := range list {
		if _, ok := e.(*ast.StarExpression); ok {
			return nil
		}
		if id, ok := e.(*ast.Identifier); ok && id.Name == "*" {
			for _, src := range s.sources {
				if id.Table != "" && !strings.EqualFold(src.name, id.Table) {
					continue
				}
				if src.cols == nil {
					return nil
				}
				cols = append(cols, src.cols...)
			}
			continue
		}
		cols = append(cols, typedColumn{strings.ToLower(columnNameOf(e)), s.kind(e)})
	}
	return cols
}

// query binds a query block before inspecting its expressions. Only the right
// side of a join introduces a table. The left side repeats a FROM item.
func (outer *columnScope) query(stmt ast.Statement) columns {
	s := &columnScope{statementTypes: outer.statementTypes, outer: outer}
	var with *ast.WithClause
	var refs []ast.TableReference
	var joins []ast.JoinClause
	var target, alias string
	var extra *ast.DMLTargetFields
	var list []ast.Expression
	switch q := stmt.(type) {
	case *ast.SetOperation:
		// The first arm supplies names. Only matching types survive the set operation.
		left, right := s.query(q.Left), s.query(q.Right)
		if len(left) != len(right) {
			return nil
		}
		result := slices.Clone(left)
		for i, c := range result {
			if c.kind != right[i].kind {
				result[i].kind = unknownKind
			}
		}
		return result
	case *ast.SelectStatement:
		if cols, ok := s.queries[q]; ok {
			return cols
		}
		with, refs, joins, list = q.With, q.From, q.Joins, q.Columns
	case *ast.UpdateStatement:
		with, target, alias, refs, extra = q.With, q.TableName, q.Alias, q.From, q.Extras
	case *ast.DeleteStatement:
		with, target, alias, refs, extra = q.With, q.TableName, q.Alias, slices.Concat(q.From, q.Using), q.Extras
	case *ast.InsertStatement:
		with = q.With
	}
	if with != nil {
		s.ctes = make(map[string]columns)
		for _, cte := range with.CTEs {
			name := strings.ToLower(cte.Name)
			if with.Recursive {
				s.ctes[name] = nil
			}
			if cte.Statement != nil {
				cols := s.query(cte.Statement)
				if !with.Recursive {
					s.ctes[name] = renamedColumns(cols, cte.Columns)
				}
			}
		}
	}
	if target != "" {
		s.bind(&ast.TableReference{Name: target, Alias: alias})
	}
	if extra != nil {
		refs = slices.Concat(refs, extra.Tables)
		joins = extra.Joins
	}
	for i := range refs {
		s.bind(&refs[i])
	}
	for i := range joins {
		s.bind(&joins[i].Right)
	}
	ast.Inspect(stmt, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.WithClause:
			return false
		case *ast.SelectStatement:
			if x != stmt {
				s.query(x)
				return false
			}
		case *ast.BinaryExpression:
			if x.Lambda {
				return false
			}
			if x.CustomOp == nil && !x.Not && (x.Operator == "/" || x.Operator == "+" || x.Operator == "-") {
				l, r := s.kind(x.Left), s.kind(x.Right)
				if l != unknownKind && r != unknownKind && (x.Operator == "/" || l == dateKind || r == dateKind || l == datetimeKind && r == datetimeKind) {
					s.operands[x] = [2]columnKind{l, r}
				}
			}
		case *ast.CastExpression:
			if k := s.kind(x.Expr); (k == decimalKind || k == floatKind) && declaredKind(x.Type, s.from).whole() {
				s.casts[x] = struct{}{}
			}
		}
		return true
	})
	if q, ok := stmt.(*ast.SelectStatement); ok {
		cols := s.project(list)
		s.queries[q] = cols
		return cols
	}
	return nil
}

func (s *columnScope) kind(e ast.Expression) columnKind {
	if e == nil {
		return unknownKind
	}
	if k, ok := s.kinds[e]; ok {
		return k
	}
	k := s.infer(e)
	s.kinds[e] = k
	return k
}

func (s *columnScope) infer(e ast.Expression) columnKind {
	switch x := e.(type) {
	case *ast.Identifier:
		if x.Table == "" && !x.Quoted && x.QuoteStyle == 0 && strings.EqualFold(x.Name, "CURRENT_DATE") && s.from != dOracle && s.from != dSQLServer {
			return dateKind
		}
		return s.lookup(x)
	case *ast.AliasedExpression:
		return s.kind(x.Expr)
	case *ast.ParenthesizedExpression:
		return s.kind(x.Expr)
	case *ast.SubqueryExpression:
		if cols := s.query(x.Subquery); len(cols) == 1 {
			return cols[0].kind
		}
	case *ast.LiteralValue:
		switch x.Type {
		case "int":
			// PostgreSQL chooses integer, bigint or numeric according to magnitude.
			// https://www.postgresql.org/docs/current/sql-syntax-lexical.html#SQL-SYNTAX-CONSTANTS
			if s.from == dPostgres {
				n, err := strconv.ParseInt(fmt.Sprint(x.Value), 10, 64)
				if err != nil {
					return decimalKind
				}
				if n > 1<<31-1 || n < -1<<31 {
					return bigintKind
				}
			}
			return wholeKind
		case "float":
			// A decimal point alone does not imply a floating point literal.
			// https://dev.mysql.com/doc/refman/8.4/en/precision-math-numbers.html
			// https://learn.microsoft.com/en-us/sql/t-sql/data-types/constants-transact-sql
			// https://docs.oracle.com/en/database/oracle/oracle-database/23/sqlrf/Literals.html
			switch s.from {
			case dPostgres, dOracle:
				return decimalKind
			case dSQLServer, dSnowflake, dRedshift, dMySQL, dMariaDB:
				if !strings.ContainsAny(fmt.Sprint(x.Value), "eE") {
					return decimalKind
				}
			}
			return floatKind
		case "string":
			return textKind
		case "bool":
			return boolKind
		}
	case *ast.TypedLiteral:
		if strings.EqualFold(x.TypeName, "DATE") {
			return dateKind
		}
		return declaredKind(x.TypeName, s.from)
	case *ast.ExtractExpression:
		return s.extractKind(x.Field)
	case *ast.PositionExpression:
		return wholeKind
	case *ast.CastExpression:
		if !x.TypeAsString {
			return declaredKind(x.Type, s.from)
		}
	case *ast.UnaryExpression:
		if x.Operator == ast.Minus || x.Operator == ast.Plus {
			return s.kind(x.Expr)
		}
	case *ast.BinaryExpression:
		if x.CustomOp == nil && !x.Not && !x.Lambda {
			return s.binary(x.Operator, s.kind(x.Left), s.kind(x.Right))
		}
	case *ast.CaseExpression:
		var args []ast.Expression
		for _, w := range x.WhenClauses {
			args = append(args, w.Result)
		}
		if x.ElseClause != nil {
			args = append(args, x.ElseClause)
		}
		return s.common(args)
	case *ast.FunctionCall:
		if x.NameQuote == 0 {
			return s.call(x)
		}
	}
	return unknownKind
}

func (s *columnScope) common(args []ast.Expression) columnKind {
	k := unknownKind
	for _, a := range args {
		if v, ok := a.(*ast.LiteralValue); ok && v.Type == "null" {
			continue
		}
		next := s.kind(a)
		switch {
		case next == unknownKind:
			return unknownKind
		case k == unknownKind:
			k = next
		case k.whole() && next.whole(), k.number() && next.number() && s.from != dSQLite:
			// The kinds are in the order of numeric type precedence. SQLite
			// keeps the type of each value.
			k = max(k, next)
		case s.from == dSQLite && exactNumber(k) && exactNumber(next):
			// A decimal column holds whole numbers and fractions already.
			k = decimalKind
		case k != next:
			return unknownKind
		}
	}
	return k
}

func (s *columnScope) binary(op string, l, r columnKind) columnKind {
	if rules.DateAddsDays(s.from) {
		switch {
		case op == "-" && l == dateKind && r == dateKind && s.from != dBigQuery:
			return wholeKind
		case (op == "+" || op == "-") && l == dateKind && r.whole(), op == "+" && r == dateKind && l.whole():
			return dateKind
		}
	}
	switch op {
	case "=", "<>", "!=", "<", ">", "<=", ">=", "<=>", "AND", "OR", "XOR":
		// https://dev.mysql.com/doc/refman/8.4/en/comparison-operators.html
		// https://www.sqlite.org/datatype3.html#boolean_datatype
		if mysqlFamily(s.from) || s.from == dSQLite {
			return wholeKind
		}
		return unknownKind
	}
	if !l.number() || !r.number() {
		return unknownKind
	}
	switch op {
	case "+", "-", "*", "%", "MOD":
		return max(l, r)
	case "/":
		if l.whole() && r.whole() && rules.SlashTruncates(s.from) {
			return max(l, r)
		}
		// https://cloud.google.com/bigquery/docs/reference/standard-sql/operators#arithmetic_operators
		// https://clickhouse.com/docs/sql-reference/functions/arithmetic-functions#divide
		if l == floatKind || r == floatKind || (s.from == dBigQuery || s.from == dClickHouse) && l.whole() && r.whole() {
			return floatKind
		}
		return decimalKind
	case "DIV":
		if mysqlFamily(s.from) || s.from == dClickHouse {
			return wholeKind
		}
	}
	return unknownKind
}

func (s *columnScope) call(f *ast.FunctionCall) columnKind {
	args := f.Arguments
	name := strings.ToUpper(f.Name)
	if k := s.numberCall(name, args); k != unknownKind {
		return k
	}
	switch name {
	// https://www.postgresql.org/docs/current/functions-window.html
	// https://www.postgresql.org/docs/current/functions-aggregate.html
	case "COUNT":
		if len(args) == 1 || s.from == dClickHouse && len(args) == 0 {
			return bigintKind
		}
	case "ROW_NUMBER":
		if len(args) == 0 {
			return bigintKind
		}
	case "LENGTH":
		// SQL Server uses LEN, so LENGTH can be a user function.
		// https://learn.microsoft.com/en-us/sql/t-sql/functions/len-transact-sql
		if s.from != dSQLServer && s.from != keywords.DialectGeneric && len(args) == 1 {
			return wholeKind
		}
	// These calls supply a type only if every non-null result agrees.
	// https://www.postgresql.org/docs/current/functions-conditional.html
	case "COALESCE", "GREATEST", "LEAST":
		return s.common(args)
	case "IFNULL":
		// https://docs.snowflake.com/en/sql-reference/functions/ifnull
		switch s.from {
		case dSQLite, dMySQL, dMariaDB, dSnowflake, dBigQuery, dClickHouse:
			return s.common(args)
		}
	case "NVL":
		// https://docs.oracle.com/en/database/oracle/oracle-database/23/sqlrf/NVL.html
		// https://docs.aws.amazon.com/redshift/latest/dg/r_NVL_function.html
		switch s.from {
		case dOracle, dRedshift, dSnowflake, dMariaDB:
			return s.common(args)
		}
	case "ISNULL":
		// The result has the type of the first value.
		// https://learn.microsoft.com/en-us/sql/t-sql/functions/isnull-transact-sql
		if s.from == dSQLServer && len(args) == 2 {
			return s.kind(args[0])
		}
		// https://dev.mysql.com/doc/refman/8.4/en/comparison-operators.html#function_isnull
		if mysqlFamily(s.from) {
			return wholeKind
		}
	case "IF", "IIF", "IFF":
		// https://dev.mysql.com/doc/refman/8.4/en/flow-control-functions.html#function_if
		// https://learn.microsoft.com/en-us/sql/t-sql/functions/logical-functions-iif-transact-sql
		// https://www.sqlite.org/lang_corefunc.html#iif
		if len(args) == 3 {
			return s.common(args[1:])
		}
	case "DIV0":
		// https://docs.snowflake.com/en/sql-reference/functions/div0
		if s.from == dSnowflake {
			return decimalKind
		}
	case "NVL2":
		// https://docs.oracle.com/en/database/oracle/oracle-database/23/sqlrf/NVL2.html
		if len(args) == 3 {
			return s.common(args[1:])
		}
	case "CHOOSE":
		// https://learn.microsoft.com/en-us/sql/t-sql/functions/logical-functions-choose-transact-sql
		if s.from == dSQLServer && len(args) > 1 {
			return s.common(args[1:])
		}
	case "DECODE", "MULTIIF":
		// DECODE(x, search, result, ..., default) and multiIf(cond, then, ..., else).
		// https://docs.oracle.com/en/database/oracle/oracle-database/23/sqlrf/DECODE.html
		// https://clickhouse.com/docs/sql-reference/functions/conditional-functions#multiif
		first := 1
		if name == "DECODE" {
			first = 2
		}
		var results []ast.Expression
		for i := first; i < len(args); i += 2 {
			results = append(results, args[i])
		}
		if len(args) > first && (len(args)-first)%2 == 0 {
			results = append(results, args[len(args)-1])
		}
		return s.common(results)
	case "DATE", "CURDATE", "LAST_DAY":
		// https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html
		if mysqlFamily(s.from) {
			return dateKind
		}
	case "TODATE":
		if s.from == dClickHouse {
			return dateKind
		}
	case "NULLIF":
		// The second value is only compared.
		if len(args) == 2 {
			return s.kind(args[0])
		}
	case "MIN", "MAX":
		if len(args) == 1 {
			return s.kind(args[0])
		}
		if s.from == dSQLite && len(args) > 1 { // the scalar form
			return s.common(args)
		}
	case "AVG", "SUM":
		if len(args) != 1 {
			return unknownKind
		}
		k := s.kind(args[0])
		if k == decimalSumKind {
			k = decimalKind
		}
		if !k.whole() && k != decimalKind && k != floatKind {
			return unknownKind
		}
		// https://www.postgresql.org/docs/current/functions-aggregate.html
		// https://dev.mysql.com/doc/refman/8.4/en/aggregate-functions.html
		// https://mariadb.com/docs/server/reference/sql-functions/aggregate-functions/sum
		// https://docs.aws.amazon.com/redshift/latest/dg/r_SUM.html
		if name == "SUM" {
			if (s.from == dPostgres || s.from == dRedshift) && k == bigintKind || mysqlFamily(s.from) && k.whole() {
				return decimalSumKind
			}
			if (s.from == dPostgres || s.from == dRedshift) && k.whole() {
				return bigintKind
			}
			return k
		}
		// SQL Server and Redshift return integers for integer inputs. SQLite,
		// ClickHouse and BigQuery return floating point averages of integers.
		// https://learn.microsoft.com/en-us/sql/t-sql/functions/avg-transact-sql
		// https://docs.aws.amazon.com/redshift/latest/dg/r_AVG.html
		// https://www.sqlite.org/lang_aggfunc.html
		// https://clickhouse.com/docs/sql-reference/aggregate-functions/reference/avg
		// https://cloud.google.com/bigquery/docs/reference/standard-sql/aggregate_functions#avg
		// https://docs.snowflake.com/en/sql-reference/functions/avg
		// https://docs.oracle.com/en/database/oracle/oracle-database/23/sqlrf/AVG.html
		if s.from == dRedshift && k.whole() {
			return bigintKind
		}
		if s.from == dSQLServer || s.from == dRedshift {
			return k
		}
		if k == floatKind || s.from == dSQLite || s.from == dClickHouse || s.from == dBigQuery && k.whole() {
			return floatKind
		}
		return decimalKind
	}
	return unknownKind
}
