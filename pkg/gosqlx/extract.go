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

// This file provides SQL metadata extraction functions for the gosqlx package.
//
// The extraction functions traverse the Abstract Syntax Tree (AST) to collect
// metadata such as table names, column references, function calls, and qualified
// identifiers. These functions are useful for query analysis, security scanning,
// dependency tracking, and query optimization.
//
// # Extraction Functions Overview
//
// The gosqlx package provides six main extraction functions:
//   - ExtractTables: Simple table names (e.g., "users", "orders")
//   - ExtractTablesQualified: Qualified table names (e.g., "public.users")
//   - ExtractColumns: Simple column names (e.g., "name", "email")
//   - ExtractColumnsQualified: Qualified column names (e.g., "u.name")
//   - ExtractFunctions: Function names (e.g., "COUNT", "SUM")
//   - ExtractMetadata: All metadata in one call (convenience function)
//
// All extraction functions are thread-safe and can be called concurrently on
// different AST instances. They return deduplicated results, so each identifier
// appears only once in the output regardless of how many times it appears in the query.
//
// # Performance Characteristics
//
// Extraction functions are optimized for performance:
//   - Single AST traversal per extraction call
//   - O(N) time complexity where N is the number of AST nodes
//   - HashMap-based deduplication for O(1) lookup
//   - Minimal memory allocation (reuses visitor pattern)
//
// For large ASTs (1000+ nodes), expect extraction times <100μs on modern hardware.
//
// # Supported Expression Types
//
// The extraction functions correctly traverse all standard expression types
// including: CASE (simple and searched), CAST, IN, BETWEEN, EXTRACT,
// SUBSTRING, POSITION, subqueries, recursive CTEs with JOINs, window
// functions, and all arithmetic/logical operators.
//
// If you encounter parsing issues with SQL queries that should be supported,
// please report them at: https://github.com/ajitpratap0/GoSQLX/issues
package gosqlx

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"sync"
	"unicode"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// QualifiedName represents a fully qualified table or column name with optional schema.
//
// This type supports various levels of qualification commonly found in SQL queries:
//   - Single-part: "users" (just Name)
//   - Two-part: "public.users" (Schema.Name) or "u.name" (Table.Name)
//   - Three-part: "db.public.users" (Schema.Table.Name)
//
// The interpretation of fields depends on context:
//   - For tables: Schema typically represents database/schema, Name represents table
//   - For columns: Table represents table/alias, Name represents column
//   - For three-part names: Schema.Table.Name covers all levels
//
// Thread Safety: QualifiedName is a simple struct and safe to use concurrently.
// The String() and FullName() methods are read-only and safe for concurrent calls.
//
// Example - Table qualification:
//
//	// Simple table
//	QualifiedName{Name: "users"}  // "users"
//
//	// Schema-qualified table
//	QualifiedName{Schema: "public", Name: "users"}  // "public.users"
//
//	// Database-schema-table (PostgreSQL)
//	QualifiedName{Schema: "mydb", Table: "public", Name: "users"}  // "mydb.public.users"
//
// Example - Column qualification:
//
//	// Simple column
//	QualifiedName{Name: "email"}  // "email"
//
//	// Table-qualified column
//	QualifiedName{Table: "u", Name: "email"}  // "u.email"
//
//	// Fully qualified column
//	QualifiedName{Schema: "public", Table: "users", Name: "email"}  // "public.users.email"
//
// Use String() to get the full qualified name, or FullName() to get the name
// without the schema component (useful for working with qualified identifiers
// in a single database context).
type QualifiedName struct {
	// Schema is the optional schema or database name (first qualifier).
	// Examples: "public", "mydb", "information_schema"
	Schema string

	// Table is the table name or middle qualifier.
	// For tables: may be the schema when Schema and Name are both set
	// For columns: typically the table name or alias
	Table string

	// Name is the primary identifier (final qualifier).
	// For tables: the table name
	// For columns: the column name
	Name string
}

// String returns the qualified name as a string.
func (q QualifiedName) String() string {
	parts := make([]string, 0, 3)
	if q.Schema != "" {
		parts = append(parts, q.Schema)
	}
	if q.Table != "" {
		parts = append(parts, q.Table)
	}
	if q.Name != "" {
		parts = append(parts, q.Name)
	}
	return strings.Join(parts, ".")
}

// FullName returns the full name without schema qualifier.
// This method strips the schema component and returns the meaningful identifier.
//
// Behavior:
//   - For 3-part names (schema.table.column): Returns table.column (drops schema)
//   - For 2-part names (table.column OR schema.table): Returns table.column
//   - For single-part names: Returns the name
//
// Examples:
//   - QualifiedName{Schema: "db", Table: "public", Name: "users"} → "public.users"
//   - QualifiedName{Table: "users", Name: "id"} → "users.id"
//   - QualifiedName{Name: "id"} → "id"
//   - QualifiedName{Schema: "public", Name: "users"} → "users"
//   - QualifiedName{Table: "users"} → "users"
func (q QualifiedName) FullName() string {
	// 3-part qualified name (schema.table.column): return table.column (drop schema)
	if q.Schema != "" && q.Table != "" && q.Name != "" {
		return q.Table + "." + q.Name
	}
	// 2-part qualified name: table.column OR schema.table
	if q.Table != "" && q.Name != "" {
		return q.Table + "." + q.Name
	}
	// Single part: just name (column or table)
	if q.Name != "" {
		return q.Name
	}
	// Fallback: just table name
	return q.Table
}

// ExtractTables extracts all table names from an AST.
//
// This function traverses the AST and collects all table references from:
//   - FROM clauses
//   - JOIN clauses
//   - Subqueries
//   - INSERT/UPDATE/DELETE/REPLACE/MERGE statements, Oracle INSERT ALL/FIRST
//     and ClickHouse ALTER ... UPDATE/DELETE
//   - DDL targets: CREATE INDEX, ALTER, DROP and TRUNCATE
//
// CTE names are not tables and are not reported, and table functions
// (generate_series, FLATTEN, remote, JSON_TABLE, UNNEST, ...) are reported by
// ExtractFunctions instead. A qualified name is returned as written
// ("public.t"); use ExtractTablesQualified for the parts.
//
// Known limitation: statements the parser keeps as unparsed utility text
// report no tables, columns or functions. These include COPY and Snowflake
// COPY INTO, CREATE TRIGGER (in every dialect) and Snowflake CREATE TASK, so
// the table a trigger is defined on and the tables a COPY or a task's body
// reads or writes are not returned.
//
// Returns a deduplicated slice of table names, sorted in ascending byte order.
//
// Example:
//
//	sql := "SELECT * FROM users u JOIN orders o ON u.id = o.user_id"
//	ast, _ := gosqlx.Parse(sql)
//	tables := gosqlx.ExtractTables(ast)
//	// tables = ["orders", "users"]
func ExtractTables(astNode *ast.AST) []string {
	if astNode == nil {
		return nil
	}

	c := &metadataCollector{want: extractTables}
	c.collect(astNode)
	return stringSetToSlice(&c.tables)
}

// ExtractTablesQualified extracts all table names with their qualifiers (schema.table).
//
// This function is similar to ExtractTables but preserves schema information
// when present in the original query.
//
// Returns a deduplicated slice of QualifiedName objects, sorted by Schema,
// then Table, then Name.
//
// Example:
//
//	sql := "SELECT * FROM public.users JOIN app.orders ON users.id = orders.user_id"
//	ast, _ := gosqlx.Parse(sql)
//	tables := gosqlx.ExtractTablesQualified(ast)
//	// tables contains QualifiedName{Schema: "public", Name: "users"} and
//	// QualifiedName{Schema: "app", Name: "orders"}
func ExtractTablesQualified(astNode *ast.AST) []QualifiedName {
	if astNode == nil {
		return nil
	}

	c := &metadataCollector{want: extractTablesQualified}
	c.collect(astNode)
	return qualifiedSetToSlice(&c.tablesQualified)
}

// ExtractColumns extracts all column references from an AST.
//
// This function traverses the AST and collects column references from:
//   - SELECT lists
//   - WHERE conditions
//   - GROUP BY clauses
//   - ORDER BY clauses
//   - JOIN conditions
//   - HAVING clauses
//
// Unqualified SELECT-list aliases in the same SELECT's ORDER BY or HAVING
// are excluded; qualified references are always treated as columns.
//
// Returns a deduplicated slice of column names (without table qualifiers),
// sorted in ascending byte order.
//
// Example:
//
//	sql := "SELECT u.name, u.email FROM users u WHERE u.active = true ORDER BY u.created_at"
//	ast, _ := gosqlx.Parse(sql)
//	columns := gosqlx.ExtractColumns(ast)
//	// columns = ["active", "created_at", "email", "name"]
func ExtractColumns(astNode *ast.AST) []string {
	if astNode == nil {
		return nil
	}

	c := &metadataCollector{want: extractColumns}
	c.collect(astNode)
	return stringSetToSlice(&c.columns)
}

// ExtractColumnsQualified extracts all column references with their table qualifiers.
//
// This function is similar to ExtractColumns but preserves table qualifier information
// when present in the original query. It collects column references from:
//   - SELECT lists
//   - WHERE conditions
//   - GROUP BY clauses
//   - ORDER BY clauses
//   - JOIN conditions
//   - HAVING clauses
//
// Returns a deduplicated slice of QualifiedName objects representing columns,
// sorted by Schema, then Table, then Name.
// A multi-part reference is split at its last qualifier: db.t.col yields
// QualifiedName{Schema: "db", Table: "t", Name: "col"}, and c.s.t.col yields
// Schema "c.s".
//
// Example:
//
//	sql := "SELECT u.name, u.email FROM users u WHERE u.active = true"
//	ast, _ := gosqlx.Parse(sql)
//	columns := gosqlx.ExtractColumnsQualified(ast)
//	// columns contains QualifiedName{Table: "u", Name: "name"},
//	// QualifiedName{Table: "u", Name: "email"}, QualifiedName{Table: "u", Name: "active"}
func ExtractColumnsQualified(astNode *ast.AST) []QualifiedName {
	if astNode == nil {
		return nil
	}

	c := &metadataCollector{want: extractColumnsQualified}
	c.collect(astNode)
	return qualifiedSetToSlice(&c.columnsQualified)
}

// ExtractFunctions extracts all function calls from an AST.
//
// This function traverses the AST and collects all function names, including:
//   - Aggregate functions (COUNT, SUM, AVG, etc.)
//   - Window functions (ROW_NUMBER, RANK, etc.)
//   - Scalar functions (UPPER, LOWER, NOW, etc.)
//
// Returns a deduplicated slice of function names, sorted in ascending byte order.
//
// Example:
//
//	sql := "SELECT COUNT(*), UPPER(name) FROM users"
//	ast, _ := gosqlx.Parse(sql)
//	functions := gosqlx.ExtractFunctions(ast)
//	// functions = ["COUNT", "UPPER"]
func ExtractFunctions(astNode *ast.AST) []string {
	if astNode == nil {
		return nil
	}

	c := &metadataCollector{want: extractFunctions}
	c.collect(astNode)
	return stringSetToSlice(&c.functions)
}

// extractKind is a bitmask selecting which outputs a metadataCollector gathers.
type extractKind uint8

const (
	extractTables extractKind = 1 << iota
	extractTablesQualified
	extractColumns
	extractColumnsQualified
	extractFunctions

	extractAll = extractTables | extractTablesQualified | extractColumns |
		extractColumnsQualified | extractFunctions

	// extractExprKinds is the subset of kinds that require walking expressions.
	extractExprKinds = extractColumns | extractColumnsQualified | extractFunctions
)

// parseQualifiedTableName splits a dotted table name into a QualifiedName.
//
// Semantics: 1 part -> Name; 2 parts -> Schema.Name; 3 parts -> Schema.Table.Name;
// 4 or more parts -> the whole string as Name. Empty parts are preserved.
// It does not allocate; the returned strings alias name (qualifiedSetToSlice
// copies them before they reach the caller).
func parseQualifiedTableName(name string) QualifiedName {
	schema, rest, ok := strings.Cut(name, ".")
	if !ok {
		return QualifiedName{Name: name}
	}
	table, last, ok := strings.Cut(rest, ".")
	if !ok {
		return QualifiedName{Schema: schema, Name: rest}
	}
	if strings.IndexByte(last, '.') >= 0 {
		return QualifiedName{Name: name}
	}
	return QualifiedName{Schema: schema, Table: table, Name: last}
}

// metadataCollector gathers any combination of tables, columns and functions
// in a single AST traversal. Sets for kinds that were not requested stay
// empty and are never written to.
type metadataCollector struct {
	visits           int
	want             extractKind
	plsql            bool
	tsqlRoutine      bool
	tables           smallSet[string]
	tablesQualified  smallSet[QualifiedName]
	columns          smallSet[string]
	columnsQualified smallSet[QualifiedName]
	functions        smallSet[string]

	// sc holds the scope stacks. It is allocated on first use and kept behind
	// a pointer so that appending to a stack does not make the result maps,
	// which would otherwise be stack-allocated, escape to the heap.
	sc      *scopeStacks
	routine *routineScope
	// noColumns is positive while bare identifiers name objects (the
	// arguments of a table engine) instead of columns.
	noColumns int
	// connectBy is positive inside a SELECT that has a CONNECT BY clause,
	// where LEVEL and the CONNECT_BY_* names are pseudo-columns.
	connectBy int
}

// smallSetInline is how many members a smallSet holds before it spills into
// a map. Most statements name fewer tables and functions than this.
const smallSetInline = 8

// smallSet is a set that keeps its first few members in an array and only
// builds a map once it outgrows it. The walk records a name each time it meets
// it, and it meets most names twice (the expression walk and the generic
// walk), so a short scan that usually hits beats hashing into a map. The zero
// value is an empty set.
type smallSet[T comparable] struct {
	n      int
	inline [smallSetInline]T
	m      map[T]struct{}
}

// add inserts v.
func (s *smallSet[T]) add(v T) {
	if s.m == nil {
		for i := 0; i < s.n; i++ {
			if s.inline[i] == v {
				return
			}
		}
		if s.n < len(s.inline) {
			s.inline[s.n] = v
			s.n++
			return
		}
		s.m = make(map[T]struct{}, 2*len(s.inline))
		for _, x := range s.inline {
			s.m[x] = struct{}{}
		}
	}
	s.m[v] = struct{}{}
}

// len returns the number of members.
func (s *smallSet[T]) len() int {
	if s.m != nil {
		return len(s.m)
	}
	return s.n
}

// appendTo appends the members to dst in no particular order.
func (s *smallSet[T]) appendTo(dst []T) []T {
	if s.m == nil {
		return append(dst, s.inline[:s.n]...)
	}
	for v := range s.m {
		dst = append(dst, v)
	}
	return dst
}

// scopeStacks are the stacks the walk pushes and pops while it descends.
type scopeStacks struct {
	// cte lists the common table expression names visible at the current
	// point of the walk, innermost last. A relation named like one of them
	// is a reference to the CTE, not to a table.
	cte nameList
	// bound lists names that are not columns where they are used without a
	// qualifier: lambda parameters and ClickHouse scalar WITH names.
	bound nameList
	// aliasBuf is the stack the SELECT-list aliases of the enclosing query
	// blocks are kept on; each block uses the part it pushed.
	aliasBuf nameList

	// Inline storage for the first few entries of each stack, so typical
	// queries push without a further allocation.
	cteStore, boundStore, aliasStore [4]string
}

// stacks returns the scope stacks, allocating them on first use.
func (c *metadataCollector) stacks() *scopeStacks {
	if c.sc == nil {
		sc := new(scopeStacks)
		sc.cte, sc.bound, sc.aliasBuf = sc.cteStore[:0], sc.boundStore[:0], sc.aliasStore[:0]
		c.sc = sc
	}
	return c.sc
}

// nameList is a small case-insensitive set of identifiers. It is a slice
// because the sets are tiny and are pushed and popped like a stack.
type nameList []string

// has reports whether name is in the list, folding case like unquoted SQL
// identifiers.
func (l nameList) has(name string) bool {
	for _, n := range l {
		if strings.EqualFold(n, name) {
			return true
		}
	}
	return false
}

// scopeMark records the scope stacks so a statement can restore them.
type scopeMark struct{ cte, bound int }

func (c *metadataCollector) mark() scopeMark {
	if c.sc == nil {
		return scopeMark{}
	}
	return scopeMark{len(c.sc.cte), len(c.sc.bound)}
}

func (c *metadataCollector) bindRoutineNames(names []string) (scopeMark, bool) {
	if len(names) == 0 {
		return scopeMark{}, false
	}
	mark := c.mark()
	sc := c.stacks()
	sc.bound = append(sc.bound, names...)
	return mark, true
}

type routineName struct {
	qualifier, name string
}

type routineBinding struct {
	key      routineName
	previous int
	record   bool
}

type routineScope struct {
	bindings []routineBinding
	inline   [8]routineBinding
	// index points to the innermost binding. Entries are one-based so
	// that zero represents an absent name.
	index    map[routineName]int
	postgres bool
	plpgsql  bool
}

// pgRoutineName returns the name PostgreSQL resolves in UTF-8 input.
func pgRoutineName(name string, quoted bool) string {
	if quoted {
		return name
	}
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, name)
}

func (s *routineScope) bind(names []string, flags ast.RoutineNameFlags, qualifier string) {
	for i, name := range names {
		flag := flags.At(i)
		if flag&ast.RoutineNameNonValue != 0 {
			continue
		}
		if s.postgres {
			name = pgRoutineName(name, flag&ast.RoutineNameQuoted != 0)
		}
		b := routineBinding{key: routineName{name: name}, record: flag&ast.RoutineNameRecord != 0}
		s.push(b)
		if qualifier != "" {
			b.key.qualifier = qualifier
			s.push(b)
		}
	}
}

// foldRoutineRune chooses a representative for strings.EqualFold's Unicode
// equivalence classes. Use the lower-case representative for ASCII so the
// common case can look up the original string.
func foldRoutineRune(r rune) rune {
	if r > unicode.MaxASCII {
		next := unicode.SimpleFold(r)
		for next > r {
			next = unicode.SimpleFold(next)
		}
		r = next
	}
	if r >= 'A' && r <= 'Z' {
		return r + ('a' - 'A')
	}
	return r
}

func (s *routineScope) indexKey(key routineName) routineName {
	if !s.postgres {
		key.name = strings.Map(foldRoutineRune, key.name)
	}
	return key
}

func (s *routineScope) indexBinding(b *routineBinding, position int) {
	b.key = s.indexKey(b.key)
	b.previous = s.index[b.key]
	s.index[b.key] = position
}

func (s *routineScope) push(b routineBinding) {
	if s.index == nil && len(s.bindings) == len(s.inline) {
		s.index = make(map[routineName]int, 2*len(s.inline))
		for i := range s.bindings {
			s.indexBinding(&s.bindings[i], i+1)
		}
	}
	if s.index != nil {
		s.indexBinding(&b, len(s.bindings)+1)
	}
	s.bindings = append(s.bindings, b)
}

func (s *routineScope) restore(mark int) {
	if s.index != nil {
		for i := len(s.bindings) - 1; i >= mark; i-- {
			b := s.bindings[i]
			if b.previous == 0 {
				delete(s.index, b.key)
			} else {
				s.index[b.key] = b.previous
			}
		}
	}
	s.bindings = s.bindings[:mark]
}

func (s *routineScope) lookup(key routineName) int {
	if s.index != nil {
		return s.index[s.indexKey(key)] - 1
	}
	for i := len(s.bindings) - 1; i >= 0; i-- {
		k := s.bindings[i].key
		if s.postgres && k == key || !s.postgres && strings.EqualFold(k.name, key.name) {
			return i
		}
	}
	return -1
}

func (s *routineScope) isRecord(key routineName) bool {
	i := s.lookup(key)
	return i >= 0 && s.bindings[i].record
}

func (s *routineScope) hasIdentifier(id *ast.Identifier) bool {
	if id.Table == "" {
		name := id.Name
		if s.postgres {
			name = pgRoutineName(name, id.Quoted || id.Quotes.Part(0))
		}
		return s.lookup(routineName{name: name}) >= 0
	}
	if !s.postgres {
		return false
	}

	first, second, n := id.Table, id.Name, 2
	if strings.IndexByte(first, '.') >= 0 {
		parts, count := id.NameDots().Parts(first+"."+second, id.Quotes)
		first, second, n = parts[0], parts[1], count
	}
	first = pgRoutineName(first, id.Quotes.Part(n-1))
	second = pgRoutineName(second, id.Quotes.Part(n-2) || n == 2 && id.Quoted)
	if s.plpgsql && s.isRecord(routineName{name: first}) {
		return true
	}
	key := routineName{qualifier: first, name: second}
	if n == 2 {
		return s.lookup(key) >= 0
	}
	return s.plpgsql && s.isRecord(key)
}

// A field of a PostgreSQL trigger row (NEW.price) is a column of its table.
var (
	plpgsqlNames        = []string{"found", "sqlstate", "sqlerrm"}
	plpgsqlTriggerNames = []string{
		"new", "old", "tg_op", "tg_name", "tg_when", "tg_level", "tg_argv", "tg_nargs",
		"tg_relid", "tg_relname", "tg_table_name", "tg_table_schema",
	}
	plpgsqlEventTriggerNames = []string{"tg_event", "tg_tag"}
	plsqlNames               = []string{"SQLCODE", "SQLERRM"}
	// Attributes of a PL/SQL cursor: c%FOUND, SQL%ROWCOUNT.
	plsqlCursorAttributes = nameList{"FOUND", "NOTFOUND", "ROWCOUNT", "ISOPEN", "BULK_ROWCOUNT", "BULK_EXCEPTIONS"}
	// Methods of a PL/SQL collection variable that take no argument.
	plsqlCollectionMethods = nameList{"COUNT", "FIRST", "LAST", "LIMIT"}
)

func (c *metadataCollector) release(m scopeMark) {
	if c.sc == nil {
		return
	}
	c.sc.cte = c.sc.cte[:m.cte]
	c.sc.bound = c.sc.bound[:m.bound]
}

func (c *metadataCollector) collect(astNode *ast.AST) {
	for _, stmt := range astNode.Statements {
		c.collectFromNode(stmt, nil)
	}
}

// addTable records a table the statement defines or modifies, or one a
// relation resolves to. Use addRelationMarked for names that may be CTE references.
func (c *metadataCollector) addTable(name string) {
	c.addTableMarked(name, 0, 0)
}

// addTableMarked records a table while retaining dots inside delimited parts.
func (c *metadataCollector) addTableMarked(name string, q ast.NameQuote, d ast.NameDots) {
	if name == "" {
		return
	}
	// An unqualified, bare @name in a T-SQL routine denotes a table
	// variable, including table-valued parameters and return variables.
	if c.tsqlRoutine && name[0] == '@' && !q.Part(0) && strings.IndexByte(name, '.') < 0 {
		return
	}
	if c.want&extractTables != 0 {
		c.tables.add(name)
	}
	if c.want&extractTablesQualified != 0 {
		if d == 0 && !q.WholeFor(name) {
			c.tablesQualified.add(parseQualifiedTableName(name))
			return
		}
		parts, n := d.Parts(name, q)
		var qualified QualifiedName
		switch n {
		case 1:
			qualified.Name = parts[0]
		case 2:
			qualified.Schema, qualified.Name = parts[0], parts[1]
		case 3:
			qualified.Schema, qualified.Table, qualified.Name = parts[0], parts[1], parts[2]
		default:
			qualified.Name = name
		}
		c.tablesQualified.add(qualified)
	}
}

// addRelationMarked records a relation with the delimiters of its name.
func (c *metadataCollector) addRelationMarked(name string, q ast.NameQuote, d ast.NameDots) {
	if !c.isCTE(name) {
		c.addTableMarked(name, q, d)
	}
}

// isCTE reports whether name, as written in a FROM-style position, refers to
// a visible common table expression. A schema-qualified name never does.
func (c *metadataCollector) isCTE(name string) bool {
	return c.sc != nil && len(c.sc.cte) != 0 && strings.IndexByte(name, '.') < 0 && c.sc.cte.has(name)
}

// addTableRef adds the table a reference names; a parenthesized join group
// adds the tables inside it. A table function (generate_series, json_each,
// FLATTEN, remote, ...) is a function, not a table; the call itself is
// visited as a function when the walk reaches the reference's children.
func (c *metadataCollector) addTableRef(t *ast.TableReference) {
	if g := ast.TableRefJoinGroup(t); g != nil {
		for i := range g.Tables {
			c.addTableRef(&g.Tables[i])
		}
		for i := range g.Joins {
			c.addTableRef(&g.Joins[i].Right)
		}
		return
	}
	if t.TableFunc != nil || t.Stage || t.IsFlowResult() {
		return // a table function, a Snowflake stage location or a flow step result is not a table
	}
	c.addRelationMarked(t.Name, t.NameQuote, t.NameDots())
}

// addDMLTargetTables adds the extra UPDATE / DELETE targets and the joined
// tables of a multi-table statement.
func (c *metadataCollector) addDMLTargetTables(d *ast.DMLTargetFields) {
	if d == nil {
		return
	}
	for i := range d.Tables {
		c.addTableMarked(d.Tables[i].Name, d.Tables[i].NameQuote, d.Tables[i].NameDots())
	}
	for i := range d.Joins {
		c.addTableRef(&d.Joins[i].Right)
	}
}

func (c *metadataCollector) addColumn(table, name string, want extractKind, aliases nameList) {
	if name == "" || name == "*" || c.noColumns > 0 {
		return
	}
	if table == "" && (aliases.has(name) || (c.sc != nil && c.sc.bound.has(name))) {
		return
	}
	if want&extractColumns != 0 {
		c.columns.add(name)
	}
	if want&extractColumnsQualified != 0 {
		q := QualifiedName{Table: table, Name: name}
		// A multi-part reference (db.t.col) carries "db.t" as its qualifier;
		// split it at the last dot so the column's Schema/Table match
		// ExtractTablesQualified's {Schema: "db", Name: "t"} for table db.t.
		if schema, tbl, ok := strings.CutLast(table, "."); ok {
			q.Schema, q.Table = schema, tbl
		}
		c.columnsQualified.add(q)
	}
}

// niladicNames are the SQL keywords that read like a column but are
// parameterless functions or pseudo-columns wherever they appear unqualified.
var niladicNames = newFoldSet(
	"CURRENT_DATE", "CURRENT_TIME", "CURRENT_TIMESTAMP", "LOCALTIME",
	"LOCALTIMESTAMP", "CURRENT_USER", "SESSION_USER", "SYSTEM_USER",
	"CURRENT_ROLE", "CURRENT_CATALOG", "CURRENT_SCHEMA", "CURRENT_PATH",
	"SYSDATE", "SYSTIMESTAMP", "ROWNUM",
)

// connectByNames are the Oracle hierarchical-query pseudo-columns. They are
// only keywords inside a query that has a CONNECT BY clause; elsewhere LEVEL
// is an ordinary column name.
var connectByNames = newFoldSet("LEVEL", "CONNECT_BY_ISLEAF", "CONNECT_BY_ISCYCLE")

// foldSet is a set of ASCII names matched case-insensitively. Lookups fold the
// candidate into a stack buffer, so they do not allocate and cost one map
// probe instead of a string comparison per member.
type foldSet map[string]struct{}

func newFoldSet(names ...string) foldSet {
	m := make(foldSet, len(names))
	for _, n := range names {
		m[strings.ToUpper(n)] = struct{}{}
	}
	return m
}

// has reports whether s equals a member, ignoring ASCII case.
func (m foldSet) has(s string) bool {
	var buf [40]byte
	if len(s) > len(buf) {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch >= 'a' && ch <= 'z' {
			ch -= 'a' - 'A'
		} else if ch >= 0x80 {
			return false
		}
		buf[i] = ch
	}
	_, ok := m[string(buf[:len(s)])]
	return ok
}

// isDigits reports whether s is a non-empty run of ASCII digits.
func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// addIdentifier records an identifier reference as a column unless it is a
// keyword that only reads like one: a niladic function (CURRENT_TIMESTAMP,
// SYSDATE), a pseudo-column (ROWNUM, LEVEL under CONNECT BY, seq.NEXTVAL),
// or the ClickHouse tuple index in t.1, which names element 1 of column t.
// Delimited names are always columns.
func (c *metadataCollector) addIdentifier(id *ast.Identifier, want extractKind, aliases nameList) {
	if want&(extractColumns|extractColumnsQualified) == 0 {
		return
	}
	table, name := id.Table, id.Name
	// @@ROWCOUNT, @@ERROR: a system variable. It can carry the mark for a
	// name that must stay bare; only a delimited [@@x] is a column.
	if strings.HasPrefix(name, "@@") && table == "" && !id.Quoted && id.QuoteStyle == 0 &&
		!id.Quotes.HasParts() {
		return
	}
	if !id.Quoted && id.Quotes == 0 && id.QuoteStyle == 0 {
		switch {
		case isDigits(name):
			if table == "" {
				return
			}
			if t, n, ok := strings.CutLast(table, "."); ok {
				table, name = t, n
			} else {
				table, name = "", table
			}
		case table == "":
			if len(name) >= 5 && (niladicNames.has(name) ||
				(c.connectBy > 0 && connectByNames.has(name))) {
				return
			}
		case len(name) == len("NEXTVAL") &&
			(strings.EqualFold(name, "NEXTVAL") || strings.EqualFold(name, "CURRVAL")):
			return
		case c.plsql && plsqlCollectionMethods.has(name) &&
			(c.routine.lookup(routineName{name: table}) >= 0 || c.sc != nil && c.sc.bound.has(table)):
			return
		}
	}
	if c.routine != nil && c.routine.hasIdentifier(id) {
		return
	}
	c.addColumn(table, name, want, aliases)
}

func (c *metadataCollector) addFunction(name string) {
	if name != "" {
		c.functions.add(name)
	}
}

// pushNames adds the names of w's common table expressions to the scope.
func (c *metadataCollector) pushNames(w *ast.WithClause) {
	for _, cte := range w.CTEs {
		if cte != nil && cte.ScalarExpr == nil {
			sc := c.stacks()
			sc.cte = append(sc.cte, cte.Name)
		}
	}
}

// enterWith walks the common table expressions of w and leaves their names in
// scope for the statement the clause belongs to; the caller restores the
// scope with release. A CTE body sees its own name (Oracle, SQL Server and
// SQLite write recursive CTEs without RECURSIVE) and the names before it; with
// RECURSIVE it sees all of them. A ClickHouse scalar WITH (WITH 1 AS x) names a
// value, so it is bound instead of added to the table scope.
func (c *metadataCollector) enterWith(w *ast.WithClause) {
	if w.Recursive {
		c.pushNames(w)
	}
	for _, cte := range w.CTEs {
		if cte == nil {
			continue
		}
		if cte.ScalarExpr != nil {
			c.collectFromNode(cte.ScalarExpr, nil)
			sc := c.stacks()
			sc.bound = append(sc.bound, cte.Name)
			continue
		}
		if w.Recursive {
			c.collectFromNode(cte, nil)
			continue
		}
		// The name enters scope before the body only when the body can
		// recurse; otherwise it is visible from the next CTE on.
		recurse := selfReferenceMayRecurse(cte)
		if recurse {
			sc := c.stacks()
			sc.cte = append(sc.cte, cte.Name)
		}
		c.collectFromNode(cte, nil)
		if !recurse {
			sc := c.stacks()
			sc.cte = append(sc.cte, cte.Name)
		}
	}
}

// collectPipeQuery walks a BigQuery pipe query in the order it is written.
// Each |> step reads the columns of the step before, so a name that an earlier
// step made (|> EXTEND a + b AS c) is not a column of a table, while the names
// that a step defines are not in scope in the step itself.
func (c *metadataCollector) collectPipeQuery(q *ast.PipeQuery) {
	scope := c.mark()
	defer func() { c.release(scope) }()
	if q.With != nil {
		c.enterWith(q.With)
	} else if s, ok := q.Query.(ast.Statement); ok {
		if w := leftmostWith(s); w != nil {
			c.pushNames(w)
		}
	}
	if q.Query != nil {
		c.collectFromNode(q.Query, nil)
	}
	for i := range q.From {
		c.addTableRef(&q.From[i])
		c.collectFromNode(&q.From[i], nil)
	}
	for i := range q.Joins {
		c.addTableRef(&q.Joins[i].Right)
		c.collectFromNode(&q.Joins[i], nil)
	}
	var made nameList
	if s, ok := q.Query.(*ast.SelectStatement); ok && s != nil {
		made = aliasNames(made, s.Columns)
	}
	for i := range q.Operators {
		op := &q.Operators[i]
		if op.With != nil {
			c.enterWith(op.With)
		}
		if op.Join != nil {
			c.addTableRef(&op.Join.Right)
		}
		for _, child := range op.Children() {
			if _, ok := child.(*ast.WithClause); ok {
				continue
			}
			if _, ok := child.(ast.QueryExpression); ok {
				c.collectFromNode(child, nil)
				continue
			}
			c.collectFromNode(child, made)
		}
		made = aliasNames(made, op.Expressions)
		for _, list := range [2][]ast.PipeItem{op.Aggregates, op.GroupBy} {
			for j := range list {
				made = aliasNames(made, []ast.Expression{list[j].Expression})
			}
		}
	}
}

// aliasNames appends the aliases of the items of list to names.
func aliasNames(names nameList, list []ast.Expression) nameList {
	for _, e := range list {
		if a, ok := e.(*ast.AliasedExpression); ok && a != nil && a.Alias != "" {
			names = append(names, a.Alias)
		}
	}
	return names
}

// selfReferenceMayRecurse reports whether a CTE written without RECURSIVE can
// still refer to itself. Oracle, SQL Server and SQLite recurse without the
// keyword, but a recursive CTE always combines an anchor and a recursive member
// with a set operation. A plain SELECT body naming its own CTE therefore reads a
// base table of that name, as in PostgreSQL and MySQL
// (WITH o AS (SELECT * FROM o WHERE x > 1) ...).
func selfReferenceMayRecurse(cte *ast.CommonTableExpr) bool {
	_, ok := cte.Statement.(*ast.SetOperation)
	return ok
}

// leftmostWith returns the WITH clause that scopes over a whole set operation:
// the one on its first SELECT.
func leftmostWith(s ast.Statement) *ast.WithClause {
	for {
		switch t := s.(type) {
		case *ast.SetOperation:
			s = t.Left
		case *ast.PipeQuery:
			if t.With != nil || t.Query == nil {
				return t.With
			}
			q, ok := t.Query.(ast.Statement)
			if !ok {
				return nil
			}
			s = q
		case *ast.SelectStatement:
			return t.With
		case *ast.PivotStatement:
			return t.With
		default:
			return nil
		}
	}
}

// pushAliases appends the SELECT-list aliases of n to the alias stack and
// returns the part just pushed.
func (c *metadataCollector) pushAliases(n *ast.SelectStatement) nameList {
	start := 0
	if c.sc != nil {
		start = len(c.sc.aliasBuf)
	}
	for _, col := range n.Columns {
		if aliased, ok := col.(*ast.AliasedExpression); ok && aliased.Alias != "" {
			sc := c.stacks()
			sc.aliasBuf = append(sc.aliasBuf, aliased.Alias)
		}
	}
	if c.sc == nil {
		return nil
	}
	return c.sc.aliasBuf[start:len(c.sc.aliasBuf):len(c.sc.aliasBuf)]
}

// datePartFunctions take a date part keyword (day, MONTH, ...) as an argument.
var datePartFunctions = newFoldSet(
	"DATEPART", "DATENAME", "DATEADD", "DATEDIFF", "DATEDIFF_BIG", "DATE_TRUNC",
	"DATETRUNC", "DATE_PART", "DATE_DIFF", "DATE_ADD", "DATE_SUB", "TIMESTAMPADD",
	"TIMESTAMPDIFF", "TIMESTAMP_TRUNC", "TIMESTAMP_ADD", "TIMESTAMP_SUB",
	"TIMESTAMP_DIFF", "TIME_TRUNC", "TIME_ADD", "TIME_DIFF", "DATETIME_TRUNC",
	"DATETIME_ADD", "DATETIME_SUB", "DATETIME_DIFF", "TIMEADD", "TIMEDIFF",
	"TIME_SLICE", "LAST_DAY",
)

// dateParts are the date part keywords the functions above accept bare.
// Built on the first use, to keep it out of the start-up heap.
var dateParts = sync.OnceValue(func() foldSet {
	return newFoldSet(
		"YEAR", "YY", "YYYY", "QUARTER", "QQ", "MONTH", "MM", "DAYOFYEAR", "DY",
		"DAY", "DD", "WEEK", "WK", "WW", "WEEKDAY", "DW", "ISOWEEK", "ISO_WEEK",
		"ISOYEAR", "HOUR", "HH", "MINUTE", "MI", "SECOND", "SS", "MILLISECOND", "MS",
		"MICROSECOND", "MCS", "NANOSECOND", "NS", "EPOCH", "DOW", "DOY",
		"TIMEZONE_HOUR", "TIMEZONE_MINUTE",
	)
})

// Single-letter abbreviations (d, m, y, q, s, n) are left out: they are
// common column names.

// keywordArgFunc classifies a call by whether some of its arguments can be
// bare keywords rather than column references.
type keywordArgFunc uint8

const (
	// noKeywordArgs: every bare identifier argument is a column.
	noKeywordArgs keywordArgFunc = iota
	// datePartArgs: a date function, where a bare date part keyword (day,
	// MONTH) can appear in any argument position.
	datePartArgs
	// convertTypeArg: T-SQL CONVERT or TRY_CONVERT, which can lead with a
	// type name.
	convertTypeArg
)

// keywordArgFuncOf classifies fc once per call, so the per-argument check
// costs nothing for the common functions (COUNT, UPPER, ...). The name is
// pre-filtered on its first letter and length before any set lookup.
func keywordArgFuncOf(fc *ast.FunctionCall) keywordArgFunc {
	name := fc.Name
	if len(name) < len("TIMEADD") {
		return noKeywordArgs
	}
	switch name[0] | 0x20 {
	case 'd', 'l':
	case 't':
		if strings.EqualFold(name, "TRY_CONVERT") {
			return convertTypeArg
		}
	case 'c':
		if strings.EqualFold(name, "CONVERT") {
			return convertTypeArg
		}
		return noKeywordArgs
	default:
		return noKeywordArgs
	}
	if datePartFunctions.has(name) {
		return datePartArgs
	}
	return noKeywordArgs
}

// keywordArgument reports whether arg of the call fc, classified by kind, is
// a bare keyword rather than a column: a date part such as the day in
// DATEPART(day, d) or the MONTH in DATE_TRUNC(d, MONTH), or the leading type
// name of CONVERT(INT, x). Only the date and convert functions are checked,
// so a column named day elsewhere stays a column.
func keywordArgument(fc *ast.FunctionCall, kind keywordArgFunc, arg ast.Expression) bool {
	return kind != noKeywordArgs && isKeywordArgument(fc, kind, arg)
}

// isKeywordArgument is keywordArgument for a call that can take keyword
// arguments; it is kept out of line so the common no-keyword case inlines.
func isKeywordArgument(fc *ast.FunctionCall, kind keywordArgFunc, arg ast.Expression) bool {
	id, ok := arg.(*ast.Identifier)
	if !ok || id.Table != "" || id.Quoted || id.Quotes != 0 || id.QuoteStyle != 0 {
		return false
	}
	if kind == datePartArgs {
		return dateParts().has(id.Name)
	}
	// SQL Server CONVERT(INT, x) and TRY_CONVERT(INT, x) lead with a type name.
	// The MySQL form CONVERT(x, type) leads with the value, so only a bare type
	// keyword in first position is skipped.
	return len(fc.Arguments) > 0 && fc.Arguments[0] == arg && convertTypeNames().has(id.Name)
}

// keywordArgFuncFor returns the classification of fc when the walk collects
// columns, and noKeywordArgs otherwise: skipping a keyword argument only
// matters for columns, as a bare identifier holds no function or table.
func keywordArgFuncFor(fc *ast.FunctionCall, want extractKind) keywordArgFunc {
	if want&(extractColumns|extractColumnsQualified) == 0 {
		return noKeywordArgs
	}
	return keywordArgFuncOf(fc)
}

// convertTypeNames are the data type keywords that can lead a T-SQL CONVERT.
// Built on the first use, to keep it out of the start-up heap.
var convertTypeNames = sync.OnceValue(func() foldSet {
	return newFoldSet(
		"INT", "INTEGER", "BIGINT", "SMALLINT", "TINYINT", "BIT", "FLOAT", "REAL",
		"DECIMAL", "NUMERIC", "MONEY", "SMALLMONEY", "DATE", "TIME", "DATETIME",
		"DATETIME2", "SMALLDATETIME", "DATETIMEOFFSET", "CHAR", "VARCHAR", "NCHAR",
		"NVARCHAR", "TEXT", "NTEXT", "BINARY", "VARBINARY", "UNIQUEIDENTIFIER", "XML",
	)
})

// isTableKeyword reports whether a function call is the TABLE(...) collection
// operator of Oracle and Snowflake rather than a function of that name.
func isTableKeyword(fc *ast.FunctionCall) bool {
	return len(fc.Name) == len("TABLE") && strings.EqualFold(fc.Name, "TABLE")
}

// objectNameTableFunctions are the ClickHouse table functions whose
// arguments after the first name the remote database and table.
var objectNameTableFunctions = newFoldSet("remote", "remoteSecure", "cluster", "clusterAllReplicas")

// collectObjectNameFunction handles remote('host', db, tbl[, ...]) and
// cluster('name', db.tbl): the first argument is an address or cluster name
// and the bare names that follow are the remote object, not columns.
func (c *metadataCollector) collectObjectNameFunction(fc *ast.FunctionCall, aliases nameList) {
	c.noteFunction(fc, c.want)
	args := fc.Arguments
	if len(args) > 0 {
		args = args[1:]
	}
	used := 0
	if len(args) > 0 {
		if first, ok := args[0].(*ast.Identifier); ok {
			switch {
			case first.Table != "":
				c.addTable(first.Table + "." + first.Name)
				used = 1
			case len(args) > 1:
				if second, ok := args[1].(*ast.Identifier); ok && second.Table == "" {
					c.addTable(first.Name + "." + second.Name)
					used = 2
					break
				}
				fallthrough
			default:
				c.addTable(first.Name)
				used = 1
			}
		}
	}
	for _, rest := range args[used:] {
		c.collectFromNode(rest, aliases)
	}
	for _, p := range fc.Parameters {
		c.collectFromNode(p, aliases)
	}
}

// collectLambda walks a lambda (x, y) -> body with its parameters
// bound, so uses of them in the body are not columns. node selects the
// generic node walk (which also reaches subqueries inside the body) over the
// expression walk.
func (c *metadataCollector) collectLambda(e *ast.BinaryExpression, node bool, want extractKind, aliases nameList) {
	m := c.mark()
	c.bindLambdaParams(e.Left)
	if node {
		c.collectFromNode(e.Right, aliases)
	} else {
		c.collectFromExpression(e.Right, want, aliases)
	}
	c.release(m)
}

func (c *metadataCollector) bindLambdaParams(e ast.Expression) {
	switch p := e.(type) {
	case *ast.Identifier:
		if p.Table == "" {
			sc := c.stacks()
			sc.bound = append(sc.bound, p.Name)
		}
	case *ast.ParenthesizedExpression:
		c.bindLambdaParams(p.Expr)
	case *ast.TupleExpression:
		for _, x := range p.Expressions {
			c.bindLambdaParams(x)
		}
	case *ast.ListExpression:
		for _, x := range p.Values {
			c.bindLambdaParams(x)
		}
	}
}

// engineArgsAreColumns reports whether the bare names in the arguments of a
// ClickHouse table engine given as written (ReplacingMergeTree(ver)) are
// columns of the table: true for the MergeTree family, false for engines such
// as Distributed(cluster, db, table) whose arguments name other objects.
func engineArgsAreColumns(engine string) bool {
	name, _, _ := strings.Cut(engine, "(")
	name = strings.TrimSpace(name)
	return len(name) >= len("MergeTree") && strings.EqualFold(name[len(name)-len("MergeTree"):], "MergeTree")
}

// isOrderByAll reports the ClickHouse ORDER BY ALL, where ALL is a keyword.
func isOrderByAll(ob *ast.OrderByExpression) bool {
	id, ok := ob.Expression.(*ast.Identifier)
	return ok && id.Table == "" && !id.Quoted && id.Quotes == 0 && id.QuoteStyle == 0 &&
		strings.EqualFold(id.Name, "ALL")
}

// noteFunction records the name of a call; TABLE(...) is an operator, not a
// function.
func (c *metadataCollector) noteFunction(fc *ast.FunctionCall, want extractKind) {
	if want&extractFunctions != 0 && !isTableKeyword(fc) {
		c.addFunction(fc.Name)
	}
}

// collectFunctionCall records a call and collects from its arguments, leaving
// out bare date part keywords, and from its FILTER clause.
func (c *metadataCollector) collectFunctionCall(fc *ast.FunctionCall, want extractKind, aliases nameList) {
	c.noteFunction(fc, want)
	kind := keywordArgFuncFor(fc, want)
	for _, arg := range fc.Arguments {
		if keywordArgument(fc, kind, arg) {
			continue
		}
		c.collectFromExpression(arg, want, aliases)
	}
	if fc.Filter != nil {
		c.collectFromExpression(fc.Filter, want, aliases)
	}
}

// walkFunctionChildren visits the children of fc, leaving out the bare
// keyword arguments kind identifies. A call without Extras is walked field by
// field in the order of FunctionCall.Children, which saves the slice Children
// allocates for every call; TestFunctionCallDirectChildren pins the two
// orders together.
func (c *metadataCollector) walkFunctionChildren(fc *ast.FunctionCall, kind keywordArgFunc, aliases nameList) {
	if fc.Extras != nil {
		for _, child := range fc.Children() {
			if expr, ok := child.(ast.Expression); ok && keywordArgument(fc, kind, expr) {
				continue
			}
			c.collectFromNode(child, aliases)
		}
		return
	}
	for _, arg := range fc.Arguments {
		if !keywordArgument(fc, kind, arg) {
			c.collectFromNode(arg, aliases)
		}
	}
	for _, p := range fc.Parameters {
		if !keywordArgument(fc, kind, p) {
			c.collectFromNode(p, aliases)
		}
	}
	if fc.Over != nil {
		c.collectFromNode(fc.Over, aliases)
	}
	if fc.Filter != nil && !keywordArgument(fc, kind, fc.Filter) {
		c.collectFromNode(fc.Filter, aliases)
	}
	for i := range fc.OrderBy {
		c.collectFromNode(&fc.OrderBy[i], aliases)
	}
	for i := range fc.WithinGroup {
		c.collectFromNode(&fc.WithinGroup[i], aliases)
	}
}

// walkChildren visits the children of node, skipping the WITH clause (its
// statement entered it already) and the nodes in skip.
func (c *metadataCollector) walkChildren(node ast.Node, aliases nameList, skip ast.Node) {
	for _, child := range node.Children() {
		if _, ok := child.(*ast.WithClause); ok || (skip != nil && child == skip) {
			continue
		}
		c.collectFromNode(child, aliases)
	}
}

// collectFromNode is the generic walk. It handles the expression nodes that
// make up most of a tree here and leaves the rest to collectFromOtherNode, so
// the per-node path stays small.
func (c *metadataCollector) collectFromNode(node ast.Node, aliases nameList) {
	if node == nil {
		return
	}

	c.visits++

	switch n := node.(type) {
	case *ast.Identifier:
		c.addIdentifier(n, c.want, aliases)
		return
	case *ast.FunctionCall:
		c.noteFunction(n, c.want)
		c.walkFunctionChildren(n, keywordArgFuncFor(n, c.want), aliases)
		return
	case *ast.BinaryExpression:
		if n.Lambda {
			c.collectLambda(n, true, c.want, aliases)
			return
		}
		// The children of BinaryExpression.Children, without the slice it
		// allocates.
		if c.plsql && n.Operator == "%" && c.collectPLSQLAttribute(n, c.want, aliases) {
			return
		}
		if n.Left != nil {
			c.collectFromNode(n.Left, aliases)
		}
		if n.Right != nil {
			c.collectFromNode(n.Right, aliases)
		}
		if esc := n.DialectExtras().Escape; esc != nil {
			c.collectFromNode(esc, aliases)
		}
		return
	}
	c.collectFromOtherNode(node, aliases)
}

func (c *metadataCollector) collectRoutineBody(n *ast.RoutineBody, aliases nameList) {
	if c.want&(extractColumns|extractColumnsQualified) == 0 {
		c.walkChildren(n, aliases, nil)
		return
	}
	s := &routineScope{postgres: n.Language == "plpgsql" || n.Language == "sql", plpgsql: n.Language == "plpgsql"}
	s.bindings = s.inline[:0]
	previous, wasPLSQL := c.routine, c.plsql
	c.routine, c.plsql = s, n.Language == "PL/SQL"
	details := n.DetailsOrZero()
	switch {
	case s.plpgsql:
		s.bind(plpgsqlNames, nil, "")
		switch details.TriggerType {
		case "trigger":
			s.bind(plpgsqlTriggerNames, nil, "")
		case "event_trigger":
			s.bind(plpgsqlEventTriggerNames, nil, "")
		}
	case c.plsql:
		s.bind(plsqlNames, nil, "")
	}
	names, qualifier := n.Names, ""
	if s.postgres {
		qualifier = pgRoutineName(details.Name, details.NameQuoted)
		if !s.plpgsql && details.TableOutputs > 0 && details.TableOutputs <= len(names) {
			names = names[:len(names)-details.TableOutputs]
		}
	}
	s.bind(names, details.NameFlags, qualifier)
	if n.Declarations != nil {
		c.collectFromNode(n.Declarations, aliases)
	}
	for _, stmt := range n.Statements {
		c.collectFromNode(stmt, aliases)
	}
	if n.Initialization != nil {
		c.collectFromNode(n.Initialization, aliases)
	}
	c.routine, c.plsql = previous, wasPLSQL
}

// The bounds and the cursor arguments of a loop with an implicit local
// variable are evaluated in the enclosing scope.
func (c *metadataCollector) collectRoutineIteration(n *ast.ProcedureStatement, aliases nameList) {
	s := c.routine
	exprs := n.Exprs
	if s.plpgsql && len(exprs) != 0 {
		exprs = exprs[1:] // The first operand declares the loop variable.
	}
	for _, expr := range exprs {
		c.collectFromNode(expr, aliases)
	}
	if n.Kind == "FOR" {
		c.collectFromNode(n.Query, aliases)
	}
	label := ""
	if s.plpgsql {
		label = pgRoutineName(n.Label, n.DetailsOrZero().NameQuoted)
	}
	mark := len(s.bindings)
	s.bind(n.Names, n.DetailsOrZero().NameFlags, label)
	if n.Kind == "FORALL" {
		c.collectFromNode(n.Query, aliases)
	}
	for i := range n.Parts {
		c.collectFromNode(&n.Parts[i], aliases)
	}
	s.restore(mark)
}

func (c *metadataCollector) collectProcedure(n *ast.ProcedureStatement, aliases nameList) {
	s := c.routine
	if c.plsql && (n.Kind == "FOR" || n.Kind == "FORALL") ||
		s.plpgsql && n.Kind == "FOR" && len(n.Names) != 0 {
		c.collectRoutineIteration(n, aliases)
		return
	}
	label := ""
	if s.plpgsql {
		label = pgRoutineName(n.Label, n.DetailsOrZero().NameQuoted)
	}
	mark := len(s.bindings)
	s.bind(n.Names, n.DetailsOrZero().NameFlags, label)
	if c.plsql && n.Kind != "CASE" {
		c.collectPLSQLParts(n, aliases)
	} else {
		c.walkChildren(n, aliases, nil)
	}
	s.restore(mark)
}

// collectPLSQLParts collects the children of n except the conditions of its
// exception handlers, which name exceptions (WHEN NO_DATA_FOUND OR
// TOO_MANY_ROWS), not columns.
func (c *metadataCollector) collectPLSQLParts(n *ast.ProcedureStatement, aliases nameList) {
	for _, expr := range n.Exprs {
		c.collectFromNode(expr, aliases)
	}
	if n.Query != nil {
		c.collectFromNode(n.Query, aliases)
	}
	for i := range n.Parts {
		part := &n.Parts[i]
		var condition ast.Node
		if part.Word == "WHEN" && part.Condition != nil {
			condition = part.Condition
		}
		c.walkChildren(part, aliases, condition)
	}
}

// collectPLSQLAttribute reports whether n is a PL/SQL cursor attribute such as
// SQL%ROWCOUNT, which the parser reads as a modulo (PL/SQL writes MOD(a, b)),
// and collects what it holds besides the cursor and the attribute: arguments
// as in SQL%BULK_ROWCOUNT(i), and x in x * SQL%ROWCOUNT, read as
// (x * SQL) % ROWCOUNT.
func (c *metadataCollector) collectPLSQLAttribute(n *ast.BinaryExpression, want extractKind, aliases nameList) bool {
	right := n.Right
	if f, ok := right.(*ast.FieldAccessExpression); ok {
		right = f.Expr
	}
	var args []ast.Expression
	switch e := right.(type) {
	case *ast.Identifier:
		if !plsqlCursorAttributes.has(e.Name) && !plsqlCursorAttributes.has(e.Table) {
			return false
		}
	case *ast.FunctionCall:
		if !plsqlCursorAttributes.has(e.Name) {
			return false
		}
		args = e.Arguments
	default:
		return false
	}
	if left, ok := n.Left.(*ast.BinaryExpression); ok {
		c.collectFromExpression(left.Left, want, aliases)
	}
	for _, arg := range args {
		c.collectFromExpression(arg, want, aliases)
	}
	return true
}

// collectFromOtherNode handles the statement and clause nodes of the generic
// walk, then visits the node's children.
func (c *metadataCollector) collectFromOtherNode(node ast.Node, aliases nameList) {
	// A statement with a WITH clause brings names into scope for its own
	// subtree; scoped records where to restore the scope when it is done.
	// The restore is explicit rather than deferred: a defer would cost every
	// node the walk visits.
	var scope scopeMark
	scoped := false

	switch n := node.(type) {
	case *ast.CreateRoutineStatement:
		if n.BigQuery != nil {
			c.collectGoogleSQLRoutine(n, aliases)
			return
		}
		wasTSQL := c.tsqlRoutine
		c.tsqlRoutine = true
		c.walkChildren(n, aliases, nil)
		c.tsqlRoutine = wasTSQL
		return
	case *ast.RoutineBody:
		c.collectRoutineBody(n, aliases)
		return
	case *ast.ProcedurePart:
		// Locals declared inside BEGIN are out of scope in its handler.
		if n.Word == "BEGIN" {
			scope, scoped = c.mark(), true
		}
	case *ast.DeclareStatement:
		if n.BigQuery {
			// Evaluate DEFAULT before the newly declared names are visible.
			c.walkChildren(node, aliases, nil)
			for _, v := range n.Vars {
				c.bindGoogleSQLName(v.Name)
			}
			return
		}
	case *ast.ProcedureStatement:
		if n.BigQuery && n.Kind == "FOR" {
			c.collectGoogleSQLIteration(n, aliases)
			return
		}
		if c.routine != nil {
			c.collectProcedure(n, aliases)
			return
		}
		if c.want&(extractColumns|extractColumnsQualified) != 0 {
			scope, scoped = c.bindRoutineNames(n.Names)
		}
	case *ast.TableReference:
		if tf := n.TableFunc; tf != nil && objectNameTableFunctions.has(tf.Name) {
			c.collectObjectNameFunction(tf, aliases)
			c.walkChildren(node, aliases, tf)
			return
		}
	case *ast.TableOption:
		if strings.EqualFold(n.Name, "ENGINE") && !engineArgsAreColumns(n.Value) {
			// ENGINE = Distributed(cluster, db, table, rand()): the bare
			// names are objects, not columns. The MergeTree family is the
			// exception: ReplacingMergeTree(ver) names a column.
			c.noColumns++
			c.walkChildren(node, aliases, nil)
			c.noColumns--
			return
		}
	case *ast.OrderByExpression:
		if isOrderByAll(n) {
			c.walkChildren(node, aliases, n.Expression)
			return
		}
	case *ast.ReferenceDefinition:
		c.addTableMarked(n.Table, n.TableQuote, n.TableDots())
	case *ast.SetOperation:
		if w := leftmostWith(n); w != nil {
			scope, scoped = c.mark(), true
			c.pushNames(w)
		}
	case *ast.PipeQuery:
		c.collectPipeQuery(n)
		return
	case *ast.SelectStatement:
		if n.With != nil {
			scope, scoped = c.mark(), true
			c.enterWith(n.With)
		}
		// Each SELECT starts a new query block, independent of outer aliases.
		aliases = nil
		aliasMark := 0
		if c.sc != nil {
			aliasMark = len(c.sc.aliasBuf)
		}
		if c.want&(extractColumns|extractColumnsQualified) != 0 && (n.Having != nil || n.Qualify != nil || len(n.OrderBy) != 0) {
			aliases = c.pushAliases(n)
		}
		if n.ConnectBy != nil {
			c.connectBy++
		}
		for i := range n.From {
			c.addTableRef(&n.From[i])
		}
		for i := range n.Joins {
			c.addTableRef(&n.Joins[i].Right)
		}
		for _, col := range n.Columns {
			c.collectFromExpression(col, c.want, nil)
		}
		c.collectFromExpression(n.Where, c.want, nil)
		for _, gb := range n.GroupBy {
			c.collectFromExpression(gb, c.want, nil)
		}
		c.collectFromExpression(n.Having, c.want, aliases)
		c.collectFromExpression(n.Qualify, c.want, aliases)
		for i := range n.OrderBy {
			if !isOrderByAll(&n.OrderBy[i]) {
				c.collectFromExpression(n.OrderBy[i].Expression, c.want, aliases)
			}
		}
		// The generic walk also visits clause expressions. Apply aliases there
		// too, without leaking them into SELECT, WHERE, GROUP BY or JOIN children.
		for _, child := range node.Children() {
			if _, ok := child.(*ast.WithClause); ok {
				continue
			}
			_, orderBy := child.(*ast.OrderByExpression)
			if orderBy || child == n.Having || child == n.Qualify {
				c.collectFromNode(child, aliases)
			} else {
				c.collectFromNode(child, nil)
			}
		}
		if c.sc != nil {
			c.sc.aliasBuf = c.sc.aliasBuf[:aliasMark]
		}
		if n.ConnectBy != nil {
			c.connectBy--
		}
		if scoped {
			c.release(scope)
		}
		return
	case *ast.ObjectLiteral:
		if n.Map || n.JSON || n.Wildcard != nil {
			break
		}
		for _, entry := range n.Entries {
			// In DuckDB's {a: b}, a names the field.
			if _, name := entry.Key.(*ast.Identifier); !name && entry.Key != nil {
				c.collectFromNode(entry.Key, aliases)
			}
			if entry.Value != nil {
				c.collectFromNode(entry.Value, aliases)
			}
		}
		return
	case *ast.ListComprehension:
		// [x + y FOR x IN l IF x > 1]: x is bound in the element and the
		// condition, not in the list.
		c.collectFromNode(n.List, aliases)
		m := c.mark()
		for _, v := range n.Vars {
			c.bindLambdaParams(v)
		}
		c.collectFromNode(n.Element, aliases)
		if n.If != nil {
			c.collectFromNode(n.If, aliases)
		}
		c.release(m)
		return
	case *ast.PivotStatement:
		if n.With != nil {
			scope, scoped = c.mark(), true
			c.enterWith(n.With)
		}
		c.addTableRef(&n.Source)
		for i := range n.Joins {
			c.addTableRef(&n.Joins[i].Right)
		}
		// INTO NAME and VALUE declare output names. Keep the input
		// expressions and tail in the walk even when they use those names.
		if n.NameColumn != nil {
			input := *n
			input.NameColumn, input.ValueColumns = nil, nil
			node = &input
		}
	case *ast.InsertStatement:
		if n.With != nil {
			scope, scoped = c.mark(), true
			c.enterWith(n.With)
		}
		var quote ast.NameQuote
		if n.Extras != nil {
			quote = n.Extras.TableNameQuote
		}
		c.addTableMarked(n.TableName, quote, n.TableNameDots())
		if x := n.Extras; x != nil && x.MultiTable != nil {
			for i := range x.MultiTable.Branches {
				for j := range x.MultiTable.Branches[i].Into {
					in := &x.MultiTable.Branches[i].Into[j]
					c.addTableMarked(in.Table, in.TableQuote, in.TableDots())
				}
			}
		}
		for _, col := range n.Columns {
			c.collectFromExpression(col, c.want&^extractFunctions, nil)
		}
		for _, row := range n.Values {
			for _, val := range row {
				c.collectFromExpression(val, c.want&extractFunctions, nil)
			}
		}
	case *ast.UpdateStatement:
		if n.With != nil {
			scope, scoped = c.mark(), true
			c.enterWith(n.With)
		}
		c.addTableMarked(n.TableName, n.TableNameQuote, n.TableNameDots())
		for _, from := range n.From {
			c.addRelationMarked(from.Name, from.NameQuote, from.NameDots())
		}
		c.addDMLTargetTables(n.Extras)
		c.collectFromExpression(n.Where, c.want, nil)
	case *ast.DeleteStatement:
		if n.With != nil {
			scope, scoped = c.mark(), true
			c.enterWith(n.With)
		}
		// In DELETE t1 FROM t1 JOIN t2 the targets name FROM entries
		// (often by alias), so the tables are the FROM list.
		if len(n.From) == 0 {
			c.addTableMarked(n.TableName, n.TableNameQuote, n.TableNameDots())
		}
		for _, using := range n.Using {
			c.addRelationMarked(using.Name, using.NameQuote, using.NameDots())
		}
		for _, from := range n.From {
			c.addRelationMarked(from.Name, from.NameQuote, from.NameDots())
		}
		if len(n.From) == 0 {
			c.addDMLTargetTables(n.Extras)
		} else if n.Extras != nil {
			for i := range n.Extras.Joins {
				c.addTableRef(&n.Extras.Joins[i].Right)
			}
		}
		c.collectFromExpression(n.Where, c.want, nil)
	case *ast.MergeStatement:
		if n.With != nil {
			scope, scoped = c.mark(), true
			c.enterWith(n.With)
		}
		c.addTableRef(&n.TargetTable)
		c.addTableRef(&n.SourceTable)
	case *ast.ReplaceStatement:
		c.addTableMarked(n.TableName, n.TableNameQuote, n.TableNameDots())
	case *ast.CreateTableStatement:
		c.addTableMarked(n.Name, n.NameQuote, n.NameDots())
		for i, parent := range n.Inherits {
			c.addTableMarked(parent, extractNameQuoteAt(n.InheritsQuotes, i), n.InheritsDots(i))
		}
		c.addTableMarked(n.Like, n.SourceQuote, n.SourceDots())
		c.addTableMarked(n.PartitionOf, n.SourceQuote, n.SourceDots())
		c.addTableMarked(n.AsTable, n.SourceQuote, n.SourceDots())
		if n.Clone != nil {
			c.addTableMarked(n.Clone.Source, n.SourceQuote, n.SourceDots())
		}
	case *ast.AlterStatement:
		if n.Type == ast.AlterTypeTable {
			c.addTableMarked(n.Name, n.NameQuote, n.NameDots())
		}
	case *ast.AlterTableStatement:
		c.addTable(n.Table)
	case *ast.CreateIndexStatement:
		c.addTableMarked(n.Table, n.TableQuote, n.TableDots())
	case *ast.CreateViewStatement:
		c.addTableMarked(n.Name, n.NameQuote, n.NameDots())
	case *ast.CreateMaterializedViewStatement:
		c.addTableMarked(n.Name, n.NameQuote, n.NameDots())
	case *ast.RefreshMaterializedViewStatement:
		c.addTableMarked(n.Name, n.NameQuote, n.NameDots())
	case *ast.DropStatement:
		switch n.ObjectType {
		case "TABLE", "VIEW", "MATERIALIZED VIEW":
			for i, name := range n.Names {
				c.addTableMarked(name, extractNameQuoteAt(n.NameQuotes, i), n.NameDots(i))
			}
		case "INDEX":
			c.addTableMarked(n.OnTable, n.OnTableQuote, n.OnTableDots())
		}
	case *ast.TruncateStatement:
		for i, name := range n.Tables {
			c.addTableMarked(name, extractNameQuoteAt(n.TableQuotes, i), n.TableDots(i))
		}
	case *ast.CopyIntoStatement:
		// A stage location (@stage, 's3://...') is not a table.
		if n.IntoLocation == "" {
			c.addTableMarked(n.Into.Name, n.Into.Quote, n.Into.NameDots())
		}
		if n.FromQuery == nil && n.FromLocation == "" {
			c.addTableMarked(n.From.Name, n.From.Quote, n.From.NameDots())
		}
	case *ast.CreateTriggerStatement:
		c.addTableMarked(n.Table.Name, n.Table.Quote, n.Table.NameDots())
	case *ast.MaterializedViewLogStatement:
		c.addTableMarked(n.Table.Name, n.Table.Quote, n.Table.NameDots())
	case *ast.UpdateExpression:
		c.collectFromExpression(n.Column, c.want&^extractFunctions, nil)
		c.collectFromExpression(n.Value, c.want, nil)
	}

	// Recursively collect from children
	c.walkChildren(node, aliases, nil)
	if scoped {
		c.release(scope)
	}
}

// collectFromExpression walks an expression tree collecting the kinds in want
// (restricted to the expression-level kinds). aliases applies only within the
// current ORDER BY, HAVING or QUALIFY expression, never across a query-block boundary.
func (c *metadataCollector) collectFromExpression(expr ast.Expression, want extractKind, aliases nameList) {
	want &= extractExprKinds
	if expr == nil || want == 0 {
		return
	}

	switch e := expr.(type) {
	case *ast.Identifier:
		c.addIdentifier(e, want, aliases)
	case *ast.BinaryExpression:
		if e.Lambda {
			c.collectLambda(e, false, want, aliases)
			return
		}
		if c.plsql && e.Operator == "%" && c.collectPLSQLAttribute(e, want, aliases) {
			return
		}
		c.collectFromExpression(e.Left, want, aliases)
		c.collectFromExpression(e.Right, want, aliases)
	case *ast.FunctionCall:
		c.collectFunctionCall(e, want, aliases)
	case *ast.UnaryExpression:
		c.collectFromExpression(e.Expr, want, aliases)
	case *ast.ParenthesizedExpression:
		c.collectFromExpression(e.Expr, want, aliases)
	case *ast.FieldAccessExpression:
		c.collectFromExpression(e.Expr, want, aliases)
	case *ast.InExpression:
		c.collectFromExpression(e.Expr, want, aliases)
		for _, item := range e.List {
			c.collectFromExpression(item, want, aliases)
		}
	case *ast.BetweenExpression:
		c.collectFromExpression(e.Expr, want, aliases)
		c.collectFromExpression(e.Lower, want, aliases)
		c.collectFromExpression(e.Upper, want, aliases)
	case *ast.CaseExpression:
		if e.Value != nil {
			c.collectFromExpression(e.Value, want, aliases)
		}
		for _, when := range e.WhenClauses {
			c.collectFromExpression(when.Condition, want, aliases)
			c.collectFromExpression(when.Result, want, aliases)
		}
		if e.ElseClause != nil {
			c.collectFromExpression(e.ElseClause, want, aliases)
		}
	case *ast.CastExpression:
		c.collectFromExpression(e.Expr, want, aliases)
	case *ast.SubstringExpression:
		c.collectFromExpression(e.Str, want, aliases)
		c.collectFromExpression(e.Start, want, aliases)
		if e.Length != nil {
			c.collectFromExpression(e.Length, want, aliases)
		}
	case *ast.ExtractExpression:
		c.collectFromExpression(e.Source, want, aliases)
	case *ast.PositionExpression:
		c.collectFromExpression(e.Substr, want, aliases)
		c.collectFromExpression(e.Str, want, aliases)
	case *ast.ListExpression:
		for _, v := range e.Values {
			c.collectFromExpression(v, want, aliases)
		}
	case *ast.AliasedExpression:
		// Unwrap the aliased expression and collect from inner expression
		c.collectFromExpression(e.Expr, want, aliases)
	case *ast.KeywordArgument:
		// BigQuery MODEL m / TABLE t arguments name a model or table, not
		// a column.
		if e.Keyword != "MODEL" && e.Keyword != "TABLE" {
			c.collectFromExpression(e.Value, want, aliases)
		}
	case *ast.MatchAgainstExpression:
		if want&extractFunctions != 0 {
			c.addFunction("MATCH")
		}
		for _, col := range e.Columns {
			c.collectFromExpression(col, want, aliases)
		}
		c.collectFromExpression(e.Query, want, aliases)
	case *ast.OuterJoinMarker:
		c.collectFromExpression(e.Expr, want, aliases)
	case *ast.ConnectByRootExpression:
		c.collectFromExpression(e.Expr, want, aliases)
	case *ast.AssignmentExpression:
		c.collectFromExpression(e.Value, want, aliases)
	case *ast.IntervalExpression:
		c.collectFromExpression(e.ValueExpr, want, aliases)
	}
}

// stringSetToSlice returns the members of m as independent strings. AST values
// are substrings of the parsed SQL, so returning them as-is would let a
// caller that keeps only a table name keep the whole input alive. Each
// distinct value is copied once, into a single allocation shared by the
// result (see detachStrings). The keys are returned in ascending byte order
// so the output is deterministic regardless of map iteration order (#619).
func stringSetToSlice(m *smallSet[string]) []string {
	result := m.appendTo(make([]string, 0, m.len()))
	slices.Sort(result)
	detachStrings(result)
	return result
}

// compareQualifiedName is a total order over all three fields: Schema, then
// Table, then Name.
func compareQualifiedName(a, b QualifiedName) int {
	return cmp.Or(
		strings.Compare(a.Schema, b.Schema),
		strings.Compare(a.Table, b.Table),
		strings.Compare(a.Name, b.Name),
	)
}

// qualifiedSetToSlice returns the members of m with every part copied; see
// stringSetToSlice. The result is sorted by (Schema, Table, Name) so the
// output is deterministic regardless of map iteration order (#619).
func qualifiedSetToSlice(m *smallSet[QualifiedName]) []QualifiedName {
	result := m.appendTo(make([]QualifiedName, 0, m.len()))
	parts := 0
	for _, k := range result {
		parts += len(k.Schema) + len(k.Table) + len(k.Name)
	}
	slices.SortFunc(result, compareQualifiedName)
	if parts == 0 {
		return result
	}
	var b strings.Builder
	b.Grow(parts)
	for _, q := range result {
		b.WriteString(q.Schema)
		b.WriteString(q.Table)
		b.WriteString(q.Name)
	}
	arena, off := b.String(), 0
	next := func(s string) string {
		s, off = arena[off:off+len(s)], off+len(s)
		return s
	}
	for i := range result {
		q := &result[i]
		q.Schema, q.Table, q.Name = next(q.Schema), next(q.Table), next(q.Name)
	}
	return result
}

// detachStrings rewrites each element of ss to an equal string backed by one
// fresh allocation holding all of them, so none aliases the parsed SQL.
func detachStrings(ss []string) {
	n := 0
	for _, s := range ss {
		n += len(s)
	}
	if n == 0 {
		return
	}
	var b strings.Builder
	b.Grow(n)
	for _, s := range ss {
		b.WriteString(s)
	}
	arena, off := b.String(), 0
	for i, s := range ss {
		ss[i], off = arena[off:off+len(s)], off+len(s)
	}
}

// ExtractMetadata extracts comprehensive metadata from an AST in a single call.
//
// This is a convenience function that calls all extraction functions (ExtractTables,
// ExtractTablesQualified, ExtractColumns, ExtractColumnsQualified, ExtractFunctions)
// and returns the results in a structured Metadata object.
//
// Performance: This function performs a single AST traversal that gathers every
// metadata kind at once. Calling the individual extraction functions is only
// useful when you need fewer outputs.
//
// Known limitation: COPY, COPY INTO, CREATE TRIGGER and CREATE TASK are kept
// as unparsed utility statements and yield empty metadata; see ExtractTables.
//
// Thread Safety: This function is thread-safe and can be called concurrently on
// different AST instances.
//
// Use Cases:
//   - Query analysis: Understanding what resources a query uses
//   - Security scanning: Identifying accessed tables and columns
//   - Query optimization: Analyzing function usage and access patterns
//   - Documentation: Generating query metadata for documentation
//   - Testing: Validating query structure in tests
//
// Example - Basic metadata extraction:
//
//	sql := "SELECT COUNT(*), u.name FROM users u WHERE u.active = true"
//	ast, _ := gosqlx.Parse(sql)
//	metadata := gosqlx.ExtractMetadata(ast)
//	fmt.Printf("Tables: %v, Columns: %v, Functions: %v\n",
//	    metadata.Tables, metadata.Columns, metadata.Functions)
//	// Output: Tables: [users], Columns: [active name], Functions: [COUNT]
//
// Example - Query dependency analysis:
//
//	sql := `SELECT u.name, COUNT(o.id) as order_count
//	    FROM users u
//	    LEFT JOIN orders o ON u.id = o.user_id
//	    GROUP BY u.name`
//	ast, _ := gosqlx.Parse(sql)
//	metadata := gosqlx.ExtractMetadata(ast)
//	fmt.Printf("Query depends on tables: %v\n", metadata.Tables)
//	// Output: Query depends on tables: [orders users]
//
// Example - Security analysis:
//
//	sql := "SELECT password, ssn FROM users WHERE admin = true"
//	ast, _ := gosqlx.Parse(sql)
//	metadata := gosqlx.ExtractMetadata(ast)
//
//	sensitiveColumns := []string{"password", "ssn", "credit_card"}
//	for _, col := range metadata.Columns {
//	    for _, sensitive := range sensitiveColumns {
//	        if col == sensitive {
//	            fmt.Printf("WARNING: Query accesses sensitive column: %s\n", col)
//	        }
//	    }
//	}
//
// Example - PostgreSQL v1.6.0 features:
//
//	sql := `SELECT data->>'name' as name,
//	    COUNT(*) FILTER (WHERE status = 'active')
//	    FROM users u
//	    LATERAL JOIN orders o ON o.user_id = u.id`
//	ast, _ := gosqlx.Parse(sql)
//	metadata := gosqlx.ExtractMetadata(ast)
//	// Captures JSON operators, FILTER clause, LATERAL joins
//
// See also: Individual extraction functions for targeted metadata retrieval.
func ExtractMetadata(astNode *ast.AST) *Metadata {
	if astNode == nil {
		return &Metadata{}
	}

	c := &metadataCollector{want: extractAll}
	c.collect(astNode)

	return &Metadata{
		Tables:           stringSetToSlice(&c.tables),
		TablesQualified:  qualifiedSetToSlice(&c.tablesQualified),
		Columns:          stringSetToSlice(&c.columns),
		ColumnsQualified: qualifiedSetToSlice(&c.columnsQualified),
		Functions:        stringSetToSlice(&c.functions),
	}
}

// Metadata contains comprehensive metadata extracted from a SQL query's AST.
//
// This type aggregates all extractable metadata from a SQL query, including tables,
// columns, and function calls. It provides both simple (unqualified) and qualified
// versions of identifiers for maximum flexibility in query analysis.
//
// All slices in Metadata are deduplicated - each identifier appears only once
// regardless of how many times it appears in the original query.
//
// Ordering: every slice is sorted, so repeated calls on the same AST return
// identical slices. String slices are in ascending byte order (as by
// slices.Sort, so upper case sorts before lower case). QualifiedName slices
// are ordered by Schema, then Table, then Name.
//
// Thread Safety: Metadata instances are safe to read concurrently but should not
// be modified after creation.
//
// Example - Analyzing query complexity:
//
//	metadata := gosqlx.ExtractMetadata(ast)
//	complexity := len(metadata.Tables) * len(metadata.Columns) * len(metadata.Functions)
//	fmt.Printf("Query complexity score: %d\n", complexity)
//
// Example - Validating query against schema:
//
//	metadata := gosqlx.ExtractMetadata(ast)
//	for _, table := range metadata.Tables {
//	    if !schema.TableExists(table) {
//	        return fmt.Errorf("table %s does not exist", table)
//	    }
//	}
//
// Example - Query impact analysis:
//
//	metadata := gosqlx.ExtractMetadata(ast)
//	fmt.Printf("Query Impact Analysis:\n")
//	fmt.Printf("  Tables accessed: %d (%v)\n", len(metadata.Tables), metadata.Tables)
//	fmt.Printf("  Columns referenced: %d (%v)\n", len(metadata.Columns), metadata.Columns)
//	fmt.Printf("  Functions used: %d (%v)\n", len(metadata.Functions), metadata.Functions)
type Metadata struct {
	// Tables contains simple (unqualified) table names extracted from the query.
	// Example: ["orders", "products", "users"]
	//
	// This includes tables from:
	//   - FROM clauses
	//   - JOIN clauses
	//   - INSERT/UPDATE/DELETE statements
	//   - Subqueries and CTEs
	Tables []string

	// TablesQualified contains fully qualified table names with schema information.
	// Example: [QualifiedName{Schema: "public", Name: "users"}]
	//
	// Use this when you need to preserve schema qualifiers from the original query.
	// For queries without schema qualifiers, Schema field will be empty.
	TablesQualified []QualifiedName

	// Columns contains simple (unqualified) column names extracted from the query.
	// Example: ["created_at", "email", "name"]
	//
	// This includes columns from:
	//   - SELECT lists
	//   - WHERE conditions
	//   - GROUP BY clauses
	//   - ORDER BY clauses
	//   - JOIN conditions
	//   - HAVING clauses
	Columns []string

	// ColumnsQualified contains qualified column names with table/alias information.
	// Example: [QualifiedName{Table: "u", Name: "name"}]
	//
	// Use this when you need to preserve table qualifiers (e.g., "u.name" vs "name").
	// For unqualified columns, Table field will be empty.
	ColumnsQualified []QualifiedName

	// Functions contains all function names used in the query.
	// Example: ["COUNT", "NOW", "SUM", "UPPER"]
	//
	// This includes:
	//   - Aggregate functions (COUNT, SUM, AVG, MIN, MAX)
	//   - Window functions (ROW_NUMBER, RANK, DENSE_RANK, LAG, LEAD)
	//   - Scalar functions (UPPER, LOWER, SUBSTRING, COALESCE)
	//   - Date/time functions (NOW, CURRENT_TIMESTAMP, DATE_TRUNC)
	//   - JSON functions (JSON_EXTRACT, JSONB_BUILD_OBJECT)
	//   - PostgreSQL aggregate functions with FILTER clause (v1.6.0)
	Functions []string
}

// String returns a human-readable representation of the metadata.
func (m *Metadata) String() string {
	return fmt.Sprintf("Tables: %v, Columns: %v, Functions: %v",
		m.Tables, m.Columns, m.Functions)
}

// extractNameQuoteAt returns the marks of an entry whose list may be sparse.
func extractNameQuoteAt(qs []ast.NameQuote, i int) ast.NameQuote {
	if i < len(qs) {
		return qs[i]
	}
	return 0
}
