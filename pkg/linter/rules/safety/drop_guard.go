// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package safety

import (
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// This file decides whether the condition of a T-SQL IF proves that the
// object a DROP names exists, so that L013 does not report the DROP. Two
// forms do:
//
//   - OBJECT_ID('name' [, 'type']) IS NOT NULL;
//   - EXISTS (SELECT ... FROM a system catalog view WHERE ...), where one of
//     the ANDed predicates compares the catalog's name column with the name,
//     or its object_id with OBJECT_ID('name').
//
// The name must be a string literal that names the dropped object, and the
// type or catalog must admit its kind. A schema, database or index table
// that only one of the two sides states is not compared. Anything else,
// including a compound or negated condition, proves nothing.

// droppedObject is the single object a DROP statement names.
type droppedObject struct {
	kind  string   // TABLE, VIEW, INDEX, SCHEMA, SEQUENCE, FUNCTION, ...
	name  []string // unquoted parts, the object's own name last
	table []string // the table of an INDEX, when stated
}

// newDroppedObject returns the object stmt drops, or false when stmt is not
// a DROP that L013 checks or names no or several objects.
func newDroppedObject(stmt ast.Statement) (droppedObject, bool) {
	var obj droppedObject
	switch s := stmt.(type) {
	case *ast.DropStatement:
		if s == nil || len(s.Names) != 1 {
			return obj, false
		}
		obj.kind = strings.ToUpper(s.ObjectType)
		obj.name = strings.Split(s.Names[0], ".")
		if s.OnTable != "" {
			obj.table = strings.Split(s.OnTable, ".")
		}
	case *ast.DropSequenceStatement:
		if s == nil || s.Name == nil {
			return obj, false
		}
		obj.kind = "SEQUENCE"
		obj.name = strings.Split(s.Name.Name, ".")
	case *ast.UtilityStatement:
		if s == nil {
			return obj, false
		}
		kind, ok := dropKind(s.Kind)
		if !ok {
			return obj, false
		}
		// The text after the two words of the kind; it is not one name when
		// it lists several or has IF EXISTS.
		rest := afterWord(afterWord(s.Text))
		obj.kind, obj.name = kind, splitObjectName(strings.TrimRight(rest, "; \t\r\n"))
	}
	if obj.kind == "INDEX" && len(obj.name) > 1 && obj.table == nil {
		// DROP INDEX table.index
		last := len(obj.name) - 1
		obj.table, obj.name = obj.name[:last], obj.name[last:]
	}
	return obj, len(obj.name) > 0
}

// afterWord returns what follows the first word of text.
func afterWord(text string) string {
	text = strings.TrimSpace(text)
	return strings.TrimLeft(text, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
}

// own returns the object's name without qualifiers, and schema its schema or "".
func (o droppedObject) own() string { return o.name[len(o.name)-1] }

func (o droppedObject) schema() string {
	name := o.name
	if o.kind == "INDEX" {
		name = o.table
	}
	if len(name) < 2 {
		return ""
	}
	return name[len(name)-2]
}

// provesExistence reports whether condition being true implies that obj exists.
func provesExistence(condition ast.Expression, obj droppedObject) bool {
	switch condition := condition.(type) {
	case *ast.ExistsExpression:
		if condition == nil {
			return false
		}
		query, ok := condition.Subquery.(*ast.SelectStatement)
		return ok && query != nil && catalogProves(query, obj)
	case *ast.BinaryExpression:
		return condition != nil && condition.Not && strings.EqualFold(condition.Operator, "IS NULL") &&
			obj.kind != "INDEX" && objectIDNames(condition.Left, obj.name, obj.kind)
	}
	return false
}

// schemaObjectTypes maps each kind that OBJECT_ID finds to the values that
// name it in OBJECT_ID's type argument and in the catalogs' type columns.
var schemaObjectTypes = map[string][]string{
	"TABLE":    {"U", "USER_TABLE", "BASE TABLE"},
	"VIEW":     {"V", "VIEW"},
	"SEQUENCE": {"SO", "SEQUENCE_OBJECT"},
	"FUNCTION": {"FN", "IF", "TF", "FS", "FT", "AF", "FUNCTION", "SQL_SCALAR_FUNCTION",
		"SQL_INLINE_TABLE_VALUED_FUNCTION", "SQL_TABLE_VALUED_FUNCTION", "CLR_SCALAR_FUNCTION",
		"CLR_TABLE_VALUED_FUNCTION", "AGGREGATE_FUNCTION"},
}

// typeAdmits reports whether a catalog type value names kind.
func typeAdmits(value, kind string) bool {
	return slices.Contains(schemaObjectTypes[kind], strings.ToUpper(strings.TrimSpace(value)))
}

// objectIDNames reports whether expr is OBJECT_ID('name' [, 'type']) for name
// and, when kind is not empty, for an object of that kind.
func objectIDNames(expr ast.Expression, name []string, kind string) bool {
	call, ok := expr.(*ast.FunctionCall)
	if !ok || call == nil || !strings.EqualFold(call.Name, "OBJECT_ID") || len(call.Arguments) < 1 || len(call.Arguments) > 2 {
		return false
	}
	text, ok := stringLiteral(call.Arguments[0])
	if !ok || !sameObjectName(splitObjectName(text), name) {
		return false
	}
	if kind == "" {
		return true
	}
	if _, ok := schemaObjectTypes[kind]; !ok {
		return false // OBJECT_ID does not find schemas and the like
	}
	if len(call.Arguments) == 1 {
		return true
	}
	objectType, ok := stringLiteral(call.Arguments[1])
	return ok && typeAdmits(objectType, kind)
}

// catalog describes a system catalog view that lists objects by name.
type catalog struct {
	kinds                    []string
	name, schema, objectType string // column names; schema and objectType may be ""
}

var (
	schemaObjects = catalog{[]string{"TABLE", "VIEW", "SEQUENCE", "FUNCTION"}, "name", "", "type"}
	catalogs      = map[string]catalog{
		"sys.tables":                   {[]string{"TABLE"}, "name", "", "type"},
		"sys.views":                    {[]string{"VIEW"}, "name", "", "type"},
		"sys.sequences":                {[]string{"SEQUENCE"}, "name", "", "type"},
		"sys.objects":                  schemaObjects,
		"sys.all_objects":              schemaObjects,
		"sys.sysobjects":               schemaObjects,
		"dbo.sysobjects":               schemaObjects,
		"sysobjects":                   schemaObjects,
		"sys.indexes":                  {[]string{"INDEX"}, "name", "", ""},
		"sys.schemas":                  {[]string{"SCHEMA"}, "name", "", ""},
		"information_schema.tables":    {[]string{"TABLE", "VIEW"}, "table_name", "table_schema", "table_type"},
		"information_schema.views":     {[]string{"VIEW"}, "table_name", "table_schema", ""},
		"information_schema.routines":  {[]string{"FUNCTION"}, "routine_name", "routine_schema", "routine_type"},
		"information_schema.sequences": {[]string{"SEQUENCE"}, "sequence_name", "sequence_schema", ""},
		"information_schema.schemata":  {[]string{"SCHEMA"}, "schema_name", "", ""},
	}
)

// lookupCatalog finds the catalog view a table name refers to; a database
// qualifier (tempdb.sys.objects) is ignored.
func lookupCatalog(table string) (catalog, bool) {
	parts := strings.Split(strings.ToLower(table), ".")
	c, ok := catalogs[strings.Join(parts[max(0, len(parts)-2):], ".")]
	return c, ok
}

// catalogProves reports whether query returns a row only if obj exists: it
// reads a catalog that lists obj's kind, one ANDed predicate selects obj, and
// none selects a different schema, type or table.
func catalogProves(query *ast.SelectStatement, obj droppedObject) bool {
	// An aggregate returns a row even when nothing matches.
	if len(query.GroupBy) != 0 || query.Having != nil || query.With != nil {
		return false
	}
	for _, column := range query.Columns {
		switch column.(type) {
		case *ast.Identifier, *ast.LiteralValue:
		default:
			return false
		}
	}
	tables := make([]*ast.TableReference, 0, len(query.From)+len(query.Joins))
	for i := range query.From {
		tables = append(tables, &query.From[i])
	}
	for i := range query.Joins {
		tables = append(tables, &query.Joins[i].Right)
	}
	m := catalogMatch{obj: obj, tables: tables}
	return m.and(query.Where) && m.found
}

// catalogMatch evaluates the predicates of a catalog query against obj.
type catalogMatch struct {
	obj    droppedObject
	tables []*ast.TableReference
	found  bool // a predicate selects obj itself
}

// and applies the ANDed predicates of expr. It returns false when one of them
// selects something other than obj; a predicate it does not know only
// narrows the rows further, so it changes nothing.
func (m *catalogMatch) and(expr ast.Expression) bool {
	switch e := expr.(type) {
	case *ast.BinaryExpression:
		if e == nil || e.Not {
			return true
		}
		if strings.EqualFold(e.Operator, "AND") {
			return m.and(e.Left) && m.and(e.Right)
		}
		if e.Operator != "=" {
			return true
		}
		return m.equal(e.Left, e.Right) && m.equal(e.Right, e.Left)
	case *ast.InExpression:
		if e == nil || e.Not || e.Subquery != nil {
			return true
		}
		// name or type IN (...): one of the values must select obj.
		found := m.found
		admitted := false
		for _, value := range e.List {
			m.found = false
			if m.equal(e.Expr, value) {
				admitted = true
				if len(e.List) == 1 && m.found {
					found = true
				}
			}
		}
		m.found = found
		return admitted
	}
	return true
}

// equal applies the predicate left = right, read with the column on the left.
func (m *catalogMatch) equal(left, right ast.Expression) bool {
	if call, ok := left.(*ast.FunctionCall); ok && call != nil &&
		strings.EqualFold(call.Name, "SCHEMA_NAME") && len(call.Arguments) == 1 {
		return m.sameSchema(right) // SCHEMA_NAME(schema_id) = 'dbo'
	}
	column, ok := left.(*ast.Identifier)
	if !ok || column == nil {
		return true
	}
	table := m.tableOf(column)
	if table == nil {
		return true
	}
	c, ok := lookupCatalog(table.Name)
	if !ok {
		return true
	}
	name := strings.ToLower(column.Name)
	if !slices.Contains(c.kinds, m.obj.kind) {
		if c.kinds[0] == "SCHEMA" && name == c.name {
			return m.sameSchema(right) // a joined sys.schemas
		}
		return true
	}
	value, literal := stringLiteral(right)
	switch name {
	case c.name:
		if literal {
			if !strings.EqualFold(value, m.obj.own()) {
				return false
			}
			m.found = true
		}
	case "object_id", "id":
		if _, ok := right.(*ast.FunctionCall); !ok {
			return true
		}
		if m.obj.kind == "INDEX" {
			return m.obj.table == nil || objectIDNames(right, m.obj.table, "")
		}
		if !objectIDNames(right, m.obj.name, m.obj.kind) {
			return false
		}
		m.found = true
	case "schema_id":
		if call, ok := right.(*ast.FunctionCall); ok && call != nil &&
			strings.EqualFold(call.Name, "SCHEMA_ID") && len(call.Arguments) == 1 {
			return m.sameSchema(call.Arguments[0])
		}
	case c.schema:
		return m.sameSchema(right)
	case c.objectType, "type", "xtype", "type_desc":
		return !literal || c.objectType == "" || typeAdmits(value, m.obj.kind)
	}
	return true
}

// sameSchema reports whether value, a string literal, can be obj's schema.
func (m *catalogMatch) sameSchema(value ast.Expression) bool {
	schema, ok := stringLiteral(value)
	return !ok || m.obj.schema() == "" || strings.EqualFold(schema, m.obj.schema())
}

// tableOf returns the table a column belongs to, or nil when it is not
// known: an unqualified column of a join could belong to either side.
func (m *catalogMatch) tableOf(column *ast.Identifier) *ast.TableReference {
	if column.Table == "" {
		if len(m.tables) == 1 {
			return m.tables[0]
		}
		return nil
	}
	for _, table := range m.tables {
		if table.Alias != "" {
			if strings.EqualFold(table.Alias, column.Table) {
				return table
			}
			continue
		}
		if sameObjectName(strings.Split(column.Table, "."), strings.Split(table.Name, ".")) {
			return table
		}
	}
	return nil
}

// stringLiteral returns the value of a string literal.
func stringLiteral(expr ast.Expression) (string, bool) {
	literal, ok := expr.(*ast.LiteralValue)
	if !ok || literal == nil || !strings.EqualFold(literal.Type, "string") {
		return "", false
	}
	value, ok := literal.Value.(string)
	return value, ok
}

// sameObjectName compares two names from the object's own name outwards. A
// qualifier that one side leaves out (t, or tempdb..#t) is not compared.
// Names compare without case, as under SQL Server's default collation.
func sameObjectName(a, b []string) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	for i := 1; i <= len(a) && i <= len(b); i++ {
		x, y := a[len(a)-i], b[len(b)-i]
		if (i == 1 || x != "" && y != "") && !strings.EqualFold(x, y) {
			return false
		}
	}
	return true
}

// splitObjectName splits a possibly qualified name as written in SQL into
// unquoted parts: [dbo].[a.b] is dbo and a.b. It returns nil when the text is
// not a name.
func splitObjectName(text string) []string {
	var parts []string
	text = strings.TrimSpace(text)
	for {
		var part string
		if text != "" && (text[0] == '[' || text[0] == '"') {
			closer := byte('"')
			if text[0] == '[' {
				closer = ']'
			}
			var b strings.Builder
			i := 1
			for ; i < len(text); i++ {
				if text[i] == closer {
					if i+1 < len(text) && text[i+1] == closer {
						i++ // a doubled closer is one character of the name
					} else {
						break
					}
				}
				b.WriteByte(text[i])
			}
			if i >= len(text) {
				return nil // not closed
			}
			part, text = b.String(), text[i+1:]
		} else {
			end := strings.IndexByte(text, '.')
			if end < 0 {
				end = len(text)
			}
			part, text = strings.TrimSpace(text[:end]), text[end:]
			if strings.ContainsAny(part, " \t\r\n,;()[]\"'/") {
				return nil // more than a name
			}
		}
		parts = append(parts, part)
		text = strings.TrimSpace(text)
		if text == "" {
			break
		}
		if text[0] != '.' {
			return nil
		}
		text = strings.TrimSpace(text[1:])
	}
	if parts[len(parts)-1] == "" {
		return nil
	}
	return parts
}
