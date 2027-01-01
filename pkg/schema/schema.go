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

// Package schema provides schema-aware SQL validation for GoSQLX.
//
// The package defines a hierarchy of Schema, Table, Column, and Catalog types that
// represent a relational database schema. A Validator created from a Schema (or Catalog)
// walks the AST produced by the GoSQLX parser and reports semantic errors such as
// references to non-existent tables or columns, ambiguous cross-schema column references,
// and INSERT column-count mismatches. Schemas can be built programmatically or loaded
// from DDL (CREATE TABLE) statements using GoSQLX's own parser via LoadFromDDL.
// All schema, table and column lookups are case-insensitive, for quoted names too: of
// two names that differ only in case, the later one replaces the earlier one.
// For multi-schema environments the Catalog type resolves table references across schemas
// and returns a clear error when the same table name exists in more than one schema.
//
// Example - Programmatic schema building:
//
//	s := schema.NewSchema("mydb")
//	t := schema.NewTable("users")
//	t.AddColumn(&schema.Column{Name: "id", DataType: "INT", Nullable: false})
//	t.AddColumn(&schema.Column{Name: "name", DataType: "VARCHAR(100)", Nullable: false})
//	s.AddTable(t)
//
//	v := schema.NewValidator(s)
//	errors, err := v.Validate("SELECT id, name FROM users")
//
// Example - Loading schema from DDL:
//
//	ddl := `CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(100) NOT NULL);`
//	s, err := schema.LoadFromDDL(ddl)
//	if err != nil {
//	    log.Fatal(err)
//	}
//	v := schema.NewValidator(s)
//	errors, _ := v.Validate("SELECT email FROM users")
//	// errors[0].Message: column "email" does not exist in table "users"
package schema

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// Catalog represents a database catalog containing multiple schemas (databases).
// It allows cross-schema query validation and catalog-level operations.
//
// Example:
//
//	cat := schema.NewCatalog()
//	s1 := schema.NewSchema("app_db")
//	s2 := schema.NewSchema("audit_db")
//	cat.AddSchema(s1)
//	cat.AddSchema(s2)
//	cat.DefaultSchema = "app_db"
type Catalog struct {
	Name          string
	DefaultSchema string
	Schemas       map[string]*Schema

	// clashes has the keys of schemas that the DDL wrote in two ways, of
	// which at least one was quoted.
	clashes map[string]bool
}

// NewCatalog creates a new empty Catalog.
func NewCatalog() *Catalog {
	return &Catalog{
		Schemas: make(map[string]*Schema),
	}
}

// AddSchema adds (or replaces) a schema in the catalog.
// Lookups are case-insensitive.
func (c *Catalog) AddSchema(s *Schema) {
	c.Schemas[strings.ToLower(s.Name)] = s
}

// GetSchema returns a schema by name (case-insensitive).
func (c *Catalog) GetSchema(name string) (*Schema, bool) {
	s, ok := c.Schemas[strings.ToLower(name)]
	return s, ok
}

// GetDefaultSchema returns the default schema of the catalog.
// If DefaultSchema is set, it is used. Otherwise the single schema is returned
// when there is exactly one, and nil/false is returned for empty or ambiguous catalogs.
func (c *Catalog) GetDefaultSchema() (*Schema, bool) {
	if c.DefaultSchema != "" {
		return c.GetSchema(c.DefaultSchema)
	}
	if len(c.Schemas) == 1 {
		for _, s := range c.Schemas {
			return s, true
		}
	}
	return nil, false
}

// ResolveTable looks up a table by name across the catalog.
// It first searches the default schema, then every other schema.
//
// When no default schema is set and the same table name exists in more than
// one schema, ResolveTable returns an ambiguity error so callers are never
// silently handed the wrong table:
//
//	ambiguous table reference: 'users' exists in multiple schemas [app, audit]; qualify with schema name
//
// Returns the owning schema, the table, and nil error when found unambiguously.
// Returns nil, nil, nil when the table does not exist in any schema.
// Returns nil, nil, error when the reference is ambiguous.
func (c *Catalog) ResolveTable(tableName string) (*Schema, *Table, error) {
	// If a default schema is configured, search it first.  A hit here is
	// always unambiguous because the user explicitly declared intent.
	if s, ok := c.GetDefaultSchema(); ok {
		if t, ok := s.GetTable(tableName); ok {
			return s, t, nil
		}
	}

	// No default schema (or table not found in the default): scan every
	// schema and collect all matches so we can detect ambiguity.
	type match struct {
		schema *Schema
		table  *Table
	}
	var matches []match
	for _, s := range c.Schemas {
		if t, ok := s.GetTable(tableName); ok {
			matches = append(matches, match{s, t})
		}
	}

	switch len(matches) {
	case 0:
		return nil, nil, nil
	case 1:
		return matches[0].schema, matches[0].table, nil
	default:
		// More than one schema owns a table with this name and there is no
		// default schema to resolve the tie - surface an actionable error.
		schemaNames := make([]string, 0, len(matches))
		for _, m := range matches {
			schemaNames = append(schemaNames, m.schema.Name)
		}
		sort.Strings(schemaNames)
		return nil, nil, fmt.Errorf(
			"ambiguous table reference: %q exists in multiple schemas %v; qualify with schema name",
			tableName, schemaNames,
		)
	}
}

// SchemaNames returns a sorted list of all schema names in the catalog.
func (c *Catalog) SchemaNames() []string {
	names := make([]string, 0, len(c.Schemas))
	for _, s := range c.Schemas {
		names = append(names, s.Name)
	}
	sort.Strings(names)
	return names
}

// Schema represents a database schema with tables, columns, and constraints.
type Schema struct {
	Name   string
	Tables map[string]*Table

	// clashes has the keys of tables that the loader replaced by one whose
	// name differs only in case. quoted records how the DDL wrote Name.
	clashes map[string]bool
	quoted  bool
}

// Table represents a database table.
type Table struct {
	Name        string
	Columns     map[string]*Column
	PrimaryKey  []string
	ForeignKeys []ForeignKey
	Indexes     []Index

	// order holds the keys of Columns as AddColumn saw them. It can list a
	// column that was deleted from the map since, and misses one that was
	// written to the map directly. A copy of the table shares the slice until
	// it first changes it, which orderOwner detects.
	order      []string
	orderOwner *Table

	// clashes has the keys of columns that the loader replaced by one whose
	// name differs only in case.
	clashes map[string]bool
}

// Column represents a table column.
type Column struct {
	Name       string
	DataType   string
	Nullable   bool
	Default    string
	References *ForeignKeyRef // if this column references another table

	quoted bool // how the DDL wrote Name
}

// ForeignKey represents a foreign key constraint.
type ForeignKey struct {
	Name       string
	Columns    []string
	RefTable   string
	RefColumns []string
}

// ForeignKeyRef is a column-level FK reference.
type ForeignKeyRef struct {
	Table  string
	Column string
}

// Index represents a table index.
type Index struct {
	Name    string
	Columns []string
	Unique  bool
}

// NewSchema creates a new Schema with the given name.
func NewSchema(name string) *Schema {
	return &Schema{
		Name:   name,
		Tables: make(map[string]*Table),
	}
}

// AddTable adds a table to the schema. If a table with the same name already
// exists, it is replaced. Tables are stored with their original name but
// lookups are case-insensitive.
func (s *Schema) AddTable(table *Table) {
	s.Tables[strings.ToLower(table.Name)] = table
}

// GetTable looks up a table by name. Returns the table and true if found,
// or nil and false if not found. The lookup is case-insensitive.
func (s *Schema) GetTable(name string) (*Table, bool) {
	t, ok := s.Tables[strings.ToLower(name)]
	return t, ok
}

// TableNames returns a sorted list of all table names in the schema,
// using the original names from the Table structs.
func (s *Schema) TableNames() []string {
	names := make([]string, 0, len(s.Tables))
	for _, t := range s.Tables {
		names = append(names, t.Name)
	}
	sort.Strings(names)
	return names
}

// NewTable creates a new Table with the given name.
func NewTable(name string) *Table {
	return &Table{
		Name:    name,
		Columns: make(map[string]*Column),
	}
}

// AddColumn adds a column to the table. If a column with the same name
// already exists, it is replaced. Columns are stored with their original
// name but lookups are case-insensitive. The order of the calls is the column
// order of the table (see OrderedColumns); a replaced column keeps its place.
func (t *Table) AddColumn(col *Column) {
	key := strings.ToLower(col.Name)
	if _, exists := t.Columns[key]; !exists {
		t.ownOrder()
		if len(t.order) != len(t.Columns) {
			// Columns were deleted from the map. Forget their places, so
			// that adding one again puts it at the end.
			t.order = slices.DeleteFunc(t.order, func(k string) bool {
				_, ok := t.Columns[k]
				return !ok
			})
		}
		t.order = append(t.order, key)
	}
	t.Columns[key] = col
}

// ownOrder gives t its own order slice before a change, so that a shallow
// copy of a table never writes to the original's.
func (t *Table) ownOrder() {
	if t.orderOwner != t {
		t.order, t.orderOwner = slices.Clone(t.order), t
	}
}

// OrderedColumns returns the columns in table order, which is the order in
// which AddColumn, LoadFromDDL or LoadCatalogFromDDL added them. It returns
// false when the order is unknown because a column was written to the Columns
// map directly.
func (t *Table) OrderedColumns() ([]*Column, bool) {
	cols := make([]*Column, 0, len(t.Columns))
	seen := make(map[string]bool, len(t.Columns))
	for _, key := range t.order {
		if col, ok := t.Columns[key]; ok && !seen[key] {
			seen[key] = true
			cols = append(cols, col)
		}
	}
	if len(cols) != len(t.Columns) {
		return nil, false
	}
	return cols, true
}

// GetColumn looks up a column by name. Returns the column and true if found,
// or nil and false if not found. The lookup is case-insensitive.
func (t *Table) GetColumn(name string) (*Column, bool) {
	c, ok := t.Columns[strings.ToLower(name)]
	return c, ok
}

// ColumnNames returns a sorted list of all column names in the table,
// using the original names from the Column structs.
func (t *Table) ColumnNames() []string {
	names := make([]string, 0, len(t.Columns))
	for _, c := range t.Columns {
		names = append(names, c.Name)
	}
	sort.Strings(names)
	return names
}
