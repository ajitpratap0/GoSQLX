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

package schema

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// LoadCatalogFromDDL parses DDL statements from sql and builds a Catalog.
// It handles CREATE TABLE and ALTER TABLE (ADD/DROP/RENAME COLUMN). A table
// belongs to the schema in its name ("schema.table"), else to that of the last
// "USE schema_name;", else to a schema named "default". Other statements are
// silently ignored; a schema without tables is not in the catalog.
//
// DefaultSchema is the schema of the last USE, else "default" when it has
// tables, else the only schema. It is empty when several schemas are left:
// set it to say which one an unqualified table name means.
//
// Example:
//
//	ddl := `
//	  CREATE TABLE app.users (id INT PRIMARY KEY, name VARCHAR(100) NOT NULL);
//	  CREATE TABLE audit.events (id INT, user_id INT, action VARCHAR(50));
//	  ALTER TABLE app.users ADD COLUMN email VARCHAR(255);
//	`
//	cat, err := schema.LoadCatalogFromDDL(ddl)
func LoadCatalogFromDDL(sql string) (*Catalog, error) {
	tree, err := gosqlx.Parse(sql)
	if err != nil {
		return nil, fmt.Errorf("failed to parse DDL: %w", err)
	}
	return LoadCatalogFromAST(tree)
}

// LoadCatalogFromAST is LoadCatalogFromDDL for statements that are already
// parsed, for example in a dialect other than the default.
func LoadCatalogFromAST(tree *ast.AST) (*Catalog, error) {
	cat := NewCatalog()
	if tree == nil {
		return cat, nil
	}
	defaultSchema := NewSchema("default")
	current, used := defaultSchema, ""

	for _, stmt := range tree.Statements {
		switch ct := stmt.(type) {
		case *ast.UseStatement:
			if name := usedSchema(ct); name != "" {
				used = name
				if s, ok := cat.GetSchema(name); ok {
					current = s
				} else if strings.EqualFold(name, defaultSchema.Name) {
					current = defaultSchema
				} else {
					current = NewSchema(name)
				}
			}

		case *ast.CreateTableStatement:
			schemaName, tableName, quoted := splitSchemaTable(ct.Name, ct.NameQuote, ct.NameDots())
			s := ensureSchema(cat, current, schemaName, quoted)
			table, err := extractTable(ct)
			if err != nil {
				return nil, fmt.Errorf("failed to extract table %q: %w", ct.Name, err)
			}
			table.Name = tableName
			loadTable(s, table)

		case *ast.AlterStatement:
			if err := applyAlterStatement(cat, current, ct); err != nil {
				return nil, err
			}
		}
		if current != defaultSchema && len(current.Tables) > 0 {
			cat.AddSchema(current)
		}
	}

	// Add the default schema if it has tables or no other schemas were defined
	if len(defaultSchema.Tables) > 0 || len(cat.Schemas) == 0 {
		cat.AddSchema(defaultSchema)
		if cat.DefaultSchema == "" {
			cat.DefaultSchema = "default"
		}
	}
	if _, ok := cat.GetSchema(used); ok && used != "" {
		cat.DefaultSchema = used
	}
	if cat.DefaultSchema == "" && len(cat.Schemas) == 1 {
		for name := range cat.Schemas {
			cat.DefaultSchema = name
		}
	}

	return cat, nil
}

// LoadCatalogFromDDLFile reads a file and calls LoadCatalogFromDDL.
func LoadCatalogFromDDLFile(path string) (*Catalog, error) {
	data, err := os.ReadFile(filepath.Clean(path)) // #nosec G304
	if err != nil {
		return nil, fmt.Errorf("failed to read DDL file %q: %w", path, err)
	}
	return LoadCatalogFromDDL(string(data))
}

// usedSchema returns the schema that a USE statement selects, or "" for a USE of
// something else.
func usedSchema(u *ast.UseStatement) string {
	if u.ObjectKind != "" && u.ObjectKind != "SCHEMA" {
		return ""
	}
	name := u.Name
	if i := strings.LastIndex(name, "."); i >= 0 && strings.Count(u.Text, "`") != 2 && !u.NameQuote.Part(0) {
		name = name[i+1:]
	}
	return strings.Clone(name)
}

// splitSchemaTable splits schema.table at its first dot outside a quoted part.
// The schema is empty for a name without one; quoted tells how it was written.
//
// The results are stored in the returned schema, so they are split from a
// copy of name: AST values are substrings of the DDL text, and keeping them
// would keep the whole input alive for as long as the schema lives.
func splitSchemaTable(name string, q ast.NameQuote, dots ast.NameDots) (schemaName, tableName string, quoted bool) {
	name = strings.Clone(name)
	parts, n := dots.Parts(name, q)
	if n < 2 {
		return "", name, false
	}
	return parts[0], name[len(parts[0])+1:], q.Part(n - 1)
}

// ensureSchema returns the named schema from the catalog (or current when
// schemaName is empty), creating and registering it if it doesn't exist yet.
func ensureSchema(cat *Catalog, current *Schema, schemaName string, quoted bool) *Schema {
	if schemaName == "" || strings.EqualFold(schemaName, current.Name) {
		return current
	}
	s, ok := cat.GetSchema(schemaName)
	switch {
	case !ok:
		s = NewSchema(schemaName)
		s.quoted = quoted
		cat.AddSchema(s)
	case s.Name != schemaName && (s.quoted || quoted):
		cat.clashes = withClash(cat.clashes, schemaName)
	}
	return s
}

// withClash returns clashes with name added. A copied Schema or Table shares
// the map, so it is never changed in place.
func withClash(clashes map[string]bool, name string) map[string]bool {
	c := maps.Clone(clashes)
	if c == nil {
		c = make(map[string]bool, 1)
	}
	c[strings.ToLower(name)] = true
	return c
}

func loadTable(s *Schema, table *Table) {
	if old, ok := s.GetTable(table.Name); ok && old.Name != table.Name {
		s.clashes = withClash(s.clashes, table.Name)
	}
	s.AddTable(table)
}

func loadColumn(table *Table, col *Column) {
	if old, ok := table.GetColumn(col.Name); ok && old.Name != col.Name {
		table.clashes = withClash(table.clashes, col.Name)
	}
	table.AddColumn(col)
}

// applyAlterStatement applies an ALTER TABLE statement to the catalog / current schema.
func applyAlterStatement(cat *Catalog, current *Schema, stmt *ast.AlterStatement) error {
	if stmt.Type != ast.AlterTypeTable {
		return nil // ignore ALTER ROLE, ALTER POLICY, etc.
	}
	ops := stmt.Operations
	if len(ops) == 0 && stmt.Operation != nil {
		ops = []ast.AlterOperation{stmt.Operation}
	}
	for _, o := range ops {
		if op, ok := o.(*ast.AlterTableOperation); ok && op != nil {
			applyAlterTableOperation(cat, current, stmt, op)
		}
	}
	return nil
}

// applyAlterTableOperation applies one ALTER TABLE action to the table of stmt.
func applyAlterTableOperation(cat *Catalog, current *Schema, stmt *ast.AlterStatement, op *ast.AlterTableOperation) {
	schemaName, tableName, quoted := splitSchemaTable(stmt.Name, stmt.NameQuote, stmt.NameDots())
	s := ensureSchema(cat, current, schemaName, quoted)
	table, tableExists := s.GetTable(tableName)

	switch op.Type {
	case ast.AddColumn:
		defs := op.ColumnDefs
		if len(defs) == 0 && op.ColumnDef != nil {
			defs = []*ast.ColumnDef{op.ColumnDef}
		}
		if len(defs) == 0 {
			return
		}
		// Create table on-demand if it doesn't exist yet
		if !tableExists {
			table = NewTable(tableName)
			s.AddTable(table)
		}
		for _, def := range defs {
			loadColumn(table, extractColumnFromDef(def))
			placeColumn(table, def.Name, op.ColumnPosition)
		}

	case ast.DropColumn:
		if !tableExists {
			return // nothing to drop
		}
		if op.ColumnName != nil {
			delete(table.Columns, strings.ToLower(op.ColumnName.Name))
		}
		for _, extra := range op.ExtraNames {
			delete(table.Columns, strings.ToLower(extra.Name))
		}

	case ast.RenameColumn:
		if !tableExists {
			return
		}
		if op.ColumnName != nil && op.NewColumnName != nil {
			oldKey := strings.ToLower(op.ColumnName.Name)
			if col, ok := table.Columns[oldKey]; ok {
				col.Name, col.quoted = strings.Clone(op.NewColumnName.Name), op.NewColumnName.Quote.Part(0)
				delete(table.Columns, oldKey)
				table.Columns[strings.ToLower(col.Name)] = col
				renameOrder(table, oldKey, strings.ToLower(col.Name))
			}
		}

	case ast.ModifyColumn, ast.ChangeColumn, ast.AlterColumn:
		if !tableExists {
			return
		}
		defs := op.ColumnDefs
		if len(defs) == 0 && op.ColumnDef != nil {
			defs = []*ast.ColumnDef{op.ColumnDef}
		}
		if op.Type == ast.ChangeColumn && op.ColumnName != nil && len(defs) > 0 {
			// CHANGE old new def renames the column.
			col, oldKey := extractColumnFromDef(defs[0]), strings.ToLower(op.ColumnName.Name)
			delete(table.Columns, oldKey)
			table.Columns[strings.ToLower(col.Name)] = col
			renameOrder(table, oldKey, strings.ToLower(col.Name))
		}
		for _, def := range defs {
			table.AddColumn(extractColumnFromDef(def))
			placeColumn(table, def.Name, op.ColumnPosition)
		}
	}
}

// renameOrder gives a renamed column the place of its old name.
func renameOrder(table *Table, oldKey, newKey string) {
	table.ownOrder()
	if i := slices.Index(table.order, oldKey); i >= 0 {
		table.order[i] = newKey
	}
}

// placeColumn applies the FIRST or AFTER clause of an ALTER TABLE action to the
// column order.
func placeColumn(table *Table, name string, pos *ast.ColumnPosition) {
	if pos == nil || !pos.First && pos.After == nil {
		return
	}
	table.ownOrder()
	key := strings.ToLower(name)
	from := slices.Index(table.order, key)
	if from < 0 {
		return
	}
	order, to := slices.Delete(table.order, from, from+1), 0
	if !pos.First {
		// An unknown neighbour is not valid SQL. Leave the column at the end.
		to = slices.Index(order, strings.ToLower(pos.After.Name)) + 1
		if to == 0 {
			to = len(order)
		}
	}
	table.order = slices.Insert(order, to, strings.Clone(key))
}

// cloneStrings returns a copy of s whose elements are independent of the
// DDL text (see splitSchemaTable). It also detaches the result from the
// AST's backing array.
func cloneStrings(s []string) []string {
	if s == nil {
		return nil
	}
	out := make([]string, len(s))
	for i, v := range s {
		out[i] = strings.Clone(v)
	}
	return out
}

// extractColumnFromDef builds a Column from an AST ColumnDef. Every string
// is cloned so the Column does not keep the DDL text alive.
func extractColumnFromDef(colDef *ast.ColumnDef) *Column {
	col := &Column{
		Name:     strings.Clone(colDef.Name),
		DataType: strings.Clone(colDef.Type),
		Nullable: true,
		quoted:   colDef.NameQuote.Part(0),
	}
	for _, constraint := range colDef.Constraints {
		switch strings.ToUpper(constraint.Type) {
		case "NOT NULL":
			col.Nullable = false
		case "PRIMARY KEY":
			col.Nullable = false
		case "DEFAULT":
			if constraint.Default != nil {
				col.Default = strings.Clone(constraint.Default.TokenLiteral())
			}
		case "REFERENCES":
			if constraint.References != nil {
				col.References = &ForeignKeyRef{
					Table: strings.Clone(constraint.References.Table),
				}
				if len(constraint.References.Columns) > 0 {
					col.References.Column = strings.Clone(constraint.References.Columns[0])
				}
			}
		}
	}
	return col
}

// LoadFromDDL parses CREATE TABLE statements from the given SQL string and
// builds a Schema. Multiple CREATE TABLE statements can be included in the
// input, separated by semicolons or newlines. Non-CREATE TABLE statements
// are silently ignored.
//
// Example:
//
//	ddl := `
//	  CREATE TABLE users (
//	    id INT PRIMARY KEY,
//	    name VARCHAR(100) NOT NULL,
//	    email VARCHAR(255) UNIQUE
//	  );
//	  CREATE TABLE orders (
//	    id INT PRIMARY KEY,
//	    user_id INT REFERENCES users(id),
//	    total DECIMAL(10,2)
//	  );
//	`
//	schema, err := LoadFromDDL(ddl)
func LoadFromDDL(sql string) (*Schema, error) {
	tree, err := gosqlx.Parse(sql)
	if err != nil {
		return nil, fmt.Errorf("failed to parse DDL: %w", err)
	}

	s := NewSchema("default")

	for _, stmt := range tree.Statements {
		switch ct := stmt.(type) {
		case *ast.CreateTableStatement:
			table, err := extractTable(ct)
			if err != nil {
				return nil, fmt.Errorf("failed to extract table from CREATE TABLE: %w", err)
			}
			loadTable(s, table)

		case *ast.AlterStatement:
			// Treat the default schema as a pseudo-catalog for ALTER TABLE support
			tempCat := NewCatalog()
			if err := applyAlterStatement(tempCat, s, ct); err != nil {
				return nil, fmt.Errorf("failed to apply ALTER TABLE: %w", err)
			}
		}
	}

	return s, nil
}

// LoadFromDDLFile reads a file at the given path and loads schema from the
// DDL statements contained within it.
func LoadFromDDLFile(path string) (*Schema, error) {
	data, err := os.ReadFile(filepath.Clean(path)) // #nosec G304
	if err != nil {
		return nil, fmt.Errorf("failed to read DDL file %q: %w", path, err)
	}
	return LoadFromDDL(string(data))
}

// extractTable converts a CreateTableStatement AST node into a schema Table.
// Every stored string is cloned, so the Table does not keep the DDL text
// alive (see splitSchemaTable); column names reuse the Column's copy.
func extractTable(ct *ast.CreateTableStatement) (*Table, error) {
	table := NewTable(strings.Clone(ct.Name))

	// Extract columns
	for i := range ct.Columns {
		colDef := ct.Columns[i] // avoid G601: copy loop variable before taking its address
		col := extractColumnFromDef(&colDef)

		// Process column constraints that also affect table-level metadata
		for _, constraint := range colDef.Constraints {
			switch strings.ToUpper(constraint.Type) {
			case "PRIMARY KEY":
				table.PrimaryKey = append(table.PrimaryKey, col.Name)
			case "REFERENCES":
				if constraint.References != nil {
					fk := ForeignKey{
						Columns:    []string{col.Name},
						RefTable:   strings.Clone(constraint.References.Table),
						RefColumns: cloneStrings(constraint.References.Columns),
					}
					table.ForeignKeys = append(table.ForeignKeys, fk)
				}
			case "UNIQUE":
				table.Indexes = append(table.Indexes, Index{
					Columns: []string{col.Name},
					Unique:  true,
				})
			}
		}

		loadColumn(table, col)
	}

	// Process table-level constraints
	for _, constraint := range ct.Constraints {
		constraintType := strings.ToUpper(constraint.Type)
		switch constraintType {
		case "PRIMARY KEY":
			table.PrimaryKey = cloneStrings(constraint.Columns)
			// Mark PK columns as NOT NULL
			for _, colName := range constraint.Columns {
				if col, ok := table.GetColumn(colName); ok {
					col.Nullable = false
				}
			}
		case "FOREIGN KEY":
			if constraint.References != nil {
				fk := ForeignKey{
					Name:       strings.Clone(constraint.Name),
					Columns:    cloneStrings(constraint.Columns),
					RefTable:   strings.Clone(constraint.References.Table),
					RefColumns: cloneStrings(constraint.References.Columns),
				}
				table.ForeignKeys = append(table.ForeignKeys, fk)
			}
		case "UNIQUE":
			table.Indexes = append(table.Indexes, Index{
				Name:    strings.Clone(constraint.Name),
				Columns: cloneStrings(constraint.Columns),
				Unique:  true,
			})
		}
	}

	return table, nil
}
