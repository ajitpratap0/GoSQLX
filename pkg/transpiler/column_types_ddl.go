// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

var errNoTables = errors.New("schema: found no CREATE TABLE or CREATE VIEW statement, so it gives no column types")

// withoutPsqlLines turns the psql commands of a pg_dump file into comments and
// blanks the rows of COPY ... FROM stdin. Line numbers stay the same.
// https://www.postgresql.org/docs/current/app-psql.html#APP-PSQL-META-COMMANDS
func withoutPsqlLines(sql string, from keywords.SQLDialect) string {
	if from != dPostgres && from != dRedshift || !strings.Contains("\n"+sql, "\n\\") {
		return sql
	}
	var out strings.Builder
	out.Grow(len(sql) + 64)
	rows := false
	for line := range strings.Lines(sql) {
		text := strings.TrimRight(line, "\r\n")
		end := line[len(text):]
		switch {
		case rows:
			rows = text != `\.`
			out.WriteString(end)
		case strings.HasPrefix(text, `\`):
			out.WriteString("--" + line)
		default:
			upper := strings.ToUpper(text)
			rows = strings.HasPrefix(upper, "COPY ") && strings.HasSuffix(upper, " FROM STDIN;")
			if rows {
				line = end
			}
			out.WriteString(line)
		}
	}
	return out.String()
}

// tableKey drops the schema that a name without one means.
// https://www.postgresql.org/docs/current/ddl-schemas.html#DDL-SCHEMAS-PATH
// https://learn.microsoft.com/en-us/sql/relational-databases/security/authentication-access/ownership-and-user-schema-separation
// https://www.sqlite.org/lang_naming.html
func (env *columnTypesEnv) tableKey(name string) string {
	name = strings.ToLower(name)
	var schema string
	switch env.from {
	case dPostgres, dRedshift, dSnowflake:
		schema = "public."
	case dSQLServer:
		schema = "dbo."
	case dSQLite:
		schema = "main."
	}
	if rest, ok := strings.CutPrefix(name, schema); ok && schema != "" && !strings.Contains(rest, ".") {
		return rest
	}
	return name
}

// define reads source types before any target rules can rename them.
func (env *columnTypesEnv) define(stmt ast.Statement) bool {
	switch s := stmt.(type) {
	case *ast.CreateTableStatement:
		env.defined = true
		key := env.tableKey(s.Name)
		if _, exists := env.tables[key]; !exists || !s.IfNotExists {
			env.tables[key] = env.created(s)
		}
	case *ast.CreateViewStatement:
		env.defined = true
		env.tables[env.tableKey(s.Name)] = renamedColumns(env.queryColumns(s.Query), s.Columns)
		return false
	case *ast.CreateMaterializedViewStatement:
		env.defined = true
		env.tables[env.tableKey(s.Name)] = renamedColumns(stored(env.queryColumns(s.Query)), s.Columns)
		return false
	case *ast.CreateIndexStatement:
		return s.Unique
	case *ast.DropStatement:
		for _, name := range s.Names {
			switch strings.ToUpper(s.ObjectType) {
			case "TABLE", "VIEW", "MATERIALIZED VIEW":
				delete(env.tables, env.tableKey(name))
			}
		}
		return false
	case *ast.UtilityStatement:
		if s.Kind == "RENAME" {
			env.renameTables(s.Text)
		}
		return false
	case *ast.AlterStatement:
		if s.Type != ast.AlterTypeTable {
			return false
		}
		key := env.tableKey(s.Name)
		ops := s.Operations
		if len(ops) == 0 {
			ops = []ast.AlterOperation{s.Operation}
		}
		for _, op := range ops {
			if a, ok := op.(*ast.AlterTableOperation); ok {
				key = env.alter(key, a)
			}
		}
	default:
		return false
	}
	return true
}

// created returns the columns of a new table, or nil when the statement does
// not name all of them.
func (env *columnTypesEnv) created(s *ast.CreateTableStatement) columns {
	cols := columns{}
	from := slices.Clone(s.Inherits)
	if s.Like != "" {
		from = append(from, s.Like)
	}
	if s.Clone != nil {
		from = append(from, s.Clone.Source)
	}
	if s.PartitionOf != "" {
		from = append(from, s.PartitionOf)
	}
	for i := range s.Constraints {
		if name := s.Constraints[i].LikeTable; name != "" {
			from = append(from, name)
		}
	}
	for _, name := range from {
		copied := env.tables[env.tableKey(name)]
		if copied == nil {
			return nil
		}
		cols = append(cols, copied...)
	}
	for i := range s.Columns {
		cols = append(cols, env.column(&s.Columns[i]))
	}
	if s.AsQuery != nil {
		if len(cols) > 0 {
			return nil
		}
		return stored(env.queryColumns(s.AsQuery))
	}
	if len(cols) == 0 {
		return nil
	}
	return cols
}

func (env *columnTypesEnv) queryColumns(q ast.Statement) columns {
	if q == nil {
		return nil
	}
	root := columnScope{statementTypes: newStatementTypes(env)}
	return root.query(q)
}

// stored returns the types of a query's result once a table holds it: a
// whole number SUM that is a decimal in the source stays one.
func stored(cols columns) columns {
	cols = slices.Clone(cols)
	for i := range cols {
		if cols[i].kind == decimalSumKind {
			cols[i].kind = decimalKind
		}
	}
	return cols
}

func (env *columnTypesEnv) rename(old, name string) string {
	key := env.tableKey(name)
	cols, ok := env.tables[old]
	delete(env.tables, old)
	delete(env.tables, key)
	if ok {
		env.tables[key] = cols
	}
	return key
}

// renameTables reads MySQL's RENAME TABLE a TO b, c TO d.
// https://dev.mysql.com/doc/refman/8.4/en/rename-table.html
func (env *columnTypesEnv) renameTables(text string) {
	words := strings.Fields(strings.NewReplacer("`", "", ";", " ", ",", " ").Replace(text))
	for i := 2; i+2 < len(words); i += 3 {
		if !strings.EqualFold(words[i+1], "TO") {
			return
		}
		env.rename(env.tableKey(words[i]), words[i+2])
	}
}

// alter applies op to the table key and returns the key it has afterwards.
func (env *columnTypesEnv) alter(key string, op *ast.AlterTableOperation) string {
	switch op.Type {
	case ast.RenameTable:
		name := op.NewTableName.Name
		if schema, _ := splitTable(key); schema != "" && !strings.Contains(name, ".") && !mysqlFamily(env.from) {
			name = schema + "." + name
		}
		return env.rename(key, name)
	case ast.AlterTableOther:
		text := strings.Fields(op.Text)
		switch keyword := strings.ToUpper(op.Keyword); {
		case keyword == "SET" && len(text) == 2 && strings.EqualFold(text[0], "SCHEMA"):
			_, table := splitTable(key)
			return env.rename(key, strings.Trim(text[1], `"`)+"."+table)
		case strings.HasPrefix(keyword, "SWAP"):
			delete(env.tables, key)
			if len(text) > 0 {
				delete(env.tables, env.tableKey(text[len(text)-1]))
			}
		}
		return key
	}
	cols := env.tables[key]
	if cols == nil {
		return key
	}
	defs := op.ColumnDefs
	if len(defs) == 0 && op.ColumnDef != nil {
		defs = []*ast.ColumnDef{op.ColumnDef}
	}
	// set changes a column. MODIFY id NOT NULL keeps the type.
	set := func(old, name, typ string) {
		for i := range cols {
			if strings.EqualFold(cols[i].name, old) {
				cols[i].name = strings.ToLower(name)
				if typ != "" {
					cols[i].kind = declaredKind(typ, env.from)
				}
			}
		}
	}
	switch op.Type {
	case ast.AddColumn:
		for _, c := range defs {
			cols = append(cols, env.column(c))
		}
	case ast.DropColumn:
		for _, id := range append([]*ast.Ident{op.ColumnName}, op.ExtraNames...) {
			if id != nil {
				cols = slices.DeleteFunc(cols, func(c typedColumn) bool { return strings.EqualFold(c.name, id.Name) })
			}
		}
	case ast.RenameColumn:
		set(op.ColumnName.Name, op.NewColumnName.Name, "")
	case ast.AlterColumn, ast.ModifyColumn:
		for _, c := range defs {
			set(c.Name, c.Name, c.Type)
		}
		if op.ColumnName != nil {
			set(op.ColumnName.Name, op.ColumnName.Name, op.DataType)
		}
	case ast.ChangeColumn:
		for _, c := range defs {
			if op.ColumnName != nil {
				set(op.ColumnName.Name, c.Name, c.Type)
			}
		}
	}
	env.tables[key] = cols
	return key
}
