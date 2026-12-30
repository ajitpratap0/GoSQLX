// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// Package review compares application SQL against explicit, offline schemas.
// Results concern name resolution and selected write requirements only.
package review

import (
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/schema"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

var simpleName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// LoadSnapshot accepts plain CREATE TABLE definitions. Unlike a migration
// loader it must not silently ignore statements or guess a default schema.
func LoadSnapshot(ddl, defaultSchema string) (*schema.Catalog, error) {
	tree, err := gosqlx.Parse(ddl)
	if err != nil {
		return nil, errors.New("invalid schema snapshot SQL")
	}
	defer ast.ReleaseAST(tree)
	if len(tree.Statements) == 0 {
		return nil, errors.New("empty schema snapshot")
	}
	if _, lost := tree.LostNameDelimiter(); lost {
		return nil, errors.New("ambiguous snapshot quoting")
	}
	tables := map[string]bool{}
	type override struct{ table, column, value string }
	var defaults []override
	for i, s := range tree.Statements {
		ct, ok := s.(*ast.CreateTableStatement)
		if !ok || len(ct.Columns) == 0 || ct.IfNotExists || ct.Temporary || len(ct.Inherits) != 0 || ct.PartitionBy != nil || len(ct.Partitions) > 0 || len(ct.Options) > 0 || ct.WithSystemVersioning || len(ct.PeriodDefinitions) > 0 || !reflect.DeepEqual(ct.CreateTableExtras, ast.CreateTableExtras{}) {
			return nil, fmt.Errorf("snapshot statement %d: expected plain CREATE TABLE with explicit columns", i+1)
		}
		name := strings.ToLower(ct.Name)
		parts := strings.Split(name, ".")
		if len(parts) > 2 || ct.NameQuote != 0 || !simpleName.MatchString(parts[0]) || !simpleName.MatchString(parts[len(parts)-1]) || (len(parts) == 2 && parts[0] == "default") {
			return nil, fmt.Errorf("snapshot statement %d: unsupported table name", i+1)
		}
		if tables[name] {
			return nil, fmt.Errorf("snapshot statement %d: duplicate table", i+1)
		}
		tables[name] = true
		names := map[string]bool{}
		primary := false
		for _, col := range ct.Columns {
			key := strings.ToLower(col.Name)
			if names[key] || !simpleName.MatchString(key) || col.NameQuote != 0 || col.FreeFormType {
				return nil, fmt.Errorf("snapshot statement %d: duplicate or unsupported column", i+1)
			}
			names[key] = true
			seen := map[string]bool{}
			for _, constraint := range col.Constraints {
				kind := strings.ToUpper(constraint.Type)
				if constraint.Tail != nil || seen[kind] && kind != "CHECK" {
					return nil, fmt.Errorf("snapshot statement %d: duplicate or modified constraint", i+1)
				}
				seen[kind] = true
				switch kind {
				case "DEFAULT":
					// The catalog uses an empty string for an omitted default.
					// Preserve empty text and handle SQL NULL as no usable value.
					v, ok := constraint.Default.(*ast.LiteralValue)
					if !ok {
						return nil, fmt.Errorf("snapshot statement %d: expected literal default", i+1)
					}
					if strings.EqualFold(v.Type, "null") {
						defaults = append(defaults, override{ct.Name, col.Name, ""})
					} else if v.TokenLiteral() == "" {
						defaults = append(defaults, override{ct.Name, col.Name, "''"})
					}
				case "PRIMARY KEY":
					if primary {
						return nil, fmt.Errorf("snapshot statement %d: duplicate primary key", i+1)
					}
					primary = true
				case "NOT NULL", "NULL", "UNIQUE", "CHECK", "REFERENCES":
				default:
					return nil, fmt.Errorf("snapshot statement %d: unsupported column constraint", i+1)
				}
				if constraint.AutoIncrement {
					return nil, fmt.Errorf("snapshot statement %d: generated columns are not supported", i+1)
				}
			}
			if seen["NULL"] && (seen["NOT NULL"] || seen["PRIMARY KEY"]) {
				return nil, fmt.Errorf("snapshot statement %d: conflicting nullability", i+1)
			}
		}
		for _, key := range ct.Constraints {
			if strings.EqualFold(key.Type, "PRIMARY KEY") {
				if primary {
					return nil, fmt.Errorf("snapshot statement %d: duplicate primary key", i+1)
				}
				primary = true
			}
			switch strings.ToUpper(key.Type) {
			case "PRIMARY KEY", "UNIQUE", "FOREIGN KEY":
				if len(key.Columns) == 0 || len(key.ColumnSuffix) > 0 || len(key.Exprs) > 0 || key.Deferrable != "" {
					return nil, fmt.Errorf("snapshot statement %d: expected plain key columns", i+1)
				}
				used := map[string]bool{}
				for _, c := range key.Columns {
					if !names[strings.ToLower(c)] || used[strings.ToLower(c)] {
						return nil, fmt.Errorf("snapshot statement %d: missing key column", i+1)
					}
					used[strings.ToLower(c)] = true
				}
			case "CHECK":
			default:
				return nil, fmt.Errorf("snapshot statement %d: unsupported constraint", i+1)
			}
		}
	}
	cat, err := schema.LoadCatalogFromDDL(ddl)
	if err != nil {
		return nil, fmt.Errorf("building snapshot: %w", err)
	}
	if defaultSchema == "" {
		if len(cat.Schemas) != 1 {
			return nil, errors.New("multiple schemas: specify the default schema")
		}
	} else {
		d, ok := cat.GetSchema(defaultSchema)
		if !ok {
			return nil, errors.New("default schema missing from snapshot")
		}
		cat.DefaultSchema = d.Name
	}
	for _, v := range defaults {
		table := v.table
		if !strings.Contains(table, ".") {
			table = "default." + table
		}
		_, t := lookup(cat, table)
		if t == nil {
			return nil, errors.New("snapshot default lost its table")
		}
		col, ok := t.GetColumn(v.column)
		if !ok || col == nil {
			return nil, errors.New("snapshot default lost its column")
		}
		col.Default = v.value
	}
	return cat, nil
}

// lookup deliberately never searches unrelated schemas on a miss.
func lookup(cat *schema.Catalog, name string) (string, *schema.Table) {
	owner, table, qualified := strings.Cut(name, ".")
	if !qualified {
		owner, table = cat.DefaultSchema, name
	}
	s, ok := cat.GetSchema(owner)
	if !ok || s == nil {
		return "", nil
	}
	t, ok := s.GetTable(table)
	if !ok || t == nil {
		return "", nil
	}
	return s.Name + "." + t.Name, t
}
