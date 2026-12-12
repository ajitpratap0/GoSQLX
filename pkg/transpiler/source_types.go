// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"fmt"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// checkSourceTypes refuses data types and type-like constructs that exist only
// in the source dialect, instead of writing them out unchanged for a target
// that cannot read them:
//
//   - SQL Server static member access (geography::Point(47.6, -122.3, 4326));
//   - Snowflake ARRAY and ClickHouse nested types (Array(T), Nullable(T),
//     LowCardinality(T), Map(K, V), Tuple(..), DateTime64(p, 'tz'), Enum8(..));
//   - SQLite free-form column type names (a INTEGER name TEXT).
func checkSourceTypes(tree *ast.AST, sql string, from, to keywords.SQLDialect) error {
	if from == to {
		return nil
	}
	var cast, column bool
	switch from {
	case keywords.DialectSQLServer, keywords.DialectSnowflake, keywords.DialectClickHouse:
		cast = strings.Contains(sql, "::") || containsFold(sql, "cast")
	case keywords.DialectSQLite:
		column = true
	default:
		return nil
	}
	if !cast && !column {
		return nil
	}
	var err error
	for _, stmt := range tree.Statements {
		ast.Inspect(stmt, func(n ast.Node) bool {
			if err != nil {
				return false
			}
			switch x := n.(type) {
			case *ast.CastExpression:
				if !cast || x.TypeAsString {
					return true
				}
				if x.StaticMember {
					err = fmt.Errorf("the SQL Server static member call ::%s has no equivalent in %s", x.Type, to)
				} else if sourceOnlyType(x.Type) {
					err = fmt.Errorf("the %s data type %s has no equivalent in %s", from, x.Type, to)
				}
			case *ast.ColumnDef:
				if column && x.FreeFormType {
					err = fmt.Errorf("the SQLite free-form column type %q has no equivalent in %s", x.Type, to)
				}
			}
			return err == nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// sourceOnlyType reports whether a cast target type uses a constructor that is
// specific to Snowflake or ClickHouse: ARRAY, nested parameters, string
// parameters or one of the ClickHouse wrapper types.
func sourceOnlyType(t string) bool {
	name := t
	if i := strings.IndexByte(t, '('); i >= 0 {
		name = t[:i]
		if strings.Count(t, "(") > 1 || strings.IndexByte(t, '\'') >= 0 {
			return true
		}
	}
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "ARRAY", "NULLABLE", "LOWCARDINALITY", "MAP", "TUPLE", "NESTED", "ENUM8", "ENUM16":
		return true
	}
	return false
}

// containsFold reports whether s contains the lower-case ASCII word w,
// ignoring case, without allocating.
func containsFold(s, w string) bool {
	for i := 0; i+len(w) <= len(s); i++ {
		j := 0
		for ; j < len(w); j++ {
			if s[i+j]|0x20 != w[j] {
				break
			}
		}
		if j == len(w) {
			return true
		}
	}
	return false
}
