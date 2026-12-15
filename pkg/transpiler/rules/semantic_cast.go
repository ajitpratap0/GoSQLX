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

package rules

import (
	"fmt"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// mysqlCastStep returns the rewrite of CAST target types MySQL 8.4 or
// MariaDB 11 reject (checked on both engines) to the type with the source's
// meaning, refusing the ones without one:
//
//	INT, INTEGER, BIGINT, SMALLINT, TINYINT -> SIGNED (MariaDB keeps INT and INTEGER)
//	VARCHAR(n) -> CHAR(n) (MariaDB keeps VARCHAR(n)); VARCHAR, TEXT -> CHAR
//	NUMERIC(p,s) -> DECIMAL(p,s); a bare NUMERIC or DECIMAL takes the source's default precision
//	REAL, FLOAT, DOUBLE PRECISION -> FLOAT or DOUBLE by the source's width
//	TIMESTAMP[(p)] -> DATETIME(6) (or DATETIME(p)): PostgreSQL keeps microseconds
//	BOOLEAN, TIMESTAMP WITH TIME ZONE, JSON (MariaDB) -> refused
//
// Other types are left as written. MySQL and MariaDB round the dropped digits
// of an integer or DECIMAL(p,s) cast (CAST(3.7 AS SIGNED) is 4); where the
// source truncates them (integer casts in SQL Server, ClickHouse and SQLite,
// Decimal casts in ClickHouse: 3), the operand is truncated first:
//
//	SQL Server: SELECT CAST(x AS INT)
//	MySQL:      SELECT CAST(TRUNCATE(x, 0) AS SIGNED)
func mysqlCastStep(from, to keywords.SQLDialect) step {
	return exprStep(isCast, func(e ast.Expression) (ast.Expression, error) {
		c, ok := e.(*ast.CastExpression)
		if !ok || c == nil || c.TypeAsString || c.StaticMember {
			return e, nil
		}
		t, scale, err := mysqlCastType(c.Type, from, to)
		if err != nil {
			return nil, err
		}
		c.Type = t
		if scale >= 0 && !isIntegerTyped(c.Expr) && !integerText(c.Expr) {
			c.Expr = &ast.FunctionCall{Name: "TRUNCATE", Arguments: []ast.Expression{c.Expr, intLit(scale)}}
		}
		return e, nil
	})
}

// integerText reports whether e is a string literal holding a whole number,
// which every engine casts to that number without rounding (TRUNCATE would
// read it as a double and lose digits past 2^53).
func integerText(e ast.Expression) bool {
	lit, ok := unparen(e).(*ast.LiteralValue)
	if !ok || lit == nil || !strings.EqualFold(lit.Type, "string") {
		return false
	}
	v, _ := lit.Value.(string)
	v = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(v), "-"), "+")
	if v == "" {
		return false
	}
	for _, r := range v {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// castTruncatesInteger lists the sources whose CAST to an integer type drops
// the fraction (CAST(3.7 AS INT) is 3, CAST(-3.5 AS INT) is -3); PostgreSQL,
// Oracle, MySQL and MariaDB round it (4, -4).
func castTruncatesInteger(d keywords.SQLDialect) bool {
	switch d {
	case keywords.DialectSQLServer, keywords.DialectClickHouse, keywords.DialectSQLite:
		return true
	}
	return false
}

// decimalScale returns the scale of the DECIMAL type argument "p, s" (0 for
// "p"), or -1 when it is not a number.
func decimalScale(arg string) int {
	_, s, found := strings.Cut(arg, ",")
	if !found {
		return 0
	}
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 2 {
		return -1
	}
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return -1
		}
		n = n*10 + int(r-'0')
	}
	return n
}

// float4Real lists the sources whose REAL is a 4-byte float; elsewhere (MySQL,
// SQLite, Snowflake, Oracle) REAL is double precision.
func float4Real(d keywords.SQLDialect) bool {
	switch d {
	case keywords.DialectPostgreSQL, keywords.DialectSQLServer, keywords.DialectRedshift, keywords.DialectClickHouse:
		return true
	}
	return false
}

// decimalDefault is the precision of DECIMAL / NUMERIC written without one in
// the source dialect, or "" when it has none MySQL can hold (PostgreSQL's
// unconstrained numeric keeps every digit; MySQL's bare DECIMAL is (10,0)).
// Oracle's bare DECIMAL and NUMERIC are NUMBER(38,0) (its bare NUMBER keeps
// every digit, see mysqlCastType); ClickHouse's bare Decimal is Decimal(10,0).
func decimalDefault(d keywords.SQLDialect) string {
	switch d {
	case keywords.DialectSQLServer, keywords.DialectRedshift:
		return "(18,0)"
	case keywords.DialectSnowflake, keywords.DialectOracle:
		return "(38,0)"
	case keywords.DialectClickHouse:
		return "(10,0)"
	case keywords.DialectBigQuery:
		return "(38,9)"
	case keywords.DialectMySQL, keywords.DialectMariaDB:
		return "(10,0)"
	}
	return ""
}

// mysqlCastType returns the MySQL or MariaDB spelling of the CAST target type
// typ and, when the source truncates the digits that type drops while the
// target rounds them, the scale to truncate the operand to first (-1: none).
func mysqlCastType(typ string, from, to keywords.SQLDialect) (string, int, error) {
	t, err := mysqlCastTypeName(typ, from, to)
	if err != nil {
		return "", -1, err
	}
	base, _, _ := splitType(typ)
	word := strings.Join(strings.Fields(strings.ToUpper(base)), " ")
	switch word {
	case "INT", "INTEGER", "BIGINT", "SMALLINT", "TINYINT", "MEDIUMINT", "INT2", "INT4", "INT8", "INT64",
		"SIGNED INTEGER", "INT UNSIGNED", "INTEGER UNSIGNED", "BIGINT UNSIGNED", "SMALLINT UNSIGNED",
		"TINYINT UNSIGNED", "MEDIUMINT UNSIGNED", "UNSIGNED INTEGER":
		if castTruncatesInteger(from) {
			return t, 0, nil
		}
	case "NUMERIC", "DECIMAL", "DEC", "NUMBER":
		// ClickHouse truncates to the scale (CAST(1.555 AS Decimal(10, 2)) is
		// 1.55); SQL Server, PostgreSQL and Oracle round like MySQL (1.56).
		if from == keywords.DialectClickHouse {
			_, arg, _ := splitType(t)
			if sc := decimalScale(arg); sc >= 0 {
				return t, sc, nil
			}
		}
	}
	return t, -1, nil
}

func mysqlCastTypeName(typ string, from, to keywords.SQLDialect) (string, error) {
	base, arg, ok := splitType(typ)
	if !ok {
		return typ, nil
	}
	word := strings.Join(strings.Fields(strings.ToUpper(base)), " ")
	refuse := func(why string) (string, error) {
		return "", fmt.Errorf("CAST(... AS %s) cannot be transpiled to %s: %s", strings.TrimSpace(typ), to, why)
	}
	mariadb := to == keywords.DialectMariaDB
	switch word {
	case "INT", "INTEGER":
		if mariadb {
			return typ, nil
		}
		return "SIGNED", nil
	case "BIGINT", "SMALLINT", "TINYINT", "MEDIUMINT", "INT2", "INT4", "INT8", "INT64", "SIGNED INTEGER":
		return "SIGNED", nil
	case "INT UNSIGNED", "INTEGER UNSIGNED", "BIGINT UNSIGNED", "SMALLINT UNSIGNED", "TINYINT UNSIGNED",
		"MEDIUMINT UNSIGNED", "UNSIGNED INTEGER":
		return "UNSIGNED", nil
	case "VARCHAR":
		if arg == "" {
			return "CHAR", nil
		}
		if mariadb {
			return typ, nil
		}
		return "CHAR(" + arg + ")", nil
	case "CHARACTER VARYING", "NVARCHAR", "VARCHAR2", "NVARCHAR2", "STRING":
		if arg == "" || strings.EqualFold(arg, "MAX") {
			return "CHAR", nil
		}
		return "CHAR(" + arg + ")", nil
	case "TEXT", "NTEXT", "CLOB", "NCLOB", "TINYTEXT", "MEDIUMTEXT", "LONGTEXT":
		return "CHAR", nil
	case "NUMERIC", "DECIMAL", "DEC", "NUMBER":
		if word == "DECIMAL" && mysqlFamily(from) {
			return typ, nil
		}
		if from == keywords.DialectSQLite {
			return refuse(fmt.Sprintf("sqlite %s keeps every digit whatever precision is written (CAST(1.555 AS DECIMAL(10,2)) is 1.555), while %s DECIMAL rounds to its scale", word, to))
		}
		if word == "NUMBER" && arg == "" && from == keywords.DialectOracle {
			return refuse(fmt.Sprintf("oracle NUMBER without a precision keeps every digit, while %s DECIMAL rounds to DECIMAL(10,0); give the precision and scale", to))
		}
		if arg != "" {
			return "DECIMAL(" + arg + ")", nil
		}
		if def := decimalDefault(from); def != "" {
			return "DECIMAL" + def, nil
		}
		return refuse(fmt.Sprintf("%s %s without a precision keeps every digit, while %s DECIMAL rounds to DECIMAL(10,0); give the precision and scale", from, word, to))
	case "REAL":
		if float4Real(from) {
			return "FLOAT", nil
		}
		return "DOUBLE", nil
	case "FLOAT":
		if arg != "" || mysqlFamily(from) || from == keywords.DialectClickHouse {
			return typ, nil
		}
		return "DOUBLE", nil // FLOAT is double precision in the other sources
	case "DOUBLE PRECISION", "FLOAT8", "FLOAT64", "DOUBLE":
		return "DOUBLE", nil
	case "FLOAT4", "FLOAT32":
		return "FLOAT", nil
	case "TIMESTAMP", "TIMESTAMP WITHOUT TIME ZONE":
		if from == keywords.DialectSQLServer && word == "TIMESTAMP" {
			return refuse("SQL Server TIMESTAMP is a row version, not a date and time")
		}
		if arg == "" {
			return "DATETIME(6)", nil
		}
		return "DATETIME(" + arg + ")", nil
	case "TIMESTAMP WITH TIME ZONE", "TIMESTAMPTZ", "TIMESTAMP_TZ", "TIMESTAMP_LTZ", "DATETIMEOFFSET":
		return refuse("it has no time-zone-aware type")
	case "BOOLEAN", "BOOL", "BIT":
		return refuse("it has no boolean cast; compare the value instead, e.g. (x <> 0)")
	case "JSON":
		if mariadb {
			return refuse("MariaDB has no JSON cast")
		}
		return typ, nil
	}
	return typ, nil
}
