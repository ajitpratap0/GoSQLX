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
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// OracleToday returns the target's spelling of Oracle TRUNC(CURRENT_DATE) or
// TRUNC(CURRENT_DATE, 'DD' | 'DDD' | 'J'): today in the session time zone.
// ok is false when e is not that call. A nil result with ok true means the
// target has no current date in the session time zone (SQL Server, whose
// GETDATE() is the server's local time, and SQLite, whose 'now' is UTC), or
// no support table (generic).
//
// PostgreSQL, Redshift, Snowflake, BigQuery and ClickHouse CURRENT_DATE and
// MySQL and MariaDB CURDATE() follow the session time zone, as Oracle's
// CURRENT_DATE does (compared with the session at UTC-8 while UTC was a day
// later on Oracle 23ai, PostgreSQL 17, MySQL 8.4, MariaDB 11.8 and ClickHouse
// 26.11 with session_timezone).
func OracleToday(e ast.Expression, to keywords.SQLDialect) (repl ast.Expression, ok bool) {
	f, isCall := e.(*ast.FunctionCall)
	if !isCall || f == nil || !strings.EqualFold(f.Name, "TRUNC") || f.Over != nil || f.Filter != nil || f.Distinct ||
		len(f.Arguments) < 1 || len(f.Arguments) > 2 || !isCurrentDate(f.Arguments[0]) || f.Arguments[0].(*ast.Identifier).QuoteStyle != 0 {
		return nil, false
	}
	if len(f.Arguments) == 2 {
		unit, isLit := f.Arguments[1].(*ast.LiteralValue)
		if !isLit || unit == nil || !strings.EqualFold(unit.Type, "string") {
			return nil, false
		}
		s, _ := unit.Value.(string)
		switch strings.ToUpper(s) {
		case "DD", "DDD", "J":
		default:
			return nil, false
		}
	}
	switch to {
	case keywords.DialectPostgreSQL, keywords.DialectRedshift, keywords.DialectSnowflake,
		keywords.DialectBigQuery, keywords.DialectClickHouse:
		return identNamed("CURRENT_DATE"), true
	case keywords.DialectMySQL, keywords.DialectMariaDB:
		return &ast.FunctionCall{Name: "CURDATE", Pos: f.Pos}, true
	}
	return nil, true
}

// oracleTodayStep rewrites Oracle TRUNC(CURRENT_DATE) for Redshift and
// BigQuery, which the hazard walk does not visit (they have no support table).
func oracleTodayStep(to keywords.SQLDialect) step {
	pred := func(n ast.Node) bool {
		e, ok := n.(ast.Expression)
		if !ok {
			return false
		}
		_, ok = OracleToday(e, to)
		return ok
	}
	return exprStep(pred, func(e ast.Expression) (ast.Expression, error) {
		if r, ok := OracleToday(e, to); ok && r != nil {
			return r, nil
		}
		return e, nil
	})
}

// oracleCurrentDateStep spells another dialect's CURRENT_DATE (today, a day)
// or CURRENT_DATE() as TRUNC(CURRENT_DATE) for Oracle, whose CURRENT_DATE carries the time of
// day.
var oracleCurrentDateStep = exprStep(isCurrentDate, func(e ast.Expression) (ast.Expression, error) {
	if !isCurrentDate(e) {
		return e, nil
	}
	return &ast.FunctionCall{Name: "TRUNC", Arguments: []ast.Expression{identNamed("CURRENT_DATE")}}, nil
})
