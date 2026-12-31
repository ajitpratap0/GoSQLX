// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package transpiler_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestTranspileFunctionsToSQLServer(t *testing.T) {
	const from, tail = "SELECT ", " FROM t"
	for _, tc := range []struct {
		from       keywords.SQLDialect
		call, want string
	}{
		{tgPg, "ceil(a)", "CEILING(a)"},
		{tgMy, "`ceil`(a)", "CEILING(a)"},
		{tgOr, "CEIL(a)", "CEILING(a)"},
		{tgPg, "ln(a)", "LOG(a)"},
		{tgPg, "ln(log(a))", "LOG(LOG10(a))"},
		{tgSl, "group_concat(a)", "STRING_AGG(a, ',')"},
		{tgSl, "log(a)", "LOG10(a)"},
		{tgMy, "LOG(a)", "LOG(a)"},
		{tgPg, "log(2, a)", "log(a, 2)"},
		{tgOr, "LOG(10, a)", "LOG(a, 10)"},
		{tgMy, "LOG2(a)", "LOG(a, 2)"},
		{tgPg, "trunc(a)", "ROUND(a, 0, 1)"},
		{tgPg, "trunc(a, 2)", "ROUND(a, 2, 1)"},
		{tgMy, "TRUNCATE(a, 0), TRUNCATE(a, -2)", "ROUND(a, 0, 1), ROUND(a, -2, 1)"},
		{tgMy, "POW(a, 2)", "POWER(CAST(a AS FLOAT), 2)"},
		{tgMy, "POWER(2, -1)", "POWER(CAST(2 AS FLOAT), -1)"},
		{tgPg, "power(a, 2)", "power(a, 2)"},
		{tgPg, "atan2(a, b)", "ATN2(a, b)"},
		{tgPg, "stddev(a)", "STDEV(a)"},
		{tgPg, "variance(a) OVER (PARTITION BY b)", "VAR(a) OVER (PARTITION BY b)"},
		{tgOr, "STDDEV_SAMP(a), VAR_POP(DISTINCT a)", "STDEV(a), VARP(DISTINCT a)"},
		{tgMy, "CURDATE()", "CAST(GETDATE() AS DATE)"},
		{tgCh, "toStartOfMonth(a)", "DATEFROMPARTS(YEAR(a), MONTH(a), 1)"},
		{tgCh, "today()", "CAST(GETDATE() AS DATE)"},
		{tgMy, "LAST_DAY(a)", "EOMONTH(a)"},
		{tgMy, "UCASE(a), LCASE(a)", "UPPER(a), LOWER(a)"},
		{tgMy, "DAYOFMONTH(a), HOUR(a), QUARTER(a), DAYOFYEAR(a)", "DAY(a), DATEPART(hour, a), DATEPART(quarter, a), DATEPART(dayofyear, a)"},
		{tgCh, "toYear(a), toHour(a), toDate(a)", "DATEPART(year, a), DATEPART(hour, a), CAST(a AS DATE)"},
		{tgCh, "uniqExact(a)", "COUNT(DISTINCT a)"},
		{tgPg, "strpos(a, 'x')", "CHARINDEX('x', a)"},
		{tgMy, "INSTR(a, 'x'), LOCATE('x', a), LOCATE('x', a, 3)", "CHARINDEX('x', a), CHARINDEX('x', a), CHARINDEX('x', a, 3)"},
		{tgPg, "chr(65), btrim(a)", "NCHAR(65), TRIM(a)"},
		{tgPg, "gen_random_uuid()", "NEWID()"},

		// Copied: the user's own function, one SQL Server has from 2022 or
		// 2025, and any name of a source without a dialect.
		{tgPg, "my_total(a)", "my_total(a)"},
		{tgPg, "public.length(a)", "public.length(a)"},
		{tgPg, `"Length"(a)`, "[Length](a)"},
		{tgPg, "curdate()", "curdate()"},
		{tgMy, "JSON_ARRAYAGG(a)", "JSON_ARRAYAGG(a)"},
		{keywords.DialectGeneric, "CEIL(a), LENGTH(a)", "CEIL(a), LENGTH(a)"},
	} {
		runGapCases(t, []gapCase{{name: string(tc.from) + " " + tc.call, from: tc.from, to: tgMs, sql: from + tc.call + tail, want: from + tc.want + tail}})
	}
	for _, tc := range []struct {
		from       keywords.SQLDialect
		call, want string
	}{
		{tgPg, "length(a)", "length() "},
		{tgMy, "CHAR_LENGTH(a)", "LEN() leaves out trailing spaces"},
		{tgMy, "LPAD(a, 5, '0')", "LPAD()"},
		{tgPg, "strpos(a, b)", "CHARINDEX(x, s)"},
		{tgMy, "LOCATE('x', a, 0)", "LOCATE()"},
		{tgOr, "STDDEV(a)", "a group of one row"},
		{tgOr, "TRUNC(a)", "TRUNC()"},
		{tgMy, "TRUNCATE(a, 1)", "cast to DECIMAL"},
		{tgMy, "TRUNCATE(a, n)", "TRUNCATE()"},
		{tgCh, "ceil(a, 2)", "ceil()"},
		{tgPg, "pow(a, 2)", "pow()"},
		{tgPg, "random()", "NEWID()"},
		{tgMy, "TIMESTAMPDIFF(DAY, a, b)", "counts the unit boundaries crossed"},
		{tgMy, "JSON_EXTRACT(a, '$.b')", "JSON_VALUE()"},
		{tgOr, "TO_CHAR(a, 'YYYY')", "TO_CHAR()"},
		{tgSf, "MEDIAN(a)", "PERCENTILE_CONT(0.5)"},
		{tgPg, "nth_value(a, 2) OVER (ORDER BY b)", "ROW_NUMBER()"},
	} {
		runGapCases(t, []gapCase{{name: string(tc.from) + " " + tc.call, from: tc.from, to: tgMs, sql: from + tc.call + tail, refusal: tc.want}})
	}
	// Other targets keep the names.
	runGapCases(t, []gapCase{
		{name: "PostgreSQL", from: tgMy, to: tgPg, sql: "SELECT CEIL(a), LN(a), LENGTH(a) FROM t", want: "SELECT CEIL(a), LN(a), OCTET_LENGTH(a) FROM t"},
		{name: "SQL Server to itself", from: tgMs, to: tgMs, sql: "SELECT LOG(a, 2), POWER(a, 2) FROM t", want: "SELECT LOG(a, 2), POWER(a, 2) FROM t"},
	})
}
