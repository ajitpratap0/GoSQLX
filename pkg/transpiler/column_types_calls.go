// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"slices"
	"strings"
	"sync"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// numberCall returns the type of the numeric and date part functions whose
// result type the source dialect documents.
// https://www.postgresql.org/docs/current/functions-math.html
// https://dev.mysql.com/doc/refman/8.4/en/mathematical-functions.html
// https://mariadb.com/docs/server/reference/sql-functions/numeric-functions
// https://learn.microsoft.com/en-us/sql/t-sql/functions/mathematical-functions-transact-sql
// https://www.sqlite.org/lang_mathfunc.html
// https://clickhouse.com/docs/sql-reference/functions/arithmetic-functions
func (s *columnScope) numberCall(name string, args []ast.Expression) columnKind {
	if from, ok := wholeCalls()[name]; ok && slices.Contains(from, s.from) {
		return wholeKind
	}
	if len(args) == 0 {
		if (name == "RANK" || name == "DENSE_RANK") && s.from != dOracle {
			return bigintKind
		}
		return unknownKind
	}
	k := s.kind(args[0])
	mysql := mysqlFamily(s.from)
	switch name {
	case "ABS":
		if len(args) == 1 && k.number() {
			return k
		}
	case "SIGN":
		switch {
		case len(args) != 1 || !k.number():
		case mysql, s.from == dSQLite, s.from == dClickHouse, s.from == dOracle, s.from == dSnowflake:
			return wholeKind
		case s.from == dSQLServer, s.from == dBigQuery:
			return k
		case s.from == dPostgres && k.whole():
			return floatKind // sign(double precision) is the closest match.
		}
	case "MOD", "MODULO":
		if len(args) == 2 && s.from != dSQLite && s.from != dSQLServer {
			return s.binary("%", k, s.kind(args[1]))
		}
		// SQLite's MOD() is the fmod() of C.
		// https://www.sqlite.org/lang_mathfunc.html#mod
		if s.from == dSQLite && len(args) == 2 && k.number() {
			return floatKind
		}
	case "FLOOR", "CEIL", "CEILING":
		switch {
		case len(args) != 1:
		case mysql && k.number() && k != floatKind:
			return wholeKind
		case k == decimalKind, k.whole() && s.from != dPostgres && s.from != dRedshift && s.from != dBigQuery:
			return k
		}
	case "ROUND", "TRUNCATE", "TRUNC":
		if k == decimalKind && s.from != dSQLite {
			return k
		}
		if k.whole() && (mysql || s.from == dSQLServer || s.from == dOracle || s.from == dSnowflake) {
			return k
		}
	case "FIRST_VALUE", "LAST_VALUE", "NTH_VALUE", "ANY_VALUE", "ZEROIFNULL":
		return k
	case "LAG", "LEAD":
		if len(args) == 3 {
			return s.common([]ast.Expression{args[0], args[2]})
		}
		return k
	}
	return unknownKind
}

// wholeCalls names the functions whose result is always a whole number, with
// the dialects that document it.
// https://dev.mysql.com/doc/refman/8.4/en/functions.html
// https://mariadb.com/docs/server/reference/sql-functions
// https://www.postgresql.org/docs/current/functions-string.html
// https://learn.microsoft.com/en-us/sql/t-sql/functions/functions
// https://www.sqlite.org/lang_corefunc.html
// https://docs.oracle.com/en/database/oracle/oracle-database/23/sqlrf/Functions.html
// https://docs.snowflake.com/en/sql-reference/functions-all
// https://cloud.google.com/bigquery/docs/reference/standard-sql/functions-all
// https://docs.aws.amazon.com/redshift/latest/dg/c_SQL_functions.html
// https://clickhouse.com/docs/sql-reference/functions
//
// Built on the first use, so a program that never translates does not carry it
// in its start-up heap.
var wholeCalls = sync.OnceValue(func() map[string][]keywords.SQLDialect {
	return map[string][]keywords.SQLDialect{
		"NTILE": {dMySQL, dMariaDB, dPostgres, dSQLServer, dSQLite, dOracle, dSnowflake, dBigQuery, dRedshift, dClickHouse},

		"CHAR_LENGTH":      {dMySQL, dMariaDB, dPostgres, dRedshift, dBigQuery, dClickHouse},
		"CHARACTER_LENGTH": {dMySQL, dMariaDB, dPostgres, dRedshift, dBigQuery, dClickHouse},
		"LEN":              {dSQLServer, dSnowflake, dRedshift},
		"LENGTHUTF8":       {dClickHouse},
		"DATALENGTH":       {dSQLServer},
		"BIT_LENGTH":       {dMySQL, dMariaDB, dPostgres, dSnowflake},
		"OCTET_LENGTH":     {dMySQL, dMariaDB, dPostgres, dSQLite, dSnowflake, dRedshift, dBigQuery},
		"ASCII":            {dMySQL, dMariaDB, dPostgres, dSQLServer, dOracle, dSnowflake, dRedshift, dClickHouse},
		"UNICODE":          {dSQLServer, dSQLite, dSnowflake},
		"LOCATE":           {dMySQL, dMariaDB},
		"INSTR":            {dMySQL, dMariaDB, dSQLite, dOracle, dBigQuery},
		"POSITION":         {dMySQL, dMariaDB, dPostgres, dSnowflake, dRedshift, dClickHouse},
		"STRPOS":           {dPostgres, dRedshift, dBigQuery},
		"CHARINDEX":        {dSQLServer, dSnowflake, dRedshift},
		"PATINDEX":         {dSQLServer},
		"FIELD":            {dMySQL, dMariaDB},
		"FIND_IN_SET":      {dMySQL, dMariaDB},
		"STRCMP":           {dMySQL, dMariaDB},
		"JSON_LENGTH":      {dMySQL, dMariaDB},
		"CARDINALITY":      {dPostgres},
		"ARRAY_LENGTH":     {dPostgres, dBigQuery},

		"DIV":         {dBigQuery},
		"INTDIV":      {dClickHouse},
		"COUNT_BIG":   {dSQLServer},
		"COUNT_IF":    {dSnowflake},
		"COUNTIF":     {dBigQuery, dClickHouse},
		"UNIQ":        {dClickHouse},
		"UNIQEXACT":   {dClickHouse},
		"TOINT8":      {dClickHouse},
		"TOINT16":     {dClickHouse},
		"TOINT32":     {dClickHouse},
		"TOINT64":     {dClickHouse},
		"TOUINT8":     {dClickHouse},
		"TOUINT16":    {dClickHouse},
		"TOUINT32":    {dClickHouse},
		"TOUINT64":    {dClickHouse},
		"DATEPART":    {dSQLServer},
		"DATE_PART":   {dSnowflake},
		"DATEDIFF":    {dMySQL, dMariaDB, dSQLServer, dSnowflake, dRedshift, dClickHouse},
		"DATE_DIFF":   {dBigQuery, dClickHouse},
		"TO_DAYS":     {dMySQL, dMariaDB},
		"YEAR":        {dMySQL, dMariaDB, dSQLServer, dSnowflake},
		"MONTH":       {dMySQL, dMariaDB, dSQLServer, dSnowflake},
		"DAY":         {dMySQL, dMariaDB, dSQLServer, dSnowflake},
		"QUARTER":     {dMySQL, dMariaDB, dSnowflake},
		"WEEK":        {dMySQL, dMariaDB, dSnowflake},
		"WEEKISO":     {dSnowflake},
		"WEEKOFYEAR":  {dMySQL, dMariaDB, dSnowflake},
		"WEEKDAY":     {dMySQL, dMariaDB},
		"DAYOFMONTH":  {dMySQL, dMariaDB, dSnowflake},
		"DAYOFWEEK":   {dMySQL, dMariaDB, dSnowflake},
		"DAYOFYEAR":   {dMySQL, dMariaDB, dSnowflake},
		"HOUR":        {dMySQL, dMariaDB, dSnowflake},
		"MINUTE":      {dMySQL, dMariaDB, dSnowflake},
		"SECOND":      {dMySQL, dMariaDB, dSnowflake},
		"TOYEAR":      {dClickHouse},
		"TOQUARTER":   {dClickHouse},
		"TOMONTH":     {dClickHouse},
		"TODAYOFWEEK": {dClickHouse},
		"TOHOUR":      {dClickHouse},
		"TOMINUTE":    {dClickHouse},
		"TOSECOND":    {dClickHouse},

		"TODAYOFYEAR":    {dClickHouse},
		"TODAYOFMONTH":   {dClickHouse},
		"DAYOFWEEKISO":   {dSnowflake},
		"YEAROFWEEK":     {dSnowflake},
		"YEAROFWEEKISO":  {dSnowflake},
		"UNIX_SECONDS":   {dBigQuery},
		"DATETIME_DIFF":  {dBigQuery},
		"TIMESTAMP_DIFF": {dBigQuery},
	}
})

// extractKind returns the type of EXTRACT(field FROM x). PostgreSQL returns a
// numeric, also for the fields that hold a whole number.
// https://www.postgresql.org/docs/current/functions-datetime.html#FUNCTIONS-DATETIME-EXTRACT
// https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html#function_extract
// https://cloud.google.com/bigquery/docs/reference/standard-sql/date_functions#extract
// https://docs.aws.amazon.com/redshift/latest/dg/r_EXTRACT_function.html
func (s *columnScope) extractKind(field string) columnKind {
	switch strings.ToUpper(field) {
	case "YEAR", "QUARTER", "MONTH", "WEEK", "DAY", "HOUR", "MINUTE":
	default:
		return unknownKind
	}
	switch s.from {
	case dPostgres:
		return decimalSumKind
	case dMySQL, dMariaDB, dBigQuery, dRedshift, dOracle, dSnowflake, dClickHouse:
		return wholeKind
	}
	return unknownKind
}
