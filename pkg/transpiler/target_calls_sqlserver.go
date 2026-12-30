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

package transpiler

import (
	"strings"
	"sync"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Built-in functions of the source that SQL Server does not have (error 195,
// "is not a recognized built-in function name"). adaptSQLServerCall writes the
// ones with an exact equivalent; gapSQLServerCall refuses the rest by name.
//
// A name is refused only for the sources where it is a built-in function. Any
// other name is copied: it can be the user's own function. So can a name that
// is quoted or has a schema.

// sources is a set of source dialects.
type sources uint8

const (
	inPostgres sources = 1 << iota
	inMySQL            // and MariaDB
	inOracle
	inSQLite
	inSnowflake
	inClickHouse

	inAll = inPostgres | inMySQL | inOracle | inSQLite | inSnowflake | inClickHouse
)

func sourceBit(d keywords.SQLDialect) sources {
	switch d {
	case dPostgres:
		return inPostgres
	case dMySQL, dMariaDB:
		return inMySQL
	case dOracle:
		return inOracle
	case dSQLite:
		return inSQLite
	case dSnowflake:
		return inSnowflake
	case dClickHouse:
		return inClickHouse
	}
	return 0
}

// missingCalls is a group of built-in functions SQL Server lacks.
type missingCalls struct {
	from  sources
	hint  string
	names string // separated by spaces
}

const (
	hintNone       = "SQL Server has no such function"
	hintLen        = "LEN() leaves out trailing spaces: write LEN(x + 'x') - 1 for characters, or DATALENGTH(x) for bytes"
	hintPad        = "build it with REPLICATE() and LEFT() or RIGHT(), and check values longer than the target length"
	hintSubstr     = "use SUBSTRING(s, start, length), and check a missing length and a zero or negative start"
	hintIndex      = "use CHARINDEX(x, s), which gives 0 for an empty x"
	hintHash       = "use HASHBYTES(), which returns bytes; CONVERT(VARCHAR(MAX), h, 2) writes them as upper-case text"
	hintHex        = "use CONVERT() with style 2 between text and VARBINARY"
	hintMedian     = "use PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY x) OVER () and select distinct rows"
	hintNth        = "number the rows with ROW_NUMBER() and pick the one"
	hintParse      = "use CONVERT() with a style number, or TRY_CONVERT()"
	hintFormat     = "use CONVERT() with a style number, or FORMAT(), whose patterns differ"
	hintJSONRead   = "use JSON_VALUE() for a scalar and JSON_QUERY() for an object or array"
	hintJSONChange = "use JSON_MODIFY()"
	hintJSONOther  = "read the document with OPENJSON()"
	hintJSONBuild  = "use FOR JSON, or JSON_OBJECT() and JSON_ARRAY() in SQL Server 2022"
	hintJSONGroup  = "use FOR JSON in a subquery, or JSON_ARRAYAGG() and JSON_OBJECTAGG() in SQL Server 2025"
	hintArray      = "SQL Server has no arrays: use a table, or JSON with OPENJSON()"
	hintStringAgg  = "use STRING_AGG(x, ',') WITHIN GROUP (ORDER BY ...)"
	hintSplit      = "use STRING_SPLIT()"
	hintBits       = "use the operators & | ^ ~"
	hintBitAgg     = "SQL Server has no bitwise aggregate"
	hintTrunc      = "use ROUND(x, n, 1) for a number, and DATETRUNC() in SQL Server 2022 or CAST(d AS DATE) for a date"
	hintDateTrunc  = "use DATETRUNC() in SQL Server 2022, or DATEADD and DATEDIFF"
	hintDateParts  = "use DATEPART(), and check the first day of the week (@@DATEFIRST)"
	hintDateName   = "use DATENAME(), which answers in the session's language"
	hintDateAdd    = "use DATEADD(unit, n, d)"
	hintDateDiff   = "use DATEDIFF(), which counts the unit boundaries crossed and not whole units"
	hintTime       = "use DATEDIFF() or DATEADD() with a unit; TIME ends at 24 hours"
	hintUTC        = "use SYSUTCDATETIME()"
	hintZone       = "use AT TIME ZONE"
	hintNewID      = "use NEWID(), which returns a UNIQUEIDENTIFIER"
	hintRandom     = "RAND() gives one value for the whole query; use CHECKSUM(NEWID()) for one in each row"
	hintSample     = "use STDEV() or VAR(), and check a group of one row, where they return NULL"
	hintStats      = "compute it from SUM() and COUNT()"
	hintHyperbolic = "compute it with EXP()"
	hintSession    = "use @@SPID"
	hintLock       = "use sp_getapplock and sp_releaseapplock"
	hintSleep      = "use the statement WAITFOR DELAY"
	hintRows       = "read @@ROWCOUNT right after the statement"
	hintIdentity   = "use SCOPE_IDENTITY()"
	hintSchema     = "use SCHEMA_NAME()"
	hintVersion    = "use @@VERSION"
	hintSetting    = "use SESSION_CONTEXT() or SERVERPROPERTY()"
	hintSequence   = "use NEXT VALUE FOR sequence"
	hintGeometry   = "use the methods of the geometry and geography types"
	hintBy         = "number the rows with ROW_NUMBER() in the order wanted and keep the first"
	hintConvert    = "use CAST(), and check values out of range, which SQL Server rejects"
	hintDistinct   = "use COUNT(DISTINCT x) for an exact count, or APPROX_COUNT_DISTINCT(x)"
	hintAnyValue   = "use MIN() or MAX()"
	hintPower      = "use POWER(), which returns the type of its first argument"
	hintSearch     = "use CONTAINS() or FREETEXT() with a full-text index"
	hintCondition  = "write a CASE expression"
	hintAddress    = "SQL Server has no function for network addresses"
	hintBase64     = "use FOR XML with a VARBINARY, or BASE64_ENCODE() and BASE64_DECODE() in SQL Server 2025"
	hintChar       = "use CHAR() or NCHAR(), and check codes above 127"
	hintCase       = "SQL Server has no such function; change the letters in the application"
)

// missingInSQLServer lists the built-in functions of each source that SQL
// Server lacks, except those another check of this package already refuses.
// Functions that SQL Server has from version 2022 or 2025 only are not in it
// (GREATEST, JSON_ARRAYAGG, REGEXP_LIKE, ...): they are copied.
//
// SQL Server 2019 and 2022 answer a call of each name with error 195, or, for
// TRUNCATE, with a syntax error.
var missingInSQLServer = []missingCalls{
	// Written by adaptSQLServerCall in their usual form, refused in others.
	{inAll, "use CEILING()", "CEIL"},
	{inAll, "use LOG()", "LN"},
	{inMySQL | inSQLite | inClickHouse, "use LOG(x, 2)", "LOG2"},
	{inAll, hintPower, "POW"},
	{inPostgres | inMySQL | inOracle | inSQLite | inSnowflake | inClickHouse, "use ATN2()", "ATAN2"},
	{inPostgres | inOracle | inSQLite | inSnowflake | inClickHouse, hintTrunc, "TRUNC"},
	{inMySQL, "use ROUND(x, n, 1), with x cast to DECIMAL when it is a FLOAT, where ROUND(-0.6, 2, 1) is -0.59", "TRUNCATE"},
	{inClickHouse, hintTrunc, "TRUNCATE"},
	{inPostgres | inMySQL | inOracle | inSnowflake, "use STDEVP(), STDEV(), VARP() or VAR()", "STDDEV_POP STDDEV_SAMP VAR_POP VAR_SAMP"},
	{inSnowflake, "use VARP() or VAR()", "VARIANCE_POP VARIANCE_SAMP"},
	{inPostgres | inOracle | inSnowflake, hintSample, "STDDEV VARIANCE"},
	{inMySQL, "use CAST(GETDATE() AS DATE)", "CURDATE"},
	{inClickHouse, "use CAST(GETDATE() AS DATE)", "TODAY"},
	{inMySQL | inSnowflake, "use EOMONTH()", "LAST_DAY"},
	{inMySQL, "use UPPER() or LOWER()", "UCASE LCASE"},
	{inMySQL | inSnowflake, hintDateParts, "DAYOFMONTH DAYOFYEAR HOUR MINUTE SECOND QUARTER"},
	{inMySQL, hintDateParts, "MICROSECOND"},
	{inMySQL | inOracle | inSQLite, hintIndex, "INSTR"},
	{inMySQL | inClickHouse, hintIndex, "LOCATE"},
	{inPostgres, hintIndex, "STRPOS"},
	{inPostgres, "use NCHAR()", "CHR"},
	{inPostgres, "use TRIM(characters FROM s)", "BTRIM"},
	{inPostgres, hintNewID, "GEN_RANDOM_UUID UUIDV4 UUIDV7"},
	{inClickHouse, hintNewID, "GENERATEUUIDV4 GENERATEUUIDV7"},
	{inClickHouse, hintDistinct, "UNIQEXACT"},
	{inClickHouse, hintConvert, "TODATE"},
	{inClickHouse, hintDateParts, "TOYEAR TOMONTH TODAYOFMONTH TODAYOFYEAR TOHOUR TOMINUTE TOSECOND TOQUARTER"},

	// Text.
	{inAll, hintLen, "LENGTH"},
	{inPostgres | inMySQL | inClickHouse, hintLen, "CHAR_LENGTH CHARACTER_LENGTH"},
	{inPostgres | inMySQL | inSnowflake, hintLen, "OCTET_LENGTH BIT_LENGTH"},
	{inOracle, hintLen, "LENGTHB LENGTHC"},
	{inClickHouse, hintLen, "LENGTHUTF8"},
	{inPostgres | inMySQL | inOracle | inSnowflake, hintPad, "LPAD RPAD"},
	{inPostgres | inMySQL | inSnowflake | inClickHouse, "use REPLICATE(), which returns NULL for a negative count and stops at 8000 bytes", "REPEAT"},
	{inAll, hintSubstr, "SUBSTR"},
	{inMySQL, hintSubstr, "MID"},
	{inClickHouse, hintSubstr, "SUBSTRINGUTF8"},
	{inPostgres | inOracle | inSnowflake, hintCase, "INITCAP"},
	{inPostgres | inSnowflake, hintSplit, "SPLIT_PART"},
	{inPostgres, hintSplit, "STRING_TO_ARRAY REGEXP_SPLIT_TO_ARRAY"},
	{inMySQL, hintSplit, "SUBSTRING_INDEX"},
	{inSnowflake, hintSplit, "STRTOK STRTOK_TO_ARRAY SPLIT"},
	{inClickHouse, hintSplit, "SPLITBYCHAR SPLITBYSTRING"},
	{inOracle | inSnowflake, hintChar, "CHR"},
	{inMySQL, "use UNICODE()", "ORD"},
	{inPostgres, "use s LIKE 'x%'", "STARTS_WITH"},
	{inSnowflake | inClickHouse, "use s LIKE 'x%' or s LIKE '%x'", "STARTSWITH ENDSWITH"},
	{inMySQL, hintCondition, "FIELD ELT STRCMP"},
	{inSQLite, "use FORMAT() or CONCAT()", "PRINTF"},
	{inPostgres, "use QUOTENAME()", "QUOTE_IDENT QUOTE_LITERAL QUOTE_NULLABLE"},
	{inMySQL | inSQLite, "use QUOTENAME(s, '''')", "QUOTE"},
	{inClickHouse, "use REPLACE()", "REPLACEALL REPLACEONE REPLACEREGEXPONE REPLACEREGEXPALL"},
	{inClickHouse, "compare with ''", "EMPTY NOTEMPTY"},
	{inClickHouse, "use UPPER() or LOWER()", "UPPERUTF8 LOWERUTF8"},
	{inSnowflake, "use EDIT_DISTANCE() in SQL Server 2025", "EDITDISTANCE"},
	{inPostgres, hintSearch, "TO_TSVECTOR TO_TSQUERY PLAINTO_TSQUERY PHRASETO_TSQUERY WEBSEARCH_TO_TSQUERY TS_RANK TS_HEADLINE"},
	{inSQLite, "use LIKE, whose patterns differ", "GLOB"},

	// Bytes and hashes.
	{inPostgres | inMySQL | inSnowflake | inClickHouse, hintHash, "MD5"},
	{inMySQL | inSnowflake | inClickHouse, hintHash, "SHA1"},
	{inMySQL, hintHash, "SHA"},
	{inMySQL | inSnowflake, hintHash, "SHA2"},
	{inPostgres | inClickHouse, hintHash, "SHA224 SHA256 SHA384 SHA512"},
	{inOracle, hintHash, "STANDARD_HASH ORA_HASH"},
	{inClickHouse, hintHash, "CITYHASH64 SIPHASH64 XXHASH64"},
	{inMySQL, hintNone, "CRC32"},
	{inMySQL | inSQLite | inClickHouse, hintHex, "HEX UNHEX"},
	{inOracle, hintHex, "HEXTORAW RAWTOHEX"},
	{inPostgres, hintHex, "ENCODE DECODE TO_HEX"},
	{inSnowflake, hintHex, "HEX_ENCODE HEX_DECODE_BINARY HEX_DECODE_STRING"},
	{inMySQL, hintBase64, "TO_BASE64 FROM_BASE64"},
	{inMySQL, hintNone, "BIN OCT CONV"},
	{inMySQL, "use CRYPT_GEN_RANDOM()", "RANDOM_BYTES"},
	{inSQLite, "use CRYPT_GEN_RANDOM()", "RANDOMBLOB ZEROBLOB"},

	// Numbers.
	{inPostgres, hintRandom, "RANDOM SETSEED"},
	{inSnowflake, hintRandom, "RANDOM RANDSTR UNIFORM"},
	{inPostgres | inSnowflake | inClickHouse, "use POWER(CAST(x AS FLOAT), 1.0 / 3), and check negative values", "CBRT"},
	{inPostgres, hintNone, "GCD LCM FACTORIAL DIV"},
	{inOracle | inPostgres | inSnowflake, hintCondition, "WIDTH_BUCKET"},
	{inPostgres | inOracle | inSQLite | inSnowflake | inClickHouse, hintHyperbolic, "SINH COSH TANH"},
	{inOracle, hintNone, "REMAINDER NANVL"},
	{inOracle | inSnowflake | inClickHouse, hintBits, "BITAND"},
	{inSnowflake | inClickHouse, hintBits, "BITOR BITXOR BITNOT"},
	{inClickHouse, "use / and %", "INTDIV MODULO"},

	// Aggregates and window functions.
	{inPostgres | inMySQL | inOracle | inSQLite | inSnowflake | inClickHouse, hintNth, "NTH_VALUE"},
	{inMySQL | inOracle | inSnowflake | inClickHouse, hintMedian, "MEDIAN"},
	{inOracle | inSnowflake, "divide by SUM(x) OVER (...), as decimals", "RATIO_TO_REPORT"},
	{inAll &^ inSQLite, hintAnyValue, "ANY_VALUE"},
	{inPostgres | inMySQL, hintBitAgg, "BIT_AND BIT_OR BIT_XOR"},
	{inPostgres | inOracle | inSnowflake, hintStats, "CORR COVAR_POP COVAR_SAMP REGR_SLOPE REGR_INTERCEPT REGR_COUNT REGR_R2 REGR_AVGX REGR_AVGY"},
	{inPostgres | inSnowflake, hintBy, "MODE"},
	{inSnowflake, hintBy, "MIN_BY MAX_BY"},
	{inClickHouse, hintBy, "ARGMIN ARGMAX ANYLAST"},
	{inClickHouse, hintSample, "STDDEVPOP STDDEVSAMP VARPOP VARSAMP"},
	{inClickHouse, hintMedian, "QUANTILE QUANTILES QUANTILEEXACT"},
	{inClickHouse, hintDistinct, "UNIQ UNIQCOMBINED UNIQCOMBINED64 UNIQHLL12"},
	{inSnowflake, hintDistinct, "HLL"},
	{inOracle | inSQLite, hintStringAgg, "WM_CONCAT GROUP_CONCAT"},
	{inSnowflake, hintStringAgg, "LISTAGG"},
	{inSQLite, "use COALESCE(SUM(x), 0)", "TOTAL"},
	{inSnowflake | inClickHouse, hintArray, "ARRAY_AGG"},
	{inClickHouse, hintArray, "GROUPARRAY GROUPUNIQARRAY SUMARRAY SUMFOREACH SUMMAP"},
	{inClickHouse, "use LAG()", "NEIGHBOR RUNNINGDIFFERENCE"},
	{inClickHouse, "compare the events with window functions", "RETENTION WINDOWFUNNEL SEQUENCEMATCH SEQUENCECOUNT"},
	{inClickHouse, "count the rows of each value and use TOP", "TOPK TOPKWEIGHTED"},

	// Dates.
	{inSnowflake | inClickHouse, hintDateTrunc, "DATE_TRUNC"},
	{inClickHouse, hintDateTrunc, "TOSTARTOFYEAR TOSTARTOFQUARTER TOSTARTOFMONTH TOSTARTOFWEEK TOSTARTOFDAY TOSTARTOFHOUR TOSTARTOFMINUTE TOSTARTOFSECOND TOSTARTOFFIVEMINUTES TOSTARTOFTENMINUTES TOSTARTOFFIFTEENMINUTES TOMONDAY TOLASTDAYOFMONTH"},
	{inPostgres | inSnowflake, hintDateParts, "DATE_PART"},
	{inMySQL | inSnowflake, hintDateParts, "DAYOFWEEK WEEK WEEKOFYEAR"},
	{inMySQL, hintDateParts, "WEEKDAY YEARWEEK"},
	{inSnowflake, hintDateParts, "DAYOFWEEKISO WEEKISO YEAROFWEEK YEAROFWEEKISO"},
	{inClickHouse, hintDateParts, "TODAYOFWEEK TOWEEK TOISOWEEK TOYYYYMM TOYYYYMMDD TOYYYYMMDDHHMMSS"},
	{inMySQL | inSnowflake, hintDateName, "DAYNAME MONTHNAME"},
	{inMySQL, hintDateAdd, "TIMESTAMPADD PERIOD_ADD FROM_DAYS"},
	{inSnowflake, hintDateAdd, "ADD_MONTHS NEXT_DAY PREVIOUS_DAY"},
	{inMySQL, hintDateDiff, "TIMESTAMPDIFF PERIOD_DIFF TO_DAYS"},
	{inSnowflake, hintDateDiff, "MONTHS_BETWEEN"},
	{inMySQL | inSQLite, hintTime, "TIMEDIFF"},
	{inMySQL, hintTime, "ADDTIME SUBTIME TIME_TO_SEC SEC_TO_TIME TO_SECONDS"},
	{inMySQL, "use CAST(GETDATE() AS TIME)", "CURTIME"},
	{inMySQL, hintUTC, "UTC_DATE UTC_TIME UTC_TIMESTAMP"},
	{inMySQL, "use DATEFROMPARTS() and TIMEFROMPARTS()", "MAKEDATE MAKETIME"},
	{inPostgres, "use DATEFROMPARTS(), TIMEFROMPARTS() and DATETIME2FROMPARTS()", "MAKE_DATE MAKE_TIME MAKE_TIMESTAMP MAKE_TIMESTAMPTZ MAKE_INTERVAL"},
	{inSnowflake, "use DATEFROMPARTS(), which rejects a month or day out of range", "DATE_FROM_PARTS TIME_FROM_PARTS TIMESTAMP_FROM_PARTS"},
	{inMySQL, hintZone, "CONVERT_TZ"},
	{inSnowflake, hintZone, "CONVERT_TIMEZONE"},
	{inPostgres, "use SYSDATETIME()", "CLOCK_TIMESTAMP STATEMENT_TIMESTAMP TRANSACTION_TIMESTAMP TIMEOFDAY"},
	{inPostgres | inOracle | inSnowflake, hintParse, "TO_DATE TO_TIMESTAMP TO_NUMBER"},
	{inSnowflake, hintParse, "TO_TIMESTAMP_NTZ TO_TIMESTAMP_LTZ TO_TIMESTAMP_TZ TO_TIME TO_DECIMAL TO_DOUBLE TO_BOOLEAN"},
	{inOracle, hintParse, "TO_TIMESTAMP_TZ TO_DSINTERVAL TO_YMINTERVAL"},
	{inOracle | inSnowflake, hintFormat, "TO_CHAR"},
	{inOracle, hintDateAdd, "NUMTODSINTERVAL NUMTOYMINTERVAL"},
	{inClickHouse, hintParse, "TODATETIME TODATETIME64 PARSEDATETIME PARSEDATETIMEBESTEFFORT PARSEDATETIMEBESTEFFORTORNULL"},
	{inClickHouse, hintFormat, "FORMATDATETIME FORMATREADABLESIZE FORMATREADABLEQUANTITY FORMATREADABLETIMEDELTA"},
	{inClickHouse, "use DATEDIFF(second, '19700101', d)", "TOUNIXTIMESTAMP"},
	{inClickHouse, "use SYSDATETIME()", "NOW64"},
	{inClickHouse, "use DATEADD(day, -1, CAST(GETDATE() AS DATE))", "YESTERDAY"},

	// Conversions and types.
	{inOracle, "use CAST(x AS NVARCHAR(MAX)) or CAST(x AS VARBINARY(MAX))", "TO_CLOB TO_BLOB TO_NCLOB TO_LOB TO_NCHAR EMPTY_CLOB EMPTY_BLOB"},
	{inClickHouse, hintConvert, "TOSTRING TOFIXEDSTRING TOINT8 TOINT16 TOINT32 TOINT64 TOUINT8 TOUINT16 TOUINT32 TOUINT64 TOFLOAT32 TOFLOAT64 TODECIMAL32 TODECIMAL64 TODECIMAL128 TOUUID"},
	{inSQLite | inSnowflake, "use SQL_VARIANT_PROPERTY(x, 'BaseType')", "TYPEOF"},
	{inPostgres, "use SQL_VARIANT_PROPERTY(x, 'BaseType')", "PG_TYPEOF"},
	{inPostgres, "use TYPE_NAME()", "FORMAT_TYPE"},
	{inOracle | inMySQL, hintNewID, "SYS_GUID"},
	{inMySQL, hintNewID, "UUID UUID_SHORT UUID_TO_BIN BIN_TO_UUID IS_UUID"},
	{inSnowflake, hintNewID, "UUID_STRING"},
	{inSnowflake, hintCondition, "DECODE NVL2"},
	{inOracle, hintCondition, "LNNVL"},
	{inOracle, hintNone, "DUMP VSIZE"},

	// JSON.
	{inMySQL | inSQLite, hintJSONRead, "JSON_EXTRACT"},
	{inMySQL, hintJSONRead, "JSON_UNQUOTE"},
	{inPostgres, hintJSONRead, "JSON_EXTRACT_PATH JSON_EXTRACT_PATH_TEXT JSONB_EXTRACT_PATH JSONB_EXTRACT_PATH_TEXT JSONB_PATH_QUERY JSONB_PATH_QUERY_FIRST JSONB_PATH_QUERY_ARRAY"},
	{inSnowflake, hintJSONRead, "JSON_EXTRACT_PATH_TEXT GET_PATH"},
	{inClickHouse, hintJSONRead, "JSONEXTRACT JSONEXTRACTSTRING JSONEXTRACTINT JSONEXTRACTUINT JSONEXTRACTFLOAT JSONEXTRACTBOOL JSONEXTRACTRAW JSONHAS JSONLENGTH VISITPARAMEXTRACTSTRING VISITPARAMEXTRACTINT VISITPARAMEXTRACTUINT VISITPARAMEXTRACTFLOAT VISITPARAMEXTRACTBOOL VISITPARAMEXTRACTRAW VISITPARAMHAS"},
	{inMySQL | inSQLite, "use ISJSON(), which gives 0 for a document that is a single value", "JSON_VALID"},
	{inMySQL | inSQLite, hintJSONChange, "JSON_SET JSON_INSERT JSON_REPLACE JSON_REMOVE JSON_ARRAY_INSERT"},
	{inMySQL, hintJSONChange, "JSON_ARRAY_APPEND JSON_MERGE JSON_MERGE_PATCH JSON_MERGE_PRESERVE"},
	{inSQLite, hintJSONChange, "JSON_PATCH"},
	{inPostgres, hintJSONChange, "JSONB_SET JSONB_INSERT JSONB_STRIP_NULLS JSON_STRIP_NULLS"},
	{inMySQL, hintJSONOther, "JSON_LENGTH JSON_KEYS JSON_SEARCH JSON_DEPTH JSON_OVERLAPS"},
	{inMySQL | inSQLite, hintJSONOther, "JSON_TYPE JSON_QUOTE"},
	{inMySQL, "read the document with OPENJSON(), or use JSON_CONTAINS() in SQL Server 2025, whose arguments differ", "JSON_CONTAINS"},
	{inPostgres | inSQLite, hintJSONOther, "JSON_ARRAY_LENGTH"},
	{inPostgres, hintJSONOther, "JSONB_ARRAY_LENGTH JSON_TYPEOF JSONB_TYPEOF JSONB_PRETTY JSONB_EACH JSONB_OBJECT_KEYS JSON_OBJECT_KEYS JSONB_ARRAY_ELEMENTS JSONB_ARRAY_ELEMENTS_TEXT JSON_ARRAY_ELEMENTS JSON_ARRAY_ELEMENTS_TEXT"},
	{inOracle, "use JSON_PATH_EXISTS() in SQL Server 2022", "JSON_EXISTS"},
	{inPostgres, "use JSON_PATH_EXISTS() in SQL Server 2022", "JSONB_PATH_EXISTS JSONB_PATH_MATCH"},
	{inPostgres, hintJSONBuild, "JSON_BUILD_OBJECT JSONB_BUILD_OBJECT JSON_BUILD_ARRAY JSONB_BUILD_ARRAY TO_JSON TO_JSONB ROW_TO_JSON"},
	{inPostgres, hintJSONGroup, "JSON_AGG JSONB_AGG JSON_OBJECT_AGG JSONB_OBJECT_AGG"},
	{inSQLite, hintJSONGroup, "JSON_GROUP_ARRAY JSON_GROUP_OBJECT"},
	{inSnowflake, hintJSONGroup, "OBJECT_AGG"},

	// Arrays and maps.
	{inPostgres, hintArray, "ARRAY_LENGTH ARRAY_UPPER ARRAY_LOWER ARRAY_POSITION ARRAY_APPEND ARRAY_PREPEND ARRAY_CAT ARRAY_REMOVE ARRAY_TO_STRING CARDINALITY UNNEST"},
	{inSnowflake, hintArray, "ARRAY_SIZE ARRAY_CONTAINS ARRAY_TO_STRING ARRAY_CAT ARRAY_APPEND OBJECT_KEYS"},
	{inClickHouse, hintArray, "ARRAY ARRAYMAP ARRAYFILTER ARRAYSORT ARRAYSUM ARRAYCONCAT ARRAYELEMENT ARRAYEXISTS ARRAYDISTINCT ARRAYSTRINGCONCAT ARRAYENUMERATE HAS HASANY HASALL MAP MAPKEYS MAPVALUES TUPLE TUPLEELEMENT"},

	// Session and server.
	{inMySQL, hintSession, "CONNECTION_ID"},
	{inPostgres, hintSession, "PG_BACKEND_PID"},
	{inMySQL, hintLock, "GET_LOCK RELEASE_LOCK RELEASE_ALL_LOCKS IS_FREE_LOCK IS_USED_LOCK"},
	{inPostgres, hintLock, "PG_ADVISORY_LOCK PG_ADVISORY_UNLOCK PG_ADVISORY_XACT_LOCK PG_TRY_ADVISORY_LOCK PG_TRY_ADVISORY_XACT_LOCK"},
	{inMySQL | inClickHouse, hintSleep, "SLEEP"},
	{inPostgres, hintSleep, "PG_SLEEP"},
	{inMySQL, hintNone, "BENCHMARK NAME_CONST LOAD_FILE"},
	{inMySQL, hintRows, "FOUND_ROWS ROW_COUNT"},
	{inSQLite, hintRows, "CHANGES TOTAL_CHANGES"},
	{inSQLite, hintIdentity, "LAST_INSERT_ROWID"},
	{inPostgres | inSnowflake, hintSchema, "CURRENT_SCHEMA"},
	{inPostgres | inMySQL | inClickHouse, hintVersion, "VERSION"},
	{inSQLite, hintVersion, "SQLITE_VERSION"},
	{inSnowflake, hintVersion, "CURRENT_VERSION"},
	{inPostgres, hintSetting, "CURRENT_SETTING SET_CONFIG"},
	{inOracle, hintSetting, "SYS_CONTEXT USERENV"},
	{inClickHouse, "use HOST_NAME() or SERVERPROPERTY('MachineName')", "HOSTNAME"},
	{inPostgres, "use the KILL statement", "PG_CANCEL_BACKEND PG_TERMINATE_BACKEND"},
	{inPostgres, "use sp_spaceused", "PG_RELATION_SIZE PG_TABLE_SIZE PG_TOTAL_RELATION_SIZE PG_INDEXES_SIZE PG_DATABASE_SIZE PG_SIZE_PRETTY"},
	{inPostgres, "use OBJECT_DEFINITION()", "PG_GET_VIEWDEF PG_GET_FUNCTIONDEF PG_GET_CONSTRAINTDEF PG_GET_INDEXDEF"},
	{inPostgres, "SQL Server has no LISTEN and NOTIFY; use Service Broker", "PG_NOTIFY"},
	{inPostgres, "use sys.extended_properties", "OBJ_DESCRIPTION COL_DESCRIPTION"},
	{inPostgres, "use CURRENT_TRANSACTION_ID()", "TXID_CURRENT PG_CURRENT_XACT_ID"},
	{inSnowflake, "query the target's catalog", "GET_DDL SYSTEM$CLUSTERING_INFORMATION SYSTEM$TYPEOF"},
	{inMySQL, hintSequence, "NEXTVAL LASTVAL SETVAL"},
	{inMySQL, hintAddress, "INET_ATON INET_NTOA INET6_ATON INET6_NTOA IS_IPV4 IS_IPV6"},
	{inClickHouse, hintAddress, "IPV4STRINGTONUM IPV4NUMTOSTRING TOIPV4 TOIPV6"},

	{inPostgres | inMySQL | inSnowflake, hintGeometry, "ST_GEOMFROMTEXT ST_GEOGFROMTEXT ST_ASTEXT ST_ASGEOJSON ST_GEOMFROMGEOJSON ST_POINT ST_MAKEPOINT ST_X ST_Y ST_AREA ST_LENGTH ST_DISTANCE ST_DISTANCE_SPHERE ST_DWITHIN ST_CONTAINS ST_WITHIN ST_INTERSECTS ST_INTERSECTION ST_BUFFER ST_UNION ST_SRID ST_SETSRID ST_TRANSFORM"},
}

// missingCall is one name of missingInSQLServer for one group of sources.
type missingCall struct {
	from sources
	hint string
}

// missingIndex is missingInSQLServer by name. A name has a second entry where
// the hint depends on the source. It is built for the first call checked.
var missingIndex = sync.OnceValue(func() map[string][]missingCall {
	m := make(map[string][]missingCall, 700)
	for _, g := range missingInSQLServer {
		for _, name := range strings.Fields(g.names) {
			m[name] = append(m[name], missingCall{g.from, g.hint})
		}
	}
	return m
})

// gapSQLServerCall refuses a built-in function of the source that SQL Server
// does not have. name is in upper case.
func (w *hazardWalk) gapSQLServerCall(f *ast.FunctionCall, name string, pos models.Location) {
	if f.NameQuote != 0 {
		return
	}
	bit := sourceBit(w.from)
	for _, m := range missingIndex()[name] {
		if m.from&bit != 0 {
			w.refuseGap(f.Name+"()", m.hint, pos)
			return
		}
	}
}

// adaptSQLServerCall writes a built-in function of the source as the SQL
// Server expression with the same result. It returns f unchanged where there
// is none. The caller has excluded quoted names.
func (w *hazardWalk) adaptSQLServerCall(f *ast.FunctionCall, name string) ast.Expression {
	bit := sourceBit(w.from)
	args := f.Arguments
	if bit == 0 || len(f.WithinGroup) > 0 || len(f.OrderBy) > 0 || f.Filter != nil {
		return f
	}
	if to := sampleNames[name]; to != "" && len(args) == 1 && bit&(inPostgres|inMySQL|inOracle|inSnowflake) != 0 {
		f.Name = to
		return f
	}
	if len(args) == 1 && bit&(inPostgres|inSnowflake) != 0 {
		// The sample value, NULL for one row. Oracle returns 0 for one row,
		// and MySQL computes the population value (population_aggregates.go).
		switch name {
		case "STDDEV":
			f.Name = "STDEV"
			return f
		case "VARIANCE":
			f.Name = "VAR"
			return f
		}
	}
	if f.Over != nil || f.Distinct {
		return f
	}
	call := func(name string, args ...ast.Expression) ast.Expression {
		return &ast.FunctionCall{Name: name, Arguments: args, Pos: f.Pos}
	}
	part := func(unit string) ast.Expression { return call("DATEPART", &ast.Identifier{Name: unit}, args[0]) }
	switch len(args) {
	case 0:
		switch {
		case name == "CURDATE" && bit == inMySQL, name == "TODAY" && bit == inClickHouse:
			return &ast.CastExpression{Expr: call("GETDATE"), Type: "DATE"}
		case name == "GEN_RANDOM_UUID" && bit == inPostgres, name == "GENERATEUUIDV4" && bit == inClickHouse:
			return call("NEWID")
		}
	case 1:
		switch name {
		case "CEIL":
			return call("CEILING", args[0])
		case "LN":
			return call("LOG", args[0])
		case "LOG":
			// PostgreSQL and SQLite: base 10. SQL Server: base e.
			if bit&(inPostgres|inSQLite) != 0 {
				return call("LOG10", args[0])
			}
		case "LOG2":
			if bit&(inMySQL|inSQLite|inClickHouse) != 0 {
				return call("LOG", args[0], intLiteral("2"))
			}
		case "TRUNC":
			// Oracle, Snowflake and ClickHouse truncate dates too.
			if bit&(inPostgres|inSQLite) != 0 {
				return call("ROUND", args[0], intLiteral("0"), intLiteral("1"))
			}
		case "LAST_DAY":
			if bit&(inMySQL|inSnowflake) != 0 {
				return call("EOMONTH", args[0])
			}
		case "UCASE", "LCASE":
			if bit == inMySQL {
				return call(map[string]string{"UCASE": "UPPER", "LCASE": "LOWER"}[name], args[0])
			}
		case "DAYOFMONTH":
			if bit&(inMySQL|inSnowflake) != 0 {
				return call("DAY", args[0])
			}
		case "HOUR", "MINUTE", "SECOND", "QUARTER", "DAYOFYEAR":
			if bit&(inMySQL|inSnowflake) != 0 {
				return part(strings.ToLower(name))
			}
		case "MICROSECOND":
			if bit == inMySQL {
				return part("microsecond")
			}
		case "TOYEAR", "TOMONTH", "TODAYOFMONTH":
			if bit == inClickHouse {
				return call(map[string]string{"TOYEAR": "YEAR", "TOMONTH": "MONTH", "TODAYOFMONTH": "DAY"}[name], args[0])
			}
		case "TOHOUR", "TOMINUTE", "TOSECOND", "TOQUARTER", "TODAYOFYEAR":
			if bit == inClickHouse {
				return part(strings.ToLower(name[2:]))
			}
		case "TODATE":
			if bit == inClickHouse {
				return &ast.CastExpression{Expr: args[0], Type: "DATE"}
			}
		case "UNIQEXACT":
			if bit == inClickHouse {
				return &ast.FunctionCall{Name: "COUNT", Arguments: args, Distinct: true, Pos: f.Pos}
			}
		case "CHR":
			if bit == inPostgres && countLiteral(args[0]) && !isNumber(args[0], "0") {
				return call("NCHAR", args[0])
			}
		case "BTRIM":
			if bit == inPostgres {
				return call("TRIM", args[0])
			}
		}
	case 2:
		switch name {
		case "LOG":
			if bit != inClickHouse {
				// SQL Server takes the base last.
				return call("LOG", args[1], args[0])
			}
		case "POW", "POWER":
			// They compute in floating point; SQL Server's POWER returns the
			// type of its first argument, so POWER(2, -1) is 0 there.
			if bit&(inMySQL|inSQLite|inSnowflake|inClickHouse) != 0 {
				return call("POWER", &ast.CastExpression{Expr: args[0], Type: "FLOAT"}, args[1])
			}
		case "ATAN2":
			return call("ATN2", args[0], args[1])
		case "TRUNC":
			if bit == inPostgres {
				return call("ROUND", args[0], args[1], intLiteral("1"))
			}
		case "TRUNCATE":
			// On a FLOAT, ROUND(-0.6, 2, 1) is -0.59: SQL Server is exact
			// there only without decimals. The column's type is not known.
			if bit == inMySQL && noDecimals(args[1]) {
				return call("ROUND", args[0], args[1], intLiteral("1"))
			}
		case "INSTR", "STRPOS":
			// An empty string is found at 1 in the source and at 0 in SQL Server.
			if (name == "STRPOS") == (bit == inPostgres) && bit&(inPostgres|inMySQL|inOracle|inSQLite) != 0 && nonEmptyString(args[1]) {
				return call("CHARINDEX", args[1], args[0])
			}
		case "LOCATE":
			if bit == inMySQL && nonEmptyString(args[0]) {
				return call("CHARINDEX", args[0], args[1])
			}
		}
	case 3:
		// Before the first character MySQL finds nothing, and SQL Server
		// starts at the first.
		if name == "LOCATE" && bit == inMySQL && nonEmptyString(args[0]) && countLiteral(args[2]) && !isNumber(args[2], "0") {
			return call("CHARINDEX", args...)
		}
	}
	return f
}

// noDecimals reports a literal digit count of zero or less.
func noDecimals(e ast.Expression) bool {
	if u, ok := e.(*ast.UnaryExpression); ok {
		return u.Operator == ast.Minus && countLiteral(u.Expr)
	}
	return isNumber(e, "0") || negativeNumber(e)
}

// sampleNames are the standard statistical aggregates by their SQL Server names.
var sampleNames = map[string]string{
	"STDDEV_POP": "STDEVP", "STDDEV_SAMP": "STDEV", "VAR_POP": "VARP", "VAR_SAMP": "VAR",
	"VARIANCE_POP": "VARP", "VARIANCE_SAMP": "VAR",
}
