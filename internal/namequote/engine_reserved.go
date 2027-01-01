// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package namequote

import (
	"strings"
	"sync"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The lists below hold the words each database engine refuses as a bare
// column, table or alias name (taken from the engine's own documentation of
// reserved words). The parser's keyword tables describe what the parser
// treats specially, not what the engine reserves, so a name the source
// delimited ("window" in PostgreSQL, [Open] in SQL Server, "DATE" in Oracle)
// must be checked against these lists: dropping its delimiters would make the
// formatted statement invalid in the engine.

const pgReservedWords = `ALL ANALYSE ANALYZE AND ANY ARRAY AS ASC ASYMMETRIC AUTHORIZATION BINARY BOTH CASE CAST
CHECK COLLATE COLLATION COLUMN CONCURRENTLY CONSTRAINT CREATE CROSS CURRENT_CATALOG CURRENT_DATE CURRENT_ROLE
CURRENT_SCHEMA CURRENT_TIME CURRENT_TIMESTAMP CURRENT_USER DEFAULT DEFERRABLE DESC DISTINCT DO ELSE END EXCEPT
FALSE FETCH FOR FOREIGN FREEZE FROM FULL GRANT GROUP HAVING ILIKE IN INITIALLY INNER INTERSECT INTO IS ISNULL
JOIN LATERAL LEADING LEFT LIKE LIMIT LOCALTIME LOCALTIMESTAMP NATURAL NOT NOTNULL NULL OFFSET ON ONLY OR ORDER
OUTER OVERLAPS PLACING PRIMARY REFERENCES RETURNING RIGHT SELECT SESSION_USER SIMILAR SOME SYMMETRIC SYSTEM_USER
TABLE TABLESAMPLE THEN TO TRAILING TRUE UNION UNIQUE USER USING VARIADIC VERBOSE WHEN WHERE WINDOW WITH`

const redshiftExtraReservedWords = `AES128 AES256 ALLOWOVERWRITE BACKUP BLANKSASNULL BYTEDICT BZIP2 CREDENTIALS DEFLATE DELTA
DELTA32K DISABLE EMPTYASNULL ENABLE ENCODE ENCRYPT ENCRYPTION EXPLICIT GLOBALDICT256 GLOBALDICT64K GZIP IDENTITY
IGNORE LUN LUNS LZO LZOP MINUS MOSTLY16 MOSTLY32 MOSTLY8 NEW NULLS OFF OFFLINE OLD OPEN PARALLEL PARTITION PERCENT
PERMISSIONS PIVOT RAW READRATIO RECOVER REJECTLOG RESORT RESPECT RESTORE SNAPSHOT SYSDATE SYSTEM TAG TDES
TEXT255 TEXT32K TIMESTAMP TOP TRUNCATECOLUMNS UNPIVOT WALLET WITHOUT`

const mysqlReservedWords = `ACCESSIBLE ADD ALL ALTER ANALYZE AND AS ASC ASENSITIVE BEFORE BETWEEN BIGINT BINARY BLOB BOTH BY CALL
CASCADE CASE CHANGE CHAR CHARACTER CHECK COLLATE COLUMN CONDITION CONSTRAINT CONTINUE CONVERT CREATE CROSS CUBE
CUME_DIST CURRENT_DATE CURRENT_TIME CURRENT_TIMESTAMP CURRENT_USER CURSOR DATABASE DATABASES DAY_HOUR
DAY_MICROSECOND DAY_MINUTE DAY_SECOND DEC DECIMAL DECLARE DEFAULT DELAYED DELETE DENSE_RANK DESC DESCRIBE
DETERMINISTIC DISTINCT DISTINCTROW DIV DOUBLE DROP DUAL EACH ELSE ELSEIF EMPTY ENCLOSED ESCAPED EXCEPT EXISTS EXIT
EXPLAIN FALSE FETCH FIRST_VALUE FLOAT FLOAT4 FLOAT8 FOR FORCE FOREIGN FROM FULLTEXT FUNCTION GENERATED GET GRANT
GROUP GROUPING GROUPS HAVING HIGH_PRIORITY HOUR_MICROSECOND HOUR_MINUTE HOUR_SECOND IF IGNORE IN INDEX INFILE
INNER INOUT INSENSITIVE INSERT INT INT1 INT2 INT3 INT4 INT8 INTEGER INTERSECT INTERVAL INTO IO_AFTER_GTIDS
IO_BEFORE_GTIDS IS ITERATE JOIN JSON_TABLE KEY KEYS KILL LAG LAST_VALUE LATERAL LEAD LEADING LEAVE LEFT LIKE LIMIT
LINEAR LINES LOAD LOCALTIME LOCALTIMESTAMP LOCK LONG LONGBLOB LONGTEXT LOOP LOW_PRIORITY MASTER_BIND
MASTER_SSL_VERIFY_SERVER_CERT MATCH MAXVALUE MEDIUMBLOB MEDIUMINT MEDIUMTEXT MIDDLEINT MINUTE_MICROSECOND
MINUTE_SECOND MOD MODIFIES NATURAL NOT NO_WRITE_TO_BINLOG NTH_VALUE NTILE NULL NUMERIC OF ON OPTIMIZE
OPTIMIZER_COSTS OPTION OPTIONALLY OR ORDER OUT OUTER OUTFILE OVER PARTITION PERCENT_RANK PRECISION PRIMARY
PROCEDURE PURGE QUALIFY RANGE RANK READ READS READ_WRITE REAL RECURSIVE REFERENCES REGEXP RELEASE RENAME REPEAT REPLACE
REQUIRE RESIGNAL RESTRICT RETURN REVOKE RIGHT RLIKE ROW ROWS ROW_NUMBER SCHEMA SCHEMAS SECOND_MICROSECOND SELECT
SENSITIVE SEPARATOR SET SHOW SIGNAL SMALLINT SPATIAL SPECIFIC SQL SQLEXCEPTION SQLSTATE SQLWARNING SQL_BIG_RESULT
SQL_BUFFER_RESULT SQL_CALC_FOUND_ROWS SQL_NO_CACHE SQL_SMALL_RESULT SSL STARTING STORED STRAIGHT_JOIN SYSTEM TABLE TERMINATED THEN TINYBLOB
TINYINT TINYTEXT TO TRAILING TRIGGER TRUE UNDO UNION UNIQUE UNLOCK UNSIGNED UPDATE USAGE USE USING UTC_DATE
UTC_TIME UTC_TIMESTAMP VALUES VARBINARY VARCHAR VARCHARACTER VARYING VIRTUAL WHEN WHERE WHILE WINDOW WITH WRITE
XOR YEAR_MONTH ZEROFILL`

const mariadbExtraReservedWords = `DELETE_DOMAIN_ID DO_DOMAIN_IDS IGNORE_DOMAIN_IDS MASTER_DEMOTE_TO_REPLICA
MASTER_DEMOTE_TO_SLAVE OFFSET PAGE_CHECKSUM PARSE_VCOL_EXPR PORTION REF_SYSTEM_ID RETURNING SQL_AFTER_GTIDS
SQL_BEFORE_GTIDS SQL_CACHE STATS_AUTO_RECALC STATS_PERSISTENT STATS_SAMPLE_PAGES VECTOR`

const sqlServerReservedWords = `ADD ALL ALTER AND ANY AS ASC AUTHORIZATION BACKUP BEGIN BETWEEN BREAK BROWSE BULK BY CASCADE
CASE CHECK CHECKPOINT CLOSE CLUSTERED COALESCE COLLATE COLUMN COMMIT COMPUTE CONSTRAINT CONTAINS CONTAINSTABLE
CONTINUE CONVERT CREATE CROSS CURRENT CURRENT_DATE CURRENT_TIME CURRENT_TIMESTAMP CURRENT_USER CURSOR DATABASE
DBCC DEALLOCATE DECLARE DEFAULT DELETE DENY DESC DISK DISTINCT DISTRIBUTED DOUBLE DROP DUMP ELSE END ERRLVL ESCAPE
EXCEPT EXEC EXECUTE EXISTS EXIT EXTERNAL FETCH FILE FILLFACTOR FOR FOREIGN FREETEXT FREETEXTTABLE FROM FULL
FUNCTION GOTO GRANT GROUP HAVING HOLDLOCK IDENTITY IDENTITY_INSERT IDENTITYCOL IF IN INDEX INNER INSERT INTERSECT
INTO IS JOIN KEY KILL LEFT LIKE LINENO LOAD MERGE NATIONAL NOCHECK NONCLUSTERED NOT NULL NULLIF OF OFF OFFSETS ON
OPEN OPENDATASOURCE OPENQUERY OPENROWSET OPENXML OPTION OR ORDER OUTER OVER PERCENT PIVOT PLAN PRECISION PRIMARY
PRINT PROC PROCEDURE PUBLIC RAISERROR READ READTEXT RECONFIGURE REFERENCES REPLICATION RESTORE RESTRICT RETURN
REVERT REVOKE RIGHT ROLLBACK ROWCOUNT ROWGUIDCOL RULE SAVE SCHEMA SECURITYAUDIT SELECT SEMANTICKEYPHRASETABLE
SEMANTICSIMILARITYDETAILSTABLE SEMANTICSIMILARITYTABLE SESSION_USER SET SETUSER SHUTDOWN SOME STATISTICS
SYSTEM_USER TABLE TABLESAMPLE TEXTSIZE THEN TO TOP TRAN TRANSACTION TRIGGER TRUNCATE TRY_CONVERT TSEQUAL UNION
UNIQUE UNPIVOT UPDATE UPDATETEXT USE USER VALUES VARYING VIEW WAITFOR WHEN WHERE WHILE WITH WITHIN WRITETEXT`

const oracleReservedWords = `ACCESS ADD ALL ALTER AND ANY AS ASC AUDIT BETWEEN BY CHAR CHECK CLUSTER COLUMN COLUMN_VALUE COMMENT
COMPRESS CONNECT CREATE CURRENT DATE DECIMAL DEFAULT DELETE DESC DISTINCT DROP ELSE EXCLUSIVE EXISTS FILE FLOAT
FOR FROM GRANT GROUP HAVING IDENTIFIED IMMEDIATE IN INCREMENT INDEX INITIAL INSERT INTEGER INTERSECT INTO IS LEVEL
LIKE LOCK LONG MAXEXTENTS MINUS MLSLABEL MODE MODIFY NESTED_TABLE_ID NOAUDIT NOCOMPRESS NOT NOWAIT NULL NUMBER OF
OFFLINE ON ONLINE OPTION OR ORDER PCTFREE PRIOR PUBLIC RAW RENAME RESOURCE REVOKE ROW ROWID ROWNUM ROWS SELECT
SESSION SET SHARE SIZE SMALLINT START SUCCESSFUL SYNONYM SYSDATE TABLE THEN TO TRIGGER UID UNION UNIQUE UPDATE
USER VALIDATE VALUES VARCHAR VARCHAR2 VIEW WHENEVER WHERE WITH`

const sqliteReservedWords = `ALL ALTER AND AS AUTOINCREMENT BETWEEN CASE CHECK COLLATE COMMIT CONSTRAINT CREATE CROSS DEFAULT
DEFERRABLE DELETE DISTINCT DROP ELSE ESCAPE EXCEPT EXISTS FILTER FOREIGN FROM FULL GLOB GROUP HAVING IN INDEX
INDEXED INNER INSERT INTERSECT INTO IS ISNULL JOIN LEFT LIMIT NATURAL NOT NOTHING NOTNULL NULL ON OR ORDER OUTER
OVER PRIMARY RAISE REFERENCES REGEXP RETURNING RIGHT SELECT SET TABLE THEN TO TRANSACTION UNION UNIQUE UPDATE USING
VALUES WHEN WHERE WINDOW`

const snowflakeReservedWords = `ACCOUNT ALL ALTER AND ANY AS BETWEEN BY CASE CAST CHECK COLUMN CONNECT CONNECTION CONSTRAINT
CREATE CROSS CURRENT CURRENT_DATE CURRENT_TIME CURRENT_TIMESTAMP CURRENT_USER DATABASE DELETE DISTINCT DROP ELSE
EXISTS FALSE FOLLOWING FOR FROM FULL GRANT GROUP GSCLUSTER HAVING ILIKE IN INCREMENT INNER INSERT INTERSECT INTO IS
ISSUE JOIN LATERAL LEFT LIKE LOCALTIME LOCALTIMESTAMP MINUS NATURAL NOT NULL OF ON OR ORDER ORGANIZATION QUALIFY
REGEXP REVOKE RIGHT RLIKE ROW ROWS SAMPLE SCHEMA SELECT SET SOME START TABLE TABLESAMPLE THEN TO TRIGGER TRUE
TRY_CAST UNION UNIQUE UPDATE USING VALUES VIEW WHEN WHENEVER WHERE WITH`

const bigQueryReservedWords = `ALL AND ANY ARRAY AS ASC ASSERT_ROWS_MODIFIED AT BETWEEN BY CASE CAST COLLATE CONTAINS CREATE
CROSS CUBE CURRENT DEFAULT DEFINE DESC DISTINCT ELSE END ENUM ESCAPE EXCEPT EXCLUDE EXISTS EXTRACT FALSE FETCH
FOLLOWING FOR FROM FULL GROUP GROUPING GROUPS HASH HAVING IF IGNORE IN INNER INTERSECT INTERVAL INTO IS JOIN
LATERAL LEFT LIKE LIMIT LOOKUP MERGE NATURAL NEW NO NOT NULL NULLS OF ON OR ORDER OUTER OVER PARTITION PRECEDING
PROTO QUALIFY RANGE RECURSIVE RESPECT RIGHT ROLLUP ROWS SELECT SET SOME STRUCT TABLESAMPLE THEN TO TREAT TRUE
UNBOUNDED UNION UNNEST USING WHEN WHERE WINDOW WITH WITHIN`

// DuckDB's reserved and type_function words (duckdb_keywords(), 2.0): neither
// can be a bare column name.
const duckDBReservedWords = `ALL ANALYSE ANALYZE AND ANTI ANY ARRAY AS ASC ASOF ASYMMETRIC AUTHORIZATION BINARY BOTH CASE
CAST CHECK COLLATE COLLATION COLUMN CONCURRENTLY CONSTRAINT CREATE CROSS DEFAULT DEFERRABLE DESC DESCRIBE DISTINCT DO
ELSE END EXCEPT FALSE FETCH FOR FOREIGN FREEZE FROM FULL GLOB GROUP HAVING ILIKE IN INITIALLY INNER INTERSECT INTO IS
ISNULL JOIN LAMBDA LATERAL LEADING LEFT LIKE LIMIT NATURAL NOT NOTNULL NULL OFFSET ON ONLY OR ORDER OUTER OVERLAPS
PIVOT PIVOT_LONGER PIVOT_WIDER PLACING POSITIONAL PRIMARY QUALIFY REFERENCES RETURNING RIGHT SELECT SEMI SHOW SIMILAR
SOME SUMMARIZE SYMMETRIC TABLE TABLESAMPLE THEN TO TRAILING TRUE UNION UNIQUE UNPIVOT USING VARIADIC VERBOSE WHEN
WHERE WINDOW WITH`

// clickHouseReservedWords are not reserved words: ClickHouse takes any word as a
// column. At the start of a table element or as an implicit alias these
// words can instead introduce an index, projection, modifier or join.
const clickHouseReservedWords = `INDEX PROJECTION CONSTRAINT SETTINGS SHUFFLE STREAM WINDOW
GLOBAL LOCAL ANY ALL ASOF SEMI ANTI PASTE FINAL SAMPLE FORMAT ARRAY PREWHERE QUALIFY`

// maxEngineReservedLen is the length of the longest word in the lists above
// (SEMANTICSIMILARITYDETAILSTABLE); longer names are never reserved.
const maxEngineReservedLen = 30

// wordFilterBits is the size in bits of a wordSet's prefilter.
const wordFilterBits = 4096

// wordKey is a reserved word, upper case, padded with zero bytes. Keys hold
// no pointers, so a built set adds nothing for the garbage collector to scan.
type wordKey [maxEngineReservedLen]byte

// wordSet is one engine's reserved words. filter is a two-probe Bloom filter
// over the same words: a name whose probes are not both set is not in words,
// so most names (which are not reserved) skip the map lookup. With about 250
// words in 4096 bits about 1% of other names still reach the map, which
// decides membership exactly. It never rejects a listed word (see
// wordHashStep).
type wordSet struct {
	words  map[wordKey]struct{}
	filter [wordFilterBits / 64]uint64
}

// wordHashStep advances the hash the filter is built and probed with: FNV-1a
// over the upper-case bytes, as IsEngineReserved computes it while folding the
// name.
func wordHashStep(h uint32, c byte) uint32 { return (h ^ uint32(c)) * 16777619 }

const wordHashInit uint32 = 2166136261

func (s *wordSet) mayContain(h uint32) bool {
	a, b := h%wordFilterBits, (h>>16)%wordFilterBits
	return s.filter[a/64]&(1<<(a%64)) != 0 && s.filter[b/64]&(1<<(b%64)) != 0
}

func newWordSet(lists ...string) *wordSet {
	n := 0
	for _, list := range lists {
		n += len(strings.Fields(list))
	}
	s := &wordSet{words: make(map[wordKey]struct{}, n)}
	for _, list := range lists {
		for _, w := range strings.Fields(list) {
			var k wordKey
			copy(k[:], w)
			s.words[k] = struct{}{}
			h := wordHashInit
			for i := 0; i < len(w); i++ {
				h = wordHashStep(h, w[i])
			}
			a, b := h%wordFilterBits, (h>>16)%wordFilterBits
			s.filter[a/64] |= 1 << (a % 64)
			s.filter[b/64] |= 1 << (b % 64)
		}
	}
	return s
}

// engineSet names one engine's reserved-word set.
type engineSet uint8

const (
	pgSet engineSet = iota
	redshiftSet
	mysqlSet
	mariadbSet
	sqlServerSet
	oracleSet
	sqliteSet
	snowflakeSet
	bigQuerySet
	clickHouseSet
	duckDBSet
	numEngineSets
)

// engineSetLists are the word lists each set is built from.
var engineSetLists = [numEngineSets][]string{
	pgSet:         {pgReservedWords},
	redshiftSet:   {pgReservedWords, redshiftExtraReservedWords},
	mysqlSet:      {mysqlReservedWords},
	mariadbSet:    {mysqlReservedWords, mariadbExtraReservedWords},
	sqlServerSet:  {sqlServerReservedWords},
	oracleSet:     {oracleReservedWords},
	sqliteSet:     {sqliteReservedWords},
	snowflakeSet:  {snowflakeReservedWords},
	bigQuerySet:   {bigQueryReservedWords},
	clickHouseSet: {clickHouseReservedWords},
	duckDBSet:     {duckDBReservedWords},
}

// engineSets holds each engine's set, built on first use: most programs
// never ask whether a name is reserved, and a set built at package
// initialisation would stay live (and be marked by every GC cycle) in every
// program that imports the formatter or the parser.
var engineSets [numEngineSets]struct {
	once sync.Once
	set  *wordSet
}

// engineWords returns the set e, building it on first use.
func engineWords(e engineSet) *wordSet {
	s := &engineSets[e]
	s.once.Do(func() { s.set = newWordSet(engineSetLists[e]...) })
	return s.set
}

// Engine names the engine whose reserved words decide which names stay
// delimited. The zero value reserves nothing. It is one byte, so the parser
// can hold it.
type Engine uint8

// EngineOf returns the engine of dialect d. Generic and unknown dialects use
// PostgreSQL's, the strictest standard SQL flavour.
// The result is never the zero Engine.
func EngineOf(d keywords.SQLDialect) Engine {
	e := pgSet
	switch d {
	case keywords.DialectMySQL:
		e = mysqlSet
	case keywords.DialectMariaDB:
		e = mariadbSet
	case keywords.DialectSQLServer:
		e = sqlServerSet
	case keywords.DialectOracle:
		e = oracleSet
	case keywords.DialectSQLite:
		e = sqliteSet
	case keywords.DialectSnowflake:
		e = snowflakeSet
	case keywords.DialectBigQuery:
		e = bigQuerySet
	case keywords.DialectRedshift:
		e = redshiftSet
	case keywords.DialectClickHouse:
		e = clickHouseSet
	case keywords.DialectDuckDB:
		e = duckDBSet
	}
	return Engine(e) + 1
}

// words returns the reserved words of e, nil for the zero Engine.
func (e Engine) words() *wordSet {
	if e == 0 {
		return nil
	}
	return engineWords(engineSet(e - 1))
}

// NeedsDelimiters reports whether e refuses name, made of the characters of a
// bare name, unless it is delimited: a reserved word (IsEngineReserved), or in
// Oracle a name that does not start with a letter.
func (e Engine) NeedsDelimiters(name string) bool {
	return e.reserves(name) || e == Engine(oracleSet)+1 && name != "" && name[0] == '_'
}

// IsEngineReserved reports whether name, ignoring ASCII case, is a word the
// dialect's engine refuses as a bare name. It does not allocate.
func IsEngineReserved(name string, d keywords.SQLDialect) bool {
	return EngineOf(d).reserves(name)
}

// IsReservedSomewhere reports whether PostgreSQL, MySQL, SQL Server or Oracle
// refuses name as a bare name.
func IsReservedSomewhere(name string) bool {
	for _, set := range [...]engineSet{pgSet, mysqlSet, sqlServerSet, oracleSet} {
		if Engine(set + 1).reserves(name) {
			return true
		}
	}
	return false
}

func (e Engine) reserves(name string) bool {
	if e == 0 || len(name) < 2 || len(name) > maxEngineReservedLen {
		return false
	}
	set := e.words()
	var up wordKey
	h := wordHashInit
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z':
			c -= 'a' - 'A'
		case c >= 'A' && c <= 'Z', c == '_', c >= '0' && c <= '9':
		default:
			return false
		}
		up[i] = c
		h = wordHashStep(h, c)
	}
	if !set.mayContain(h) {
		return false
	}
	// up is zero past the name, as the keys are past their words, and a name
	// holds no zero byte, so the lookup is exact.
	_, ok := set.words[up]
	return ok
}
