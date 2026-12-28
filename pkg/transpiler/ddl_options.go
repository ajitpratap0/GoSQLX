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

package transpiler

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The tables below say which target engines accept a CREATE TABLE, CREATE
// INDEX or ALTER TABLE option with the meaning it has in the source (#1041
// follow-up). The parsers accept most options under every dialect for parity
// with v1.18, so the target re-parse lets them through; without these tables
// the option was copied and the target engine rejected it, or (MariaDB
// TABLESPACE) silently ignored it. Every row was run on the live engines:
// PostgreSQL 17, MySQL 8.4, MariaDB 11.8, SQL Server, Oracle 23ai (Oracle 19c
// is the supported target), ClickHouse and SQLite 3.54.
//
// The tables fail closed: an option with no row is refused for every checked
// target (checksTarget). The source dialect itself is never checked (from ==
// to); BigQuery, Redshift and generic get no target check at all
// (hazardKnown); and Snowflake, which has no live engine here (#1044), is
// walked for the other hazards but never refused by these tables.

// checksTarget reports whether the option and table-kind tables apply to
// the target: every engine with a live check here.
func (w *hazardWalk) checksTarget() bool { return hazardKnown(w.to) && w.to != dSnowflake }

// optionRule is one option's support: the targets that accept it and, when
// only some values are accepted, the check of the value for a target.
type optionRule struct {
	accepts []keywords.SQLDialect
	// value reports whether target accepts the (upper-cased) value; nil
	// accepts every value.
	value func(to keywords.SQLDialect, v string) bool
	hint  string
}

func (r optionRule) allows(to keywords.SQLDialect, v string) bool {
	if !slices.Contains(r.accepts, to) {
		return false
	}
	return r.value == nil || r.value(to, strings.ToUpper(strings.TrimSpace(v)))
}

var (
	onlyMySQLFamily = []keywords.SQLDialect{dMySQL, dMariaDB}
	onlyOracle      = []keywords.SQLDialect{dOracle}
	onlyPostgres    = []keywords.SQLDialect{dPostgres}
	onlySQLServer   = []keywords.SQLDialect{dSQLServer}
	onlySQLite      = []keywords.SQLDialect{dSQLite}
	onlyMariaDB     = []keywords.SQLDialect{dMariaDB}
	onlyMySQL       = []keywords.SQLDialect{dMySQL}
	// nowhereChecked marks options of an engine with no live check here
	// (Snowflake, Redshift): every checked target refuses them.
	nowhereChecked []keywords.SQLDialect
)

func onlyIn(accepts []keywords.SQLDialect) optionRule { return optionRule{accepts: accepts} }

func ruleHint(accepts []keywords.SQLDialect, hint string) optionRule {
	return optionRule{accepts: accepts, hint: hint}
}

// The value checks below are switches rather than tables so that they add
// no heap the garbage collector must mark.

// engineValues reports whether target accepts storage engine v. The engines
// are those a default server loads: MySQL 8.4 has no Aria, MariaDB 11.8
// loads no ARCHIVE or BLACKHOLE. ClickHouse takes the engines that need no
// further clause (a generic source; MySQL and MariaDB sources are refused by
// hzTableOptions and ClickHouse sources by hzCHTableOpts).
func engineValues(to keywords.SQLDialect, v string) bool {
	switch to {
	case dMySQL:
		switch v {
		case "INNODB", "MYISAM", "MEMORY", "HEAP", "ARCHIVE", "BLACKHOLE", "MRG_MYISAM", "MERGE", "CSV":
			return true
		}
	case dMariaDB:
		switch v {
		case "INNODB", "MYISAM", "MEMORY", "HEAP", "MRG_MYISAM", "MERGE", "CSV", "ARIA":
			return true
		}
	case dClickHouse:
		switch v {
		case "MEMORY", "LOG", "TINYLOG", "STRIPELOG":
			return true
		}
	}
	return false
}

// rowFormatValues reports whether target accepts ROW_FORMAT=v.
// ROW_FORMAT=PAGE is Aria's (MariaDB); MySQL 8.4 has no such format.
func rowFormatValues(to keywords.SQLDialect, v string) bool {
	switch to {
	case dMySQL, dMariaDB:
		switch v {
		case "DEFAULT", "DYNAMIC", "FIXED", "COMPRESSED", "REDUNDANT", "COMPACT":
			return true
		case "PAGE":
			return to == dMariaDB
		}
	}
	return false
}

// algorithmValues reports whether target accepts ALGORITHM=v.
// ALGORITHM=NOCOPY is MariaDB's (MySQL 8.4: ER 1800 unknown algorithm).
func algorithmValues(to keywords.SQLDialect, v string) bool {
	switch to {
	case dMySQL, dMariaDB:
		switch v {
		case "DEFAULT", "INPLACE", "COPY", "INSTANT":
			return true
		case "NOCOPY":
			return to == dMariaDB
		}
	}
	return false
}

// lockValues reports whether target accepts LOCK=v.
func lockValues(to keywords.SQLDialect, v string) bool {
	switch to {
	case dMySQL, dMariaDB:
		switch v {
		case "DEFAULT", "NONE", "SHARED", "EXCLUSIVE":
			return true
		}
	}
	return false
}

// MariaDB's UCA 14.0 and NOPAD collations are unknown to MySQL 8.4 (ER
// 1273); MariaDB 11.8 accepts MySQL's 0900 collations.
func collationValue(to keywords.SQLDialect, v string) bool {
	return to != dMySQL || !strings.Contains(v, "UCA1400") && !strings.Contains(v, "NOPAD")
}

// optionRules returns a table of option rules by TableOption.Name. The
// tables are built on first use: most programs never check a CREATE TABLE,
// CREATE INDEX or ALTER TABLE option, and tables built at package
// initialisation would stay live, and be marked by every garbage collection
// cycle, in every program that imports the transpiler.
type optionRules func() map[string]optionRule

// tableOptionRules are the CREATE TABLE options by TableOption.Name.
var tableOptionRules optionRules = sync.OnceValue(func() map[string]optionRule {
	return map[string]optionRule{
		// MySQL and MariaDB.
		"ENGINE":                {accepts: []keywords.SQLDialect{dMySQL, dMariaDB, dClickHouse}, value: engineValues},
		"DEFAULT CHARACTER SET": onlyIn(onlyMySQLFamily),
		"DEFAULT CHARSET":       onlyIn(onlyMySQLFamily),
		"CHARACTER SET":         onlyIn(onlyMySQLFamily),
		"CHARSET":               onlyIn(onlyMySQLFamily),
		"DEFAULT COLLATE":       {accepts: onlyMySQLFamily, value: collationValue},
		"COLLATE":               {accepts: onlyMySQLFamily, value: collationValue},
		"AUTO_INCREMENT":        onlyIn(onlyMySQLFamily),
		"COMMENT":               onlyIn(onlyMySQLFamily),
		"ROW_FORMAT":            {accepts: onlyMySQLFamily, value: rowFormatValues},
		"KEY_BLOCK_SIZE":        onlyIn(onlyMySQLFamily),
		"AVG_ROW_LENGTH":        onlyIn(onlyMySQLFamily),
		"MAX_ROWS":              onlyIn(onlyMySQLFamily),
		"MIN_ROWS":              onlyIn(onlyMySQLFamily),
		"PACK_KEYS":             onlyIn(onlyMySQLFamily),
		"CHECKSUM":              onlyIn(onlyMySQLFamily),
		"DELAY_KEY_WRITE":       onlyIn(onlyMySQLFamily),
		"STATS_PERSISTENT":      onlyIn(onlyMySQLFamily),
		"STATS_AUTO_RECALC":     onlyIn(onlyMySQLFamily),
		"STATS_SAMPLE_PAGES":    onlyIn(onlyMySQLFamily),
		"INSERT_METHOD":         onlyIn(onlyMySQLFamily),
		"DATA DIRECTORY":        onlyIn(onlyMySQLFamily),
		"INDEX DIRECTORY":       onlyIn(onlyMySQLFamily),
		// MySQL InnoDB page compression and encryption: MariaDB rejects both
		// (ER 1911) and writes PAGE_COMPRESSED / ENCRYPTED instead.
		"COMPRESSION": ruleHint(onlyMySQL, "MariaDB writes PAGE_COMPRESSED=1"),
		"ENCRYPTION":  ruleHint(onlyMySQL, "MariaDB writes ENCRYPTED=YES"),
		// MariaDB-only options: MySQL 8.4 rejects them as syntax errors.
		"PAGE_COMPRESSED":        onlyIn(onlyMariaDB),
		"PAGE_COMPRESSION_LEVEL": onlyIn(onlyMariaDB),
		"PAGE_CHECKSUM":          onlyIn(onlyMariaDB),
		"TRANSACTIONAL":          onlyIn(onlyMariaDB),
		"ENCRYPTED":              onlyIn(onlyMariaDB),
		"ENCRYPTION_KEY_ID":      onlyIn(onlyMariaDB),
		// A tablespace names a storage area of one server: PostgreSQL and
		// Oracle reject a name they do not have, MySQL needs an existing InnoDB
		// tablespace and MariaDB accepts and ignores any name.
		"TABLESPACE": ruleHint(nowhereChecked, "tablespace names belong to one server; MariaDB ignores TABLESPACE"),
		// PostgreSQL.
		"USING":          onlyIn(onlyPostgres), // table access method
		"WITHOUT OIDS":   onlyIn(onlyPostgres),
		"ON COMMIT DROP": onlyIn(onlyPostgres),
		// Temporary tables of PostgreSQL and Oracle.
		"ON COMMIT DELETE ROWS":   onlyIn([]keywords.SQLDialect{dPostgres, dOracle}),
		"ON COMMIT PRESERVE ROWS": onlyIn([]keywords.SQLDialect{dPostgres, dOracle}),
		// SQLite.
		"STRICT":        onlyIn(onlySQLite),
		"WITHOUT ROWID": onlyIn(onlySQLite),
		// SQL Server filegroups.
		"ON":            onlyIn(onlySQLServer),
		"TEXTIMAGE_ON":  onlyIn(onlySQLServer),
		"FILESTREAM_ON": onlyIn(onlySQLServer),
		// Oracle physical attributes and table properties.
		"PCTFREE":                       onlyIn(onlyOracle),
		"PCTUSED":                       onlyIn(onlyOracle),
		"INITRANS":                      onlyIn(onlyOracle),
		"MAXTRANS":                      onlyIn(onlyOracle),
		"PARALLEL":                      onlyIn(onlyOracle),
		"NOPARALLEL":                    onlyIn(onlyOracle),
		"LOGGING":                       onlyIn(onlyOracle),
		"NOLOGGING":                     onlyIn(onlyOracle),
		"COMPRESS":                      onlyIn(onlyOracle),
		"NOCOMPRESS":                    onlyIn(onlyOracle),
		"COMPRESS FOR":                  onlyIn(onlyOracle),
		"COMPRESS BASIC":                onlyIn(onlyOracle),
		"ROW STORE COMPRESS":            onlyIn(onlyOracle),
		"COLUMN STORE COMPRESS":         onlyIn(onlyOracle),
		"STORAGE":                       onlyIn(onlyOracle),
		"CACHE":                         onlyIn(onlyOracle),
		"NOCACHE":                       onlyIn(onlyOracle),
		"ROWDEPENDENCIES":               onlyIn(onlyOracle),
		"NOROWDEPENDENCIES":             onlyIn(onlyOracle),
		"MONITORING":                    onlyIn(onlyOracle),
		"NOMONITORING":                  onlyIn(onlyOracle),
		"ENABLE ROW MOVEMENT":           onlyIn(onlyOracle),
		"DISABLE ROW MOVEMENT":          onlyIn(onlyOracle),
		"SEGMENT CREATION IMMEDIATE":    onlyIn(onlyOracle),
		"SEGMENT CREATION DEFERRED":     onlyIn(onlyOracle),
		"ORGANIZATION HEAP":             onlyIn(onlyOracle),
		"ORGANIZATION INDEX":            onlyIn(onlyOracle),
		"ORGANIZATION EXTERNAL":         onlyIn(onlyOracle),
		"REJECT LIMIT":                  onlyIn(onlyOracle),
		"LOB":                           onlyIn(onlyOracle),
		"READ ONLY":                     onlyIn(onlyOracle),
		"READ WRITE":                    onlyIn(onlyOracle),
		"ON COMMIT DROP DEFINITION":     onlyIn(onlyOracle),
		"ON COMMIT PRESERVE DEFINITION": onlyIn(onlyOracle),
	}
})

// indexOptionRules are the trailing CREATE INDEX options by TableOption.Name.
// INVISIBLE, IGNORED and NOT IGNORED are translated first (translateIndexOption).
var indexOptionRules optionRules = sync.OnceValue(func() map[string]optionRule {
	return map[string]optionRule{
		"COMMENT":            onlyIn(onlyMySQLFamily),
		"USING":              onlyIn(onlyMySQLFamily), // USING BTREE | HASH after the columns
		"ALGORITHM":          {accepts: onlyMySQLFamily, value: algorithmValues},
		"LOCK":               {accepts: onlyMySQLFamily, value: lockValues},
		"KEY_BLOCK_SIZE":     onlyIn(onlyMySQLFamily),
		"VISIBLE":            onlyIn([]keywords.SQLDialect{dMySQL, dMariaDB, dOracle}),
		"INVISIBLE":          ruleHint([]keywords.SQLDialect{dMySQL, dOracle}, "MariaDB writes IGNORED"),
		"IGNORED":            onlyIn(onlyMariaDB),
		"NOT IGNORED":        onlyIn(onlyMariaDB),
		"NULLS DISTINCT":     onlyIn(onlyPostgres),
		"NULLS NOT DISTINCT": onlyIn(onlyPostgres),
		"TABLESPACE":         ruleHint(nowhereChecked, "tablespace names belong to one server"),
		"ON":                 onlyIn(onlySQLServer),
		"FILESTREAM_ON":      onlyIn(onlySQLServer),
		"PARALLEL":           onlyIn(onlyOracle),
		"NOPARALLEL":         onlyIn(onlyOracle),
		"LOCAL":              onlyIn(onlyOracle),
		"GLOBAL":             onlyIn(onlyOracle),
		"ONLINE":             onlyIn(onlyOracle),
		"REVERSE":            onlyIn(onlyOracle),
		"LOGGING":            onlyIn(onlyOracle),
		"NOLOGGING":          onlyIn(onlyOracle),
		"COMPRESS":           onlyIn(onlyOracle),
		"NOCOMPRESS":         onlyIn(onlyOracle),
	}
})

// alterOptionRules are the MySQL-family ALTER TABLE options that are not
// table options.
var alterOptionRules optionRules = sync.OnceValue(func() map[string]optionRule {
	return map[string]optionRule{
		"ALGORITHM": {accepts: onlyMySQLFamily, value: algorithmValues},
		"LOCK":      {accepts: onlyMySQLFamily, value: lockValues},
	}
})

// PostgreSQL storage parameters of WITH (...). PostgreSQL folds the names
// to lower case.
var pgTableParams = []string{
	"FILLFACTOR", "TOAST_TUPLE_TARGET", "PARALLEL_WORKERS", "AUTOVACUUM_ENABLED",
	"VACUUM_INDEX_CLEANUP", "VACUUM_TRUNCATE", "LOG_AUTOVACUUM_MIN_DURATION", "USER_CATALOG_TABLE",
	"AUTOVACUUM_VACUUM_THRESHOLD", "AUTOVACUUM_VACUUM_SCALE_FACTOR", "AUTOVACUUM_VACUUM_INSERT_THRESHOLD",
	"AUTOVACUUM_VACUUM_INSERT_SCALE_FACTOR", "AUTOVACUUM_ANALYZE_THRESHOLD", "AUTOVACUUM_ANALYZE_SCALE_FACTOR",
	"AUTOVACUUM_VACUUM_COST_DELAY", "AUTOVACUUM_VACUUM_COST_LIMIT", "AUTOVACUUM_FREEZE_MIN_AGE",
	"AUTOVACUUM_FREEZE_MAX_AGE", "AUTOVACUUM_FREEZE_TABLE_AGE", "AUTOVACUUM_MULTIXACT_FREEZE_MIN_AGE",
	"AUTOVACUUM_MULTIXACT_FREEZE_MAX_AGE", "AUTOVACUUM_MULTIXACT_FREEZE_TABLE_AGE",
}

var pgIndexParams = []string{
	"FILLFACTOR", "DEDUPLICATE_ITEMS", "BUFFERING", "FASTUPDATE", "GIN_PENDING_LIST_LIMIT", "PAGES_PER_RANGE", "AUTOSUMMARIZE",
}

// SQL Server table and index options of WITH (...).
var tsqlTableParams = []string{
	"DATA_COMPRESSION", "XML_COMPRESSION", "SYSTEM_VERSIONING", "MEMORY_OPTIMIZED", "DURABILITY", "LEDGER",
	"DATA_DELETION", "REMOTE_DATA_ARCHIVE", "FILETABLE_DIRECTORY", "FILETABLE_COLLATE_FILENAME",
	"FILETABLE_PRIMARY_KEY_CONSTRAINT_NAME", "FILETABLE_STREAMID_UNIQUE_CONSTRAINT_NAME",
	"FILETABLE_FULLPATH_UNIQUE_CONSTRAINT_NAME", "DISTRIBUTION", "CLUSTERED COLUMNSTORE INDEX", "HEAP",
}

var tsqlIndexParams = []string{
	"FILLFACTOR", "PAD_INDEX", "SORT_IN_TEMPDB", "IGNORE_DUP_KEY", "STATISTICS_NORECOMPUTE",
	"STATISTICS_INCREMENTAL", "DROP_EXISTING", "ONLINE", "RESUMABLE", "MAX_DURATION", "ALLOW_ROW_LOCKS",
	"ALLOW_PAGE_LOCKS", "OPTIMIZE_FOR_SEQUENTIAL_KEY", "MAXDOP", "DATA_COMPRESSION", "XML_COMPRESSION",
}

// withParamAllowed reports whether target accepts the WITH (...) entry p of
// a table (index false) or an index. An index fill factor means the same in
// PostgreSQL (10-100) and SQL Server (1-100).
func withParamAllowed(to keywords.SQLDialect, p ast.OptionParam, index bool) bool {
	name := strings.ToUpper(p.Name)
	switch to {
	case dPostgres:
		params := pgTableParams
		if index {
			params = pgIndexParams
		}
		if !slices.Contains(params, name) {
			return false
		}
		if name == "FILLFACTOR" {
			n, err := strconv.Atoi(strings.TrimSpace(p.Value))
			return err == nil && n >= 10 && n <= 100
		}
		return true
	case dSQLServer:
		if index {
			return slices.Contains(tsqlIndexParams, name)
		}
		return slices.Contains(tsqlTableParams, name)
	}
	return false
}

// optionPos is the position of option o, or pos when it has none.
func optionPos(o *ast.TableOption, pos models.Location) models.Location {
	if o.Pos.Line > 0 {
		return o.Pos
	}
	return pos
}

// refuseOption reports option kind name (with its value when only the value
// is refused) at pos.
func (w *hazardWalk) refuseOption(kind, name, value string, valueRefused bool, hint string, pos models.Location) {
	if !w.checksTarget() {
		return
	}
	construct := kind + " " + name
	if valueRefused && value != "" {
		construct += "=" + value
	}
	w.found = append(w.found, &UnsupportedConstructError{Construct: construct, Pos: pos, Target: w.to, Hint: hint})
}

// checkOptions checks table or index options against rules.
func (w *hazardWalk) checkOptions(kind string, opts []ast.TableOption, table optionRules, index bool, pos models.Location) {
	for i := range opts {
		o := &opts[i]
		at := optionPos(o, pos)
		if strings.EqualFold(o.Name, "WITH") && o.Form == ast.TableOptionList {
			w.checkWithParams(kind, o.Sub, index, at)
			continue
		}
		w.checkOption(kind, o, table, index, at)
	}
}

// checkWithParams checks the entries of a WITH (...) option list.
func (w *hazardWalk) checkWithParams(kind string, params []ast.OptionParam, index bool, at models.Location) {
	for _, p := range params {
		if !withParamAllowed(w.to, p, index) {
			w.refuseOption(kind, "WITH ("+p.Name+")", "", false, "", at)
		}
	}
}

// checkOption checks one named option against its row of table: refused
// when it has no row, when the target is not in the row, or when the row
// rejects the value for the target.
func (w *hazardWalk) checkOption(kind string, o *ast.TableOption, table optionRules, index bool, at models.Location) {
	name := strings.ToUpper(o.Name)
	if name == "COMMENT" && o.Form == ast.TableOptionSpaced && w.to == dClickHouse && !index {
		// COMMENT 'text' is a ClickHouse table comment too.
		return
	}
	r, ok := table()[name]
	switch {
	case !ok:
		w.refuseOption(kind, o.Name, "", false, "", at)
	case !r.allows(w.to, o.Value):
		w.refuseOption(kind, o.Name, o.Value, slices.Contains(r.accepts, w.to), r.hint, at)
	}
}

// translateIndexOption writes an invisible index in the target's spelling:
// MariaDB's IGNORED is MySQL's and Oracle's INVISIBLE (both keep the index
// up to date and hide it from the optimizer).
func translateIndexOption(o *ast.TableOption, to keywords.SQLDialect) {
	switch strings.ToUpper(o.Name) {
	case "INVISIBLE":
		if to == dMariaDB {
			o.Name = "IGNORED"
		}
	case "IGNORED":
		if to == dMySQL || to == dOracle {
			o.Name = "INVISIBLE"
		}
	case "NOT IGNORED":
		if to == dMySQL || to == dOracle {
			o.Name = "VISIBLE"
		}
	}
}

var hzSecondaryKey = &hazard{name: "MySQL CREATE TABLE ... KEY / INDEX", accepts: onlyMySQLFamily,
	hint: "review the secondary index separately for Snowflake"}

// checkCreateTableClauses refuses the structural CREATE TABLE clauses of one
// engine family: MySQL secondary keys, PostgreSQL INHERITS, PARTITION OF and UNLOGGED, and
// partitioning outside the MySQL family (PostgreSQL rejects partition
// definitions; MySQL and Oracle read a bare PostgreSQL HASH key as a table
// of one partition, and their LIST / KEY forms differ).
func (w *hazardWalk) checkCreateTableClauses(s *ast.CreateTableStatement, pos models.Location) {
	if w.to == dSnowflake && mysqlFamily(w.from) {
		// Snowflake's out-of-line constraints exclude secondary indexes.
		// Re-parsing KEY k (...) can mistake it for a column named KEY.
		for i := range s.Constraints {
			switch s.Constraints[i].Type {
			case "KEY", "INDEX":
				w.require(hzSecondaryKey, pos)
				return
			}
		}
	}
	if len(s.Inherits) > 0 && w.to != dPostgres {
		w.refuseOption("PostgreSQL", "INHERITS", "", false, "", pos)
	}
	if s.PartitionOf != "" && w.to != dPostgres {
		w.refuseOption("PostgreSQL", "PARTITION OF", "", false, "", pos)
	}
	if strings.EqualFold(s.Kind, "UNLOGGED") && w.to != dPostgres {
		w.refuseOption("PostgreSQL", "UNLOGGED table", "", false, "", pos)
	}
	w.checkTableKind(s, pos)
	if (s.PartitionBy != nil || len(s.Partitions) > 0) && !(mysqlFamily(w.from) && mysqlFamily(w.to)) &&
		!(portablePartitioningPair(w.from, w.to) && oraclePortablePartitioning(s)) {
		if !w.checksTarget() {
			return
		}
		w.found = append(w.found, &UnsupportedConstructError{Construct: "table PARTITION BY", Pos: pos, Target: w.to,
			Hint:   "partitioning syntax and defaults differ between engines; write it for the target",
			Reason: "table PARTITION BY is not translated automatically to " + string(w.to)})
	}
}

// checkTableKind writes a temporary table in the target's spelling, or
// refuses it when the target has no table with the same lifetime. Checked
// on PostgreSQL 17, MySQL 8.4, MariaDB 11.8, SQLite 3.54, ClickHouse, SQL
// Server and Oracle 23ai:
//
//   - A session temporary table (TEMPORARY, TEMP, LOCAL TEMPORARY; PostgreSQL
//     and Snowflake ignore GLOBAL, so their GLOBAL TEMPORARY too) is written
//     TEMPORARY where the spelling is rejected: MySQL, MariaDB and ClickHouse
//     accept only TEMPORARY, SQLite has no LOCAL. Oracle has no session
//     temporary table (ORA-14459: missing GLOBAL keyword) and SQL Server
//     names one #t (Msg 343), so both refuse it.
//   - GLOBAL TEMPORARY from any other source is the standard global
//     temporary table: a permanent definition whose rows belong to the
//     session. Only Oracle has it; PostgreSQL ignores GLOBAL and drops the
//     table at the end of the session, and the others reject the word.
//   - Oracle PRIVATE TEMPORARY and Snowflake TRANSIENT and VOLATILE tables
//     belong to their engine.
func (w *hazardWalk) checkTableKind(s *ast.CreateTableStatement, pos models.Location) {
	if !w.checksTarget() {
		return
	}
	kind := strings.ToUpper(strings.Join(strings.Fields(s.Kind), " "))
	if kind == "" && s.Temporary {
		kind = "TEMPORARY"
	}
	switch kind {
	case "", "UNLOGGED":
		return
	case "TEMP", "TEMPORARY", "LOCAL TEMPORARY", "LOCAL TEMP", "GLOBAL TEMPORARY", "GLOBAL TEMP":
	default:
		w.refuseOption("table kind", kind, "", false, "", pos)
		return
	}
	global := strings.HasPrefix(kind, "GLOBAL") && w.from != dPostgres && w.from != dSnowflake
	switch {
	case global && w.to == dOracle:
		s.Kind = "GLOBAL TEMPORARY"
	case global:
		w.refuseOption("table kind", "GLOBAL TEMPORARY", "", false,
			"only Oracle keeps the definition of a global temporary table; PostgreSQL ignores GLOBAL and drops the table at the end of the session", pos)
	case w.to == dOracle:
		w.refuseOption("table kind", kind, "", false,
			"Oracle has no session temporary table: a GLOBAL TEMPORARY table's definition is permanent, and a PRIVATE TEMPORARY table is named ORA$PTT_...", pos)
	case w.to == dSQLServer:
		w.refuseOption("table kind", kind, "", false, "SQL Server names a temporary table #name", pos)
	case kind == "TEMPORARY", kind == "TEMP" && (w.to == dPostgres || w.to == dSQLite),
		strings.HasPrefix(kind, "LOCAL") && w.to == dPostgres:
		// Accepted as written.
	default:
		s.Kind = ""
		s.Temporary = true
	}
}

// checkCreateIndexClauses refuses the structural CREATE INDEX clauses of one
// engine family.
func (w *hazardWalk) checkCreateIndexClauses(s *ast.CreateIndexStatement, pos models.Location) {
	if s.Concurrently && w.to != dPostgres {
		w.refuseOption("PostgreSQL", "CREATE INDEX CONCURRENTLY", "", false, "", pos)
	}
	if s.Only && w.to != dPostgres {
		w.refuseOption("PostgreSQL", "CREATE INDEX ON ONLY", "", false, "", pos)
	}
	if s.Using != "" && w.to != dPostgres {
		w.refuseOption("index", "access method USING "+s.Using+" (before the column list)", "", false, "", pos)
	}
	if len(s.Include) > 0 && w.to != dPostgres && w.to != dSQLServer {
		w.refuseOption("index", "INCLUDE (...)", "", false, "", pos)
	}
	if (s.Partitioning != nil || len(s.PartitionDefs) > 0) && w.to != dOracle {
		w.refuseOption("Oracle", "partitioned index", "", false, "", pos)
	}
}

// checkAlterTableOption checks a MySQL-family ALTER TABLE action that sets a
// table option (ENGINE=..., ALGORITHM=..., COMPRESSION=...).
func (w *hazardWalk) checkAlterTableOption(op *ast.AlterTableOperation, pos models.Location) {
	if !mysqlFamily(w.from) || op.Type != ast.AlterTableOther {
		return
	}
	words := sqlWords(op.Keyword + " " + op.Text)
	for n := min(3, len(words)); n > 0; n-- {
		name := strings.Join(words[:n], " ")
		r, ok := alterOptionRules()[name]
		if !ok {
			r, ok = tableOptionRules()[name]
		}
		if !ok || name == "ON" || name == "USING" {
			continue
		}
		value := ""
		if n < len(words) {
			value = words[n]
		}
		// ALTER TABLE ... ENGINE=, ALGORITHM= and the like are MySQL and
		// MariaDB statements whatever the target's CREATE TABLE accepts.
		if !mysqlFamily(w.to) || !r.allows(w.to, value) {
			w.refuseOption("table option", name, value, mysqlFamily(w.to) && slices.Contains(r.accepts, w.to), r.hint, pos)
		}
		return
	}
}

// portablePartitioningPair reports whether from and to are MySQL or MariaDB
// and Oracle, in either order.
func portablePartitioningPair(from, to keywords.SQLDialect) bool {
	return mysqlFamily(from) && to == dOracle || from == dOracle && mysqlFamily(to)
}

// oraclePortablePartitioning reports whether partitioning has the same
// meaning in MySQL, MariaDB and Oracle and is valid in all three: HASH (col)
// PARTITIONS n, or RANGE (col) with integer VALUES LESS THAN bounds or
// MAXVALUE (checked on MySQL 8.4, MariaDB 11.8 and Oracle 23ai). LINEAR,
// KEY, LIST, RANGE COLUMNS, INTERVAL, expressions and subpartitions are
// written differently. Oracle also accepts what MySQL and MariaDB reject, so
// the key must be one column (HASH (a, b) is ER 1064 there) of an integer
// type (a character, date or NUMBER key is rejected) that every PRIMARY KEY
// and UNIQUE key includes (ER 1503); a key whose column is not declared in
// the statement cannot be checked and is refused.
func oraclePortablePartitioning(s *ast.CreateTableStatement) bool {
	pb := s.PartitionBy
	if pb == nil || pb.Sub != nil || pb.Interval != nil || pb.Linear || len(pb.Expressions) > 0 ||
		len(pb.Boundary) > 0 || len(pb.Columns) != 1 || !integerKeyInEveryUniqueKey(s, pb.Columns[0]) {
		return false
	}
	switch strings.ToUpper(pb.Type) {
	case "HASH":
		return pb.Partitions != nil && len(s.Partitions) == 0
	case "RANGE":
		if pb.Partitions != nil || len(s.Partitions) == 0 {
			return false
		}
		for i := range s.Partitions {
			d := &s.Partitions[i]
			if d.Type != "LESS THAN" || len(d.Values) > 0 || len(d.SubPartitions) > 0 || d.Tablespace != "" ||
				!integerOrMaxValue(d.LessThan) {
				return false
			}
		}
		return true
	}
	return false
}

// integerKeyInEveryUniqueKey reports whether key is a column of s with an
// integer type that every PRIMARY KEY and UNIQUE constraint of s includes.
func integerKeyInEveryUniqueKey(s *ast.CreateTableStatement, key string) bool {
	found := false
	for i := range s.Columns {
		c := &s.Columns[i]
		isKey := strings.EqualFold(c.Name, key)
		if isKey {
			found = integerColumnType(c.Type)
		}
		for j := range c.Constraints {
			if uniqueKind(c.Constraints[j].Type) && !isKey {
				return false
			}
		}
	}
	for i := range s.Constraints {
		tc := &s.Constraints[i]
		if uniqueKind(tc.Type) && !slices.ContainsFunc(tc.Columns, func(c string) bool { return strings.EqualFold(c, key) }) {
			return false
		}
	}
	return found
}

func uniqueKind(t string) bool {
	t = strings.ToUpper(t)
	return strings.HasPrefix(t, "PRIMARY") || strings.HasPrefix(t, "UNIQUE")
}

// integerColumnType reports whether typ is an integer type in MySQL and
// MariaDB (and, for INT, INTEGER and SMALLINT, in Oracle).
func integerColumnType(typ string) bool {
	word, _, _ := strings.Cut(strings.ToUpper(strings.TrimSpace(typ)), "(")
	word, _, _ = strings.Cut(strings.TrimSpace(word), " ")
	switch word {
	case "TINYINT", "SMALLINT", "MEDIUMINT", "INT", "INTEGER", "BIGINT":
		return true
	}
	return false
}

func integerOrMaxValue(e ast.Expression) bool {
	switch x := e.(type) {
	case *ast.Identifier:
		return x.Table == "" && strings.EqualFold(x.Name, "MAXVALUE")
	case *ast.LiteralValue:
		_, err := strconv.ParseInt(fmt.Sprint(x.Value), 10, 64)
		return err == nil
	}
	return false
}
