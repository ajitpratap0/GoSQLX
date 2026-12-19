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
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The tables below are frozen copies of the option tables and value checks
// of ddl_options.go as they were built at package initialisation. The
// tables are now built on first use and the value checks are switches; these
// copies are the oracle they must match. A deliberate change to which targets
// accept an option or value must update both.

// oldValuesFor builds a value check from the values each target accepts.
func oldValuesFor(m map[keywords.SQLDialect][]string) func(keywords.SQLDialect, string) bool {
	return func(to keywords.SQLDialect, v string) bool { return slices.Contains(m[to], v) }
}

// Storage engines a default server loads: MySQL 8.4 has no Aria, MariaDB
// 11.8 loads no ARCHIVE or BLACKHOLE. ClickHouse takes the engines that need
// no further clause (a generic source; MySQL and MariaDB sources are refused
// by hzTableOptions and ClickHouse sources by hzCHTableOpts).
var oldEngineValues = oldValuesFor(map[keywords.SQLDialect][]string{
	dMySQL:      {"INNODB", "MYISAM", "MEMORY", "HEAP", "ARCHIVE", "BLACKHOLE", "MRG_MYISAM", "MERGE", "CSV"},
	dMariaDB:    {"INNODB", "MYISAM", "MEMORY", "HEAP", "MRG_MYISAM", "MERGE", "CSV", "ARIA"},
	dClickHouse: {"MEMORY", "LOG", "TINYLOG", "STRIPELOG"},
})

// ROW_FORMAT=PAGE is Aria's (MariaDB); MySQL 8.4 has no such format.
var oldRowFormatValues = oldValuesFor(map[keywords.SQLDialect][]string{
	dMySQL:   {"DEFAULT", "DYNAMIC", "FIXED", "COMPRESSED", "REDUNDANT", "COMPACT"},
	dMariaDB: {"DEFAULT", "DYNAMIC", "FIXED", "COMPRESSED", "REDUNDANT", "COMPACT", "PAGE"},
})

// ALGORITHM=NOCOPY is MariaDB's (MySQL 8.4: ER 1800 unknown algorithm).
var oldAlgorithmValues = oldValuesFor(map[keywords.SQLDialect][]string{
	dMySQL:   {"DEFAULT", "INPLACE", "COPY", "INSTANT"},
	dMariaDB: {"DEFAULT", "INPLACE", "COPY", "INSTANT", "NOCOPY"},
})

var oldLockValues = oldValuesFor(map[keywords.SQLDialect][]string{
	dMySQL:   {"DEFAULT", "NONE", "SHARED", "EXCLUSIVE"},
	dMariaDB: {"DEFAULT", "NONE", "SHARED", "EXCLUSIVE"},
})

// oldTableOptionRules are the CREATE TABLE options by TableOption.Name.
var oldTableOptionRules = map[string]optionRule{
	// MySQL and MariaDB.
	"ENGINE":                {accepts: []keywords.SQLDialect{dMySQL, dMariaDB, dClickHouse}, value: oldEngineValues},
	"DEFAULT CHARACTER SET": onlyIn(onlyMySQLFamily),
	"DEFAULT CHARSET":       onlyIn(onlyMySQLFamily),
	"CHARACTER SET":         onlyIn(onlyMySQLFamily),
	"CHARSET":               onlyIn(onlyMySQLFamily),
	"DEFAULT COLLATE":       {accepts: onlyMySQLFamily, value: collationValue},
	"COLLATE":               {accepts: onlyMySQLFamily, value: collationValue},
	"AUTO_INCREMENT":        onlyIn(onlyMySQLFamily),
	"COMMENT":               onlyIn(onlyMySQLFamily),
	"ROW_FORMAT":            {accepts: onlyMySQLFamily, value: oldRowFormatValues},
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

// oldIndexOptionRules are the trailing CREATE INDEX options by TableOption.Name.
// INVISIBLE, IGNORED and NOT IGNORED are translated first (translateIndexOption).
var oldIndexOptionRules = map[string]optionRule{
	"COMMENT":            onlyIn(onlyMySQLFamily),
	"USING":              onlyIn(onlyMySQLFamily), // USING BTREE | HASH after the columns
	"ALGORITHM":          {accepts: onlyMySQLFamily, value: oldAlgorithmValues},
	"LOCK":               {accepts: onlyMySQLFamily, value: oldLockValues},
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

// oldAlterOptionRules are the MySQL-family ALTER TABLE options that are not
// table options.
var oldAlterOptionRules = map[string]optionRule{
	"ALGORITHM": {accepts: onlyMySQLFamily, value: oldAlgorithmValues},
	"LOCK":      {accepts: onlyMySQLFamily, value: oldLockValues},
}

// TestOptionRuleTablesMatchOracle checks that the lazily built option tables
// hold the same rules as the tables they replace: the same option names,
// accepted targets and hints, and the same verdict on every value for every
// target.
func TestOptionRuleTablesMatchOracle(t *testing.T) {
	values := []string{"", "X", " ", "UTF8MB4_UCA1400_AI_CI", "UTF8MB4_0900_AI_CI", "UCA1400_NOPAD", "NOPAD"}
	for _, list := range [][]string{
		{"INNODB", "MYISAM", "MEMORY", "HEAP", "ARCHIVE", "BLACKHOLE", "MRG_MYISAM", "MERGE", "CSV", "ARIA"},
		{"LOG", "TINYLOG", "STRIPELOG"},
		{"DEFAULT", "DYNAMIC", "FIXED", "COMPRESSED", "REDUNDANT", "COMPACT", "PAGE"},
		{"INPLACE", "COPY", "INSTANT", "NOCOPY", "NONE", "SHARED", "EXCLUSIVE"},
	} {
		for _, v := range list {
			values = append(values, v, strings.ToLower(v), " "+v+" ", v+"X")
		}
	}
	targets := append(slices.Clone(keywords.AllDialects()), keywords.DialectGeneric, "")
	for _, c := range []struct {
		name     string
		old, got map[string]optionRule
	}{
		{"tableOptionRules", oldTableOptionRules, tableOptionRules()},
		{"indexOptionRules", oldIndexOptionRules, indexOptionRules()},
		{"alterOptionRules", oldAlterOptionRules, alterOptionRules()},
	} {
		if gotKeys, wantKeys := slices.Sorted(maps.Keys(c.got)), slices.Sorted(maps.Keys(c.old)); !slices.Equal(gotKeys, wantKeys) {
			t.Errorf("%s names = %v, want %v", c.name, gotKeys, wantKeys)
		}
		for name, want := range c.old {
			got := c.got[name]
			if !slices.Equal(got.accepts, want.accepts) || got.hint != want.hint || (got.value == nil) != (want.value == nil) {
				t.Errorf("%s[%q] = {%v %q value:%v}, want {%v %q value:%v}", c.name, name,
					got.accepts, got.hint, got.value != nil, want.accepts, want.hint, want.value != nil)
			}
			for _, to := range targets {
				for _, v := range values {
					if g, w := got.allows(to, v), want.allows(to, v); g != w {
						t.Errorf("%s[%q].allows(%q, %q) = %v, want %v", c.name, name, to, v, g, w)
					}
				}
			}
		}
	}
	// The value checks agree on their own too.
	for _, c := range []struct {
		name     string
		old, got func(keywords.SQLDialect, string) bool
	}{
		{"engineValues", oldEngineValues, engineValues},
		{"rowFormatValues", oldRowFormatValues, rowFormatValues},
		{"algorithmValues", oldAlgorithmValues, algorithmValues},
		{"lockValues", oldLockValues, lockValues},
	} {
		for _, to := range targets {
			for _, v := range values {
				if g, w := c.got(to, v), c.old(to, v); g != w {
					t.Errorf("%s(%q, %q) = %v, want %v", c.name, to, v, g, w)
				}
			}
		}
	}
}
