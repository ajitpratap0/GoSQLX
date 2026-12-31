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

package parser

import (
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The tables below are frozen copies of the eagerly built option-spec
// tables and word maps of ddl_objects.go as of v1.19.0. They are the oracle
// the lazily built specs and the switch-based word sets must match: a
// deliberate change to which dialects accept an option, or to a word set,
// must update both.

// oldOptionSpecDialects is the v1.19.0 optionSpecDialects map.
var oldOptionSpecDialects = map[string]alterDialects{
	// Oracle physical attributes and table properties.
	"COMPRESS FOR":                  dialectOracle,
	"COMPRESS BASIC":                dialectOracle,
	"ROW STORE COMPRESS":            dialectOracle,
	"COLUMN STORE COMPRESS":         dialectOracle,
	"STORAGE":                       dialectOracle,
	"ORGANIZATION EXTERNAL":         dialectOracle,
	"REJECT LIMIT":                  dialectOracle,
	"LOB":                           dialectOracle,
	"CACHE":                         dialectOracle,
	"READ ONLY":                     dialectOracle,
	"READ WRITE":                    dialectOracle,
	"ON COMMIT DROP DEFINITION":     dialectOracle,
	"ON COMMIT PRESERVE DEFINITION": dialectOracle,
	// MariaDB InnoDB page compression.
	"PAGE_COMPRESSED":        dialectMariaDB,
	"PAGE_COMPRESSION_LEVEL": dialectMariaDB,
	// MariaDB InnoDB data-at-rest encryption (MySQL writes ENCRYPTION='Y').
	"ENCRYPTED":         dialectMariaDB,
	"ENCRYPTION_KEY_ID": dialectMariaDB,
	// Redshift distribution, sort key and backup attributes.
	"DISTSTYLE":           dialectRedshift,
	"DISTKEY":             dialectRedshift,
	"COMPOUND SORTKEY":    dialectRedshift,
	"INTERLEAVED SORTKEY": dialectRedshift,
	"SORTKEY AUTO":        dialectRedshift,
	"SORTKEY":             dialectRedshift,
	"BACKUP":              dialectRedshift,
	"ENCODE AUTO":         dialectRedshift,
	// BigQuery OPTIONS (name = value, ...).
	"OPTIONS": dialectBigQuery,
	// DuckDB table layout.
	"PARTITIONED BY": dialectDuckDB,
	"SORTED BY":      dialectDuckDB,
	// MariaDB ignored indexes.
	"IGNORED":     dialectMariaDB,
	"NOT IGNORED": dialectMariaDB,
}

// oldFilterOptionSpecs is the v1.19.0 filterOptionSpecs.
func oldFilterOptionSpecs(all []optionSpec, mask alterDialects) []optionSpec {
	out := make([]optionSpec, 0, len(all))
	for _, s := range all {
		if d, ok := oldOptionSpecDialects[strings.Join(s.words, " ")]; ok && d&mask == 0 {
			continue
		}
		out = append(out, s)
	}
	return out
}

// oldSpecLists are the v1.19.0 static lists: tableOptionSpecs,
// tsqlTableOptionSpecs, indexOptionSpecs and tsqlIndexOptionSpecs.
func oldSpecLists() [4][]optionSpec {
	return [4][]optionSpec{
		tableOptionSpecs,
		append(slices.Clone(tableOptionSpecs), tsqlStorageSpecs...),
		indexOptionSpecs,
		append(slices.Clone(indexOptionSpecs),
			optionSpec{[]string{"FILESTREAM_ON"}, optName}, optionSpec{[]string{"ON"}, optName}),
	}
}

// oldSlotMask is the v1.19.0 dialect set of a spec table slot.
func oldSlotMask(slot int) alterDialects {
	if slot < specDialectSlots-1 {
		return alterDialects(1) << slot
	}
	return dialectAll
}

var specListNames = [4]string{"table", "tsqlTable", "index", "tsqlIndex"}

func (s *slotSpecs) lists() [4][]optionSpec {
	return [4][]optionSpec{s.table, s.tsqlTable, s.index, s.tsqlIndex}
}

// TestSlotSpecsMatchFilterOptionSpecs compares the lazily filtered option
// specs of every dialect slot with the v1.19.0 tables, list by list and in
// order (longer word sequences must stay ahead of their prefixes).
func TestSlotSpecsMatchFilterOptionSpecs(t *testing.T) {
	old := oldSpecLists()
	for slot := range specDialectSlots {
		if got, want := slotMask(slot), oldSlotMask(slot); got != want {
			t.Errorf("slot %d: mask %#x, want %#x", slot, got, want)
		}
		s := newSlotSpecs(slot)
		for i, got := range s.lists() {
			want := oldFilterOptionSpecs(old[i], oldSlotMask(slot))
			if !reflect.DeepEqual(got, want) {
				t.Errorf("slot %d %s specs differ from filterOptionSpecs:\n got %v\nwant %v",
					slot, specListNames[i], got, want)
			}
		}
		// The shorter lists are prefixes of the SQL Server ones and share
		// their arrays; they must be full so an append cannot write into
		// the longer list.
		if cap(s.table) != len(s.table) || cap(s.index) != len(s.index) {
			t.Errorf("slot %d: prefix lists have spare capacity", slot)
		}
	}
}

// TestOptionSpecDialectsMatchesMap checks the switch against the v1.19.0
// map for every word sequence of the static lists and the map's keys.
func TestOptionSpecDialectsMatchesMap(t *testing.T) {
	keys := map[string]bool{}
	for _, l := range oldSpecLists() {
		for _, s := range l {
			keys[strings.Join(s.words, " ")] = true
		}
	}
	for k := range oldOptionSpecDialects {
		keys[k] = true
	}
	for _, k := range []string{"", "ENGINE", "COMPRESS", "OPTIONS X", "storage"} {
		keys[k] = true
	}
	for k := range keys {
		want, ok := oldOptionSpecDialects[k]
		if !ok {
			want = dialectAll
		}
		if got := optionSpecDialects(k); got != want {
			t.Errorf("optionSpecDialects(%q) = %#x, want %#x", k, got, want)
		}
	}
}

// TestParserOptionSpecsMatchFilterOptionSpecs checks the accessors the
// CREATE TABLE and CREATE INDEX parsers use, for every dialect name.
func TestParserOptionSpecsMatchFilterOptionSpecs(t *testing.T) {
	old := oldSpecLists()
	dialects := []string{"", "generic", "unknown-dialect", "pg", "MSSQL"}
	for _, d := range keywords.AllDialects() {
		dialects = append(dialects, string(d))
	}
	for _, d := range dialects {
		var p *Parser
		if d == "" {
			p = NewParser()
		} else {
			p = NewParser(WithDialect(d))
		}
		mask := oldSlotMask(specSlot(p.alterMask()))
		tsql := p.tsqlSpecs()
		if got, want := p.tableSpecs(), oldFilterOptionSpecs(old[tsql], mask); !reflect.DeepEqual(got, want) {
			t.Errorf("dialect %q: tableSpecs differ from filterOptionSpecs", d)
		}
		if got, want := p.indexSpecs(), oldFilterOptionSpecs(old[2+tsql], mask); !reflect.DeepEqual(got, want) {
			t.Errorf("dialect %q: indexSpecs differ from filterOptionSpecs", d)
		}
	}
}

// TestParserOptionSpecsConcurrent builds the lazy tables from many
// goroutines at once; run with -race.
func TestParserOptionSpecsConcurrent(t *testing.T) {
	var wg sync.WaitGroup
	for _, d := range keywords.AllDialects() {
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				p := NewParser(WithDialect(string(d)))
				if len(p.tableSpecs()) == 0 || len(p.indexSpecs()) == 0 {
					t.Errorf("dialect %s: empty option specs", d)
				}
			}()
		}
	}
	wg.Wait()
}

// oldVerbatimCreateKinds, oldVerbatimKindSuffixes, oldClauseWords and
// oldStructuredDropKinds are the keys of the v1.19.0 maps the switches in
// ddl_objects.go replace.
var (
	oldVerbatimCreateKinds = []string{
		"SCHEMA", "DATABASE", "EXTENSION", "TYPE", "DOMAIN", "ROLE", "USER", "SEQUENCE", "SYNONYM",
		"POLICY", "STAGE", "STREAM", "TASK", "PIPE", "FILE", "WAREHOUSE", "TAG", "DICTIONARY",
		"FUNCTION", "PROCEDURE", "PROC", "TRIGGER", "EVENT", "TABLESPACE", "PACKAGE", "AGGREGATE",
		"CAST", "COLLATION", "CONVERSION", "LANGUAGE", "OPERATOR", "PUBLICATION", "SUBSCRIPTION",
		"SERVER", "RULE", "STATISTICS", "TEXT", "ACCESS", "PROFILE", "QUOTA", "SETTINGS", "ROW",
		"MASKING", "NETWORK", "INTEGRATION", "SHARE", "SECRET", "ALERT", "LOGIN", "DIRECTORY",
		"CONTEXT", "LIBRARY", "NAMED", "FOREIGN", "ASSEMBLY", "CERTIFICATE", "CREDENTIAL", "VIRTUAL",
		"EXTERNAL", "DYNAMIC", "HYBRID", "ICEBERG", "LIVE", "WINDOW", "MACRO", "CATALOG", "SNAPSHOT",
		"RESOURCE", "PARTITION", "QUEUE", "SERVICE", "ENDPOINT", "CONTRACT", "MESSAGE", "XML",
		"SECURITY", "ROUTINE", "TRANSFORM", "OUTLINE", "DIMENSION", "CLUSTER", "JAVA", "EDITION",
		"LOCKDOWN", "PLUGGABLE", "CONTROLFILE", "PFILE", "SPFILE", "RESTORE", "AUDIT", "APPLICATION",
		"NOTEBOOK", "COMPUTE", "DATA", "MODEL", "STORAGE", "NOTIFICATION", "API",
	}
	oldVerbatimKindSuffixes = []string{
		"TABLE", "VIEW", "POLICY", "FORMAT", "LINK", "PROFILE", "BODY", "TRIGGER", "SYNONYM",
		"FUNCTION", "PROCEDURE", "TABLESPACE", "SEARCH", "METHOD", "COLLECTION", "WRAPPER", "SCHEME",
		"MONITOR", "INTEGRATION",
	}
	oldClauseWords = []string{
		"BASIC", "ADVANCED", "OLTP", "QUERY", "ARCHIVE", "LOW", "HIGH", "ALL", "DIRECT_LOAD",
		"OPERATIONS",
	}
	oldStructuredDropKinds = []string{
		"TABLE", "VIEW", "MATERIALIZED", "INDEX", "TEMPORARY",
	}
)

// TestDDLWordSwitchesMatchMaps checks each word switch against the keys of
// the map it replaces, on the union of all their words plus near misses.
func TestDDLWordSwitchesMatchMaps(t *testing.T) {
	cases := []struct {
		name string
		keys []string
		fn   func(string) bool
	}{
		{"verbatimCreateKinds", oldVerbatimCreateKinds, isVerbatimCreateKind},
		{"verbatimKindSuffixes", oldVerbatimKindSuffixes, isVerbatimKindSuffix},
		{"clauseWords", oldClauseWords, isClauseWordValue},
		{"structuredDropKinds", oldStructuredDropKinds, isStructuredDropKind},
	}
	var probe []string
	for _, c := range cases {
		for _, k := range c.keys {
			probe = append(probe, k, strings.ToLower(k), k+"S", k[:len(k)-1], " "+k)
		}
	}
	for w := range createModifierWords {
		probe = append(probe, w)
	}
	probe = append(probe, "", "CREATE", "DROP", "SELECT")
	for _, c := range cases {
		set := map[string]bool{}
		for _, k := range c.keys {
			set[k] = true
		}
		for _, w := range probe {
			if got := c.fn(w); got != set[w] {
				t.Errorf("%s: %q = %v, want %v", c.name, w, got, set[w])
			}
		}
	}
}
