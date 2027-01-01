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

// Package parser - ddl_objects.go
// CREATE / DROP of schema objects other than tables, views and indexes
// (kept verbatim), CREATE TABLE heads (LIKE, CLONE, PARTITION OF, AS) and
// tails (generic table options, ClickHouse ENGINE clauses), and the shared
// option-list parser also used by CREATE INDEX and materialized views.

package parser

import (
	"fmt"
	"math/bits"
	"slices"
	"strings"
	"sync"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// wordAt returns the upper-cased value of the token n positions ahead of
// the current one when it is an unquoted word (letters, digits, '_', not
// starting with a digit), and "" otherwise.
func (p *Parser) wordAt(n int) string {
	i := p.currentPos + n
	if i >= len(p.tokens) {
		return ""
	}
	tok := &p.tokens[i]
	t := &tok.Token
	// A delimited identifier (`x`, [x]) is recognized by its span; keyword
	// tokens are never delimited. Two-part compounds carry per-part spans when
	// SplitSpans can rebuild them; three-part synthetic joins and spanless or
	// malformed compounds keep the shared span.
	if t.Quote != 0 || t.Value == "" ||
		(t.Type == models.TokenTypeIdentifier && isQuotedSpan(tok)) {
		return ""
	}
	switch t.Type {
	case models.TokenTypeDoubleQuotedString, models.TokenTypeString,
		models.TokenTypeSingleQuotedString, models.TokenTypeDollarQuotedString,
		models.TokenTypeNumber, models.TokenTypePlaceholder, models.TokenTypeEOF:
		return ""
	}
	v := t.Value
	if c := v[0]; c >= '0' && c <= '9' {
		return ""
	}
	class := wordClass(v)
	switch {
	case class&wordOther != 0:
		return ""
	case class&wordLower == 0:
		return v
	}
	return upperASCIIWord(v, &p.nestState().strs)
}

// isVerbatimCreateKind reports whether w is one of the object kinds after
// CREATE that are kept verbatim as a UtilityStatement: their bodies
// (routines, triggers, user and role options, ...) are reproduced as written
// rather than modelled. The small fixed sets of this file are switches rather
// than maps so that they add no heap the garbage collector must mark.
func isVerbatimCreateKind(w string) bool {
	switch w {
	case "SCHEMA", "DATABASE", "EXTENSION", "TYPE", "DOMAIN", "ROLE", "USER", "SEQUENCE", "SYNONYM",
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
		"NOTEBOOK", "COMPUTE", "DATA", "MODEL":
		return true
	case "STORAGE", "NOTIFICATION", "API":
		// Snowflake CREATE {STORAGE | NOTIFICATION | API} INTEGRATION.
		return true
	}
	return false
}

// isCreateModifierWord reports whether w may precede the object kind after
// CREATE.
func isCreateModifierWord(w string) bool {
	switch w {
	case "REPLACE", "ALTER", "TEMP", "TEMPORARY", "GLOBAL", "LOCAL", "UNLOGGED", "TRANSIENT",
		"VOLATILE", "SECURE", "FORCE", "NO", "PUBLIC", "EDITIONABLE", "NONEDITIONABLE", "TRUSTED",
		"PROCEDURAL", "RECURSIVE", "CONSTRAINT", "UNIQUE", "OR", "SHARED", "BIGFILE", "SMALLFILE",
		"UNDO":
		return true
	}
	return false
}

// isVerbatimKindSuffix reports whether w extends the object kind before it
// in the UtilityStatement kind (FILE FORMAT, MASKING POLICY, DATABASE LINK).
func isVerbatimKindSuffix(w string) bool {
	switch w {
	case "TABLE", "VIEW", "POLICY", "FORMAT", "LINK", "PROFILE", "BODY", "TRIGGER", "SYNONYM",
		"FUNCTION", "PROCEDURE", "TABLESPACE", "SEARCH", "METHOD", "COLLECTION", "WRAPPER", "SCHEME",
		"MONITOR", "INTEGRATION":
		return true
	}
	return false
}

// createVerbatimKind looks past the modifiers that follow CREATE (the
// current token is the one after CREATE) and returns the statement kind
// ("CREATE FUNCTION", "CREATE VIEW", ...) when the object is kept verbatim,
// or "" when it is parsed structurally. The parser position is unchanged.
func (p *Parser) createVerbatimKind() string {
	options := false // DEFINER / ALGORITHM / SQL SECURITY were written
	for i := 0; i < 24; i++ {
		w := p.wordAt(i)
		switch w {
		case "":
			return ""
		case "DEFINER", "ALGORITHM":
			// MySQL view and routine options: DEFINER = user,
			// ALGORITHM = MERGE. Skip to the next word that can follow.
			options = true
			j := i + 1
			for ; j < i+8 && !isCreateOptionFollower(p.wordAt(j)); j++ {
				if p.tokenAt(j).Token.Type == models.TokenTypeEOF {
					return ""
				}
			}
			if j == i+8 {
				return ""
			}
			i = j - 1
			continue
		case "SQL":
			if p.wordAt(i+1) != "SECURITY" {
				return ""
			}
			options = true
			i += 2
			continue
		case "OR":
			// OR REPLACE / OR ALTER only; anything else is left to the
			// structured parser, which reports it.
			if next := p.wordAt(i + 1); next != "REPLACE" && next != "ALTER" {
				return ""
			}
			i++
			continue
		case "REPLACE", "ALTER":
			return "" // only valid after OR
		case "TABLE", "INDEX", "MATERIALIZED", "FULLTEXT", "SPATIAL", "BITMAP",
			"CLUSTERED", "NONCLUSTERED":
			return ""
		case "VIEW":
			if options {
				return "CREATE VIEW"
			}
			return ""
		case "SEQUENCE":
			// MariaDB sequences have a dedicated node; MySQL has none.
			if (p.isMariaDB() && !options) || p.dialect == string(keywords.DialectMySQL) {
				return ""
			}
		}
		if isCreateModifierWord(w) {
			continue
		}
		if !isVerbatimCreateKind(w) || !p.verbatimKindAllowed(i) {
			return ""
		}
		kind := w
		if next := p.wordAt(i + 1); isVerbatimKindSuffix(next) {
			kind += " " + next
		}
		return "CREATE " + kind
	}
	return ""
}

// verbatimKindAllowed reports whether the verbatim object kind at token
// offset i is accepted by the parser's dialect. Snowflake's STORAGE,
// NOTIFICATION and API kinds exist only as ... INTEGRATION.
func (p *Parser) verbatimKindAllowed(i int) bool {
	switch p.wordAt(i) {
	case "FUNCTION":
		return !p.foreignGoogleSQLFunction(i)
	case "PROCEDURE":
		return !p.foreignGoogleSQLProcedure(i)
	case "STORAGE", "NOTIFICATION", "API":
		return p.wordAt(i+1) == "INTEGRATION" && p.alterDialect(dialectSnowflake)
	}
	return true
}

// isCreateOptionFollower reports whether w may follow the value of a MySQL
// DEFINER = ... or ALGORITHM = ... option.
func isCreateOptionFollower(w string) bool {
	switch w {
	case "VIEW", "PROCEDURE", "FUNCTION", "TRIGGER", "EVENT", "SQL", "ALGORITHM",
		"DEFINER", "AGGREGATE":
		return true
	}
	return false
}

// parseVerbatimFrom re-reads the statement starting at token index start as
// a verbatim UtilityStatement of the given kind.
func (p *Parser) parseVerbatimFrom(start int, kind string) (ast.Statement, error) {
	if err := p.checkNamePartLimit(); err != nil {
		return nil, err
	}
	p.seek(start)
	stmt, _, err := p.parseVerbatimStatement(kind)
	return stmt, err
}

// checkNamePartLimit rejects, as parseQualifiedName does, a dotted name of
// more than maxQualifiedNameParts parts in the rest of the statement, so a
// verbatim statement does not accept a name every structured statement
// rejects. The parser position is unchanged.
func (p *Parser) checkNamePartLimit() error {
	parts := 0
	for i := p.currentPos; i < len(p.tokens); i++ {
		switch p.tokens[i].Token.Type {
		case models.TokenTypeSemicolon, models.TokenTypeEOF:
			return nil
		case models.TokenTypePeriod:
			if parts == 0 {
				continue
			}
			if parts == maxQualifiedNameParts {
				saved, savedTok := p.currentPos, p.currentToken
				p.seek(i + 1)
				err := goerrors.InvalidSyntaxError(
					fmt.Sprintf("qualified name has more than %d parts", maxQualifiedNameParts),
					p.currentLocation(),
					"",
				).WithCause(errQualifiedNameTooLong)
				p.currentPos, p.currentToken = saved, savedTok
				return err
			}
		default:
			if i > 0 && p.tokens[i-1].Token.Type == models.TokenTypePeriod && parts > 0 {
				parts++
			} else {
				parts = 1
			}
		}
	}
	return nil
}

// isStructuredDropKind reports whether w is a DROP object kind with a
// dedicated AST node.
func isStructuredDropKind(w string) bool {
	switch w {
	case "TABLE", "VIEW", "MATERIALIZED", "INDEX", "TEMPORARY":
		return true
	}
	return false
}

// dropVerbatimKind returns the statement kind ("DROP FUNCTION", ...) when
// the DROP at the current token (the one after DROP) is kept verbatim, and
// "" when it is parsed structurally.
func (p *Parser) dropVerbatimKind() string {
	w := p.wordAt(0)
	if w == "" || isStructuredDropKind(w) {
		return ""
	}
	if w == "SEQUENCE" && (p.isMariaDB() || p.dialect == string(keywords.DialectMySQL)) {
		return ""
	}
	if isVerbatimCreateKind(w) && !p.verbatimKindAllowed(0) {
		return ""
	}
	if !isVerbatimCreateKind(w) {
		// Of the CREATE modifiers only PUBLIC / GLOBAL / UNIQUE may lead a
		// DROP, and only before an object kind (DROP PUBLIC SYNONYM); DROP
		// REPLACE x or DROP OR x is not a statement.
		if w != "PUBLIC" && w != "UNIQUE" && w != "GLOBAL" {
			return ""
		}
		next := p.wordAt(1)
		if !isVerbatimCreateKind(next) {
			return ""
		}
		return "DROP " + w + " " + next
	}
	if next := p.wordAt(1); isVerbatimKindSuffix(next) {
		w += " " + next
	}
	return "DROP " + w
}

// ---------------------------------------------------------------------------
// Table options
// ---------------------------------------------------------------------------

// optionValue says what may follow a table option name.
type optionValue uint8

const (
	optEqValue    optionValue = iota // [=] value
	optEqRequired                    // = value
	optSpaced                        // value (no '=')
	optFlag                          // nothing
	optArgs                          // ( expr, ... )
	optList                          // ( name [= value], ... )
	optParen                         // ( clause text ) kept as written
	optName                          // name [( clause text )] kept as written (SQL Server ON filegroup)
	optWords                         // words of a closed set (COMPRESS FOR QUERY HIGH)
	optLob                           // LOB (cols) STORE AS [SECUREFILE] [name] [( params )]
	optNamedArgs                     // ( [name = expr, ...] ) (BigQuery OPTIONS)
)

// optionSpec describes one table / index option: its words and value.
type optionSpec struct {
	words []string
	value optionValue
}

// tableOptionSpecs are the CREATE TABLE options recognized after the column
// list. Longer word sequences come before their prefixes.
var tableOptionSpecs = []optionSpec{
	{[]string{"OPTIONS"}, optNamedArgs},
	{[]string{"COMPRESS", "FOR"}, optWords},
	{[]string{"COMPRESS", "BASIC"}, optFlag},
	{[]string{"ROW", "STORE", "COMPRESS"}, optWords},
	{[]string{"COLUMN", "STORE", "COMPRESS"}, optWords},
	{[]string{"STORAGE"}, optParen},
	{[]string{"ORGANIZATION", "EXTERNAL"}, optParen},
	{[]string{"REJECT", "LIMIT"}, optSpaced},
	{[]string{"LOB"}, optLob},
	{[]string{"CACHE"}, optFlag},
	{[]string{"READ", "ONLY"}, optFlag},
	{[]string{"READ", "WRITE"}, optFlag},
	{[]string{"PAGE_COMPRESSED"}, optEqValue},
	{[]string{"PAGE_COMPRESSION_LEVEL"}, optEqValue},
	{[]string{"ENCRYPTED"}, optEqValue},
	{[]string{"ENCRYPTION_KEY_ID"}, optEqValue},
	{[]string{"DISTSTYLE"}, optSpaced},
	{[]string{"DISTKEY"}, optParen},
	{[]string{"COMPOUND", "SORTKEY"}, optParen},
	{[]string{"INTERLEAVED", "SORTKEY"}, optParen},
	{[]string{"SORTKEY", "AUTO"}, optFlag},
	{[]string{"SORTKEY"}, optParen},
	{[]string{"BACKUP"}, optSpaced},
	{[]string{"ENCODE", "AUTO"}, optFlag},
	{[]string{"ON", "COMMIT", "DROP", "DEFINITION"}, optFlag},
	{[]string{"ON", "COMMIT", "PRESERVE", "DEFINITION"}, optFlag},
	{[]string{"DEFAULT", "CHARACTER", "SET"}, optEqValue},
	{[]string{"DEFAULT", "CHARSET"}, optEqValue},
	{[]string{"DEFAULT", "COLLATE"}, optEqValue},
	{[]string{"CHARACTER", "SET"}, optEqValue},
	{[]string{"CHARSET"}, optEqValue},
	{[]string{"COLLATE"}, optEqValue},
	{[]string{"ENGINE"}, optEqValue},
	{[]string{"COMMENT"}, optEqValue},
	{[]string{"AUTO_INCREMENT"}, optEqValue},
	{[]string{"ROW_FORMAT"}, optEqValue},
	{[]string{"KEY_BLOCK_SIZE"}, optEqValue},
	{[]string{"AVG_ROW_LENGTH"}, optEqValue},
	{[]string{"MAX_ROWS"}, optEqValue},
	{[]string{"MIN_ROWS"}, optEqValue},
	{[]string{"PACK_KEYS"}, optEqValue},
	{[]string{"CHECKSUM"}, optEqValue},
	{[]string{"DELAY_KEY_WRITE"}, optEqValue},
	{[]string{"STATS_PERSISTENT"}, optEqValue},
	{[]string{"STATS_AUTO_RECALC"}, optEqValue},
	{[]string{"STATS_SAMPLE_PAGES"}, optEqValue},
	{[]string{"COMPRESSION"}, optEqValue},
	{[]string{"ENCRYPTION"}, optEqValue},
	{[]string{"PAGE_CHECKSUM"}, optEqValue},
	{[]string{"TRANSACTIONAL"}, optEqValue},
	{[]string{"INSERT_METHOD"}, optEqValue},
	{[]string{"DATA", "DIRECTORY"}, optEqValue},
	{[]string{"INDEX", "DIRECTORY"}, optEqValue},
	{[]string{"TABLESPACE"}, optSpaced},
	{[]string{"USING"}, optSpaced},
	{[]string{"PCTFREE"}, optSpaced},
	{[]string{"PCTUSED"}, optSpaced},
	{[]string{"INITRANS"}, optSpaced},
	{[]string{"MAXTRANS"}, optSpaced},
	{[]string{"PARALLEL"}, optSpaced},
	{[]string{"DATA_RETENTION_TIME_IN_DAYS"}, optEqRequired},
	{[]string{"MAX_DATA_EXTENSION_TIME_IN_DAYS"}, optEqRequired},
	{[]string{"CHANGE_TRACKING"}, optEqRequired},
	{[]string{"DEFAULT_DDL_COLLATION"}, optEqRequired},
	{[]string{"ENABLE_SCHEMA_EVOLUTION"}, optEqRequired},
	{[]string{"CLUSTER", "BY"}, optArgs},
	{[]string{"PARTITIONED", "BY"}, optParen},
	{[]string{"SORTED", "BY"}, optParen},
	{[]string{"WITH"}, optList},
	{[]string{"ON", "COMMIT", "DELETE", "ROWS"}, optFlag},
	{[]string{"ON", "COMMIT", "PRESERVE", "ROWS"}, optFlag},
	{[]string{"ON", "COMMIT", "DROP"}, optFlag},
	{[]string{"WITHOUT", "ROWID"}, optFlag},
	{[]string{"WITHOUT", "OIDS"}, optFlag},
	{[]string{"STRICT"}, optFlag},
	{[]string{"COPY", "GRANTS"}, optFlag},
	{[]string{"LOGGING"}, optFlag},
	{[]string{"NOLOGGING"}, optFlag},
	{[]string{"COMPRESS"}, optFlag},
	{[]string{"NOCOMPRESS"}, optFlag},
	{[]string{"NOCACHE"}, optFlag},
	{[]string{"NOPARALLEL"}, optFlag},
	{[]string{"ROWDEPENDENCIES"}, optFlag},
	{[]string{"NOROWDEPENDENCIES"}, optFlag},
	{[]string{"MONITORING"}, optFlag},
	{[]string{"NOMONITORING"}, optFlag},
	{[]string{"ENABLE", "ROW", "MOVEMENT"}, optFlag},
	{[]string{"DISABLE", "ROW", "MOVEMENT"}, optFlag},
	{[]string{"SEGMENT", "CREATION", "IMMEDIATE"}, optFlag},
	{[]string{"SEGMENT", "CREATION", "DEFERRED"}, optFlag},
	{[]string{"ORGANIZATION", "HEAP"}, optFlag},
	{[]string{"ORGANIZATION", "INDEX"}, optFlag},
}

// indexOptionSpecs are the CREATE INDEX options recognized after the
// column list.
var indexOptionSpecs = []optionSpec{
	{[]string{"NOT", "IGNORED"}, optFlag},
	{[]string{"IGNORED"}, optFlag},
	{[]string{"NULLS", "NOT", "DISTINCT"}, optFlag},
	{[]string{"NULLS", "DISTINCT"}, optFlag},
	{[]string{"WITH"}, optList},
	{[]string{"TABLESPACE"}, optSpaced},
	{[]string{"USING"}, optSpaced},
	{[]string{"COMMENT"}, optSpaced},
	{[]string{"ALGORITHM"}, optEqValue},
	{[]string{"LOCK"}, optEqValue},
	{[]string{"KEY_BLOCK_SIZE"}, optEqValue},
	{[]string{"PARALLEL"}, optSpaced},
	{[]string{"LOCAL"}, optFlag},
	{[]string{"GLOBAL"}, optFlag},
	{[]string{"ONLINE"}, optFlag},
	{[]string{"REVERSE"}, optFlag},
	{[]string{"LOGGING"}, optFlag},
	{[]string{"NOLOGGING"}, optFlag},
	{[]string{"COMPRESS"}, optFlag},
	{[]string{"NOCOMPRESS"}, optFlag},
	{[]string{"NOPARALLEL"}, optFlag},
	{[]string{"VISIBLE"}, optFlag},
	{[]string{"INVISIBLE"}, optFlag},
}

// SQL Server places a table or index on a filegroup or partition scheme:
// ON [PRIMARY], ON ps (col), TEXTIMAGE_ON fg, FILESTREAM_ON fg. They are
// tried after the shared options, and only where the dialect may be SQL
// Server.
var tsqlStorageSpecs = []optionSpec{
	{[]string{"ON"}, optName},
	{[]string{"TEXTIMAGE_ON"}, optName},
	{[]string{"FILESTREAM_ON"}, optName},
}

// tsqlIndexStorageSpecs are the SQL Server storage clauses of CREATE INDEX,
// tried after the shared index options.
var tsqlIndexStorageSpecs = []optionSpec{
	{[]string{"FILESTREAM_ON"}, optName},
	{[]string{"ON"}, optName},
}

// optionSpecDialects returns the dialects that accept the table or index
// option spelled by key (its words separated by single spaces). Most options
// are accepted in every dialect (dialectAll); a parser without a dialect (or
// with "generic") accepts all of them.
func optionSpecDialects(key string) alterDialects {
	switch key {
	// Oracle physical attributes and table properties.
	case "COMPRESS FOR", "COMPRESS BASIC", "ROW STORE COMPRESS", "COLUMN STORE COMPRESS",
		"STORAGE", "ORGANIZATION EXTERNAL", "REJECT LIMIT", "LOB", "CACHE", "READ ONLY",
		"READ WRITE", "ON COMMIT DROP DEFINITION", "ON COMMIT PRESERVE DEFINITION":
		return dialectOracle
	// MariaDB InnoDB page compression and data-at-rest encryption (MySQL
	// writes ENCRYPTION='Y'), and ignored indexes.
	case "PAGE_COMPRESSED", "PAGE_COMPRESSION_LEVEL", "ENCRYPTED", "ENCRYPTION_KEY_ID",
		"IGNORED", "NOT IGNORED":
		return dialectMariaDB
	// Redshift distribution, sort key and backup attributes.
	case "DISTSTYLE", "DISTKEY", "COMPOUND SORTKEY", "INTERLEAVED SORTKEY", "SORTKEY AUTO",
		"SORTKEY", "BACKUP", "ENCODE AUTO":
		return dialectRedshift
	// BigQuery OPTIONS (name = value, ...).
	case "OPTIONS":
		return dialectBigQuery
	// DuckDB (DuckLake, Iceberg) table layout.
	case "PARTITIONED BY", "SORTED BY":
		return dialectDuckDB
	}
	return dialectAll
}

// specDialectSlots is the number of dialect slots of the per-dialect option
// spec tables: one per dialect bit of alterDialects and one for a parser
// without a dialect.
const specDialectSlots = 12

// specSlot returns the slot of mask in the per-dialect option spec tables.
func specSlot(mask alterDialects) int {
	if mask == dialectAll || mask == 0 {
		return specDialectSlots - 1
	}
	return bits.TrailingZeros16(uint16(mask))
}

// slotMask returns the dialect set of a slot of the option spec tables.
func slotMask(slot int) alterDialects {
	if slot == specDialectSlots-1 {
		return dialectAll
	}
	return alterDialects(1) << slot
}

// appendOptionSpecs appends to dst the specs of all that the dialect set mask
// accepts, in their order.
func appendOptionSpecs(dst, all []optionSpec, mask alterDialects) []optionSpec {
	for _, s := range all {
		if optionSpecDialects(strings.Join(s.words, " "))&mask != 0 {
			dst = append(dst, s)
		}
	}
	return dst
}

// slotSpecs are the table and index option specs of one dialect slot.
// tsqlTable and tsqlIndex add the SQL Server storage clauses; table and
// index are their prefixes.
type slotSpecs struct {
	table, tsqlTable, index, tsqlIndex []optionSpec
}

// newSlotSpecs filters the option specs for the dialect slot.
func newSlotSpecs(slot int) slotSpecs {
	mask := slotMask(slot)
	var s slotSpecs
	t := appendOptionSpecs(make([]optionSpec, 0, len(tableOptionSpecs)+len(tsqlStorageSpecs)),
		tableOptionSpecs, mask)
	s.table = t[:len(t):len(t)]
	s.tsqlTable = appendOptionSpecs(t, tsqlStorageSpecs, mask)
	i := appendOptionSpecs(make([]optionSpec, 0, len(indexOptionSpecs)+len(tsqlIndexStorageSpecs)),
		indexOptionSpecs, mask)
	s.index = i[:len(i):len(i)]
	s.tsqlIndex = appendOptionSpecs(i, tsqlIndexStorageSpecs, mask)
	return s
}

// specsBySlot holds the option specs of each dialect slot, filtered on first
// use: most programs never parse CREATE TABLE or CREATE INDEX, and tables
// built at package initialisation would stay live (and be marked by every GC
// cycle) in every program that imports the parser.
var specsBySlot [specDialectSlots]struct {
	once  sync.Once
	specs slotSpecs
}

// optionSpecsFor returns the option specs of the parser's dialect.
func (p *Parser) optionSpecsFor() *slotSpecs {
	slot := specSlot(p.alterMask())
	e := &specsBySlot[slot]
	e.once.Do(func() { e.specs = newSlotSpecs(slot) })
	return &e.specs
}

// tsqlSpecs returns 1 when the SQL Server storage clauses (ON filegroup,
// TEXTIMAGE_ON, FILESTREAM_ON) apply to the parser's dialect, else 0.
func (p *Parser) tsqlSpecs() int {
	if p.dialectAllows(dialect.SQLServer) {
		return 1
	}
	return 0
}

// tableSpecs returns the CREATE TABLE option specs for the parser's dialect.
func (p *Parser) tableSpecs() []optionSpec {
	s := p.optionSpecsFor()
	if p.tsqlSpecs() == 1 {
		return s.tsqlTable
	}
	return s.table
}

// indexSpecs returns the CREATE INDEX option specs for the parser's dialect.
func (p *Parser) indexSpecs() []optionSpec {
	s := p.optionSpecsFor()
	if p.tsqlSpecs() == 1 {
		return s.tsqlIndex
	}
	return s.index
}

// matchOptionSpec returns the spec whose words start at the current token.
func (p *Parser) matchOptionSpec(specs []optionSpec) *optionSpec {
	first := p.wordAt(0)
	if first == "" || first == "PARALLEL" && p.peekTypeAt(1) == models.TokenTypeWith {
		return nil
	}
	for i := range specs {
		s := &specs[i]
		if s.words[0] != first {
			continue
		}
		ok := true
		for j := 1; j < len(s.words); j++ {
			if p.wordAt(j) != s.words[j] {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		switch s.value {
		case optArgs, optList, optParen, optLob:
			if p.tokenAt(len(s.words)).Token.Type != models.TokenTypeLParen {
				continue
			}
		case optName:
			// ON CLUSTER is ClickHouse's cluster clause, not a filegroup.
			if !p.isOptionNameToken(len(s.words)) || (s.words[0] == "ON" && p.wordAt(1) == "CLUSTER") {
				continue
			}
		case optWords:
			if s.words[len(s.words)-1] == "FOR" && !p.isClauseWord(len(s.words)) {
				continue
			}
		case optEqRequired:
			if p.tokenAt(len(s.words)).Token.Type != models.TokenTypeEq {
				continue
			}
		}
		return s
	}
	return nil
}

// parseOptionValue parses a single option value (a word, string or number)
// into opt. A word may carry a parenthesized argument list (ENGINE =
// MergeTree(), ReplicatedMergeTree('/p', '{r}')) that is kept with it.
func (p *Parser) parseOptionValue(opt *ast.TableOption) error {
	switch {
	case p.isStringLiteral():
		opt.ValueKind = ast.TableOptionString
		opt.Value = p.currentToken.Token.Value
		p.advance()
		return nil
	case p.isType(models.TokenTypeNumber):
		if _, ok := p.isPlainIntToken(); !ok {
			if p.IsPostgreSQL() {
				return p.postgresOptionNumber(opt)
			}
			return p.expectedError("option value")
		}
		opt.ValueKind = ast.TableOptionNumber
		opt.Value = p.currentToken.Token.Value
		p.advance()
		return nil
	case (p.isType(models.TokenTypePlus) || p.isType(models.TokenTypeMinus)) && p.IsPostgreSQL():
		return p.postgresOptionNumber(opt)
	case p.isIdentifier() || p.isWordToken():
		opt.Value = p.currentToken.Token.Value
		p.advance()
		if p.isType(models.TokenTypeLParen) {
			if opt.Name == "ENGINE" && !p.legacyShapes {
				return p.parseEngineArguments(opt)
			}
			opt.ValueArgs = p.speculativeCallArgs()
			args, err := p.parseTypeArgsString()
			if err != nil {
				return err
			}
			opt.Value += args
		}
		return nil
	}
	return p.expectedError("option value")
}

// speculativeCallArgs parses the "(expr, ...)" argument list at the current
// token as expressions and rewinds, so the caller can still read the same
// tokens as raw text. It returns nil when the list is empty or is not a list
// of expressions (the raw text is then the only record).
func (p *Parser) speculativeCallArgs() []ast.Expression {
	start := p.currentPos
	saved := p.snapshotState()
	defer func() {
		p.restoreState(saved)
		p.seek(start)
	}()
	p.advance() // (
	var args []ast.Expression
	for !p.isType(models.TokenTypeRParen) {
		e, err := p.parseExpression()
		if err != nil {
			return nil
		}
		args = append(args, e)
		if !p.isType(models.TokenTypeComma) {
			break
		}
		p.advance()
	}
	if !p.isType(models.TokenTypeRParen) {
		return nil
	}
	return args
}

// parseOptionSpec parses the option described by spec at the current token.
func (p *Parser) parseOptionSpec(spec *optionSpec) (ast.TableOption, error) {
	opt := ast.TableOption{Name: strings.Join(spec.words, " "), Pos: p.currentLocation()}
	for range spec.words {
		p.advance()
	}
	switch spec.value {
	case optFlag:
		opt.Form = ast.TableOptionFlag
		return opt, nil
	case optParen:
		opt.Form = ast.TableOptionText
		text, err := p.captureParenText()
		opt.Value = text
		return opt, err
	case optName:
		opt.Form = ast.TableOptionText
		text, err := p.captureNameText()
		opt.Value = text
		return opt, err
	case optWords:
		words := p.captureClauseWords()
		if words == "" {
			opt.Form = ast.TableOptionFlag
			return opt, nil
		}
		opt.Form = ast.TableOptionText
		opt.Value = words
		return opt, nil
	case optLob:
		opt.Form = ast.TableOptionText
		text, err := p.captureLobText(spec)
		opt.Value = text
		return opt, err
	case optArgs:
		opt.Form = ast.TableOptionArgs
		p.advance() // (
		for {
			e, err := p.parseExpression()
			if err != nil {
				return opt, err
			}
			opt.Args = append(opt.Args, e)
			if !p.isType(models.TokenTypeComma) {
				break
			}
			p.advance()
		}
		if !p.isType(models.TokenTypeRParen) {
			return opt, p.expectedError(")")
		}
		p.advance()
		return opt, nil
	case optNamedArgs:
		opt.Form = ast.TableOptionArgs
		args, err := p.parseNamedOptionArgs()
		opt.Args = args
		return opt, err
	case optList:
		opt.Form = ast.TableOptionList
		sub, err := p.parseOptionList()
		opt.Sub = sub
		return opt, err
	case optSpaced:
		opt.Form = ast.TableOptionSpaced
		if p.isType(models.TokenTypeEq) {
			opt.Form = ast.TableOptionEquals
			p.advance()
		}
		if spec.words[0] == "AUTO" && p.wordAt(0) != "YES" && p.wordAt(0) != "NO" {
			return opt, p.expectedError("YES or NO after AUTO REFRESH")
		}
	default:
		if p.isType(models.TokenTypeEq) {
			p.advance()
		} else {
			opt.Form = ast.TableOptionSpaced
		}
	}
	return opt, p.parseOptionValue(&opt)
}

// isClauseWordValue reports whether w may follow COMPRESS FOR and ROW | COLUMN
// STORE COMPRESS: COMPRESS FOR OLTP, COMPRESS FOR QUERY HIGH, COMPRESS FOR
// ALL OPERATIONS, ROW STORE COMPRESS ADVANCED.
func isClauseWordValue(w string) bool {
	switch w {
	case "BASIC", "ADVANCED", "OLTP", "QUERY", "ARCHIVE", "LOW", "HIGH", "ALL", "DIRECT_LOAD",
		"OPERATIONS":
		return true
	}
	return false
}

// isClauseWord reports whether the token n ahead is a clause word (see
// isClauseWordValue).
func (p *Parser) isClauseWord(n int) bool { return isClauseWordValue(p.wordAt(n)) }

// captureClauseWords consumes the clause words at the current token and
// returns them separated by single spaces.
func (p *Parser) captureClauseWords() string {
	var words []string
	seen := map[string]bool{}
	for p.isClauseWord(0) && !seen[p.wordAt(0)] {
		seen[p.wordAt(0)] = true
		words = append(words, p.wordAt(0))
		p.advance()
	}
	return strings.Join(words, " ")
}

// isOptionNameToken reports whether the token n ahead can name a filegroup
// or partition scheme: a word, a delimited name or a string.
func (p *Parser) isOptionNameToken(n int) bool {
	t := p.tokenAt(n).Token
	if p.wordAt(n) != "" {
		return true
	}
	switch t.Type {
	case models.TokenTypeSingleQuotedString, models.TokenTypeString:
		return false
	case models.TokenTypeIdentifier, models.TokenTypeDoubleQuotedString:
		return true
	}
	return t.Quote != 0 && t.Value != ""
}

// touching reports whether tokens a and b were written with no space
// between them.
func touching(a, b models.TokenWithSpan) bool {
	return a.End.Line != 0 && a.End == b.Start
}

// captureLeaf appends the current token to buf, separated from prev by a
// space unless they touched in the source, and advances.
func (p *Parser) captureLeaf(buf *strings.Builder, prev *models.TokenWithSpan) error {
	cur := *p.currentToken
	if prev != nil && !touching(*prev, cur) {
		buf.WriteByte(' ')
	}
	if err := p.writeRawLeaf(buf, cur.Token, false); err != nil {
		return err
	}
	p.advance()
	return nil
}

// captureParenText reads the parenthesized group at the current token,
// "(" through its closing ")", as clause text: string literals and delimited
// names keep their delimiters and tokens that touched in the source stay
// together.
func (p *Parser) captureParenText() (string, error) {
	if !p.isType(models.TokenTypeLParen) {
		return "", p.expectedError("(")
	}
	var buf strings.Builder
	var prev *models.TokenWithSpan
	depth := 0
	for {
		cur := *p.currentToken
		switch cur.Token.Type {
		case models.TokenTypeEOF, models.TokenTypeSemicolon:
			return "", p.expectedError(")")
		case models.TokenTypeLParen:
			if prev != nil && prev.Token.Type != models.TokenTypeLParen && !touching(*prev, cur) {
				buf.WriteByte(' ')
			}
			buf.WriteByte('(')
			depth++
			p.advance()
			prev = &cur
			continue
		case models.TokenTypeRParen:
			buf.WriteByte(')')
			depth--
			p.advance()
			if depth == 0 {
				return buf.String(), nil
			}
			prev = &cur
			continue
		case models.TokenTypeComma:
			buf.WriteString(", ")
			p.advance()
			prev = nil
			continue
		}
		if prev != nil && prev.Token.Type == models.TokenTypeLParen {
			// no space after "("
			if err := p.writeRawLeaf(&buf, cur.Token, false); err != nil {
				return "", err
			}
			p.advance()
		} else if err := p.captureLeaf(&buf, prev); err != nil {
			return "", err
		}
		prev = &cur
	}
}

// captureNameText reads one name token and an optional parenthesized group
// that follows it (ps (col)) as clause text.
func (p *Parser) captureNameText() (string, error) {
	if !p.isOptionNameToken(0) {
		return "", p.expectedError("filegroup name")
	}
	var buf strings.Builder
	name := *p.currentToken
	if err := p.captureLeaf(&buf, nil); err != nil {
		return "", err
	}
	if p.isType(models.TokenTypeLParen) {
		if !touching(name, *p.currentToken) {
			buf.WriteByte(' ')
		}
		group, err := p.captureParenText()
		if err != nil {
			return "", err
		}
		buf.WriteString(group)
	}
	return buf.String(), nil
}

// captureLobText reads the rest of Oracle's LOB (cols) STORE AS [SECUREFILE |
// BASICFILE] [name] [( params )] after the LOB keyword.
func (p *Parser) captureLobText(spec *optionSpec) (string, error) {
	cols, err := p.captureParenText()
	if err != nil {
		return "", err
	}
	if p.wordAt(0) != "STORE" || p.wordAt(1) != "AS" {
		return "", p.expectedError("STORE AS")
	}
	p.advance()
	p.advance()
	var buf strings.Builder
	buf.WriteString(cols)
	buf.WriteString(" STORE AS")
	if w := p.wordAt(0); w == "SECUREFILE" || w == "BASICFILE" {
		buf.WriteByte(' ')
		buf.WriteString(w)
		p.advance()
	}
	if !p.isType(models.TokenTypeLParen) && p.isOptionNameToken(0) &&
		p.matchOptionSpec(p.tableSpecs()) == nil && !p.isType(models.TokenTypeAs) &&
		!p.isType(models.TokenTypePartition) {
		buf.WriteByte(' ')
		if err := p.captureLeaf(&buf, nil); err != nil {
			return "", err
		}
		// captureLeaf put a space only for a prev token; none here.
	}
	if p.isType(models.TokenTypeLParen) {
		group, err := p.captureParenText()
		if err != nil {
			return "", err
		}
		buf.WriteByte(' ')
		buf.WriteString(group)
	}
	_ = spec
	return buf.String(), nil
}

// parseOptionList parses "( name [= value] [, ...] )" with the current
// token at "(": a PostgreSQL storage-parameter or SQL Server index-option
// list.
func (p *Parser) parseOptionList() ([]ast.OptionParam, error) {
	p.advance() // (
	var list []ast.OptionParam
	for {
		var words []string
		for p.wordAt(0) != "" && !p.isType(models.TokenTypeEq) {
			words = append(words, p.currentToken.Token.Value)
			p.advance()
			if p.isType(models.TokenTypePeriod) && p.wordAt(1) != "" {
				// toast.autovacuum_enabled
				p.advance()
				words[len(words)-1] += "." + p.currentToken.Token.Value
				p.advance()
			}
		}
		stringName := false
		if len(words) == 0 && p.duckDB() && p.isStringLiteral() {
			// DuckDB: WITH ('format-version' = 2)
			words, stringName = append(words, p.currentToken.Token.Value), true
			p.advance()
		}
		if len(words) == 0 {
			return nil, p.expectedError("option name")
		}
		param := ast.OptionParam{Name: strings.Join(words, " "), StringName: stringName}
		if p.isType(models.TokenTypeEq) {
			p.advance()
			if (p.isIdentifier() || p.isWordToken()) && p.peekToken().Token.Type == models.TokenTypeLParen &&
				p.alterDialect(dialectSQLServer) {
				// ON (HISTORY_TABLE = dbo.h): a word with an argument list.
				param.HasValue, param.Value = true, p.currentToken.Token.Value
				p.advance()
				group, err := p.captureParenText()
				if err != nil {
					return nil, err
				}
				param.Group = group
				list = append(list, param)
				if !p.isType(models.TokenTypeComma) {
					break
				}
				p.advance()
				continue
			}
			var v ast.TableOption
			if err := p.parseOptionValue(&v); err != nil {
				return nil, err
			}
			if strings.IndexByte(v.Value, '(') >= 0 {
				return nil, p.expectedError("option value")
			}
			param.HasValue, param.Value, param.ValueKind = true, v.Value, v.ValueKind
		}
		list = append(list, param)
		if !p.isType(models.TokenTypeComma) {
			break
		}
		p.advance()
	}
	if !p.isType(models.TokenTypeRParen) {
		return nil, p.expectedError(")")
	}
	p.advance()
	return list, nil
}

// parseTableOptions parses the options matched by specs, separated by
// optional commas, appending them to opts.
func (p *Parser) parseTableOptions(specs []optionSpec, opts []ast.TableOption) ([]ast.TableOption, error) {
	for {
		spec := p.matchOptionSpec(specs)
		if spec == nil && p.isType(models.TokenTypeComma) && len(opts) > 0 {
			// MySQL and SQLite separate table options with optional commas.
			saved, savedTok := p.currentPos, p.currentToken
			p.advance()
			if spec = p.matchOptionSpec(specs); spec == nil {
				p.currentPos, p.currentToken = saved, savedTok
			}
		}
		if spec == nil {
			return opts, nil
		}
		if spec.value == optName || spec.value == optWords {
			name := strings.Join(spec.words, " ")
			for i := range opts {
				if opts[i].Name == name {
					return opts, p.expectedError("a single " + name + " clause")
				}
			}
		}
		opt, err := p.parseOptionSpec(spec)
		if err != nil {
			return opts, err
		}
		if !ast.OptionRenderable(&opt) {
			return opts, p.expectedError("option text without ';', '#' or '\\'")
		}
		opts = append(opts, opt)
	}
}

// ---------------------------------------------------------------------------
// CREATE TABLE heads and tails
// ---------------------------------------------------------------------------

// parseOnCluster parses an optional ClickHouse ON CLUSTER name.
func (p *Parser) parseOnCluster() (string, error) {
	if p.dialect != string(keywords.DialectClickHouse) || !p.isType(models.TokenTypeOn) ||
		p.wordAt(1) != "CLUSTER" {
		return "", nil
	}
	p.advance() // ON
	p.advance() // CLUSTER
	if p.isStringLiteral() {
		name := p.currentToken.Token.Value
		p.advance()
		return name, nil
	}
	name, err := p.parseQualifiedName()
	if err != nil {
		return "", p.qualifiedNameError(err, "cluster name")
	}
	return name, nil
}

// isQueryStart reports whether the current token starts a query expression.
func (p *Parser) isQueryStart() bool {
	return p.isSubqueryStart() || p.isInsertQueryParenStart()
}

// parseCreateTableSource parses the forms of CREATE TABLE that take their
// structure from elsewhere instead of a column list: LIKE src, CLONE src,
// PARTITION OF parent, and ClickHouse AS other_table. It reports whether one
// was parsed.
func (p *Parser) parseCreateTableSource(stmt *ast.CreateTableStatement) (bool, error) {
	if (p.IsPostgreSQL() || p.IsOracle()) && p.isWord("OF") {
		return true, p.parseTypedTable(stmt)
	}
	switch {
	case p.isType(models.TokenTypeLike):
		p.advance() // LIKE
		from, noted := p.currentPos, p.hasLostDelimiter
		name, q, err := p.parseQualifiedNameQuoted()
		if err != nil {
			return true, p.qualifiedNameError(err, "source table after LIKE")
		}
		stmt.Like = name
		stmt.SourceQuote = q
		if p.hasLostDelimiter != noted {
			stmt.SetSourceDots(p.recoverNameDots(from))
		}
		return true, nil
	case p.IsBigQuery() && p.isUnquotedWord("COPY"),
		(p.IsBigQuery() || p.IsSnowflake()) && p.isUnquotedWord("CLONE"),
		p.IsClickHouse() && p.isUnquotedWord("CLONE") && p.peekTypeAt(1) == models.TokenTypeAs:
		copySource := p.isUnquotedWord("COPY")
		p.advance()
		if p.IsClickHouse() {
			p.advance() // AS
		}
		from, noted := p.currentPos, p.hasLostDelimiter
		name, q, err := p.parseQualifiedNameQuoted()
		if err != nil {
			return true, p.qualifiedNameError(err, "source table after CLONE")
		}
		stmt.SourceQuote = q
		if p.hasLostDelimiter != noted {
			stmt.SetSourceDots(p.recoverNameDots(from))
		}
		clone := &ast.TableClone{Source: name, Copy: copySource, As: p.IsClickHouse()}
		if p.IsBigQuery() && !copySource && p.matchType(models.TokenTypeFor) {
			clause, err := p.parseForSystemTimeClause()
			if err != nil {
				return true, err
			}
			clone.SystemTime, clone.Point = true, clause.Point
		}
		if p.IsBigQuery() || p.IsClickHouse() {
			stmt.Clone = clone
			return true, nil
		}
		if at := p.wordAt(0); (at == "AT" || at == "BEFORE") &&
			p.tokenAt(1).Token.Type == models.TokenTypeLParen {
			clone.At = at
			p.advance() // AT / BEFORE
			p.advance() // (
			kind := p.wordAt(0)
			if keywordIn(kind, "TIMESTAMP", "OFFSET", "STATEMENT", "STREAM") == "" {
				return true, p.expectedError("TIMESTAMP, OFFSET, STATEMENT or STREAM")
			}
			clone.PointKind = kind
			p.advance()
			if !p.isType(models.TokenTypeRArrow) {
				return true, p.expectedError("=>")
			}
			p.advance()
			e, err := p.parseExpression()
			if err != nil {
				return true, err
			}
			clone.Point = e
			if !p.isType(models.TokenTypeRParen) {
				return true, p.expectedError(")")
			}
			p.advance()
		}
		stmt.Clone = clone
		return true, nil
	case p.isType(models.TokenTypePartition) && p.wordAt(1) == "OF":
		p.advance() // PARTITION
		p.advance() // OF
		from, noted := p.currentPos, p.hasLostDelimiter
		name, q, err := p.parseQualifiedNameQuoted()
		if err != nil {
			return true, p.qualifiedNameError(err, "parent table after PARTITION OF")
		}
		stmt.PartitionOf = name
		stmt.SourceQuote = q
		if p.hasLostDelimiter != noted {
			stmt.SetSourceDots(p.recoverNameDots(from))
		}
		if p.isType(models.TokenTypeLParen) && p.IsPostgreSQL() {
			p.markPostgreSQLForm()
			if err := p.parseCreateTableElements(stmt); err != nil {
				return true, err
			}
		}
		bound, err := p.parsePartitionBound()
		if err != nil {
			return true, err
		}
		stmt.PartitionBound = bound
		return true, nil
	case p.isType(models.TokenTypeAs) && p.dialect == string(keywords.DialectClickHouse) &&
		!p.isSubqueryStartType(p.tokenAt(1).Token.Type) &&
		p.tokenAt(1).Token.Type != models.TokenTypeLParen:
		return true, p.parseClickHouseCreateTableSource(stmt, false)
	}
	return false, nil
}

// keywordIn returns w when it is one of set and "" otherwise.
func keywordIn(w string, set ...string) string {
	if slices.Contains(set, w) {
		return w
	}
	return ""
}

// parsePartitionBound parses a PostgreSQL partition bound:
// FOR VALUES IN (...) | FROM (...) TO (...) | WITH (MODULUS n, REMAINDER m),
// or DEFAULT.
func (p *Parser) parsePartitionBound() (*ast.PartitionBound, error) {
	if p.isType(models.TokenTypeDefault) {
		p.advance()
		return &ast.PartitionBound{Default: true}, nil
	}
	if !p.isType(models.TokenTypeFor) {
		return nil, p.expectedError("FOR VALUES or DEFAULT")
	}
	p.advance() // FOR
	if !p.isType(models.TokenTypeValues) {
		return nil, p.expectedError("VALUES")
	}
	p.advance() // VALUES
	b := &ast.PartitionBound{}
	var err error
	switch {
	case p.isType(models.TokenTypeIn):
		p.advance()
		b.In, err = p.parseParenExprList()
	case p.isType(models.TokenTypeFrom):
		p.advance()
		if b.From, err = p.parseParenExprList(); err != nil {
			return nil, err
		}
		if !p.isType(models.TokenTypeTo) {
			return nil, p.expectedError("TO")
		}
		p.advance()
		b.To, err = p.parseParenExprList()
	case p.isType(models.TokenTypeWith):
		p.advance()
		if !p.isType(models.TokenTypeLParen) {
			return nil, p.expectedError("(")
		}
		p.advance()
		if p.wordAt(0) != "MODULUS" {
			return nil, p.expectedError("MODULUS")
		}
		p.advance()
		if b.Modulus, err = p.parseExpression(); err != nil {
			return nil, err
		}
		if !p.isType(models.TokenTypeComma) || p.wordAt(1) != "REMAINDER" {
			return nil, p.expectedError(", REMAINDER")
		}
		p.advance()
		p.advance()
		if b.Remainder, err = p.parseExpression(); err != nil {
			return nil, err
		}
		if !p.isType(models.TokenTypeRParen) {
			return nil, p.expectedError(")")
		}
		p.advance()
	default:
		return nil, p.expectedError("IN, FROM or WITH")
	}
	if err != nil {
		return nil, err
	}
	return b, nil
}

// parseParenExprList parses "( expr [, expr]... )" with the current token at
// "(". MINVALUE and MAXVALUE are accepted as bare bounds.
func (p *Parser) parseParenExprList() ([]ast.Expression, error) {
	if !p.isType(models.TokenTypeLParen) {
		return nil, p.expectedError("(")
	}
	p.advance()
	var list []ast.Expression
	for {
		var e ast.Expression
		if w := p.wordAt(0); w == "MAXVALUE" || w == "MINVALUE" {
			switch p.tokenAt(1).Token.Type {
			case models.TokenTypeComma, models.TokenTypeRParen:
				e = &ast.Identifier{Name: w}
				p.advance()
			}
		}
		if e == nil {
			if p.isType(models.TokenTypeDefault) {
				e = &ast.Identifier{Name: "DEFAULT"}
				p.advance()
			} else {
				var err error
				if e, err = p.parseExpression(); err != nil {
					return nil, err
				}
			}
		}
		list = append(list, e)
		if !p.isType(models.TokenTypeComma) {
			break
		}
		p.advance()
	}
	if !p.isType(models.TokenTypeRParen) {
		return nil, p.expectedError(")")
	}
	p.advance()
	return list, nil
}

// isEngineClauseStart reports whether the current token starts a ClickHouse
// table clause written after ENGINE = ...
func (p *Parser) isEngineClauseStart() bool { return p.isEngineClauseStartAt(0) }

// isEngineClauseStartAt is isEngineClauseStart for the token n positions
// ahead.
func (p *Parser) isEngineClauseStartAt(n int) bool {
	switch w := p.wordAt(n); w {
	case "ORDER", "PARTITION", "SAMPLE":
		return p.wordAt(n+1) == "BY"
	case "PRIMARY":
		return p.wordAt(n+1) == "KEY"
	case "TTL", "SETTINGS":
		return true
	case "COMMENT":
		t := p.tokenAt(n + 1).Token.Type
		return t == models.TokenTypeString || t == models.TokenTypeSingleQuotedString
	}
	return false
}

// parseEngineExpr parses the expression of an engine clause. A lone
// keyword-named column (ORDER BY hash) is read as a column reference.
func (p *Parser) parseEngineExpr() (ast.Expression, error) {
	if p.wordAt(0) != "" && !p.isIdentifier() {
		switch p.tokenAt(1).Token.Type {
		case models.TokenTypeEOF, models.TokenTypeSemicolon, models.TokenTypeAs:
			id := &ast.Identifier{Name: p.currentToken.Token.Value}
			p.advance()
			return id, nil
		}
		if p.isEngineClauseStartAt(1) || p.wordAt(1) == "POPULATE" {
			id := &ast.Identifier{Name: p.currentToken.Token.Value}
			p.advance()
			return id, nil
		}
	}
	return p.parseExpression()
}

// parseEngineClauses parses the ClickHouse clauses written after
// ENGINE = ...: PARTITION BY, PRIMARY KEY, ORDER BY, SAMPLE BY, TTL,
// SETTINGS and COMMENT, in any order, each at most once.
func (p *Parser) parseEngineClauses(e *ast.TableEngineClauses) error {
	for p.isEngineClauseStart() {
		word := p.wordAt(0)
		var dst *ast.Expression
		switch word {
		case "ORDER":
			dst = &e.OrderBy
		case "PARTITION":
			dst = &e.PartitionBy
		case "PRIMARY":
			dst = &e.PrimaryKey
		case "SAMPLE":
			dst = &e.SampleBy
		}
		if dst != nil {
			if *dst != nil || word == "ORDER" && e.StorageOrder != nil {
				return p.expectedError("a single " + word + " clause")
			}
			p.advance() // ORDER / PARTITION / PRIMARY / SAMPLE
			p.advance() // BY / KEY
			if word == "ORDER" {
				order, err := p.parseClickHouseStorageOrder(e)
				if err != nil {
					return err
				}
				*dst = order
				continue
			}
			x, err := p.parseEngineExpr()
			if err != nil {
				return err
			}
			*dst = x
			continue
		}
		switch word {
		case "TTL":
			if e.TTL != nil {
				return p.expectedError("a single TTL clause")
			}
			p.advance() // TTL
			for {
				rule, err := p.parseTTLRule()
				if err != nil {
					return err
				}
				e.TTL = append(e.TTL, rule)
				if !p.isType(models.TokenTypeComma) {
					break
				}
				p.advance()
			}
		case "SETTINGS":
			if e.Settings != nil {
				return p.expectedError("a single SETTINGS clause")
			}
			settings, err := p.parseQuerySettingsList()
			if err != nil {
				return err
			}
			e.Settings = settings
		case "COMMENT":
			if e.Comment != nil {
				return p.expectedError("a single COMMENT clause")
			}
			p.advance() // COMMENT
			c := p.currentToken.Token.Value
			e.Comment = &c
			p.advance()
		}
	}
	return nil
}

// parseTTLRule parses one ClickHouse TTL rule:
// expr [DELETE | TO DISK 'd' | TO VOLUME 'v'] [WHERE cond]
// [GROUP BY keys [SET name = expr, ...]].
func (p *Parser) parseTTLRule() (ast.TTLRule, error) {
	var r ast.TTLRule
	x, err := p.parseExpression()
	if err != nil {
		return r, err
	}
	r.Expr = x
	switch {
	case p.isType(models.TokenTypeDelete):
		r.Action = "DELETE"
		p.advance()
	case p.isType(models.TokenTypeTo) && (p.wordAt(1) == "DISK" || p.wordAt(1) == "VOLUME"):
		r.Action = "TO " + p.wordAt(1)
		p.advance()
		p.advance()
		if !p.isStringLiteral() {
			return r, p.expectedError("disk or volume name")
		}
		r.Target = p.currentToken.Token.Value
		p.advance()
	}
	if p.isType(models.TokenTypeWhere) {
		p.advance()
		if r.Where, err = p.parseExpression(); err != nil {
			return r, err
		}
	}
	if p.isType(models.TokenTypeGroup) && p.wordAt(1) == "BY" {
		p.advance()
		p.advance()
		for {
			g, err := p.parseExpression()
			if err != nil {
				return r, err
			}
			r.GroupBy = append(r.GroupBy, g)
			if !p.isType(models.TokenTypeComma) {
				break
			}
			p.advance()
		}
		if p.isType(models.TokenTypeSet) {
			p.advance()
			for {
				if !p.isQuerySettingName() {
					return r, p.expectedError("column name")
				}
				s := ast.QuerySetting{Name: p.currentToken.Token.Value, Pos: p.currentLocation()}
				p.advance()
				if !p.isType(models.TokenTypeEq) {
					return r, p.expectedError("=")
				}
				p.advance()
				if s.Value, err = p.parseExpression(); err != nil {
					return r, err
				}
				r.Set = append(r.Set, s)
				// A comma continues the SET list only when "name =" follows;
				// otherwise it separates TTL rules.
				if !p.isType(models.TokenTypeComma) || p.tokenAt(2).Token.Type != models.TokenTypeEq {
					break
				}
				p.advance()
			}
		}
	}
	return r, nil
}

// parseWithData parses the optional WITH [NO] DATA of CREATE TABLE ... AS.
func (p *Parser) parseWithData(stmt *ast.CreateTableStatement) {
	if !p.isType(models.TokenTypeWith) {
		return
	}
	if p.wordAt(1) == "DATA" {
		p.advance()
		p.advance()
		v := true
		stmt.WithData = &v
	} else if p.wordAt(1) == "NO" && p.wordAt(2) == "DATA" {
		p.advance()
		p.advance()
		p.advance()
		v := false
		stmt.WithData = &v
	}
}

// parseCreateTableTail parses everything after the column list (or the
// LIKE / CLONE / PARTITION OF / AS source) of CREATE TABLE: INHERITS,
// WITH SYSTEM VERSIONING, PARTITION BY, table options, ClickHouse engine
// clauses and the AS query.
func (p *Parser) parseCreateTableTail(stmt *ast.CreateTableStatement) error {
	clickhouse := p.dialect == string(keywords.DialectClickHouse)
	for {
		switch {
		case p.coverageOracleAnnotationsAhead():
			opt, err := p.parseCoverageOracleAnnotationOption()
			if err != nil {
				return err
			}
			stmt.Options = append(stmt.Options, opt)
		case p.IsOracle() && stmt.ClusterName == nil && p.peekTypeAt(1) != models.TokenTypeBy && p.takeWords("CLUSTER"):
			if err := p.parseOracleCluster(stmt); err != nil {
				return err
			}
		case p.wordAt(0) == "INHERITS" && p.tokenAt(1).Token.Type == models.TokenTypeLParen &&
			stmt.Inherits == nil:
			p.advance() // INHERITS
			p.advance() // (
			for {
				from, noted := p.currentPos, p.hasLostDelimiter
				name, nq, err := p.parseQualifiedNameQuoted()
				if err != nil {
					return p.qualifiedNameError(err, "parent table")
				}
				stmt.InheritsQuotes = nameQuoteList(stmt.InheritsQuotes, len(stmt.Inherits), nq)
				if p.hasLostDelimiter != noted {
					stmt.SetInheritsDots(len(stmt.Inherits), p.recoverNameDots(from))
				}
				stmt.Inherits = append(stmt.Inherits, name)
				if !p.isType(models.TokenTypeComma) {
					break
				}
				p.advance()
			}
			if !p.isType(models.TokenTypeRParen) {
				return p.expectedError(")")
			}
			p.advance()
		case p.isType(models.TokenTypeWith) && p.wordAt(1) == "SYSTEM" && p.wordAt(2) == "VERSIONING" &&
			!stmt.WithSystemVersioning:
			p.advance()
			p.advance()
			p.advance()
			stmt.WithSystemVersioning = true
		case clickhouse && p.isEngineClauseStart():
			if stmt.Engine == nil {
				stmt.Engine = &ast.TableEngineClauses{}
			}
			if err := p.parseEngineClauses(stmt.Engine); err != nil {
				return err
			}
		case p.IsBigQuery() && p.isType(models.TokenTypePartition) && p.wordAt(1) == "BY" &&
			stmt.PartitionExpr == nil && stmt.PartitionBy == nil && len(stmt.Options) == 0 &&
			!isPartitionMethodWord(p.wordAt(2)):
			// BigQuery: PARTITION BY expression (a column, DATE(ts),
			// TIMESTAMP_TRUNC(ts, DAY), RANGE_BUCKET(...), _PARTITIONDATE).
			// The MySQL / Oracle methods (RANGE (...), HASH (...)) are still
			// read by the case below, as before.
			p.advance() // PARTITION
			p.advance() // BY
			e, err := p.parseExpression()
			if err != nil {
				return err
			}
			stmt.PartitionExpr = e
		case p.IsBigQuery() && p.wordAt(0) == "CLUSTER" && p.wordAt(1) == "BY" &&
			p.tokenAt(2).Token.Type != models.TokenTypeLParen && stmt.ClusterBy == nil && len(stmt.Options) == 0:
			// BigQuery: CLUSTER BY column, ... (up to four columns). The
			// parenthesized Snowflake form stays a table option.
			p.advance() // CLUSTER
			p.advance() // BY
			for {
				e, err := p.parseExpression()
				if err != nil {
					return err
				}
				stmt.ClusterBy = append(stmt.ClusterBy, e)
				if !p.isType(models.TokenTypeComma) {
					break
				}
				p.advance()
			}
		case !clickhouse && p.isType(models.TokenTypePartition) && p.wordAt(1) == "BY" &&
			stmt.PartitionBy == nil:
			p.advance() // PARTITION
			p.advance() // BY
			stmt.OptionsBeforePartition = len(stmt.Options)
			pb, err := p.parsePartitionByClause()
			if err != nil {
				return err
			}
			stmt.PartitionBy = pb
			if p.isType(models.TokenTypeLParen) {
				p.advance() // (
				for {
					partDef, err := p.parsePartitionDefinition()
					if err != nil {
						return err
					}
					stmt.Partitions = append(stmt.Partitions, *partDef)
					if !p.isType(models.TokenTypeComma) {
						break
					}
					p.advance()
				}
				if !p.isType(models.TokenTypeRParen) {
					return p.expectedError(")")
				}
				p.advance()
			}
			if pb.Automatic {
				if err := p.checkCoverageOracleAutomaticList(stmt.Partitions); err != nil {
					return err
				}
			}
		case p.isType(models.TokenTypeAs) && stmt.GraphKind == "" && stmt.AsQuery == nil &&
			(p.wordAt(1) == "NODE" || p.wordAt(1) == "EDGE") && p.dialectAllows(dialect.SQLServer) &&
			p.tokenAt(1).Token.Type != models.TokenTypeSelect:
			// SQL Server graph tables: AS NODE | AS EDGE.
			p.advance() // AS
			stmt.GraphKind = p.wordAt(0)
			p.advance()
		case p.isType(models.TokenTypeAs) && stmt.AsQuery == nil && stmt.AsTable == "" &&
			p.tokenAt(1).Token.Type == models.TokenTypeTable &&
			p.dialectAllows(dialect.PostgreSQL, dialect.Redshift):
			// PostgreSQL: AS TABLE source [WITH [NO] DATA].
			p.advance() // AS
			p.advance() // TABLE
			from, noted := p.currentPos, p.hasLostDelimiter
			name, q, err := p.parseQualifiedNameQuoted()
			if err != nil {
				return p.qualifiedNameError(err, "source table after AS TABLE")
			}
			stmt.AsTable, stmt.SourceQuote, stmt.AsTableKeyword = name, q, true
			if p.hasLostDelimiter != noted {
				stmt.SetSourceDots(p.recoverNameDots(from))
			}
			p.parseWithData(stmt)
			return nil
		case stmt.AsConflict == "" && stmt.AsQuery == nil && p.mysqlCTASConflict():
			stmt.AsConflict = p.wordAt(0)
			p.advance()
		case clickhouse && p.isUnquotedWord("EMPTY"):
			return p.parseClickHouseEmptyTableSource(stmt)
		case clickhouse && p.isType(models.TokenTypeAs) && !p.isSubqueryStartType(p.peekTypeAt(1)) && p.peekTypeAt(1) != models.TokenTypeLParen:
			return p.parseClickHouseCreateTableSource(stmt, len(stmt.Columns)+len(stmt.Constraints) > 0)
		case stmt.AsQuery == nil && p.isType(models.TokenTypeAs) && p.IsPostgreSQL() && p.peekValueIs(1, "EXECUTE"):
			return p.postgresExecuteAsQuery(stmt)
		case stmt.AsQuery == nil && (p.isType(models.TokenTypeAs) || p.mysqlBareQuery()):
			stmt.OmitQueryAS = !p.isType(models.TokenTypeAs)
			if !stmt.OmitQueryAS {
				p.advance()
			}
			q, err := p.parseQueryExpression("SELECT after AS")
			if err != nil {
				return err
			}
			stmt.AsQuery = q
			if _, table := stmt.AsQuery.(*ast.TableQuery); !table {
				p.parseWithData(stmt) // MySQL: AS TABLE t takes no WITH DATA
			}
			return nil
		case stmt.Like != "" && p.dialectTyped == dialect.Snowflake && p.parseCoverageCopyTags(stmt):
		default:
			n := len(stmt.Options)
			opts, err := p.parseTableOptions(p.tableSpecs(), stmt.Options)
			stmt.Options = opts
			if err != nil {
				return err
			}
			if len(opts) == n {
				if p.dialectTyped.IsMySQLFamily() {
					var ok bool
					ok, err = p.mysqlMariaDBCreateTableOption(stmt)
					if err != nil {
						return err
					}
					if ok {
						continue
					}
				}
				return nil
			}
			for _, o := range opts[n:] {
				if o.Name == "WITHOUT ROWID" {
					stmt.WithoutRowID = true
				}
			}
		}
	}
}

// isPartitionMethodWord reports whether w starts one of the partitioning
// methods of parsePartitionByMethod.
func isPartitionMethodWord(w string) bool {
	switch w {
	case "RANGE", "LIST", "HASH", "KEY", "LINEAR", "SYSTEM_TIME":
		return true
	}
	return false
}

// bigQueryOptionSpecs is the BigQuery OPTIONS (name = value, ...) clause of
// CREATE VIEW and CREATE MATERIALIZED VIEW.
var bigQueryOptionSpecs = []optionSpec{{[]string{"OPTIONS"}, optNamedArgs}}

// parseNamedOptionArgs parses the BigQuery option list ( [name = value,
// ...] ) at the current "(" and returns each entry as a name = value
// comparison. The list may be empty.
func (p *Parser) parseNamedOptionArgs() ([]ast.Expression, error) {
	if !p.isType(models.TokenTypeLParen) {
		return nil, p.expectedError("( after OPTIONS")
	}
	p.advance() // (
	var args []ast.Expression
	for len(args) > 0 || !p.isType(models.TokenTypeRParen) {
		if !p.isIdentifier() && !p.isNonReservedKeyword() {
			return args, p.expectedError("option name")
		}
		name := p.currentToken.Token.Value
		p.advance()
		if !p.isType(models.TokenTypeEq) {
			return args, p.expectedError("= after option name")
		}
		p.advance()
		v, err := p.parseExpression()
		if err != nil {
			return args, err
		}
		args = append(args, &ast.BinaryExpression{Left: &ast.Identifier{Name: name}, Operator: "=", Right: v})
		if !p.isType(models.TokenTypeComma) {
			break
		}
		p.advance()
	}
	if !p.isType(models.TokenTypeRParen) {
		return args, p.expectedError(")")
	}
	p.advance()
	return args, nil
}
