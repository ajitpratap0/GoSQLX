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

// alter_dialect.go holds the dialect gates for ALTER: which actions of
// ALTER TABLE and which object kinds of ALTER <object> each dialect accepts.
// A parser without a dialect accepts all of them.

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// alterDialects is a set of dialects.
type alterDialects uint16

const (
	dialectPostgres alterDialects = 1 << iota
	dialectMySQL
	dialectMariaDB
	dialectOracle
	dialectSQLServer
	dialectSnowflake
	dialectClickHouse
	dialectSQLite
	dialectRedshift
	dialectBigQuery
	dialectDuckDB

	dialectMySQLFamily = dialectMySQL | dialectMariaDB
	// dialectAll is the set of a parser without a dialect.
	dialectAll alterDialects = 0xFFFF
)

// alterMask returns the dialect set of the parser: dialectAll when no
// dialect (or "generic") is configured.
func (p *Parser) alterMask() alterDialects {
	switch p.dialect {
	case string(keywords.DialectPostgreSQL):
		return dialectPostgres
	case string(keywords.DialectMySQL):
		return dialectMySQL
	case string(keywords.DialectMariaDB):
		return dialectMariaDB
	case string(keywords.DialectOracle):
		return dialectOracle
	case string(keywords.DialectSQLServer):
		return dialectSQLServer
	case string(keywords.DialectSnowflake):
		return dialectSnowflake
	case string(keywords.DialectClickHouse):
		return dialectClickHouse
	case string(keywords.DialectSQLite):
		return dialectSQLite
	case string(keywords.DialectRedshift):
		return dialectRedshift
	case string(keywords.DialectBigQuery):
		return dialectBigQuery
	case string(keywords.DialectDuckDB):
		return dialectDuckDB
	}
	return dialectAll
}

// alterDialect reports whether the parser's dialect is in set, or no
// dialect is configured.
func (p *Parser) alterDialect(set ...alterDialects) bool {
	var m alterDialects
	for _, s := range set {
		m |= s
	}
	return p.alterMask()&m != 0
}

// alterDialectStrict is alterDialect for a parser that has a dialect: it is
// false when none is configured.
func (p *Parser) alterDialectStrict(set ...alterDialects) bool {
	return p.alterMask() != dialectAll && p.alterDialect(set...)
}

// isAlterKeywordWord reports whether w continues the keyword phrase of an
// AlterTableOther action after its first word. The word tables of this file
// are switches rather than maps so that they add no heap the garbage
// collector must mark.
func isAlterKeywordWord(w string) bool {
	switch w {
	case "ENABLE", "DISABLE", "VALIDATE", "NOVALIDATE", "NOCHECK", "CHECK", "CONSTRAINT", "ROW",
		"LEVEL", "SECURITY", "FORCE", "NO", "TO", "WITH", "BY", "DROP", "ADD", "PARTITION",
		"PARTITIONING", "TABLESPACE", "TRIGGER", "KEYS", "CHARACTER", "SET", "DEFAULT", "TTL",
		"SETTING", "SETTINGS", "INDEX", "KEY", "COLUMN", "PROJECTION", "SYSTEM", "VERSIONING",
		"TAG", "ACCESS", "POLICY", "SEARCH", "OPTIMIZATION", "SUPPLEMENTAL", "LOG", "WITHOUT",
		"VALIDATION", "READ", "ONLY", "WRITE", "MOVEMENT", "DETACHED", "ID", "IDENTITY", "REPLICA",
		"ORDER", "DATA", "FROM", "POLICIES", "ALL", "PERIOD":
		return true
	}
	return false
}

// alterGenericRule returns the dialects that accept the action with the
// leading phrase key as an AlterTableOther; ok is false for a phrase that no
// dialect accepts so. A phrase is the first word of the action or, for
// actions after ADD / DROP / RENAME / ALTER / MODIFY, "PREFIX WORD".
func alterGenericRule(key string) (m alterDialects, ok bool) {
	switch key {
	case "ENABLE", "DISABLE":
		return dialectPostgres | dialectOracle | dialectSQLServer | dialectMySQLFamily | dialectRedshift, true
	case "VALIDATE", "NO", "RESET", "INHERIT", "REPLICA":
		return dialectPostgres, true
	case "NOCHECK", "SWITCH":
		return dialectSQLServer, true
	case "CHECK":
		return dialectSQLServer | dialectMySQLFamily, true
	case "FORCE":
		return dialectPostgres | dialectMySQLFamily, true
	case "OWNER":
		return dialectPostgres | dialectRedshift, true
	case "SWAP", "UNSET":
		return dialectSnowflake, true
	case "CLUSTER":
		return dialectSnowflake | dialectPostgres, true
	case "SET":
		return dialectPostgres | dialectRedshift | dialectSnowflake | dialectSQLServer, true
	case "ATTACH", "DETACH":
		return dialectPostgres | dialectClickHouse, true
	case "MOVE":
		return dialectOracle | dialectClickHouse, true
	case "APPEND":
		return dialectRedshift, true
	case "TRUNCATE", "EXCHANGE", "COALESCE":
		return dialectMySQLFamily | dialectOracle, true
	case "REBUILD", "REORGANIZE":
		return dialectMySQLFamily | dialectOracle | dialectSQLServer, true
	case "SPLIT", "MERGE", "SHRINK", "READ", "PARALLEL", "NOPARALLEL", "LOGGING", "NOLOGGING",
		"COMPRESS", "NOCOMPRESS", "UPGRADE", "ROW":
		return dialectOracle, true

	// MySQL / MariaDB table options and maintenance actions.
	case "OPTIMIZE", "REPAIR", "ANALYZE", "DISCARD", "IMPORT", "CONVERT", "ENGINE",
		"AUTO_INCREMENT", "CHARSET", "CHARACTER", "COLLATE", "ROW_FORMAT", "ALGORITHM", "LOCK",
		"DEFAULT", "INSERT_METHOD", "MAX_ROWS", "MIN_ROWS", "PACK_KEYS", "UNION", "DELAY_KEY_WRITE",
		"CHECKSUM", "AVG_ROW_LENGTH", "TABLESPACE", "KEY_BLOCK_SIZE", "ENCRYPTION", "COMPRESSION",
		"STATS_PERSISTENT", "STATS_AUTO_RECALC", "STATS_SAMPLE_PAGES", "ORDER", "WITH", "WITHOUT",
		"PASSWORD", "CONNECTION":
		return dialectMySQLFamily, true
	case "REMOVE", "COMMENT":
		return dialectMySQLFamily | dialectClickHouse, true

	// ClickHouse.
	case "MATERIALIZE", "CLEAR", "FREEZE", "UNFREEZE", "REPLACE", "FETCH":
		return dialectClickHouse, true

	case "ADD PARTITION":
		return dialectMySQLFamily | dialectOracle, true
	case "ADD SYSTEM", "DROP SYSTEM":
		return dialectMariaDB, true
	case "ADD PERIOD", "DROP PERIOD":
		return dialectMariaDB | dialectSQLServer, true
	case "ADD ROW", "ADD SEARCH", "DROP ROW", "DROP ALL", "DROP SEARCH":
		return dialectSnowflake, true
	case "ADD PROJECTION", "DROP PROJECTION", "DROP DETACHED":
		return dialectClickHouse, true
	case "ADD SUPPLEMENTAL", "DROP SUPPLEMENTAL":
		return dialectOracle, true
	case "DROP PARTITION":
		return dialectMySQLFamily | dialectOracle | dialectClickHouse, true
	case "RENAME INDEX", "RENAME KEY", "ALTER INDEX", "ALTER CHECK":
		return dialectMySQLFamily, true
	case "ALTER CONSTRAINT":
		return dialectPostgres | dialectMySQLFamily | dialectRedshift, true
	case "MODIFY TTL", "MODIFY SETTING", "MODIFY ORDER", "MODIFY QUERY", "MODIFY COMMENT",
		"MODIFY SAMPLE":
		return dialectClickHouse, true
	case "MODIFY PARTITION", "MODIFY CONSTRAINT":
		return dialectOracle, true
	}
	return 0, false
}

// alterGenericAllowed reports whether the action beginning with word w (after
// the already-read prefix ADD / DROP / ..., or "" for a leading word) is
// accepted as an AlterTableOther in the parser's dialect.
func (p *Parser) alterGenericAllowed(prefix, w string) bool {
	if w == "" {
		return false
	}
	key := w
	if prefix != "" {
		key = prefix + " " + w
	}
	m, ok := alterGenericRule(key)
	return ok && p.alterMask()&m != 0
}

// alterObjectKind returns, for an object word that may follow ALTER, the
// dialects that accept the statement (ok is false for any other word); such
// statements are kept as written.
func alterObjectKind(w string) (m alterDialects, ok bool) {
	switch w {
	case "ROLE":
		return dialectPostgres | dialectOracle | dialectSQLServer | dialectMySQLFamily | dialectSnowflake | dialectRedshift, true
	case "INDEX":
		return dialectPostgres | dialectOracle | dialectSQLServer | dialectMySQLFamily | dialectRedshift, true
	case "SESSION":
		return dialectOracle | dialectSnowflake, true
	case "SYSTEM":
		return dialectOracle | dialectClickHouse | dialectPostgres, true
	case "PACKAGE", "PLUGGABLE":
		return dialectOracle, true
	case "USER":
		return dialectOracle | dialectMySQLFamily | dialectPostgres | dialectSnowflake | dialectSQLServer | dialectRedshift | dialectClickHouse, true
	case "DATABASE":
		return dialectPostgres | dialectMySQLFamily | dialectSQLServer | dialectOracle | dialectSnowflake | dialectClickHouse | dialectRedshift, true
	case "SCHEMA":
		return dialectPostgres | dialectSnowflake | dialectSQLServer | dialectMySQLFamily | dialectRedshift | dialectBigQuery, true
	case "VIEW":
		return dialectPostgres | dialectSnowflake | dialectSQLServer | dialectMySQLFamily | dialectOracle | dialectRedshift | dialectBigQuery, true
	case "MATERIALIZED":
		return dialectPostgres | dialectOracle | dialectBigQuery | dialectRedshift | dialectSnowflake, true
	case "SEQUENCE":
		return dialectPostgres | dialectOracle | dialectSQLServer | dialectSnowflake, true
	case "TABLESPACE":
		return dialectPostgres | dialectOracle | dialectMySQLFamily, true
	case "FUNCTION", "PROCEDURE":
		return dialectPostgres | dialectMySQLFamily | dialectOracle | dialectSQLServer | dialectSnowflake, true
	case "PROC":
		return dialectSQLServer, true
	case "TRIGGER":
		return dialectPostgres | dialectOracle | dialectSQLServer, true
	case "EVENT": // a MySQL event, or a PostgreSQL EVENT TRIGGER
		return dialectMySQLFamily | dialectPostgres, true
	case "SERVER":
		return dialectPostgres | dialectMySQLFamily, true
	case "TYPE":
		return dialectPostgres | dialectOracle, true
	case "DOMAIN", "EXTENSION", "PUBLICATION", "SUBSCRIPTION", "FOREIGN", "COLLATION", "CONVERSION",
		"TEXT", "OPERATOR", "AGGREGATE", "LARGE", "STATISTICS", "LANGUAGE", "RULE", "ROUTINE":
		// pg_dump writes ALTER ... OWNER TO for all but RULE.
		return dialectPostgres, true
	case "GROUP":
		return dialectPostgres | dialectRedshift, true
	case "WAREHOUSE", "TASK", "ACCOUNT", "PIPE", "STREAM", "STAGE", "INTEGRATION", "SHARE",
		"DYNAMIC", "EXTERNAL", "NETWORK":
		return dialectSnowflake, true
	case "RESOURCE":
		return dialectSnowflake | dialectOracle, true
	case "LOGIN":
		return dialectSQLServer, true
	case "PROFILE":
		return dialectOracle | dialectClickHouse, true
	case "QUOTA", "ROW", "SETTINGS":
		return dialectClickHouse, true
	}
	return 0, false
}

// alterObjectWord returns the upper-cased word of an ALTER <object> statement
// the parser keeps as written and accepts in its dialect.
func (p *Parser) alterObjectWord() (string, bool) {
	w := p.utilityWord(p.currentPos)
	if w == "" {
		return "", false
	}
	m, ok := alterObjectKind(w)
	if !ok || p.alterMask()&m == 0 {
		return "", false
	}
	if w == "EVENT" && p.IsPostgreSQL() && !p.peekValueIs(1, "TRIGGER") {
		return "", false // ALTER EVENT name is MySQL's
	}
	return w, true
}

// parseAlterVerbatim parses ALTER <object> ... as a UtilityStatement that
// keeps its text as written. The ALTER token has already been consumed.
func (p *Parser) parseAlterVerbatim(word string) (ast.Statement, error) {
	start := p.currentPos - 1
	if start < 0 || p.tokens[start].Token.Type != models.TokenTypeAlter {
		return nil, p.expectedError("ALTER")
	}
	// Scan from ALTER so that the statement's kind decides where it ends.
	objPos := p.currentPos
	p.seek(start)
	end, err := p.utilityStatementEnd()
	if err != nil {
		return nil, err
	}
	p.seek(objPos)
	// ALTER <object> alone is not a statement.
	if end <= p.currentPos+1 {
		p.seek(p.currentPos + 1)
		return nil, p.expectedError("name after ALTER " + word)
	}
	text := p.renderTokenRange(start, end)
	pos := p.tokens[start].Start
	p.seek(end)
	u := &ast.UtilityStatement{Kind: "ALTER " + word, Text: text, Pos: pos}
	typed, err := p.typedVerbatim(u, start, end)
	if err != nil {
		return nil, err
	}
	if typed != nil {
		return typed, nil
	}
	u.Unchecked = p.unchecked(u.Kind, start, end)
	if p.isMySQLFamily() {
		p.markMySQLAdministrativeAlter(u, start, end)
	}
	return u, nil
}
