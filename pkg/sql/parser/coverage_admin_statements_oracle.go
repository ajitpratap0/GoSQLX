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
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

func (p *Parser) oracleAdministrativeKind(verb, word string, i int) string {
	switch word {
	case "AUDIT":
		if p.wordAt(i+1) == "POLICY" {
			switch verb {
			case "ALTER":
				return "ALTER AUDIT POLICY"
			case "CREATE":
				return "CREATE AUDIT POLICY"
			}
		}
	case "LOCKDOWN":
		if verb == "ALTER" && p.wordAt(i+1) == "PROFILE" {
			return "ALTER LOCKDOWN PROFILE"
		}
	case "DISKGROUP":
		if verb == "ALTER" {
			return "ALTER DISKGROUP"
		}
	case "PUBLIC":
		if verb == "ALTER" && p.wordAt(i+1) == "SYNONYM" {
			return "ALTER PUBLIC SYNONYM"
		}
	case "SYNONYM":
		if verb == "ALTER" {
			return "ALTER SYNONYM"
		}
	case "MATERIALIZED":
		if verb == "CREATE" && p.wordAt(i+1) == "ZONEMAP" {
			return "CREATE MATERIALIZED ZONEMAP"
		}
	case "FLASHBACK":
		if verb == "CREATE" && p.wordAt(i+1) == "ARCHIVE" {
			return "CREATE FLASHBACK ARCHIVE"
		}
	case "DIMENSION":
		if verb == "ALTER" {
			return "ALTER DIMENSION"
		}
	case "INMEMORY":
		if verb == "ALTER" && p.wordAt(i+1) == "JOIN" && p.wordAt(i+2) == "GROUP" {
			return "ALTER INMEMORY JOIN GROUP"
		}
	}
	return ""
}

func (p *Parser) parseOracleAdministrativeCommand(word, next string) (ast.Statement, bool, error) {
	if p.dialectTyped != dialect.Oracle {
		return nil, false, nil
	}
	start := p.currentPos
	switch {
	case word == "ADMINISTER" && next == "KEY" && p.wordAt(2) == "MANAGEMENT":
		stmt, err := p.parseAdministrativeUtility("ADMINISTER KEY MANAGEMENT", start, start+3)
		return stmt, true, err
	case word == "ASSOCIATE" && next == "STATISTICS":
		stmt, err := p.parseAdministrativeUtility("ASSOCIATE STATISTICS", start, start+2)
		return stmt, true, err
	}
	return nil, false, nil
}

func (p *Parser) parseOracleAdministrativeTableAction(op *ast.AlterTableOperation, word string) (*ast.AlterTableOperation, error) {
	if p.dialectTyped != dialect.Oracle {
		return nil, p.expectedError("Oracle for ALTER TABLE " + word)
	}
	disable := word == "NO"
	if disable {
		p.advance()
		word = p.wordAt(0)
	}
	p.advance()
	op.Oracle = &ast.OracleTableAlteration{}
	if word == "FLASHBACK" {
		if !p.acceptWords("ARCHIVE") {
			return nil, p.expectedError("ARCHIVE after FLASHBACK")
		}
		op.Type = ast.AlterFlashbackArchive
		op.Oracle.NoFlashbackArchive = disable
		if !disable && !p.atEnd() && !p.isAnyType(models.TokenTypeComma, models.TokenTypeSemicolon) && !p.isStatementStartingKeyword() {
			name, ok := p.decodeObjectName()
			if !ok {
				return nil, p.expectedError("flashback archive name")
			}
			op.Oracle.FlashbackArchive = name
		}
		return op, nil
	}

	op.Type = ast.AlterInMemory
	clause, err := p.parseOracleInMemoryClause(disable)
	if err != nil {
		return nil, err
	}
	op.Oracle.InMemory = append(op.Oracle.InMemory, clause)
	for {
		no := p.takeWords("NO", "INMEMORY")
		if !no && !p.acceptWords("INMEMORY") {
			return op, nil
		}
		clause, err = p.parseOracleInMemoryClause(no)
		if err != nil {
			return nil, err
		}
		if len(clause.Columns) == 0 {
			return nil, p.expectedError("column list for INMEMORY override")
		}
		op.Oracle.InMemory = append(op.Oracle.InMemory, clause)
	}
}

func (p *Parser) parseOracleInMemoryClause(disable bool) (ast.OracleInMemoryClause, error) {
	c := ast.OracleInMemoryClause{Disabled: disable}
	if !disable {
		if err := p.parseOracleInMemoryAttributes(&c); err != nil {
			return c, err
		}
	}
	if p.isType(models.TokenTypeLParen) {
		cols, ok := p.decodeParenNames()
		if !ok {
			return c, p.expectedError("INMEMORY column list")
		}
		c.Columns = cols
	}
	return c, nil
}

func (p *Parser) parseOracleInMemoryAttributes(c *ast.OracleInMemoryClause) error {
	switch {
	case p.takeWords("NO", "MEMCOMPRESS"):
		c.Compression = "NO MEMCOMPRESS"
	case p.acceptWords("MEMCOMPRESS"):
		c.Compression = "MEMCOMPRESS"
		if p.acceptWords("FOR") {
			switch mode := p.wordAt(0); mode {
			case "DML":
				c.Compression = "MEMCOMPRESS FOR DML"
				p.advance()
			case "QUERY", "CAPACITY":
				c.Compression = "MEMCOMPRESS FOR " + mode
				p.advance()
				if level := p.wordAt(0); level == "LOW" || level == "HIGH" {
					c.Compression += " " + level
					p.advance()
				}
			default:
				return p.expectedError("DML, QUERY, or CAPACITY after MEMCOMPRESS FOR")
			}
		}
	}

	if p.acceptWords("PRIORITY") {
		switch c.Priority = p.wordAt(0); c.Priority {
		case "NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL":
			p.advance()
		default:
			return p.expectedError("INMEMORY priority")
		}
	}
	if p.acceptWords("DISTRIBUTE") {
		if err := p.parseOracleInMemoryDistribution(c); err != nil {
			return err
		}
	}
	switch {
	case p.takeWords("NO", "DUPLICATE"):
		c.Duplication = "NO DUPLICATE"
	case p.acceptWords("DUPLICATE"):
		c.Duplication = "DUPLICATE"
		if p.acceptWords("ALL") {
			c.Duplication = "DUPLICATE ALL"
		}
	}
	return nil
}

func (p *Parser) parseOracleInMemoryDistribution(c *ast.OracleInMemoryClause) error {
	switch {
	case p.acceptWords("AUTO"):
		c.Distribution = "AUTO"
	case p.takeWords("BY", "ROWID", "RANGE"):
		c.Distribution = "BY ROWID RANGE"
	case p.takeWords("BY", "PARTITION"):
		c.Distribution = "BY PARTITION"
	case p.takeWords("BY", "SUBPARTITION"):
		c.Distribution = "BY SUBPARTITION"
	}
	if p.takeWords("FOR", "SERVICE") {
		switch mode := p.wordAt(0); mode {
		case "ALL", "DEFAULT", "NONE":
			c.ServiceScope = mode
			p.advance()
		default:
			name, ok := p.decodeObjectName()
			if !ok {
				return p.expectedError("INMEMORY service name")
			}
			c.ServiceName = name
		}
	}
	if c.Distribution == "" && c.ServiceScope == "" && c.ServiceName.Name == "" {
		return p.expectedError("AUTO, BY, or FOR SERVICE after DISTRIBUTE")
	}
	return nil
}

const oracleAuditPolicyTerms = `{ACTIONS {ALL | {SELECT | INSERT | UPDATE | DELETE | EXECUTE | ALTER | AUDIT | COMMENT | GRANT | LOCK | RENAME | FLASHBACK
	| CREATE {SESSION | TABLE | USER | VIEW | PROCEDURE | SEQUENCE | ROLE} | ALTER {SYSTEM | SESSION | TABLE | USER | VIEW | PROCEDURE | SEQUENCE | ROLE}
	| DROP {TABLE | USER | VIEW | PROCEDURE | SEQUENCE | ROLE | INDEX} | TRUNCATE TABLE | LOGON | LOGOFF},...} [ON <name>]
	| PRIVILEGES {{CREATE | ALTER | DROP} [ANY] {TABLE | VIEW | PROCEDURE | SEQUENCE | USER | ROLE} | CREATE SESSION | ALTER SYSTEM
	| {SELECT | INSERT | UPDATE | DELETE} ANY TABLE | EXECUTE ANY PROCEDURE},...
	| ROLES <id>,...}`

var oracleAdministrativeForms = []utilityForm{
	{"CREATE AUDIT POLICY", dialectOracle, `CREATE AUDIT POLICY <id> ` + oracleAuditPolicyTerms + `...
		[WHEN <str> EVALUATE PER {STATEMENT | SESSION | INSTANCE}] [ONLY TOPLEVEL] [CONTAINER = {CURRENT | ALL}]`},
	{"ALTER AUDIT POLICY", dialectOracle, `ALTER AUDIT POLICY <id> {{ADD | DROP} ` + oracleAuditPolicyTerms + `... | CONDITION {DROP | <str> EVALUATE PER {STATEMENT | SESSION | INSTANCE}}}...`},
	{"ADMINISTER KEY MANAGEMENT", dialectOracle, `ADMINISTER KEY MANAGEMENT SET KEYSTORE {OPEN IDENTIFIED BY {EXTERNAL STORE | <val>} | CLOSE [IDENTIFIED BY {EXTERNAL STORE | <val>}]}
		[CONTAINER = {CURRENT | ALL}]`},
	{"ALTER LOCKDOWN PROFILE", dialectOracle, `ALTER LOCKDOWN PROFILE <id> {DISABLE | ENABLE} {OPTION | FEATURE | STATEMENT}
		{ALL [EXCEPT [=] ( <str>,... )] | = ( <str>,... )} [CLAUSE = ( <str>,... )] [OPTION {ALL [EXCEPT [=] ( <str>,... )] | = ( <str>,... )}]`},
	{"ALTER DISKGROUP", dialectOracle, `ALTER DISKGROUP {ALL | <id>} {MOUNT [FORCE | NOFORCE] [RESTRICTED | NORMAL] | DISMOUNT [FORCE]
		| REBALANCE [POWER <num>] [WAIT | NOWAIT] | CHECK [ALL] [REPAIR | NOREPAIR] | SET ATTRIBUTE <str> = <str>}`},
	{"ALTER PUBLIC SYNONYM|ALTER SYNONYM", dialectOracle, `ALTER [PUBLIC] SYNONYM <name> {COMPILE | EDITIONABLE | NONEDITIONABLE}`},
	{"CREATE MATERIALIZED ZONEMAP", dialectOracle, `CREATE MATERIALIZED ZONEMAP <name> [TABLESPACE <id>]
		[BUILD {IMMEDIATE | DEFERRED}] [REFRESH {FAST | COMPLETE | FORCE} [ON {COMMIT | DEMAND | LOAD}]] [{ENABLE | DISABLE} PRUNING]
		{ON <name> <cols> | AS <query>}`},
	{"ASSOCIATE STATISTICS", dialectOracle, `ASSOCIATE STATISTICS WITH {COLUMNS | FUNCTIONS | PACKAGES | TYPES | INDEXES | INDEXTYPES} <name>,...
		{USING <name> | DEFAULT COST ( <num> , <num> , <num> ) [DEFAULT SELECTIVITY <num>] | DEFAULT SELECTIVITY <num>}`},
	{"CREATE FLASHBACK ARCHIVE", dialectOracle, `CREATE FLASHBACK ARCHIVE [DEFAULT] <id> TABLESPACE <id> [QUOTA <val>] RETENTION <num> {DAY | MONTH | YEAR} [OPTIMIZE DATA]`},
	{"ALTER DIMENSION", dialectOracle, `ALTER DIMENSION <name> {DROP {LEVEL | HIERARCHY | ATTRIBUTE} <id> [RESTRICT | CASCADE]
		| ADD LEVEL <id> IS {<name> | ( <name>,... )} | ADD ATTRIBUTE <id> [LEVEL <id>] DETERMINES {<name> | ( <name>,... )}
		| ADD HIERARCHY <id> ( <id> {CHILD OF <id>}... ) | COMPILE}`},
	{"ALTER INMEMORY JOIN GROUP", dialectOracle, `ALTER INMEMORY JOIN GROUP <name> {ADD | REMOVE} ( {<name> ( <id> )},... )`},
}
