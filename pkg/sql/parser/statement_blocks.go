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

// statement_blocks.go keeps compound statements whole. A routine or trigger
// body (BEGIN ... END), a PL/SQL anonymous block (DECLARE ... BEGIN ... END)
// or a T-SQL control-flow block contains ';' that do not end the statement.
// blockScan tracks BEGIN / CASE / IF / LOOP ... END nesting over the tokens
// of a statement kept verbatim, following the same rules as the block
// tracker of gosqlx.SplitStatements (pkg/gosqlx/splitter_proc.go), so that
// every piece the splitter returns parses as exactly one statement.

package parser

import "github.com/ajitpratap0/GoSQLX/pkg/models"

// blockScan is the nesting state of one statement. depth counts open
// blocks; declMask marks (for levels 1..64) the Oracle declaration
// sections still waiting for their BEGIN.
type blockScan struct {
	tsql, oracle bool
	// topDeclare is MariaDB: a DECLARE that starts a top-level statement
	// opens the declaration section of an sql_mode=ORACLE anonymous block
	// (DECLARE ... BEGIN ... END). Inside a block DECLARE stays a local
	// declaration.
	topDeclare bool
	depth      int
	declMask   uint64
	// stmtStart is true while the next word begins a statement (after ';',
	// BEGIN, THEN, ELSE, LOOP, a label, ...). IF / WHILE / FOR / REPEAT only
	// open a block there, which keeps "DROP TABLE IF EXISTS" and IF() out.
	stmtStart  bool
	loopHeader bool // WHILE / FOR seen, its LOOP / DO opener not yet
	createN    int  // >0 while within the first words of an Oracle CREATE
	routineHdr bool // Oracle PROCEDURE / FUNCTION / PACKAGE header awaiting IS / AS
	trigHdr    bool // inside an Oracle CREATE TRIGGER header (DECLARE may follow)
	// compound marks the level (always 1) that holds an Oracle compound
	// trigger: its timing-point sections (AFTER STATEMENT IS BEGIN ... END
	// AFTER STATEMENT;) are nested blocks and the trigger ends with END name.
	compound bool
	// typeBody marks the level (always 1) that holds an Oracle CREATE TYPE
	// BODY; typeBodyHdr is set between BODY and its AS / IS.
	typeBody    bool
	typeBodyHdr bool
	// closed is set when a block closes at the top level and cleared by a
	// top-level ELSE: a T-SQL IF / WHILE / BEGIN statement may end there.
	closed bool
}

func (p *Parser) newBlockScan() blockScan {
	return blockScan{tsql: p.IsSQLServer(), oracle: p.IsOracle(), topDeclare: p.isMariaDB(), stmtStart: true}
}

func (s *blockScan) push(decl bool) {
	s.depth++
	if decl && s.depth <= 64 {
		s.declMask |= 1 << uint(s.depth-1)
	}
}

func (s *blockScan) pop() {
	if s.depth == 0 {
		return
	}
	if s.depth <= 64 {
		s.declMask &^= 1 << uint(s.depth-1)
	}
	s.depth--
	if s.depth == 0 {
		s.closed = true
		s.compound = false
		s.typeBody = false
	}
}

// absorbBegin consumes the BEGIN that follows an Oracle declaration
// section: the section and its body are one level.
func (s *blockScan) absorbBegin() bool {
	if s.depth == 0 || s.depth > 64 {
		return false
	}
	bit := uint64(1) << uint(s.depth-1)
	if s.declMask&bit == 0 {
		return false
	}
	s.declMask &^= bit
	return true
}

func (s *blockScan) semicolon() {
	s.stmtStart = true
	s.routineHdr = false
	s.loopHeader = false
	if s.depth == 0 {
		s.createN = 0
		s.trigHdr = false
		s.typeBodyHdr = false
	}
}

// token processes the token at index i and returns the index of the last
// token it consumed (i, or i+1 when END took its trailing keyword).
func (s *blockScan) token(p *Parser, i int) int {
	tok := &p.tokens[i]
	switch tok.Token.Type {
	case models.TokenTypeSemicolon:
		s.semicolon()
		return i
	case models.TokenTypeColon:
		// A label (lbl: LOOP) starts a statement inside a block.
		if s.depth > 0 {
			s.stmtStart = true
		}
		return i
	case models.TokenTypeShiftRight:
		// The closing >> of a <<label>>.
		if s.depth > 0 {
			s.stmtStart = true
		}
		return i
	}
	w := p.utilityWord(i)
	if w == "" {
		s.stmtStart = false
		return i
	}
	if i > 0 && p.tokens[i-1].Token.Type == models.TokenTypePeriod {
		// t.end, x.begin: a name, never a keyword.
		s.stmtStart = false
		return i
	}
	was := s.stmtStart
	s.stmtStart = false
	if s.createN > 0 && w != "CREATE" {
		s.createN++
		if s.createN > 6 {
			s.createN = 0
		}
	}
	switch w {
	case "BEGIN":
		s.routineHdr = false
		s.createN = 0
		s.trigHdr = false
		if s.absorbBegin() {
			s.stmtStart = true
			return i
		}
		if p.beginNamesColumnAt(i) || !p.beginOpensBlockAt(i) {
			return i
		}
		s.push(false)
		s.stmtStart = true
		// BEGIN [NOT] ATOMIC: the block's first statement follows ATOMIC.
		// T-SQL (BEGIN ATOMIC WITH (...)) and PL/SQL keep their own
		// boundaries.
		if s.tsql || s.oracle {
			return i
		}
		j := i + 1
		if p.utilityWord(j) == "NOT" {
			j++
		}
		if p.utilityWord(j) == "ATOMIC" {
			return j
		}
	case "END":
		s.pop()
		switch p.utilityWord(i + 1) {
		case "TRY", "CATCH":
			return i + 1
		case "IF", "LOOP", "WHILE", "REPEAT", "CASE", "FOR":
			if !s.tsql {
				return i + 1
			}
		}
	case "CASE":
		if s.depth > 0 {
			s.push(false)
		}
	case "IF":
		if was && s.depth > 0 && !s.tsql {
			s.push(false)
		}
	case "WHILE", "FOR":
		if was && s.depth > 0 && !s.tsql {
			s.push(false)
			s.loopHeader = true
		}
	case "REPEAT":
		if was && s.depth > 0 && !s.tsql {
			s.push(false)
			s.stmtStart = true
		}
	case "LOOP":
		if s.depth > 0 && !s.tsql {
			if s.loopHeader {
				s.loopHeader = false
			} else {
				s.push(false)
			}
			s.stmtStart = true
		}
	case "DO":
		s.loopHeader = false
		s.stmtStart = true
	case "THEN":
		s.stmtStart = true
	case "ELSE":
		s.stmtStart = true
		if s.depth == 0 {
			s.closed = false
		}
	case "DECLARE":
		if (s.oracle || s.topDeclare) && s.trigHdr || s.oracle && was || s.topDeclare && was && s.depth == 0 {
			s.routineHdr = false
			s.createN = 0
			s.trigHdr = false
			s.push(true)
			s.stmtStart = true
		}
	case "CREATE":
		if (s.oracle || s.topDeclare) && was && s.depth == 0 {
			s.createN = 1
		}
	case "TRIGGER":
		if (s.oracle || s.topDeclare) && s.createN > 0 {
			s.trigHdr = true
		}
		s.createN = 0
	case "COMPOUND":
		// CREATE TRIGGER ... COMPOUND TRIGGER: the whole trigger is one
		// block that ends with END [name].
		if s.oracle && s.trigHdr && s.depth == 0 && p.utilityWord(i+1) == "TRIGGER" {
			s.trigHdr = false
			s.push(false)
			s.compound = true
			s.stmtStart = true
			return i + 1
		}
	case "BEFORE", "AFTER", "INSTEAD":
		// A compound trigger timing-point section header.
		if s.oracle && s.compound && s.depth == 1 && was && p.timingPointHeader(i) {
			s.routineHdr = true
		}
	case "BODY":
		if s.oracle && s.createN > 0 && s.depth == 0 && p.utilityWord(i-1) == "TYPE" {
			s.typeBodyHdr = true
		}
	case "PROCEDURE", "FUNCTION", "PACKAGE":
		if s.oracle {
			switch {
			case s.createN > 0:
				s.routineHdr = true
				s.createN = 0
			case s.depth > 0 && was:
				s.routineHdr = true
			case s.typeBody && s.depth == 1 && w != "PACKAGE":
				// MEMBER / STATIC / MAP MEMBER / ORDER MEMBER / CONSTRUCTOR
				// FUNCTION: the keyword before it is not a statement start.
				s.routineHdr = true
			}
		}
	case "IS", "AS":
		if s.oracle && s.typeBodyHdr {
			// CREATE TYPE BODY name AS: members follow, closed by END.
			s.typeBodyHdr = false
			s.createN = 0
			s.push(false)
			s.typeBody = true
			s.stmtStart = true
		} else if s.oracle && s.routineHdr && w == "AS" && p.utilityWord(i+1) == "RESULT" {
			// CONSTRUCTOR FUNCTION ... RETURN SELF AS RESULT: not the body.
		} else if s.oracle && s.routineHdr {
			s.routineHdr = false
			switch p.utilityWord(i + 1) {
			case "LANGUAGE", "EXTERNAL":
				// Call specification: no PL/SQL body follows.
			default:
				s.push(true)
				s.stmtStart = true
			}
		}
	}
	return i
}

// beginOpensBlockAt reports whether the BEGIN at index i opens a block
// rather than starting a transaction (BEGIN; BEGIN TRANSACTION; BEGIN
// IMMEDIATE ...) or being a column or alias that happens to be called begin.
// It mirrors beginIsBlock in pkg/gosqlx/splitter_proc.go.
func (p *Parser) beginOpensBlockAt(i int) bool {
	next := p.utilityWord(i + 1)
	if next == "" {
		// BEGIN :NEW.x := ..., BEGIN <<label>>, BEGIN "x" := ...
		if i+1 >= len(p.tokens) {
			return false
		}
		t := &p.tokens[i+1]
		if p.IsOracle() && p.isBareNameAt(i+1) {
			// A name utilityWord does not report (longer than its bound or
			// holding digits): BEGIN dbms_redefinition.f(1); ... A
			// transaction option or a column-name continuation is always a
			// short keyword, so any other bare name starts a statement.
			// Gated to Oracle (PL/SQL blocks); other dialects keep their
			// established boundaries.
			return true
		}
		switch t.Token.Type {
		case models.TokenTypeShiftLeft, models.TokenTypeDoubleQuotedString:
			return true
		case models.TokenTypePlaceholder:
			return len(t.Token.Value) > 0 && t.Token.Value[0] == ':'
		}
		return false
	}
	switch next {
	case "TRANSACTION", "TRAN", "WORK", "DEFERRED", "IMMEDIATE", "EXCLUSIVE",
		"ISOLATION", "READ", "DISTRIBUTED", "DEFERRABLE", "FROM", "AS", "AND",
		"OR", "IN", "IS", "WHERE", "ON", "USING", "ASC", "DESC", "LIMIT",
		"OFFSET", "GROUP", "ORDER", "HAVING", "UNION", "INTERSECT", "EXCEPT",
		"JOIN", "INNER", "LEFT", "RIGHT", "OUTER", "CROSS", "NATURAL",
		"BETWEEN", "LIKE", "ILIKE", "THEN", "WHEN", "ELSE", "COLLATE", "OVER",
		"ISNULL", "NOTNULL", "TO", "BY":
		return false
	case "NOT":
		// BEGIN NOT ATOMIC (MariaDB) is a block; BEGIN NOT DEFERRABLE (PG)
		// is a transaction.
		return p.utilityWord(i+2) == "ATOMIC"
	}
	return true
}

// beginNamesColumnAt reports whether the BEGIN at index i is a column name
// rather than a block opener because of what precedes it: a column list
// ("(begin INT", ", begin DATE") or an ALTER TABLE column clause.
func (p *Parser) beginNamesColumnAt(i int) bool {
	if i == 0 {
		return false
	}
	switch p.tokens[i-1].Token.Type {
	case models.TokenTypeComma, models.TokenTypeLParen:
		return true
	}
	switch p.utilityWord(i - 1) {
	case "COLUMN", "ADD", "MODIFY", "CHANGE", "ALTER", "DROP", "RENAME":
		return true
	}
	return false
}

// isBareNameAt reports whether the token at index i is an unquoted
// identifier or keyword word (letters, digits, underscore), of any
// length, rather than a literal, placeholder or punctuation.
func (p *Parser) isBareNameAt(i int) bool {
	if i < 0 || i >= len(p.tokens) {
		return false
	}
	tok := &p.tokens[i]
	v := tok.Token.Value
	if v == "" || tok.Token.Quote != 0 || isQuotedSpan(tok) {
		return false
	}
	switch tok.Token.Type {
	case models.TokenTypeDoubleQuotedString, models.TokenTypeString,
		models.TokenTypeSingleQuotedString, models.TokenTypeDollarQuotedString,
		models.TokenTypeNumber, models.TokenTypePlaceholder:
		return false
	}
	c := v[0]
	return c == '_' || c|0x20 >= 'a' && c|0x20 <= 'z' || c >= 0x80
}

// timingPointHeader reports whether the words at token index i open an
// Oracle compound trigger timing-point section header: BEFORE STATEMENT,
// BEFORE EACH ROW, AFTER STATEMENT, AFTER EACH ROW, INSTEAD OF EACH ROW.
func (p *Parser) timingPointHeader(i int) bool {
	j := i + 1
	if p.utilityWord(i) == "INSTEAD" {
		if p.utilityWord(j) != "OF" {
			return false
		}
		j++
	}
	switch p.utilityWord(j) {
	case "STATEMENT":
		return true
	case "EACH":
		return p.utilityWord(j+1) == "ROW"
	}
	return false
}
