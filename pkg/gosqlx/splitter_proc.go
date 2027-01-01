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

package gosqlx

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/internal/batch"
)

// This file holds the procedural-script half of SplitStatements: block
// nesting (BEGIN … END and friends) and the client-tool batch separators
// (T-SQL GO, MySQL DELIMITER, SQL*Plus "/"). The state machine in splitter.go
// calls into it once per identifier-like word, so everything here is
// allocation-free.

// Word kinds the block tracker cares about.
const (
	kwOther uint8 = iota
	kwBegin
	kwEnd
	kwCase
	kwIf
	kwLoop
	kwWhile
	kwFor
	kwRepeat
	kwThen
	kwElse
	kwDo
	kwDeclare
	kwCreate
	kwRoutine // PROCEDURE, FUNCTION, PACKAGE
	kwTrigger
	kwIsAs
	kwCompound
	kwTiming // BEFORE, AFTER, INSTEAD
	kwType
	kwHandler
	kwBody
	kwWith
)

// procState tracks BEGIN/CASE/IF/LOOP nesting for one split. depth is the
// number of open blocks; declMask marks (for levels 1..64) the Oracle
// declaration sections that are still waiting for their BEGIN.
type procState struct {
	mysql            mysqlHeader
	pendingIf        bool // distinguish IF ... THEN from IF(...)
	caseExpr         int  // CASE expressions within a single MySQL compound body
	on, tsql, oracle bool
	beginSemi        bool // see dialectProfile.beginSemi
	// topDeclare is MariaDB: a top-level DECLARE opens the declaration
	// section of an sql_mode=ORACLE anonymous block (see the parser's
	// blockScan.topDeclare).
	topDeclare bool
	// topCompound (MariaDB, BigQuery): IF, WHILE, LOOP, REPEAT, FOR and
	// CASE at the start of a top-level statement open a block; topLabels
	// (BigQuery): a label may start one; lblCand: the last word began a
	// top-level statement. baseOracle is the profile's PL/SQL flag; oracle
	// is also switched on for one MariaDB sql_mode=ORACLE routine. They
	// mirror the parser's blockScan.
	topCompound, topLabels, lblCand bool
	baseOracle                      bool
	depth                           int
	declMask                        uint64
	hashComments                    bool
	// stmtStart is true while the next word begins a statement (after ';',
	// BEGIN, THEN, ELSE, LOOP, a label, …). IF/WHILE/FOR/REPEAT only open a
	// block there, which keeps "DROP TABLE IF EXISTS" and IF() calls out.
	stmtStart  bool
	loopHeader bool // WHILE/FOR seen, its LOOP/DO opener not yet
	createN    int  // >0 while within the first words of an Oracle CREATE
	routineHdr bool // Oracle PROCEDURE/FUNCTION/PACKAGE header awaiting IS/AS
	trigHdr    bool // inside an Oracle CREATE TRIGGER header (DECLARE may follow)
	// compound marks the level (1) holding an Oracle compound trigger,
	// typeBody the level (1) holding a CREATE TYPE BODY (typeBodyHdr between
	// BODY and its AS/IS), withDecl the level (1) holding the PL/SQL
	// declarations of a WITH FUNCTION/PROCEDURE query. They mirror the
	// parser's blockScan so both agree on statement ends.
	compound    bool
	typeBody    bool
	typeBodyHdr bool
	withDecl    bool
	prevType    bool // the previous word was TYPE
	// routine is how far a T-SQL CREATE / ALTER PROCEDURE or TRIGGER has been
	// read (see tsqlRoutineWord); notBody is the end of the last word whose
	// directly following AS does not start the body.
	routine uint8
	notBody int
}

// The values of procState.routine.
const (
	routineNone uint8 = iota
	routineCreate
	routineHeader
	routineOpen // in a body without BEGIN ... END, which ends with the batch
)

func (s *procState) init(p dialectProfile) {
	s.on = !p.noBlocks
	s.hashComments = p.hashComments
	s.tsql = p.tsql
	s.beginSemi = p.beginSemi
	s.oracle = p.oracle
	s.baseOracle = p.oracle
	s.topDeclare = p.topDeclare
	s.topCompound = p.topCompound
	s.topLabels = p.topLabels
	s.stmtStart = true
}

// reset discards any open block (a batch separator ends them all).
func (s *procState) reset() {
	*s = procState{on: s.on, tsql: s.tsql, beginSemi: s.beginSemi, oracle: s.baseOracle, baseOracle: s.baseOracle, topDeclare: s.topDeclare,
		topCompound: s.topCompound, topLabels: s.topLabels, stmtStart: true, hashComments: s.hashComments}
}

func (s *procState) semicolon() {
	s.stmtStart = true
	s.routineHdr = false
	s.loopHeader = false
	if s.routine != routineOpen {
		s.routine = routineNone
	}
	if s.depth == 0 {
		s.mysql = mysqlNone
		s.pendingIf = false
		s.caseExpr = 0
		s.createN = 0
		s.trigHdr = false
		s.typeBodyHdr = false
		s.oracle = s.baseOracle
	}
}

// opensTop reports whether a compound statement word (IF, LOOP, ...) for
// which was says whether it begins a statement opens a block: inside a
// block, or at the start of a top-level statement in MariaDB and BigQuery.
func (s *procState) opensTop(was bool) bool {
	return was && (s.depth > 0 || s.topCompound || s.mysql == mysqlCompound) && !s.tsql
}

func (s *procState) push(decl bool) {
	s.depth++
	if decl && s.depth <= 64 {
		s.declMask |= 1 << uint(s.depth-1)
	}
}

func (s *procState) pop() {
	if s.depth == 0 {
		return
	}
	if s.depth <= 64 {
		s.declMask &^= 1 << uint(s.depth-1)
	}
	s.depth--
	if s.depth == 0 {
		s.compound = false
		s.typeBody = false
		s.withDecl = false
	}
}

// absorbBegin consumes the BEGIN that follows an Oracle declaration section:
// the section and its body are one level.
func (s *procState) absorbBegin() bool {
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

// punct handles the few non-word tokens that start a statement: a label's
// ':' (MySQL) and the closing '>>' of a <<label>> (PL/SQL, PL/pgSQL).
func (s *procState) punct(src string, i int) {
	lbl := s.lblCand
	switch src[i] {
	case ' ', '\t', '\n', '\r', '\f', '\v':
		return
	}
	s.lblCand = false
	if s.depth == 0 {
		switch {
		case s.oracle && src[i] == '>':
			// A PL/SQL label (<<outer>> DECLARE ...) may come before a
			// top-level block.
		case s.topLabels && lbl && src[i] == ':' &&
			(i+1 >= len(src) || src[i+1] != ':' && src[i+1] != '='):
			// BigQuery: lbl: LOOP ... at the top level.
			s.stmtStart = true
			return
		default:
			return
		}
	}
	switch src[i] {
	case ':':
		if i+1 < len(src) && (src[i+1] == ':' || src[i+1] == '=') {
			return
		}
		if i > 0 && src[i-1] == ':' {
			return
		}
		s.stmtStart = true
	case '>':
		if i > 0 && src[i-1] == '>' {
			s.stmtStart = true
		}
	}
}

// word processes the identifier-like word src[i:j] and returns the index
// scanning should resume at (j, or later when a trailing END keyword was
// consumed together with it).
func (s *procState) word(src string, i, j int) int {
	k := procKind(src[i:j])
	was := s.stmtStart
	s.stmtStart = false
	s.lblCand = was && s.depth == 0
	if (s.mysql == mysqlCompound || s.pendingIf) && (s.caseExpr > 0 || k == kwCase && !was) {
		switch k {
		case kwCase:
			s.caseExpr++
		case kwEnd:
			s.caseExpr--
		}
		return j
	}
	if s.tsql && s.depth == 0 {
		s.tsqlRoutineWord(src, i, j, was)
	}
	prevType := s.prevType
	s.prevType = k == kwType
	if s.withDecl && was && s.depth == 1 && k != kwRoutine {
		// The statement after the WITH declarations: the declaration level
		// ends here and the query is an ordinary statement.
		s.pop()
	}
	if s.createN > 0 && k != kwCreate {
		s.createN++
		if s.createN > 6 {
			s.createN = 0
		}
	}
	switch k {
	case kwBegin:
		s.routineHdr = false
		s.createN = 0
		s.trigHdr = false
		if s.absorbBegin() {
			s.stmtStart = true
			return j
		}
		if beginNamesColumn(src, i) || !s.beginIsBlock(src, j) {
			return j
		}
		s.push(false)
		s.stmtStart = true
		// BEGIN [NOT] ATOMIC: the block's first statement follows ATOMIC.
		// T-SQL (BEGIN ATOMIC WITH (...)) and PL/SQL keep their own
		// boundaries.
		if s.tsql || s.oracle {
			return j
		}
		var b [12]byte
		w, _, end := peekWordWithHash(src, j, s.hashComments)
		if string(foldWord(&b, w)) == "not" {
			w, _, end = peekWordWithHash(src, end, s.hashComments)
		}
		if string(foldWord(&b, w)) == "atomic" {
			return end
		}

	case kwHandler:
		if s.depth > 0 && !s.tsql && !s.oracle {
			if end := s.handlerConditionsEnd(src, j); end > 0 {
				s.stmtStart = true
				return end
			}
		}

	case kwEnd:
		s.pop()
		w, _, end := peekWordWithHash(src, j, s.hashComments)
		var b [12]byte
		switch string(foldWord(&b, w)) {
		case "try", "catch":
			return end
		case "if", "loop", "while", "repeat", "case", "for":
			if !s.tsql {
				return end
			}
		}

	case kwCase:
		if s.depth > 0 || s.opensTop(was) {
			s.push(false)
		}

	case kwIf:
		if s.opensTop(was) {
			if s.depth == 0 && (s.mysql == mysqlCompound || s.topDeclare) {
				s.pendingIf = true
			} else {
				s.push(false)
			}
		}

	case kwWhile, kwFor:
		if s.opensTop(was) {
			s.push(false)
			s.loopHeader = true
		}

	case kwRepeat:
		if s.opensTop(was) {
			s.push(false)
			s.stmtStart = true
		}

	case kwLoop:
		if (s.depth > 0 || s.opensTop(was)) && !s.tsql {
			if s.loopHeader {
				s.loopHeader = false
			} else {
				s.push(false)
			}
			s.stmtStart = true
		}

	case kwDo:
		s.stmtStart = s.loopHeader || s.mysql != mysqlCompound
		s.loopHeader = false

	case kwThen, kwElse:
		if k == kwThen && s.pendingIf {
			s.pendingIf = false
			s.push(false)
		}
		s.stmtStart = true

	case kwDeclare:
		if (s.oracle || s.topDeclare) && s.trigHdr || s.oracle && was || s.topDeclare && was && s.depth == 0 {
			s.routineHdr = false
			s.createN = 0
			s.trigHdr = false
			s.push(true)
			s.stmtStart = true
		}

	case kwCreate:
		if (s.oracle || s.topDeclare) && was && s.depth == 0 {
			s.createN = 1
		}

	case kwTrigger:
		if (s.oracle || s.topDeclare) && s.createN > 0 {
			s.trigHdr = true
		}
		s.createN = 0

	case kwRoutine:
		if !s.oracle && s.topDeclare && s.createN > 0 && s.depth == 0 {
			// MariaDB: an sql_mode=ORACLE routine or package takes the
			// PL/SQL rules below; a default-mode package is one block up
			// to its END.
			switch mariaDBRoutineForm(src, i, j, s.hashComments) {
			case mariaDBRoutineOracle:
				s.oracle = true
			case mariaDBPackage:
				s.createN = 0
				s.push(false)
				return j
			}
		}
		if s.oracle {
			switch {
			case s.createN > 0:
				s.routineHdr = true
				s.createN = 0
			case s.depth > 0 && was:
				s.routineHdr = true
			case s.withDecl && s.depth == 1:
				s.routineHdr = true
			case s.typeBody && s.depth == 1 && !equalFoldASCII(src[i:j], "package"):
				// MEMBER / STATIC / MAP MEMBER / CONSTRUCTOR FUNCTION: the
				// keyword before it is not a statement start.
				s.routineHdr = true
			}
		}

	case kwWith:
		if s.oracle && was && s.depth == 0 {
			w, _, end := peekWordWithHash(src, j, s.hashComments)
			if equalFoldASCII(w, "function") || equalFoldASCII(w, "procedure") {
				// WITH function AS (...) names a CTE; a declaration is
				// followed by the routine name.
				w2, c2, _ := peekWordWithHash(src, end, s.hashComments)
				if c2 != '(' && !equalFoldASCII(w2, "as") {
					s.push(false)
					s.withDecl = true
				}
			}
		}

	case kwCompound:
		if s.oracle && s.trigHdr && s.depth == 0 {
			if w, _, end := peekWordWithHash(src, j, s.hashComments); equalFoldASCII(w, "trigger") {
				s.trigHdr = false
				s.push(false)
				s.compound = true
				s.stmtStart = true
				return end
			}
		}

	case kwTiming:
		if s.oracle && s.compound && s.depth == 1 && was && timingPointHeader(src, i, j, s.hashComments) {
			s.routineHdr = true
		}

	case kwBody:
		if s.oracle && s.createN > 0 && s.depth == 0 && prevType {
			s.typeBodyHdr = true
		}

	case kwIsAs:
		if s.oracle && s.typeBodyHdr {
			// CREATE TYPE BODY name AS: members follow, closed by END.
			s.typeBodyHdr = false
			s.createN = 0
			s.push(false)
			s.typeBody = true
			s.stmtStart = true
		} else if s.oracle && s.routineHdr && equalFoldASCII(src[i:j], "as") && nextWordIs(src, j, s.hashComments, "result") {
			// CONSTRUCTOR FUNCTION ... RETURN SELF AS RESULT: not the body.
		} else if s.oracle && s.routineHdr {
			s.routineHdr = false
			w, _, _ := peekWordWithHash(src, j, s.hashComments)
			var b [12]byte
			switch string(foldWord(&b, w)) {
			case "language", "external":
				// Call specification: no PL/SQL body follows.
			default:
				s.push(true)
				s.stmtStart = true
			}
		}
	}
	return j
}

// tsqlRoutineWord follows a T-SQL CREATE [OR ALTER] / ALTER PROCEDURE or
// TRIGGER up to its body. SQL Server reads everything up to the end of the
// batch as the body, so the ';' between the statements of a body written
// without BEGIN ... END do not end the definition; a BEGIN ... END body ends
// with its END. It mirrors the parser's tsqlOpenRoutineBody.
func (s *procState) tsqlRoutineWord(src string, i, j int, was bool) {
	if s.routine == routineOpen || s.routine == routineNone && !was {
		return
	}
	var b [12]byte
	word := foldWord(&b, src[i:j])
	switch s.routine {
	case routineNone:
		if string(word) == "create" || string(word) == "alter" {
			s.routine = routineCreate
		}
	case routineCreate:
		switch string(word) {
		case "or", "alter":
		case "proc", "procedure", "trigger":
			s.routine, s.notBody = routineHeader, -1
		default:
			s.routine = routineNone
		}
	case routineHeader:
		switch string(word) {
		case "exec", "execute":
			s.notBody = j // WITH EXECUTE AS OWNER
		case "as":
			if at := s.notBody; at >= 0 {
				s.notBody = -1
				if _, _, end := peekWordWithHash(src, at, s.hashComments); end == j {
					return
				}
			}
			s.routine = routineOpen
			w, _, end := peekWordWithHash(src, j, s.hashComments)
			switch {
			case equalFoldASCII(w, "external"):
				s.routine = routineNone
			case equalFoldASCII(w, "begin"):
				if !nextWordIs(src, end, s.hashComments, "try") && s.beginIsBlock(src, end) {
					s.routine = routineNone
				}
			}
		}
	}
}

// variable notes the T-SQL variable name ending at j: the AS in the
// parameter declaration @p AS INT does not start the body.
func (s *procState) variable(j int) {
	if s.routine == routineHeader {
		s.notBody = j
	}
}

// inOpenBody reports whether the ';' at src[i] separates two statements of a
// T-SQL routine body that ends with the batch. next is the index after the
// run of ';' that starts at i.
func (s *procState) inOpenBody(src string, i int) (next int, ok bool) {
	if s.routine != routineOpen {
		return 0, false
	}
	next = i + 1
	for {
		w, c, end := peekWordWithHash(src, next, s.hashComments)
		if c == ';' {
			next = end + 1
			continue
		}
		if c == 0 {
			return 0, false
		}
		if equalFoldASCII(w, "go") {
			if _, _, isGo := goLine(src, end-len(w), end); isGo {
				return 0, false
			}
		}
		return next, true
	}
}

// procKind classifies a word case-insensitively without allocating.
func procKind(w string) uint8 {
	if len(w) < 2 || len(w) > 9 {
		return kwOther
	}
	var b [12]byte
	switch string(foldWord(&b, w)) {
	case "begin":
		return kwBegin
	case "end":
		return kwEnd
	case "case":
		return kwCase
	case "if":
		return kwIf
	case "loop":
		return kwLoop
	case "while":
		return kwWhile
	case "for":
		return kwFor
	case "repeat":
		return kwRepeat
	case "then":
		return kwThen
	case "else":
		return kwElse
	case "do":
		return kwDo
	case "declare":
		return kwDeclare
	case "create":
		return kwCreate
	case "procedure", "function", "package":
		return kwRoutine
	case "trigger":
		return kwTrigger
	case "is", "as":
		return kwIsAs
	case "compound":
		return kwCompound
	case "before", "after", "instead":
		return kwTiming
	case "type":
		return kwType
	case "handler":
		return kwHandler
	case "body":
		return kwBody
	case "with":
		return kwWith
	}
	return kwOther
}

// foldWord lower-cases an ASCII word into buf. Words longer than the buffer
// come back empty (they match no keyword).
func foldWord(buf *[12]byte, w string) []byte {
	if len(w) > len(buf) {
		return nil
	}
	for i := 0; i < len(w); i++ {
		c := w[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		buf[i] = c
	}
	return buf[:len(w)]
}

// beginIsBlock reports whether the BEGIN ending at j opens a block rather
// than starting a transaction (BEGIN; BEGIN TRANSACTION; BEGIN IMMEDIATE …)
// or being a column or alias that happens to be called begin.
func (s *procState) beginIsBlock(src string, j int) bool {
	hashComments := s.hashComments
	w, c, end := peekWordWithHash(src, j, hashComments)
	if w == "" {
		// BEGIN :NEW.x := ..., BEGIN <<label>>, BEGIN "x" := ... open a
		// PL/SQL block; BEGIN at the end does not, and BEGIN; only in T-SQL,
		// whose transactions need TRAN.
		switch c {
		case ';':
			return s.beginSemi
		case ':', '"':
			return true
		case '<':
			return end+1 < len(src) && src[end+1] == '<'
		case '`':
			// BEGIN `label`: LOOP ... END LOOP (MySQL)
			if n := strings.IndexByte(src[end+1:], '`'); n >= 0 {
				_, c, _ = peekWordWithHash(src, end+n+2, hashComments)
				return c == ':'
			}
		}
		return false
	}
	var b [12]byte
	switch string(foldWord(&b, w)) {
	case "transaction", "tran", "work", "deferred", "immediate", "exclusive",
		"isolation", "read", "distributed", "deferrable", "from", "as", "and",
		"or", "in", "is", "where", "on", "using", "asc", "desc", "limit",
		"offset", "group", "order", "having", "union", "intersect", "except",
		"join", "inner", "left", "right", "outer", "cross", "natural",
		"between", "like", "ilike", "then", "when", "else", "collate", "over",
		"isnull", "notnull", "to", "by":
		return false
	case "conversation":
		w2, _, _ := peekWordWithHash(src, end, hashComments)
		return !s.tsql || !strings.EqualFold(w2, "timer")
	case "not":
		// BEGIN NOT ATOMIC (MariaDB) is a block; BEGIN NOT DEFERRABLE (PG)
		// is a transaction.
		w2, _, _ := peekWordWithHash(src, end, hashComments)
		var b2 [12]byte
		return string(foldWord(&b2, w2)) == "atomic"
	}
	return true
}

// handlerConditionsEnd returns the index after the condition list of a MySQL
// handler, DECLARE ... HANDLER FOR condition [, condition ...] statement, given
// the index after HANDLER, or 0 when no such list starts there.
func (s *procState) handlerConditionsEnd(src string, j int) int {
	w, _, j := peekWordWithHash(src, j, s.hashComments)
	if !equalFoldASCII(w, "for") {
		return 0
	}
	for {
		w, c, end := peekWordWithHash(src, j, s.hashComments)
		if equalFoldASCII(w, "not") { // NOT FOUND
			w, c, end = peekWordWithHash(src, end, s.hashComments)
		} else if equalFoldASCII(w, "sqlstate") { // SQLSTATE [VALUE] 'state'
			w, c, end = peekWordWithHash(src, end, s.hashComments)
			if equalFoldASCII(w, "value") {
				w, c, end = peekWordWithHash(src, end, s.hashComments)
			}
		}
		if w == "" {
			if c != '\'' && c != '"' && c != '`' {
				return 0
			}
			n := strings.IndexByte(src[end+1:], c)
			if n < 0 {
				return 0
			}
			end += n + 2
		}
		_, c, next := peekWordWithHash(src, end, s.hashComments)
		if c != ',' {
			return end
		}
		j = next + 1
	}
}

// beginNamesColumn reports whether the BEGIN starting at i is a column name
// rather than a block opener because of what precedes it: a column list
// ("(begin INT", ", begin DATE") or an ALTER TABLE column clause ("ADD
// COLUMN begin INT", "MODIFY begin TIME"). Treating such a BEGIN as a block
// would merge the following statements up to the next unrelated END.
func beginNamesColumn(src string, i int) bool {
	k := i
	for k > 0 && (src[k-1] == ' ' || src[k-1] == '\t' || src[k-1] == '\n' || src[k-1] == '\r') {
		k--
	}
	if k == 0 {
		return false
	}
	if c := src[k-1]; c == ',' || c == '(' {
		return true
	}
	e := k
	for k > 0 && isWordByte(src[k-1]) {
		k--
	}
	var b [12]byte
	switch string(foldWord(&b, src[k:e])) {
	case "column", "add", "modify", "change", "alter", "drop", "rename":
		return true
	}
	return false
}

// peekWord skips whitespace and comments from j and returns the word that
// follows (empty when the next token is not a word), the byte found there
// (0 at end of input) and the index just past the word.
func peekWord(src string, j int) (w string, c byte, end int) {
	return peekWordWithHash(src, j, false)
}

func peekWordWithHash(src string, j int, hashComments bool) (w string, c byte, end int) {
	for j < len(src) {
		c = src[j]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v':
			j++
			continue
		case (c == '-' && j+1 < len(src) && src[j+1] == '-') || (c == '#' && hashComments):
			for j < len(src) && src[j] != '\n' {
				j++
			}
			continue
		case c == '/' && j+1 < len(src) && src[j+1] == '*':
			e := strings.Index(src[j+2:], "*/")
			if e < 0 {
				return "", 0, len(src)
			}
			j += e + 4
			continue
		}
		if isWordByte(c) {
			k := j + 1
			for k < len(src) && isWordByte(src[k]) {
				k++
			}
			return src[j:k], c, k
		}
		return "", c, j
	}
	return "", 0, j
}

// elseFollows reports whether the next word at or after j is ELSE: in T-SQL
// "IF @x = 1 PRINT 'a'; ELSE PRINT 'b'" the ';' does not end the IF.
func elseFollows(src string, j int) bool {
	w, _, _ := peekWord(src, j)
	return len(w) == 4 && equalFoldASCII(w, "else")
}

// commentsOnly reports whether seg holds nothing but whitespace and comments.
func commentsOnly(seg string) bool {
	_, c, end := peekWord(seg, 0)
	return c == 0 && end >= len(seg)
}

// isWordByte reports whether c can be part of an identifier-like word.
func isWordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' ||
		c >= 'A' && c <= 'Z' || c >= 0x80
}

// prevIsQualifier reports whether the byte before i marks the word at i as
// part of a qualified name, variable or temp-table name (x.end, @begin,
// #case), which is never a keyword.
func prevIsQualifier(src string, i int) bool {
	if i == 0 {
		return false
	}
	switch src[i-1] {
	case '.', '@', '#', '$':
		return true
	}
	return false
}

func asciiFold(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// equalFoldASCII compares s with the lower-case ASCII word lower.
func equalFoldASCII(s, lower string) bool {
	if len(s) != len(lower) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if asciiFold(s[i]) != lower[i] {
			return false
		}
	}
	return true
}

// lineStartOK reports whether only blanks precede index i on its line, and
// returns the index where that line starts.
func lineStartOK(src string, i int) (ls int, ok bool) {
	ls = i
	for ls > 0 {
		c := src[ls-1]
		if c == '\n' {
			return ls, true
		}
		if c != ' ' && c != '\t' && c != '\r' {
			// A byte order mark in front of the first line is not content.
			if ls == 3 && src[:3] == "\xef\xbb\xbf" {
				return 0, true
			}
			return 0, false
		}
		ls--
	}
	return 0, true
}

// skipBlanks advances over spaces, tabs and carriage returns.
func skipBlanks(src string, j int) int {
	for j < len(src) && (src[j] == ' ' || src[j] == '\t' || src[j] == '\r') {
		j++
	}
	return j
}

// afterLine returns the index just past the line break at j (or len(src))
// and whether j is at a line end.
func afterLine(src string, j int) (int, bool) {
	if j >= len(src) {
		return len(src), true
	}
	if src[j] == '\n' {
		return j + 1, true
	}
	return 0, false
}

// lineOnly reports whether src[i:j] is the only thing on its line. It
// returns the line start and the index just past the line break.
func lineOnly(src string, i, j int) (ls, le int, ok bool) {
	ls, ok = lineStartOK(src, i)
	if !ok {
		return 0, 0, false
	}
	le, ok = afterLine(src, skipBlanks(src, j))
	if !ok {
		return 0, 0, false
	}
	return ls, le, true
}

// goLine recognises a T-SQL GO [count] line with SQL comments, using the
// same comment and repeat-count rules as the parser's batch.Line helper.
func goLine(src string, i, j int) (ls, le int, ok bool) {
	ls, ok = lineStartOK(src, i)
	if !ok {
		return 0, 0, false
	}
	le, ok = batch.TextEnd(src, j)
	if !ok {
		return 0, 0, false
	}
	return ls, le, true
}

// maxDelimiterLen caps the MySQL DELIMITER token length. Real delimiters are
// a few bytes (";", "//", "$$"); a longer token is treated as plain text.
const maxDelimiterLen = 32

// delimiterLine recognises the mysql client's "DELIMITER <token>" directive
// at src[i:j] and returns the new delimiter ("" for the default ';'). Tokens
// longer than maxDelimiterLen are not recognised.
func delimiterLine(src string, i, j int) (ls, le int, delim string, ok bool) {
	ls, ok = lineStartOK(src, i)
	if !ok || j >= len(src) || (src[j] != ' ' && src[j] != '\t') {
		return 0, 0, "", false
	}
	k := skipBlanks(src, j)
	e := k
	for e < len(src) && src[e] != ' ' && src[e] != '\t' && src[e] != '\r' && src[e] != '\n' {
		e++
	}
	if e == k {
		return 0, 0, "", false
	}
	tok := src[k:e]
	if len(tok) > maxDelimiterLen {
		// Not a plausible delimiter: leave the line as ordinary text. A huge
		// delimiter would make the per-byte prefix match quadratic.
		return 0, 0, "", false
	}
	le, ok = afterLine(src, skipBlanks(src, e))
	if !ok {
		// Trailing text after the token: ignore it like the client does.
		for e < len(src) && src[e] != '\n' {
			e++
		}
		le, _ = afterLine(src, e)
	}
	if tok == ";" {
		tok = ""
	}
	return ls, le, tok, true
}

// appendNonBlank appends seg unless it is empty or whitespace-only.
func appendNonBlank(out []string, seg string) []string {
	for i := 0; i < len(seg); i++ {
		switch seg[i] {
		case ' ', '\t', '\n', '\r', '\f', '\v':
			continue
		}
		return append(out, seg)
	}
	return out
}

// nextWordIs reports whether the word after src[:j] is the lower-case word.
func nextWordIs(src string, j int, hashComments bool, lower string) bool {
	w, _, _ := peekWordWithHash(src, j, hashComments)
	return equalFoldASCII(w, lower)
}

// timingPointHeader reports whether the word at src[i:j] opens an Oracle
// compound trigger timing-point header: BEFORE|AFTER STATEMENT,
// BEFORE|AFTER EACH ROW, INSTEAD OF EACH ROW.
func timingPointHeader(src string, i, j int, hashComments bool) bool {
	w, _, end := peekWordWithHash(src, j, hashComments)
	if equalFoldASCII(src[i:j], "instead") {
		if !equalFoldASCII(w, "of") {
			return false
		}
		w, _, end = peekWordWithHash(src, end, hashComments)
	}
	switch {
	case equalFoldASCII(w, "statement"):
		return true
	case equalFoldASCII(w, "each"):
		return nextWordIs(src, end, hashComments, "row")
	}
	return false
}

// MariaDB routine header forms (see mariaDBRoutineForm).
const (
	mariaDBRoutineDefault uint8 = iota
	mariaDBRoutineOracle
	mariaDBPackage
)

// mariaDBRoutineForm classifies the MariaDB routine header whose FUNCTION,
// PROCEDURE or PACKAGE word is src[i:j]: an sql_mode=ORACLE routine or
// package (FUNCTION f [(...)] RETURN ..., PROCEDURE p [(...)] {AS | IS},
// PACKAGE [BODY] name {AS | IS}), a default-mode package (PACKAGE [BODY]
// name followed by its routines) or a default-mode routine. It mirrors the
// parser's mariaDBRoutineForm.
func mariaDBRoutineForm(src string, i, j int, hash bool) uint8 {
	if w := prevWord(src, i); equalFoldASCII(w, "editionable") || equalFoldASCII(w, "noneditionable") {
		// Oracle edition-based redefinition, which MariaDB does not have.
		return mariaDBRoutineDefault
	}
	pkg := equalFoldASCII(src[i:j], "package")
	w, _, end := peekWordWithHash(src, j, hash)
	if pkg && equalFoldASCII(w, "body") {
		j = end
		w, _, end = peekWordWithHash(src, j, hash)
	}
	if equalFoldASCII(w, "if") {
		w2, _, e2 := peekWordWithHash(src, end, hash)
		w3, _, e3 := peekWordWithHash(src, e2, hash)
		if equalFoldASCII(w2, "not") && equalFoldASCII(w3, "exists") {
			j = e3
		}
	}
	j, ok := skipObjectName(src, j, hash)
	if !ok {
		return mariaDBRoutineDefault
	}
	if !pkg {
		if _, c, at := peekWordWithHash(src, j, hash); c == '(' {
			if j, ok = skipGroup(src, at, hash); !ok {
				return mariaDBRoutineDefault
			}
		}
	}
	w, _, _ = peekWordWithHash(src, j, hash)
	switch {
	case equalFoldASCII(w, "as"), equalFoldASCII(w, "is"):
		return mariaDBRoutineOracle
	case !pkg && equalFoldASCII(w, "return"):
		return mariaDBRoutineOracle
	case pkg:
		return mariaDBPackage
	}
	return mariaDBRoutineDefault
}

// prevWord returns the word that ends right before src[i] after optional
// whitespace, or "".
func prevWord(src string, i int) string {
	for i > 0 && (src[i-1] == ' ' || src[i-1] == '\t' || src[i-1] == '\n' || src[i-1] == '\r') {
		i--
	}
	j := i
	for j > 0 && isWordByte(src[j-1]) {
		j--
	}
	return src[j:i]
}

// skipObjectName skips the possibly qualified object name (words and
// backtick-delimited parts joined by '.') that starts at or after j, and
// returns the index after it; ok is false when no name starts there.
func skipObjectName(src string, j int, hash bool) (int, bool) {
	for part := 0; ; part++ {
		w, c, end := peekWordWithHash(src, j, hash)
		switch {
		case w != "":
			j = end
		case c == '`':
			k := end + 1
			for {
				q := strings.IndexByte(src[k:], '`')
				if q < 0 {
					return 0, false
				}
				k += q + 1
				if k < len(src) && src[k] == '`' {
					k++ // a doubled backtick inside the name
					continue
				}
				break
			}
			j = k
		default:
			return 0, part > 0
		}
		if j >= len(src) || src[j] != '.' {
			return j, true
		}
		j++
	}
}

// skipGroup returns the index after the parenthesized group that opens at
// src[j], skipping quoted text and comments inside it; ok is false when the
// group does not close.
func skipGroup(src string, j int, hash bool) (int, bool) {
	depth := 0
	for j < len(src) {
		c := src[j]
		switch {
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				return j + 1, true
			}
		case c == '\'' || c == '"' || c == '`':
			k := j + 1
			for k < len(src) && src[k] != c {
				if src[k] == '\\' && c != '`' {
					k++
				}
				k++
			}
			if k >= len(src) {
				return 0, false
			}
			j = k
		case c == '-' && j+1 < len(src) && src[j+1] == '-', c == '#' && hash:
			for j < len(src) && src[j] != '\n' {
				j++
			}
			continue
		case c == '/' && j+1 < len(src) && src[j+1] == '*':
			e := strings.Index(src[j+2:], "*/")
			if e < 0 {
				return 0, false
			}
			j += e + 4
			continue
		}
		j++
	}
	return 0, false
}
