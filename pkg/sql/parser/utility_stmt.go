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

// utility_stmt.go parses the utility-statement family: transaction control,
// SET, USE, CALL and the long tail of session, privilege and maintenance
// statements (GRANT, REVOKE, COMMENT ON, VACUUM, LOCK, KILL, PREPARE, T-SQL
// DECLARE / IF / PRINT, ...). parseStatement reaches this code only after its
// type switch found no other statement, so ordinary queries never pay for it.

package parser

import (
	"math"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// maxReplicationWordLen fits GROUP_REPLICATION.
const maxReplicationWordLen = 24

// maxUtilityWordLen bounds the leading words matched by utilityWord.
const maxUtilityWordLen = 16

// utilityWord returns the upper-cased value of the token at index i when it
// is a bare (unquoted) word that could start or qualify a utility statement,
// and "" otherwise.
func (p *Parser) utilityWord(i int) string {
	return p.utilityWordMax(i, maxUtilityWordLen)
}

// utilityWordMax is utilityWord for words of up to limit bytes
// (GROUP_REPLICATION is longer than maxUtilityWordLen).
func (p *Parser) utilityWordMax(i, limit int) string {
	if i < 0 || i >= len(p.tokens) {
		return ""
	}
	tok := &p.tokens[i]
	v := tok.Token.Value
	if v == "" || len(v) > limit || tok.Token.Quote != 0 || isQuotedSpan(tok) {
		return ""
	}
	switch tok.Token.Type {
	case models.TokenTypeDoubleQuotedString, models.TokenTypeString,
		models.TokenTypeSingleQuotedString, models.TokenTypeDollarQuotedString,
		models.TokenTypeNumber, models.TokenTypePlaceholder:
		return ""
	}
	class := wordClass(v)
	if class >= wordDigit {
		return ""
	}
	if class == wordUpper {
		return v // already upper case, as strings.ToUpper would return it
	}
	if !p.IsSQLServer() {
		return upperASCIIWord(v, &p.nestState().strs)
	}
	// A token view shortens p.tokens to a prefix of tokenBuf, which then
	// holds the whole parse.
	return p.nestState().upperWord(i, max(len(p.tokens), len(p.tokenBuf)), v)
}

// maxUpperWordLen bounds the words upperASCIIWord upper-cases on the stack:
// the largest utilityWordMax limit.
const maxUpperWordLen = maxReplicationWordLen

// upperWord is upperASCIIWord(v) for the value v of token i of a SQL Server
// parse of about the given number of tokens. SQL Server statements end
// implicitly, so the statement and block scanners classify each token
// several times; the result is kept per token index for the whole parse, so
// each of the first maxTSQLWords tokens is upper-cased once.
func (n *tsqlNestState) upperWord(i, tokens int, v string) string {
	if i >= len(n.words) {
		if i >= maxTSQLWords {
			return upperASCIIWord(v, &n.strs)
		}
		n.growWords(i+1, tokens)
	}
	// The entry is checked against the value, so a token view that
	// replaced the token, or a previous parse, cannot leave a stale word.
	if w := n.words[i]; upperOf(w, v) {
		return w
	}
	w := upperASCIIWord(v, &n.strs)
	n.words[i] = w
	return w
}

// upperOf reports whether upper is the ASCII upper-case form of v, which holds
// only letters and '_' (clearing 0x20 upper-cases a letter and keeps '_').
func upperOf(upper, v string) bool {
	if len(upper) != len(v) || upper == "" {
		return false
	}
	for j := 0; j < len(v); j++ {
		if upper[j] != v[j]&^0x20 {
			return false
		}
	}
	return true
}

// upperASCIIWord is strings.ToUpper for a word of ASCII letters and '_'. The
// word is upper-cased into a stack buffer and looked up in
// utilityWordIntern, which does not allocate; only words that are not
// keywords allocate their upper-case copy, in arena.
func upperASCIIWord(v string, arena *textArena) string {
	var buf [maxUpperWordLen]byte
	if len(v) > len(buf) {
		return strings.ToUpper(v)
	}
	b := buf[:len(v)]
	for j := 0; j < len(v); j++ {
		c := v[j]
		if 'a' <= c && c <= 'z' {
			c -= 'a' - 'A'
		}
		b[j] = c
	}
	if w, ok := utilityWordIntern()[string(b)]; ok {
		return w
	}
	return arena.copy(b)
}

// utilityWordIntern returns a map from the upper-case keywords utilityWord
// results are compared with to themselves, so a lower-case keyword is
// upper-cased without allocating. It holds the keyword tables of package
// keywords, the statement-start tables of this package and the procedural
// block words; any other word is upper-cased by allocating, as
// strings.ToUpper does. The map is built on first use, so programs that
// never upper-case a lower-case utility word do not pay for it.
var utilityWordIntern = sync.OnceValue(func() map[string]string {
	m := make(map[string]string, 1024)
	add := func(w string) {
		if w == "" || len(w) > maxUpperWordLen {
			return
		}
		for j := 0; j < len(w); j++ {
			if c := w[j]; c != '_' && (c < 'A' || c > 'Z') {
				return // never a utilityWord result
			}
		}
		m[w] = w
	}
	addKeywords := func(kws []keywords.Keyword) {
		for _, kw := range kws {
			add(kw.Word)
		}
	}
	addKeywords(keywords.RESERVED_FOR_TABLE_ALIAS)
	addKeywords(keywords.ADDITIONAL_KEYWORDS)
	for _, d := range keywords.AllDialects() {
		addKeywords(keywords.DialectKeywords(d))
	}
	for _, table := range []map[string]bool{tsqlStatementWords, implicitStartWords} {
		for w := range table {
			add(w)
		}
	}
	// The implicit-end leaders are implicitStartWords and
	// tsqlCursorFlowWords (see isImplicitEndLeader).
	for _, table := range [][]string{tsqlCursorFlowWords[:], standaloneUtility[:]} {
		for _, w := range table {
			add(w)
		}
	}
	for _, w := range []string{
		"BEGIN", "END", "TRY", "CATCH", "TRAN", "TRANSACTION", "WORK", "ATOMIC",
		"IF", "ELSE", "ELSEIF", "THEN", "CASE", "WHEN", "WHILE", "LOOP", "REPEAT",
		"FOR", "DO", "NOT", "NULL", "AND", "OR", "IS", "IN", "AS", "ON", "TO",
		"FROM", "INTO", "WHERE", "VALUES", "TABLE", "VIEW", "PROCEDURE", "PROC",
		"FUNCTION", "TRIGGER", "INDEX", "SCHEMA", "DATABASE", "CURSOR", "NEXT",
		"COMMIT", "ROLLBACK", "SAVE", "SAVEPOINT", "RELEASE", "START", "GO",
	} {
		add(w)
	}
	return m
})

// isQuotedSpan reports whether a token's source span is wider than its value
// on a single line, which is how a delimited identifier (`x`, [x]) whose
// delimiters the tokenizer stripped is recognized.
func isQuotedSpan(tok *models.TokenWithSpan) bool {
	return tok.Start.Line != 0 && tok.Start.Line == tok.End.Line &&
		tok.End.Column-tok.Start.Column > len(tok.Token.Value)
}

// parseUtilityStatement parses a utility statement starting at the current
// token. ok is false when the current token does not start one, in which case
// the parser position is unchanged.
func (p *Parser) parseUtilityStatement() (stmt ast.Statement, ok bool, err error) {
	if !p.atStatementBoundary() {
		return nil, false, nil
	}
	if (p.isUnquotedWord("ATTACH") || p.isUnquotedWord("DETACH")) && (p.peekValueIs(1, "RLS") || p.peekValueIs(1, "MASKING")) && p.peekValueIs(2, "POLICY") {
		return nil, true, p.expectedError("Redshift for ATTACH or DETACH POLICY")
	}
	if p.IsSQLServer() && p.isTSQLLabelAt(p.currentPos) {
		pos := p.currentLocation()
		end := p.currentPos + 2
		text := p.renderTokenRange(p.currentPos, end)
		p.seek(end)
		p.markImplicitEnd(end)
		return &ast.UtilityStatement{Kind: "LABEL", Text: text, Pos: pos}, true, nil
	}
	if p.IsOracle() {
		// <<label>> [<<label>> ...] BEGIN | DECLARE: a labelled PL/SQL
		// anonymous block.
		if j := p.plsqlLabelsEnd(p.currentPos); j > p.currentPos {
			if w := p.utilityWord(j); w == "BEGIN" || w == "DECLARE" {
				return p.parseVerbatimStatement(w)
			}
			return nil, false, nil
		}
	}
	if p.IsBigQuery() && p.isNamePartAt(p.currentPos) && p.currentPos+2 < len(p.tokens) &&
		p.tokens[p.currentPos+1].Token.Type == models.TokenTypeColon {
		// lbl: BEGIN | LOOP | WHILE | FOR | REPEAT ... END ... [lbl]
		switch w := p.utilityWord(p.currentPos + 2); w {
		case "BEGIN", "LOOP", "WHILE", "FOR", "REPEAT":
			return p.parseCompoundStatement(w)
		}
		return nil, false, nil
	}
	word := p.utilityWord(p.currentPos)
	if word == "" {
		return nil, false, nil
	}
	if word == "EXECUTE" && p.peekTypeAt(1) == models.TokenTypeAs {
		return p.parseUtilityExecuteAs()
	}
	if m, gated := utilityDialects(word); gated && m&p.alterMask() == 0 {
		return nil, false, nil // not a statement of this dialect
	}
	next := p.utilityWord(p.currentPos + 1)
	if word == "DECLARE" && p.isMariaDB() {
		// MariaDB has no top-level DECLARE but the sql_mode=ORACLE anonymous
		// block DECLARE ... BEGIN ... END.
		if err := p.mariaDBDeclareBlockClosed(); err != nil {
			return nil, true, err
		}
		return p.parseMariaDBBlock(word)
	}
	switch word {
	case "ADMINISTER", "ASSOCIATE":
		return p.parseOracleAdministrativeCommand(word, next)
	case "BEGIN":
		if p.beginIsBlock(next) || p.mariaDBBeginLabelAt(p.currentPos) {
			if p.IsSQLServer() {
				if next == "TRY" {
					return p.parseTSQLTryCatch()
				}
				return p.parseTSQLBlock()
			}
			if p.isMariaDB() {
				if err := p.mariaDBBeginBlockClosed(); err != nil {
					return p.beginTransactionOr(err)
				}
				savedPos, savedTok := p.currentPos, p.currentToken
				stmt, ok, err := p.parseMariaDBBlock("BEGIN")
				if err != nil {
					p.currentPos, p.currentToken = savedPos, savedTok
					return p.beginTransactionOr(err)
				}
				return stmt, ok, nil
			}
			if p.IsBigQuery() {
				savedPos, savedTok := p.currentPos, p.currentToken
				stmt, ok, err := p.parseCompoundStatement("BEGIN")
				if ok && err == nil {
					return stmt, ok, err
				}
				p.currentPos, p.currentToken = savedPos, savedTok
				if err == nil {
					err = p.expectedError("END closing the BEGIN block")
				}
				return p.beginTransactionOr(err)
			}
			return p.parseVerbatimStatement("BEGIN")
		}
		return p.parseTransactionStatement("BEGIN")
	case "START":
		if next == "" {
			next = p.utilityWordMax(p.currentPos+1, maxReplicationWordLen)
		}
		switch next {
		case "TRANSACTION":
			return p.parseTransactionStatement("START TRANSACTION")
		case "REPLICA", "SLAVE", "GROUP_REPLICATION", "ALL":
			return p.parseReplicationControl(word, next)
		}
		return nil, false, nil
	case "STOP":
		if next == "" {
			next = p.utilityWordMax(p.currentPos+1, maxReplicationWordLen)
		}
		return p.parseReplicationControl(word, next)
	case "COMMIT", "ROLLBACK", "SAVEPOINT":
		return p.parseTransactionStatement(word)
	case "ABORT":
		return p.parseTransactionStatement("ROLLBACK")
	case "RELEASE":
		return p.parseTransactionStatement("RELEASE SAVEPOINT")
	case "SAVE":
		if p.dialect != string(keywords.DialectSQLServer) || (next != "TRAN" && next != "TRANSACTION") {
			return nil, false, nil
		}
		return p.parseTransactionStatement("SAVEPOINT")
	case "END":
		if p.IsSQLServer() {
			// END, END TRY, END CATCH close a T-SQL block that did not
			// open here.
			return nil, true, p.unmatchedEndError()
		}
		// END [WORK | TRANSACTION] commits the current transaction
		// (PostgreSQL, SQLite).
		return p.parseTransactionStatement("END")
	case "SET":
		return p.parseSetStatement()
	case "USE":
		return p.parseUseStatement()
	case "CALL":
		return p.parseCallStatement()
	case "ANALYZE":
		// MariaDB ANALYZE [FORMAT=JSON] <statement> runs and explains it.
		// ANALYZE TABLE t ... (MySQL, MariaDB, Oracle) is the maintenance
		// statement, whatever words follow the table.
		if p.alterDialect(dialectMariaDB) && next != "TABLE" && next != "LOCAL" &&
			next != "NO_WRITE_TO_BINLOG" && p.peekStatementAfterOptions() {
			p.advance()
			s, err := p.parseDescribeStatement("ANALYZE")
			return s, true, err
		}
		mask := p.alterMask()
		if mask == dialectAll && next != "TABLE" && next != "LOCAL" && next != "NO_WRITE_TO_BINLOG" ||
			mask != dialectAll && mask&(txnPostgres|dialectSQLite) != 0 {
			return p.parseGrammarStatement(word, p.analyzeEnd)
		}
		return p.parseVerbatimStatement(word)
	case "COMMENT":
		if next != "ON" {
			return nil, false, nil
		}
		return p.parseVerbatimStatement(word)
	case "IF", "WHILE":
		if p.dialect != string(keywords.DialectSQLServer) {
			return p.parseCompoundStatement(word)
		}
		return p.parseTSQLConditional(word)
	case "LOOP", "REPEAT", "FOR", "CASE":
		return p.parseCompoundStatement(word)
	case "RAISE":
		// BigQuery: RAISE USING MESSAGE = message. A bare RAISE re-raises
		// the error being handled, so it only appears inside a block.
		if !p.IsBigQuery() || next != "USING" || p.utilityWord(p.currentPos+2) != "MESSAGE" ||
			p.tokenAt(3).Token.Type != models.TokenTypeEq {
			return nil, false, nil
		}
		return p.parseVerbatimStatement(word)
	case "FETCH", "CLOSE":
		// SQL Server cursor statements, and the SQL-standard / PostgreSQL
		// ones (FETCH [direction] FROM c, CLOSE c | ALL).
		if p.dialect != string(keywords.DialectSQLServer) && p.alterMask()&txnPostgres == 0 {
			return nil, false, nil
		}
		return p.parseVerbatimArgs(word)
	case "PRINT", "THROW", "RAISERROR", "DENY", "WAITFOR", "DBCC", "BULK", "EXEC", "RETURN", "REVERT",
		"OPEN", "BREAK", "CONTINUE", "GOTO":
		if word == "RETURN" && p.IsBigQuery() {
			// BigQuery: RETURN ends the script; it takes no value.
			switch p.peekToken().Token.Type {
			case models.TokenTypeSemicolon, models.TokenTypeEOF:
				return p.parseVerbatimStatement(word)
			}
			return nil, false, nil
		}
		if p.dialect != string(keywords.DialectSQLServer) {
			return nil, false, nil
		}
		return p.parseVerbatimArgs(word)
	case "MOVE":
		return p.parseVerbatimArgs(word) // PostgreSQL: MOVE [direction] [FROM | IN] cursor
	case "REASSIGN", "SECURITY", "IMPORT", "CACHE", "CHANGE", "ENABLE", "DISABLE", "EXPORT":
		// A bare MOVE, SECURITY, CHANGE, ... is a name, not a statement:
		// the second word of the statement is required.
		if !isUtilitySecondWord(word, next) {
			return nil, false, nil
		}
		return p.parseVerbatimArgs(word)
	case "SHUTDOWN", "RECONFIGURE":
		return p.parseVerbatimArgs(word)
	case "BINLOG", "RESTORE", "AUDIT", "NOAUDIT", "UNLOAD", "ASSERT", "UNSET":
		return p.parseVerbatimArgs(word)
	case "EXISTS":
		// ClickHouse EXISTS [TEMPORARY] TABLE | DATABASE | DICTIONARY name.
		if p.dialect != string(keywords.DialectClickHouse) {
			return nil, false, nil
		}
		return p.parseVerbatimArgs(word)
	case "GRANT", "REVOKE":
		if p.IsSQLServer() {
			return p.parseVerbatimArgs(word)
		}
		return p.parseGrammarStatement(word, p.grantEnd)
	case "COPY":
		if p.dialect == string(keywords.DialectPostgreSQL) {
			return p.parseGrammarStatement(word, p.copyEnd)
		}
		if next != "INTO" {
			// Without a dialect (and in Redshift) COPY takes the
			// PostgreSQL grammar when it fits; Redshift's many options
			// fall back to the verbatim form.
			saved, savedTok := p.currentPos, p.currentToken
			if end, err := p.copyEnd(saved); err == nil && (end >= len(p.tokens) ||
				p.tokens[end].Token.Type == models.TokenTypeSemicolon ||
				p.tokens[end].Token.Type == models.TokenTypeEOF ||
				p.startsLine(end) || p.startsNewStatementAnywhere(end)) {
				p.currentPos, p.currentToken = saved, savedTok
				return p.parseGrammarStatement(word, p.copyEnd)
			}
			p.currentPos, p.currentToken = saved, savedTok
		}
		return p.parseVerbatimArgs(word)
	case "DO":
		// PostgreSQL: DO [LANGUAGE lang] 'code' (usually $$ ... $$);
		// MySQL: DO expr [, expr], where $$ ... $$ is no expression.
		i := p.currentPos + 1
		pg := p.alterMask()&dialectPostgres != 0
		if p.alterMask()&dialectMySQLFamily == 0 {
			if next == "LANGUAGE" {
				i += 2
			}
			if !p.isStringAt(i) && p.utilityWord(i) != "LANGUAGE" {
				return nil, false, nil
			}
		} else if !pg && i < len(p.tokens) && p.tokens[i].Token.Type == models.TokenTypeDollarQuotedString {
			return nil, false, nil
		}
		return p.parseVerbatimArgs(word)
	case "LOAD":
		// PostgreSQL has only LOAD 'library'; LOAD DATA is MySQL's and
		// BigQuery's.
		if p.alterMask() == dialectPostgres && !p.isStringAt(p.currentPos+1) ||
			p.alterMask() == dialectBigQuery && next != "DATA" {
			return nil, false, nil
		}
		return p.parseVerbatimArgs(word)
	case "VACUUM":
		return p.parseGrammarStatement(word, p.vacuumEnd)
	case "LISTEN", "UNLISTEN", "NOTIFY":
		return p.parseGrammarStatement(word, p.listenEnd)
	case "DECLARE":
		return p.parseCursorDeclaration()
	case "LOCK", "UNLOCK", "KILL", "FLUSH", "OPTIMIZE",
		"CHECK", "REPAIR", "CHECKSUM", "PREPARE",
		"EXECUTE", "DEALLOCATE", "RENAME", "REINDEX",
		"CLUSTER", "CHECKPOINT", "DISCARD", "RESET", "XA", "BACKUP", "FLASHBACK",
		"PURGE", "EXCHANGE", "SYSTEM", "ATTACH", "DETACH", "HANDLER",
		"INSTALL", "UNINSTALL":
		return p.parseVerbatimArgs(word)
	case "UNDROP":
		if p.IsClickHouse() {
			return p.parseGrammarStatement(word, p.clickHouseUndropEnd)
		}
		return p.parseVerbatimArgs(word)
	case "TABLE":
		// TABLE name [ORDER BY ...] [LIMIT ...] (PostgreSQL, MySQL 8).
		if next == "" && !p.isIdentifierAt(p.currentPos+1) {
			return nil, false, nil
		}
		return p.parseVerbatimStatement(word)
	}
	return nil, false, nil
}

// isUtilitySecondWord reports whether next may follow word in one of the
// utility statements that start with a word that is also an ordinary name
// (CHANGE, MOVE, SECURITY): those require their second word.
func isUtilitySecondWord(word, next string) bool {
	switch word {
	case "REASSIGN":
		return next == "OWNED"
	case "SECURITY":
		return next == "LABEL"
	case "IMPORT":
		return next == "FOREIGN"
	case "CACHE":
		return next == "INDEX"
	case "CHANGE":
		return next == "MASTER" || next == "REPLICATION"
	case "ENABLE", "DISABLE":
		return next == "TRIGGER"
	case "EXPORT":
		return next == "DATA"
	}
	return false
}

// utilityDialects returns, for the utility statements that only some
// dialects have, the dialects that accept them (gated is false for any other
// word); a parser without a dialect accepts all of them. Elsewhere the word is not a statement, so the input
// is reported as "expected statement" instead of being kept verbatim
// (VACUUM in Oracle, LISTEN in MySQL, DO $$ ... $$ outside PostgreSQL).
// The transaction statements (see transactionEnd) and the T-SQL statements
// (gated in parseUtilityStatement) are not listed.
func utilityDialects(word string) (m alterDialects, gated bool) {
	switch word {
	case "GRANT", "REVOKE", "SET":
		return dialectAll &^ dialectSQLite, true
	case "VACUUM":
		return txnPostgres | dialectSQLite, true
	case "LOCK":
		return txnPostgres | dialectMySQLFamily | dialectOracle, true
	case "UNLOCK", "FLUSH", "REPAIR", "CHECKSUM", "HANDLER", "XA", "INSTALL", "UNINSTALL":
		return dialectMySQLFamily, true
	case "KILL":
		return dialectMySQLFamily | dialectClickHouse | dialectSQLServer, true
	case "OPTIMIZE", "CHECK":
		return dialectMySQLFamily | dialectClickHouse, true
	case "LISTEN", "NOTIFY", "UNLISTEN", "DISCARD", "CLUSTER":
		return dialectPostgres, true
	case "PREPARE", "RESET":
		return txnPostgres | dialectMySQLFamily, true
	case "EXECUTE":
		return txnPostgres | dialectMySQLFamily | dialectSnowflake | dialectOracle |
			dialectBigQuery | dialectSQLServer, true
	case "DEALLOCATE":
		return txnPostgres | dialectMySQLFamily | dialectSQLServer, true
	case "DO":
		return dialectPostgres | dialectMySQLFamily, true
	case "DECLARE":
		return txnPostgres | dialectSQLServer | dialectOracle | dialectSnowflake |
			dialectBigQuery | dialectMariaDB, true
	case "LOAD":
		return dialectMySQLFamily | dialectPostgres | // PostgreSQL: LOAD 'library'
			dialectBigQuery, true // BigQuery: LOAD DATA {INTO | OVERWRITE} t FROM FILES (...)
	case "RENAME":
		return dialectMySQLFamily | dialectClickHouse | dialectOracle, true
	case "REINDEX":
		return dialectPostgres | dialectSQLite, true
	case "CHECKPOINT":
		return dialectPostgres | dialectSQLServer, true
	case "BACKUP":
		return dialectSQLServer | dialectClickHouse | dialectMariaDB, true
	case "FLASHBACK", "AUDIT", "NOAUDIT":
		return dialectOracle, true
	case "PURGE":
		return dialectOracle | dialectMySQLFamily, true
	case "UNDROP":
		return dialectSnowflake | dialectClickHouse, true
	case "EXCHANGE", "SYSTEM":
		return dialectClickHouse, true
	case "ATTACH", "DETACH":
		return dialectSQLite | dialectClickHouse, true
	case "COPY":
		return txnPostgres | dialectSnowflake, true
	case "TABLE":
		return txnPostgres | dialectMySQLFamily, true
	case "COMMENT":
		return txnPostgres | dialectOracle | dialectSnowflake, true
	case "CALL":
		return txnPostgres | dialectMySQLFamily | dialectOracle | dialectSnowflake |
			dialectBigQuery, true
	case "USE":
		return dialectMySQLFamily | dialectSnowflake | dialectClickHouse | dialectSQLServer, true
	case "ANALYZE":
		return txnPostgres | dialectMySQLFamily | dialectOracle | dialectSQLite, true

	// Cursor, replication, backup and administration statements.
	case "MOVE", "REASSIGN":
		return txnPostgres, true
	case "SECURITY", "IMPORT":
		return dialectPostgres, true
	case "CACHE", "CHANGE", "STOP", "BINLOG":
		return dialectMySQLFamily, true
	case "SHUTDOWN":
		return dialectMySQLFamily | dialectSQLServer, true
	case "ENABLE", "DISABLE", "RECONFIGURE":
		return dialectSQLServer, true
	case "RESTORE":
		return dialectSQLServer | dialectClickHouse, true
	case "UNLOAD":
		return dialectRedshift, true
	case "EXPORT", "ASSERT":
		return dialectBigQuery, true
	case "UNSET":
		return dialectSnowflake, true
	}
	return 0, false
}

// parseReplicationControl parses START | STOP {REPLICA | SLAVE | GROUP_REPLICATION}
// (MySQL, MariaDB; MariaDB also has STOP ALL SLAVES), kept as written. ok is
// false when the words do not form such a statement in the dialect.
func (p *Parser) parseReplicationControl(word, next string) (ast.Statement, bool, error) {
	if p.alterMask()&dialectMySQLFamily == 0 {
		return nil, false, nil
	}
	switch next {
	case "REPLICA", "SLAVE", "GROUP_REPLICATION":
	case "ALL": // MariaDB: START | STOP ALL SLAVES
		if p.utilityWord(p.currentPos+2) != "SLAVES" {
			return nil, false, nil
		}
	default:
		return nil, false, nil
	}
	return p.parseVerbatimStatement(word)
}

// atStatementBoundary reports whether the current token starts the input,
// follows ';', or begins a statement at a known boundary (see implicitEnd).
// Without this check the tail of a statement the parser stopped short in
// (ALTER ... SET DEFAULT, FROM t USE INDEX) would be taken for a utility
// statement and silently split off.
func (p *Parser) atStatementBoundary() bool {
	return p.currentPos == 0 || p.tokens[p.currentPos-1].Token.Type == models.TokenTypeSemicolon ||
		p.currentPos == int(p.implicitEnd)-1
}

// isTSQLLabelAt reports whether the tokens at index i are a SQL Server label
// definition: an identifier followed by a single colon. Other dialects use
// that shape for other things (Snowflake v:field, PostgreSQL a[i:j]), so it
// is never a label outside SQL Server. Callers decide whether a statement
// can start there.
func (p *Parser) isTSQLLabelAt(i int) bool {
	return p.IsSQLServer() && i >= 0 && i+1 < len(p.tokens) &&
		p.tokens[i].Token.Type == models.TokenTypeIdentifier &&
		p.tokens[i+1].Token.Type == models.TokenTypeColon
}

// beginIsBlock reports whether BEGIN opens a procedural block rather than a
// transaction: always in Oracle (PL/SQL), and in SQL Server unless it is
// BEGIN TRAN[SACTION] or BEGIN DISTRIBUTED TRAN[SACTION].
func (p *Parser) beginIsBlock(next string) bool {
	switch p.dialect {
	case string(keywords.DialectOracle):
		return true
	case string(keywords.DialectSQLServer):
		return next != "TRAN" && next != "TRANSACTION" && next != "DISTRIBUTED"
	case string(keywords.DialectMariaDB):
		// BEGIN NOT ATOMIC ... END, and under sql_mode=ORACLE BEGIN stmt;
		// ... END. A transaction is BEGIN [WORK] alone, so any other word
		// after BEGIN opens a block in either mode.
		return next != "" && next != "WORK"
	case string(keywords.DialectBigQuery):
		// BEGIN [TRANSACTION] starts a transaction; BEGIN followed by a
		// statement opens a block (BEGIN ... [EXCEPTION WHEN ERROR THEN
		// ...] END). Any other word (BEGIN IMMEDIATE) is left to the
		// transaction statement, which rejects it.
		return isBigQueryScriptWord(next) || next == "" && p.peekToken().Token.Type == models.TokenTypeLParen || p.peekTypeAt(2) == models.TokenTypeColon && p.isNamePartAt(p.currentPos+1)
	}
	return false
}

// beginTransactionOr parses the BEGIN at the current position as a
// transaction statement, as releases before the block forms did (BEGIN
// followed by a statement on the next line, which ends the BEGIN), and
// returns blockErr when that fails too: an unclosed or invalid block is
// reported as such.
func (p *Parser) beginTransactionOr(blockErr error) (ast.Statement, bool, error) {
	savedPos, savedTok := p.currentPos, p.currentToken
	stmt, ok, err := p.parseTransactionStatement("BEGIN")
	if ok && err == nil {
		return stmt, ok, nil
	}
	p.currentPos, p.currentToken = savedPos, savedTok
	return nil, true, blockErr
}

// parseCompoundStatement parses a top-level compound statement of the
// given kind: in MariaDB IF, WHILE, LOOP, REPEAT, FOR and
// CASE (MariaDB runs them outside a stored program), in BigQuery those and a
// BEGIN ... END block, optionally labelled (lbl: LOOP ... END LOOP lbl).
// The statement must close every block it opens; ok is false in the other
// dialects.
func (p *Parser) parseCompoundStatement(kind string) (ast.Statement, bool, error) {
	if !p.isMariaDB() && !p.IsBigQuery() {
		return nil, false, nil
	}
	if kind == "FOR" {
		// FOR name IN ... (BigQuery: FOR name IN (query) DO ... END FOR),
		// after an optional label.
		i := p.currentPos + 1
		if p.utilityWord(p.currentPos) != "FOR" {
			i += 2
		}
		if !p.isNamePartAt(i) || p.utilityWord(i+1) != "IN" ||
			p.IsBigQuery() && (i+2 >= len(p.tokens) || p.tokens[i+2].Token.Type != models.TokenTypeLParen) {
			return nil, false, nil
		}
	}
	if !p.compoundStatementClosed(kind) && !(p.IsBigQuery() && kind == "BEGIN" && p.wordAt(1) == "END") {
		// Not a closed compound statement (a T-SQL IF without THEN, an
		// unclosed block): left to the caller, which reports it.
		return nil, false, nil
	}
	if p.isMariaDB() {
		return p.parseMariaDBBlock(kind)
	}
	start := p.currentPos
	stmt, ok, err := p.bigQueryCompound(kind)
	if p.IsBigQuery() {
		if bad := p.bigQueryScriptBadToken(start, p.currentPos); bad >= 0 {
			p.seek(bad)
			return nil, true, p.expectedError("GoogleSQL script statement")
		}
	}
	return stmt, ok, err
}

// whileHasDo reports whether the WHILE condition that starts at token i is
// followed by DO before a ';', LOOP or the end of the statement at end.
func (p *Parser) whileHasDo(i, end int) bool {
	depth := 0
	for ; i < end; i++ {
		switch p.tokens[i].Token.Type {
		case models.TokenTypeLParen:
			depth++
		case models.TokenTypeRParen:
			depth--
		case models.TokenTypeSemicolon, models.TokenTypeEOF:
			return false
		}
		if depth == 0 {
			switch p.utilityWord(i) {
			case "DO":
				return true
			case "LOOP":
				return false
			}
		}
	}
	return false
}

// isBigQueryScriptWord reports whether w is a word a statement inside a
// BigQuery script block may start with, or a word that continues a compound
// statement at a statement start (ELSEIF, END, UNTIL, EXCEPTION, WHEN).
func isBigQueryScriptWord(w string) bool {
	switch w {
	case "SELECT", "WITH", "INSERT", "UPDATE", "DELETE", "MERGE", "CREATE", "DROP", "ALTER",
		"TRUNCATE", "GRANT", "REVOKE", "EXPORT", "LOAD", "ASSERT", "DECLARE", "SET", "BEGIN",
		"COMMIT", "ROLLBACK", "CALL", "EXECUTE", "IF", "ELSEIF", "ELSE", "END", "CASE", "WHEN",
		"LOOP", "WHILE", "REPEAT", "UNTIL", "FOR", "BREAK", "LEAVE", "CONTINUE", "ITERATE",
		"RETURN", "RAISE", "EXCEPTION":
		return true
	}
	return false
}

// bigQueryScriptBadToken returns the index of the first token in [start,
// end) that cannot appear in a GoogleSQL script, or -1: a statement that
// starts with a word isBigQueryScriptWord rejects (NULL;, BEGIN TRY,
// BEGIN NOT ATOMIC), a PL/SQL := assignment or :name bind variable, or a
// FOR loop that is not FOR name IN (query). Preserve the diagnostic at the
// first foreign construct even when parsing stopped later in the block.
func (p *Parser) bigQueryScriptBadToken(start, end int) int {
	// caseExpr counts the open CASE expressions, whose THEN and ELSE are
	// followed by a value rather than a statement; stmtCase the open CASE
	// statements.
	var caseStack []bool // true: a CASE statement
	atStart := true
	for i := start; i < end; i++ {
		tok := &p.tokens[i]
		switch tok.Token.Type {
		case models.TokenTypeEOF:
			return -1
		case models.TokenTypeAssignment:
			return i
		case models.TokenTypePlaceholder:
			if strings.HasPrefix(tok.Token.Value, ":") {
				return i
			}
		case models.TokenTypeColon:
			// Only a label (lbl: LOOP, handled below) has a colon.
			return i
		case models.TokenTypeSemicolon:
			atStart = true
			continue
		}
		w := p.utilityWord(i)
		if atStart {
			atStart = false
			switch {
			case tok.Token.Type == models.TokenTypeLParen:
				continue
			case p.isNamePartAt(i) && i+1 < end && p.tokens[i+1].Token.Type == models.TokenTypeColon:
				// lbl: LOOP
				i++
				atStart = true
				continue
			case !isBigQueryScriptWord(w):
				return i
			case w == "FOR":
				// FOR name IN (query) DO
				if !p.isNamePartAt(i+1) || p.utilityWord(i+2) != "IN" ||
					i+3 >= end || p.tokens[i+3].Token.Type != models.TokenTypeLParen {
					return i
				}
				if g := p.groupEnd(i + 3); g < 0 || p.utilityWord(g) != "DO" {
					return i
				}
			case w == "WHILE":
				// WHILE condition DO (not the PL/SQL WHILE ... LOOP)
				if !p.whileHasDo(i+1, end) {
					return i
				}
			case w == "EXCEPTION":
				// EXCEPTION WHEN ERROR THEN
				if p.utilityWord(i+1) != "WHEN" || p.utilityWord(i+2) != "ERROR" || p.utilityWord(i+3) != "THEN" {
					return i
				}
			case w == "CASE":
				caseStack = append(caseStack, true)
				continue
			case w == "BEGIN" && p.utilityWord(i+1) != "TRANSACTION",
				w == "REPEAT", w == "ELSE":
				atStart = true
				continue
			case w == "LOOP":
				atStart = true
				continue
			case w == "END":
				if p.utilityWord(i+1) == "CASE" && len(caseStack) > 0 {
					caseStack = caseStack[:len(caseStack)-1]
				}
				continue
			}
			continue
		}
		switch w {
		case "CASE":
			caseStack = append(caseStack, false)
		case "END":
			if n := len(caseStack); n > 0 && !caseStack[n-1] {
				caseStack = caseStack[:n-1]
			}
		case "THEN", "ELSE":
			if n := len(caseStack); n == 0 || caseStack[n-1] {
				atStart = true
			}
		case "DO":
			atStart = true
		case "LOOP":
			if p.utilityWord(i-1) != "END" {
				atStart = true
			}
		}
	}
	return -1
}

// compoundStatementClosed reports whether the compound statement of the
// given kind at the current position closes all its blocks and ends with
// its own END: END IF, END CASE, END LOOP, END REPEAT, END WHILE (or END
// LOOP for MariaDB's WHILE ... LOOP), END FOR (or END LOOP), and END for a
// BEGIN block; a labelled statement may repeat its label after it. The
// position is unchanged.
func (p *Parser) compoundStatementClosed(kind string) bool {
	saved, savedTok := p.currentPos, p.currentToken
	end, open, err := p.scanStatementEnd(true)
	p.currentPos, p.currentToken = saved, savedTok
	if err != nil || open {
		return false
	}
	last := end - 1
	for last > saved && p.tokens[last].Token.Type == models.TokenTypeEOF {
		last--
	}
	if last <= saved+1 {
		return false
	}
	// lbl: LOOP ... END LOOP lbl
	if p.tokens[saved+1].Token.Type == models.TokenTypeColon {
		if p.isNamePartAt(last) && strings.EqualFold(p.tokens[last].Token.Value, p.tokens[saved].Token.Value) {
			last--
		}
	}
	if kind == "BEGIN" {
		return p.utilityWord(last) == "END"
	}
	if p.utilityWord(last-1) != "END" {
		return false
	}
	switch w := p.utilityWord(last); kind {
	case "WHILE", "FOR":
		return w == kind || w == "LOOP"
	default:
		return w == kind
	}
}

// plsqlLabelsEnd returns the index after the PL/SQL labels (<<name>>)
// starting at token index i, or i when no label starts there.
func (p *Parser) plsqlLabelsEnd(i int) int {
	for i+2 < len(p.tokens) && p.tokens[i].Token.Type == models.TokenTypeShiftLeft &&
		p.isNamePartAt(i+1) && p.tokens[i+2].Token.Type == models.TokenTypeShiftRight {
		i += 3
	}
	return i
}

// mariaDBBeginLabelAt reports whether the BEGIN at index i is followed by an
// sql_mode=ORACLE label (BEGIN <<l>> NULL; END), which opens a block.
func (p *Parser) mariaDBBeginLabelAt(i int) bool {
	return p.isMariaDB() && i+1 < len(p.tokens) &&
		p.tokens[i+1].Token.Type == models.TokenTypeShiftLeft && p.mariaDBBlockBodyStart(i+1)
}

// mariaDBDeclareBlockClosed returns an error unless the DECLARE at the
// current position opens a declaration section closed by BEGIN ... END
// before the input ends. The position is unchanged.
func (p *Parser) mariaDBDeclareBlockClosed() error {
	if !p.mariaDBBlockEndsWithEnd() {
		return p.expectedError("BEGIN ... END after DECLARE")
	}
	return nil
}

// mariaDBBeginBlockClosed returns an error unless the BEGIN at the current
// position opens a block that END closes: MariaDB has BEGIN NOT ATOMIC ...
// END and, under sql_mode=ORACLE, BEGIN stmt; ... END, but no transaction
// form other than BEGIN [WORK] (BEGIN TRANSACTION is an error). The
// position is unchanged.
func (p *Parser) mariaDBBeginBlockClosed() error {
	if !p.mariaDBBlockBodyStart(p.currentPos+1) || !p.mariaDBBlockEndsWithEnd() {
		return p.expectedError("BEGIN NOT ATOMIC ... END or BEGIN [WORK]")
	}
	return nil
}

// isMariaDBBlockStatementWord reports whether w starts a statement inside a
// MariaDB block (default-mode compound statements and sql_mode=ORACLE
// blocks).
func isMariaDBBlockStatementWord(w string) bool {
	switch w {
	case "SELECT", "INSERT", "UPDATE", "DELETE", "REPLACE", "MERGE", "WITH", "VALUES", "TABLE",
		"CALL", "DO", "SET", "NULL", "IF", "CASE", "LOOP", "WHILE", "REPEAT", "FOR", "BEGIN",
		"DECLARE", "RETURN", "LEAVE", "ITERATE", "EXIT", "CONTINUE", "GOTO", "OPEN", "FETCH",
		"CLOSE", "SIGNAL", "RESIGNAL", "RAISE", "EXECUTE", "PREPARE", "DEALLOCATE", "COMMIT",
		"ROLLBACK", "SAVEPOINT", "RELEASE", "START", "CREATE", "ALTER", "DROP", "TRUNCATE",
		"RENAME", "GRANT", "REVOKE", "LOCK", "UNLOCK", "SHOW", "ANALYZE", "OPTIMIZE", "LOAD",
		"FLUSH", "KILL":
		return true
	}
	return false
}

// mariaDBBlockBodyStart reports whether the tokens from i start the body of
// a MariaDB block: NOT ATOMIC, a statement word, a name assigned to or
// called (x := 1, p(1), p;, pkg.p), or an sql_mode=ORACLE label (<<l>>)
// before the first statement. BEGIN TRY / BEGIN TRANSACTION are none of
// these.
func (p *Parser) mariaDBBlockBodyStart(i int) bool {
	w := p.utilityWord(i)
	if w == "NOT" {
		return p.utilityWord(i+1) == "ATOMIC"
	}
	if isMariaDBBlockStatementWord(w) {
		return true
	}
	if i+2 < len(p.tokens) && p.tokens[i].Token.Type == models.TokenTypeShiftLeft &&
		p.tokens[i+1].Token.Type == models.TokenTypeIdentifier &&
		p.tokens[i+2].Token.Type == models.TokenTypeShiftRight {
		return true
	}
	if i+1 >= len(p.tokens) || p.tokens[i].Token.Type != models.TokenTypeIdentifier {
		return false
	}
	switch next := p.tokens[i+1].Token; {
	case next.Value == ":=", next.Type == models.TokenTypeLParen,
		next.Type == models.TokenTypeSemicolon, next.Type == models.TokenTypePeriod:
		return true
	}
	return false
}

// parseMariaDBBlock parses the MariaDB block or compound statement at the
// current position as a UtilityStatement of the given kind kept as written,
// and returns an error at the first token that neither sql_mode=DEFAULT nor
// sql_mode=ORACLE accepts there (see mariaDBBlockBadToken).
func (p *Parser) parseMariaDBBlock(kind string) (ast.Statement, bool, error) {
	start := p.currentPos
	stmt, ok, err := p.parseVerbatimStatement(kind)
	if err != nil {
		return stmt, ok, err
	}
	if bad := p.mariaDBBlockBadToken(start, p.currentPos); bad >= 0 {
		p.seek(bad)
		return nil, true, p.expectedError("MariaDB statement")
	}
	return stmt, ok, nil
}

// isMariaDBBodyWord reports whether w starts a statement inside a MariaDB
// block or compound statement in both sql_modes (live MariaDB 11.8). HELP,
// USE, CHECK and HANDLER are not allowed in a stored program (error 1314),
// and MariaDB has no TABLE statement. LEAVE, ITERATE, RETURN and the
// sql_mode=ORACLE statements are checked in mariaDBBodyBadToken.
func isMariaDBBodyWord(w string) bool {
	switch w {
	case "SELECT", "INSERT", "UPDATE", "DELETE", "REPLACE", "WITH", "VALUES", "CALL", "DO", "SET",
		"IF", "CASE", "LOOP", "WHILE", "REPEAT", "FOR", "BEGIN", "DECLARE", "OPEN", "FETCH",
		"CLOSE", "SIGNAL", "RESIGNAL", "GET", "EXECUTE", "PREPARE", "DEALLOCATE", "COMMIT",
		"ROLLBACK", "SAVEPOINT", "RELEASE", "START", "STOP", "XA", "CREATE", "ALTER", "DROP",
		"TRUNCATE", "RENAME", "GRANT", "REVOKE", "LOCK", "UNLOCK", "SHOW", "EXPLAIN", "DESC",
		"DESCRIBE", "ANALYZE", "OPTIMIZE", "REPAIR", "CHECKSUM", "LOAD", "FLUSH", "KILL", "RESET",
		"PURGE", "CHANGE", "INSTALL", "UNINSTALL", "BINLOG", "CACHE", "SHUTDOWN", "BACKUP":
		return true
	}
	return false
}

// isMariaDBOracleBodyWord reports whether w is a statement word only
// sql_mode=ORACLE has.
func isMariaDBOracleBodyWord(w string) bool {
	switch w {
	case "NULL", "EXIT", "CONTINUE", "RAISE":
		return true
	}
	return false
}

// mariaDBBlockBadToken returns the index of the first token in [start, end)
// of the MariaDB block or compound statement at start that cannot appear
// there, or -1. The parser does not know the session's sql_mode, so the
// text is accepted when either sql_mode=DEFAULT or sql_mode=ORACLE accepts
// it; otherwise the index is the furthest one either mode reached.
func (p *Parser) mariaDBBlockBadToken(start, end int) int {
	d := p.mariaDBBodyBadToken(start, end, false)
	if d < 0 {
		return -1
	}
	o := p.mariaDBBodyBadToken(start, end, true)
	if o < 0 {
		return -1
	}
	return max(d, o)
}

// mariaDBBodyBadToken is mariaDBBlockBadToken for one sql_mode. Each
// statement in the text must start with a statement word of that mode:
// sql_mode=DEFAULT has BEGIN NOT ATOMIC, WHILE ... DO, FOR ... DO, ELSEIF
// and lbl: labels; sql_mode=ORACLE has BEGIN and DECLARE ... BEGIN blocks,
// WHILE ... LOOP, FOR ... LOOP, ELSIF, EXCEPTION, <<lbl>> labels, NULL,
// EXIT, CONTINUE, RAISE, GOTO lbl, a bare RETURN, and procedure calls and
// assignments (p; p(1); pkg.p; x := 1). In both LEAVE and ITERATE take a
// label, a THEN, ELSE, DO, LOOP or REPEAT body is not empty, and a top-level
// RETURN with a value is an error (it belongs to a function).
func (p *Parser) mariaDBBodyBadToken(start, end int, oracle bool) int {
	if !oracle {
		switch p.utilityWord(start) {
		case "BEGIN":
			// A top-level BEGIN without NOT ATOMIC starts a transaction.
			if p.utilityWord(start+1) != "NOT" || p.utilityWord(start+2) != "ATOMIC" {
				return start
			}
		case "DECLARE":
			return start
		}
	}
	return p.mariaDBBodyStatementsBadToken(start, end, oracle)
}

// Check the statements without applying the anonymous-block entry rules.
// A stored program can begin with BEGIN in both SQL modes.
func (p *Parser) mariaDBBodyStatementsBadToken(start, end int, oracle bool) int {
	var caseStack []bool // true: a CASE statement, false: a CASE expression
	atStart, needStmt, inDeclare := true, false, false
	for i := start; i < end; i++ {
		tok := &p.tokens[i]
		switch tok.Token.Type {
		case models.TokenTypeEOF:
			return -1
		case models.TokenTypeSemicolon:
			if atStart && needStmt {
				return i
			}
			atStart, needStmt = true, false
			continue
		}
		w := p.utilityWord(i)
		if !atStart {
			switch w {
			case "CASE":
				caseStack = append(caseStack, false)
			case "END":
				if n := len(caseStack); n > 0 && !caseStack[n-1] {
					caseStack = caseStack[:n-1]
				}
			case "THEN", "ELSE":
				if n := len(caseStack); n == 0 || caseStack[n-1] {
					atStart, needStmt = true, true
				}
			case "DO":
				atStart, needStmt = true, true
			case "LOOP":
				if p.utilityWord(i-1) != "END" {
					atStart, needStmt = true, true
				}
			case "BEGIN":
				// The block of a handler (DECLARE ... HANDLER FOR ...
				// BEGIN ... END); XA BEGIN 'xid' is no block.
				if p.utilityWord(i-1) != "XA" {
					if p.utilityWord(i+1) == "NOT" && p.utilityWord(i+2) == "ATOMIC" {
						i += 2
					}
					atStart = true
				}
			}
			continue
		}
		atStart = false
		if inDeclare {
			// sql_mode=ORACLE declaration section: name ...; up to BEGIN.
			if w != "BEGIN" {
				if w == "END" || !p.isNamePartAt(i) {
					return i
				}
				continue
			}
			inDeclare = false
		}
		if tok.Token.Type == models.TokenTypeLParen {
			continue // (SELECT ...)
		}
		if !oracle && w != "END" && p.isNamePartAt(i) && i+1 < end && p.tokens[i+1].Token.Type == models.TokenTypeColon {
			// lbl: BEGIN | LOOP | WHILE | REPEAT | FOR
			switch p.utilityWord(i + 2) {
			case "BEGIN", "LOOP", "WHILE", "REPEAT", "FOR":
				i++
				atStart = true
				continue
			}
			return i
		}
		if oracle && tok.Token.Type == models.TokenTypeShiftLeft {
			if j := p.plsqlLabelsEnd(i); j > i {
				i = j - 1
				atStart = true
				continue
			}
			return i
		}
		switch w {
		case "END", "WHEN", "UNTIL":
			if needStmt {
				return i
			}
			if w == "END" && p.utilityWord(i+1) == "CASE" {
				if n := len(caseStack); n > 0 && caseStack[n-1] {
					caseStack = caseStack[:n-1]
				}
			}
			continue
		case "ELSE":
			if needStmt {
				return i
			}
			atStart, needStmt = true, true
			continue
		case "ELSEIF", "ELSIF":
			if needStmt || oracle != (w == "ELSIF") {
				return i
			}
			continue
		case "EXCEPTION":
			if !oracle {
				return i
			}
			continue
		case "CASE":
			caseStack = append(caseStack, true)
			continue
		case "BEGIN":
			if p.utilityWord(i+1) == "NOT" && p.utilityWord(i+2) == "ATOMIC" {
				i += 2
			}
			atStart = true
			continue
		case "LOOP", "REPEAT":
			atStart, needStmt = true, true
			continue
		case "WHILE", "FOR":
			// sql_mode=DEFAULT: WHILE cond DO, FOR ... DO; sql_mode=ORACLE:
			// WHILE cond LOOP, FOR ... LOOP.
			if p.whileHasDo(i+1, end) == oracle {
				return i
			}
			continue
		case "LEAVE", "ITERATE", "GOTO":
			if w == "GOTO" && !oracle || !p.isNamePartAt(i+1) {
				return i
			}
			continue
		case "RETURN":
			if !oracle || i+1 >= end || p.tokens[i+1].Token.Type != models.TokenTypeSemicolon {
				return i
			}
			continue
		case "DECLARE":
			if oracle {
				inDeclare = true
				atStart = true
			}
			continue
		}
		if isMariaDBBodyWord(w) || oracle && isMariaDBOracleBodyWord(w) {
			continue
		}
		if oracle && p.isNamePartAt(i) && !strings.HasPrefix(tok.Token.Value, "@") && i+1 < len(p.tokens) {
			// A procedure call or an assignment: p; p(1); pkg.p; x := 1.
			switch next := p.tokens[i+1].Token; {
			case next.Type == models.TokenTypeSemicolon, next.Type == models.TokenTypeLParen,
				next.Type == models.TokenTypePeriod, next.Type == models.TokenTypeAssignment,
				next.Value == ":=", next.Type == models.TokenTypeEOF:
				continue
			}
		}
		return i
	}
	return -1
}

// mariaDBBlockEndsWithEnd reports whether the statement at the current
// position closes all its blocks and ends with END [label]. The position is
// unchanged.
func (p *Parser) mariaDBBlockEndsWithEnd() bool {
	saved, savedTok := p.currentPos, p.currentToken
	end, open, err := p.scanStatementEnd(true)
	p.currentPos, p.currentToken = saved, savedTok
	if err != nil || open {
		return false
	}
	last := end - 1
	for last > saved && p.tokens[last].Token.Type == models.TokenTypeEOF {
		last--
	}
	return last > saved+1 && (p.utilityWord(last) == "END" || p.utilityWord(last-1) == "END")
}

// peekStatementAfterOptions reports whether, after the current keyword, a
// statement follows (possibly after explain-style options such as
// FORMAT=JSON). The parser position is unchanged.
func (p *Parser) peekStatementAfterOptions() bool {
	saved, savedTok := p.currentPos, p.currentToken
	p.advance()
	n := p.explainOptionTokens()
	p.currentPos, p.currentToken = saved, savedTok
	return n >= 0
}

// utilityStatementEnd returns the index of the token that ends the statement
// starting at the current position: a top-level ';' or EOF, a T-SQL GO line,
// or in SQL Server the word that starts the next statement (see
// implicitEndPolicy). A ';' inside a BEGIN ... END block or another compound
// statement does not end it (see blockScan). It returns an error when the
// parentheses do not balance.
func (p *Parser) utilityStatementEnd() (int, error) {
	// A scan that runs into the end of the input inside an unclosed block
	// examined every remaining token for nothing. Repeated for each
	// statement of a script full of unclosed blocks (BEGIN x; BEGIN y; ...)
	// that is quadratic, so once such scans have cost a few passes over the
	// input, the remaining statements use plain ';' boundaries straight away.
	if int(p.openBlockWork) <= openBlockWorkPasses*len(p.tokens) {
		start := p.currentPos
		end, open, err := p.scanStatementEnd(true)
		if err != nil || !open {
			return end, err
		}
		p.openBlockWork = int32(min(int(p.openBlockWork)+len(p.tokens)-start, math.MaxInt32))
	}
	// An unclosed block: like gosqlx.SplitStatements, fall back to plain
	// ';' boundaries rather than swallowing the rest of the input.
	end, _, err := p.scanStatementEnd(false)
	return end, err
}

// openBlockWorkPasses is how many passes over the input the block-tracking
// scans of utilityStatementEnd may waste on unclosed blocks.
const openBlockWorkPasses = 4

// scanStatementEnd implements utilityStatementEnd. With blocks unset the
// BEGIN ... END nesting is ignored; open reports that the input ended
// inside a block.
func (p *Parser) scanStatementEnd(blocks bool) (end int, open bool, err error) {
	depth := 0
	start := p.currentPos
	policy := p.implicitEndPolicy(start)
	blk := p.newBlockScan()
	firstInner := 0 // first ';' in a single MySQL compound body
	i := start
	if policy == implicitLineBody {
		b := p.lineBodyStart(start)
		if b.kind == bodyMySQLCompound {
			// As inside BEGIN, only the body's first word starts a block.
			// Keep the outer statement's start for its text and span.
			i, policy = b.at, implicitNone
			blk.mysqlCompound = true
		} else {
			end, fallback, ok, err := p.lineBodyEnd(b)
			if ok || err != nil {
				return end, false, err
			}
			policy = fallback
		}
	}
	cases := 0       // open CASE expressions outside any block
	grantee := false // a GRANT / REVOKE / DENY statement reached TO / FROM
	// openBody: a T-SQL procedure or trigger body without BEGIN ... END, which
	// the ';' between its statements do not end.
	openBody := blocks && policy == implicitNone && p.tsqlOpenRoutineBody(start)
	for ; i < len(p.tokens); i++ {
		if i > start && p.mayBeBatchLine(i) {
			if _, ok := p.batchSeparatorEnd(i); ok {
				if err := p.unclosedBlockError(i, policy, blocks, &blk); err != nil {
					return 0, false, err
				}
				return i, false, nil
			}
		}
		if (policy == implicitGrant || policy == implicitLineGrant) && depth == 0 {
			if w := p.utilityWord(i); w == "TO" || w == "FROM" {
				grantee = true
			}
		}
		if policy == implicitLeader && depth == 0 && i > start {
			// SET @x = CASE ... ELSE ... END; outside a CASE, ELSE ends the
			// first branch of an IF (IF @@ERROR <> 0 ROLLBACK ELSE COMMIT).
			switch p.utilityWord(i) {
			case "CASE":
				cases++
			case "END":
				if cases > 0 {
					cases--
				}
			case "ELSE":
				if cases == 0 {
					return i, false, nil
				}
			}
		}
		if policy != implicitNone && depth == 0 && blk.depth == 0 && i > start &&
			p.implicitEndAt(i, start, policy, &blk, grantee) {
			if policy >= implicitLine {
				return i, false, p.lineStatementEnd(i)
			}
			p.markImplicitEnd(i)
			return i, false, nil
		}
		if policy == implicitAfterBlock && blocks && depth == 0 && blk.depth == 0 && i > start {
			// An END that closes no block of a T-SQL BEGIN / IF / WHILE
			// (BEGIN SELECT 1 END END); a CASE outside any block may
			// also end with END.
			switch p.utilityWord(i) {
			case "CASE":
				cases++
			case "END":
				if cases == 0 && (i == 0 || p.tokens[i-1].Token.Type != models.TokenTypePeriod) {
					p.seek(i)
					return 0, false, p.unmatchedEndError()
				}
				cases--
			}
		}
		switch p.tokens[i].Token.Type {
		case models.TokenTypeLParen:
			depth++
		case models.TokenTypeRParen:
			depth--
			if depth < 0 {
				p.seek(i)
				return 0, false, p.expectedError("end of statement")
			}
		case models.TokenTypeSemicolon:
			if depth == 0 && blk.mysqlCompound && firstInner == 0 {
				firstInner = i
			}
			if depth == 0 && blk.depth == 0 {
				if !openBody {
					return i, false, nil
				}
				last, batchEnds := p.semicolonRun(i)
				if batchEnds {
					return i, false, nil
				}
				i = last
			}
		case models.TokenTypeEOF:
			if depth != 0 {
				p.seek(i)
				return 0, false, p.expectedError(")")
			}
			if err := p.unclosedBlockError(i, policy, blocks, &blk); err != nil {
				return 0, false, err
			}
			return i, blk.depth > 0, nil
		}
		if blocks {
			// A later routine's END IF cannot close this routine.
			if firstInner > 0 && blk.stmtStart && p.utilityWord(i) == "CREATE" {
				switch p.utilityWord(p.createObjectAt(i)) {
				case "PROCEDURE", "FUNCTION", "TRIGGER", "EVENT":
					return firstInner, false, nil
				}
			}
			i = blk.token(p, i)
		}
	}
	if depth != 0 {
		return 0, false, goerrors.IncompleteStatementError(p.currentLocation(), "")
	}
	if err := p.unclosedBlockError(i, policy, blocks, &blk); err != nil {
		return 0, false, err
	}
	return i, blk.depth > 0, nil
}

// unclosedBlockError returns an error when a T-SQL BEGIN / IF / WHILE
// statement (policy implicitAfterBlock) reaches the end of its batch at
// token index i with a BEGIN ... END block still open.
func (p *Parser) unclosedBlockError(i int, policy implicitPolicy, blocks bool, blk *blockScan) error {
	if policy != implicitAfterBlock || !blocks || blk.depth == 0 {
		return nil
	}
	p.seek(i)
	return p.expectedError("END")
}

// consumeUtilityText consumes the rest of the statement and returns its text.
// With index set, it also records the text of each token for the statements of
// a routine body (see routineParser.useRendering).
func (p *Parser) consumeUtilityText(index bool) (string, error) {
	start := p.currentPos
	end, err := p.utilityStatementEnd()
	if err != nil {
		return "", err
	}
	var text string
	if index {
		text = p.nestState().render(p, start, end)
	} else {
		text = p.renderTokenRange(start, end)
	}
	p.seek(end)
	return text, nil
}

// seek moves the parser to token index i (EOF sentinel past the end).
func (p *Parser) seek(i int) {
	if i < 0 {
		i = len(p.tokens)
	}
	p.currentPos = i
	if i < len(p.tokens) {
		p.currentToken = &p.tokens[i]
	} else {
		p.currentToken = &p.eof
	}
}

// standaloneUtility lists the utility keywords that form a complete
// statement on their own (VACUUM, CHECKPOINT, T-SQL THROW in a CATCH block).
// It is an array rather than a map so that it adds no heap the garbage
// collector must mark, and a list because utilityWordIntern holds it.
var standaloneUtility = [...]string{
	"VACUUM", "ANALYZE", "REINDEX", "CLUSTER", "CHECKPOINT", "THROW", "RETURN", "REVERT",
	"BREAK", "CONTINUE", "SHUTDOWN", "RECONFIGURE",
}

// parseVerbatimArgs is parseVerbatimStatement for a keyword that needs
// arguments unless it is listed in standaloneUtility: GRANT alone is an
// error, not a statement.
func (p *Parser) parseVerbatimArgs(kind string) (ast.Statement, bool, error) {
	if !slices.Contains(standaloneUtility[:], kind) {
		switch p.peekToken().Token.Type {
		case models.TokenTypeSemicolon, models.TokenTypeEOF:
			p.advance()
			return nil, true, p.expectedError("arguments after " + kind)
		}
	}
	return p.parseVerbatimStatement(kind)
}

// parseVerbatimStatement parses the statement starting at the current token
// as a UtilityStatement of the given kind that keeps its text as written.
func (p *Parser) parseVerbatimStatement(kind string) (ast.Statement, bool, error) {
	pos := p.currentLocation()
	start := p.currentPos
	text, err := p.consumeUtilityText(p.hasIndexedBody(kind, start))
	if err != nil {
		return nil, true, err
	}
	if kind == "DECLARE" && p.foreignGoogleSQLDeclare(start, p.currentPos) {
		return nil, true, p.expectedError("BigQuery for a variable declaration")
	}
	if err := p.verbatimTailError(start, p.currentPos); err != nil {
		return nil, true, err
	}
	if p.IsSQLServer() {
		if leaf, err := p.tsqlTypedLeaf(kind, text, start, p.currentPos); leaf != nil || err != nil {
			return leaf, true, err
		}
	}
	u := &ast.UtilityStatement{Kind: kind, Text: text, Pos: pos}
	typed, err := p.typedVerbatim(u, start, p.currentPos)
	if err != nil {
		return nil, true, err
	}
	if typed != nil {
		return typed, true, nil
	}
	u.Unchecked = u.Body == nil && p.unchecked(kind, start, p.currentPos)
	return u, true, nil
}

// parseTransactionStatement parses BEGIN / START TRANSACTION / COMMIT /
// ROLLBACK / SAVEPOINT / RELEASE / END, recording the savepoint name where
// the statement has one. The options are checked against the dialect's
// grammar (see transactionEnd); ok is false when the statement does not
// exist in the dialect.
func (p *Parser) parseTransactionStatement(action string) (ast.Statement, bool, error) {
	stmt := &ast.TransactionStatement{Action: action, Pos: p.currentLocation()}
	start := p.currentPos
	end, savepoint, ok, err := p.transactionEnd(start)
	if !ok || err != nil {
		return nil, ok, err
	}
	if err := p.transactionTailError(end); err != nil {
		return nil, true, err
	}
	stmt.Savepoint = savepoint
	stmt.Text = p.renderTokenRange(start, end)
	p.seek(end)
	return stmt, true, nil
}

// parseSetStatement parses SET [scope] name ... as a SetStatement that keeps
// its text as written. The scope and the variable name are recorded.
func (p *Parser) parseSetStatement() (ast.Statement, bool, error) {
	stmt := &ast.SetStatement{Pos: p.currentLocation()}
	start := p.currentPos
	end, err := p.utilityStatementEnd()
	if err != nil {
		return nil, true, err
	}
	i := start + 1
	switch w := p.utilityWord(i); w {
	case "GLOBAL", "SESSION", "LOCAL", "PERSIST", "PERSIST_ONLY":
		// SET SESSION = x would assign a variable named session; a scope
		// is always followed by a name.
		if i+1 < end && !isAssignmentToken(p.tokens[i+1].Token.Type) {
			stmt.Scope = w
			i++
		}
	}
	// The name is the run of adjacent tokens up to whitespace or an
	// assignment operator: search_path, @a, @@session.sql_mode, NAMES.
	if i < end && !isAssignmentToken(p.tokens[i].Token.Type) {
		j := i + 1
		for j < end && !isAssignmentToken(p.tokens[j].Token.Type) &&
			p.tokens[j].Token.Type != models.TokenTypeComma &&
			tokensAdjacent(&p.tokens[j-1], &p.tokens[j]) {
			j++
		}
		stmt.Name = p.renderTokenRange(i, j)
	}
	if stmt.Name == "" {
		p.seek(i)
		return nil, true, p.expectedError("variable name after SET")
	}
	if err := p.setValueError(stmt.Name, i, start, end); err != nil {
		return nil, true, err
	}
	stmt.Text = p.renderTokenRange(start, end)
	p.seek(end)
	if p.IsSQLServer() && strings.HasPrefix(stmt.Name, "@") {
		if leaf, err := p.tsqlTypedLeaf("SET", stmt.Text, start, end); leaf != nil || err != nil {
			return leaf, true, err
		}
	}
	stmt.Unchecked = p.unchecked("SET", start, end)
	return stmt, true, nil
}

// isAssignmentToken reports whether t is "=", ":=" or a compound assignment
// operator such as "+=".
func isAssignmentToken(t models.TokenType) bool {
	switch t {
	case models.TokenTypeEq, models.TokenTypeAssignment:
		return true
	}
	return false
}

// parseUseStatement parses USE [WAREHOUSE | DATABASE | SCHEMA | ROLE] name.
func (p *Parser) parseUseStatement() (ast.Statement, bool, error) {
	stmt := &ast.UseStatement{Pos: p.currentLocation()}
	start := p.currentPos
	end, err := p.utilityStatementEnd()
	if err != nil {
		return nil, true, err
	}
	i := start + 1
	if p.dialect == string(keywords.DialectSnowflake) && i+1 < end {
		switch w := p.utilityWord(i); w {
		case "WAREHOUSE", "DATABASE", "SCHEMA", "ROLE":
			stmt.ObjectKind = w
			i++
		case "SECONDARY":
			if p.utilityWord(i+1) == "ROLES" {
				stmt.ObjectKind = "SECONDARY ROLES"
				i += 2
			}
		}
	}
	if i >= end {
		p.seek(i)
		return nil, true, p.expectedError("name after USE")
	}
	p.seek(i)
	if name, err := p.parseQualifiedName(); err == nil && p.currentPos == end {
		stmt.Name = name
	} else if isQualifiedNameTooLong(err) {
		return nil, true, err
	} else {
		// Not a plain name (USE SECONDARY ROLES ALL): keep the words.
		parts := make([]string, 0, end-i)
		for ; i < end; i++ {
			parts = append(parts, p.tokens[i].Token.Value)
		}
		stmt.Name = strings.Join(parts, " ")
	}
	stmt.Text = p.renderTokenRange(start, end)
	p.seek(end)
	stmt.Unchecked = p.unchecked("USE", start, end)
	return stmt, true, nil
}

// parseCallStatement parses CALL name[(args)]. Arguments are parsed as
// expressions; a call whose arguments the expression parser does not accept
// (named arguments, OUT parameters in some dialects) is kept verbatim. The
// statement ends after its argument list (and Oracle's INTO :var), so a
// statement written after it without a ';' is an error (see
// utilityTailError).
func (p *Parser) parseCallStatement() (ast.Statement, bool, error) {
	savedPos, savedTok := p.currentPos, p.currentToken
	saved := p.snapshotState()
	stmt, err := p.parseCallStatementStructured()
	if err == nil {
		if err := p.utilityTailError(p.currentPos); err != nil {
			return nil, true, err
		}
		return stmt, true, nil
	}
	if isQualifiedNameTooLong(err) {
		return nil, true, err
	}
	p.restoreState(saved)
	p.currentPos, p.currentToken = savedPos, savedTok
	switch p.peekToken().Token.Type {
	case models.TokenTypeSemicolon, models.TokenTypeEOF:
		p.advance()
		return nil, true, p.expectedError("arguments after CALL")
	}
	return p.parseGrammarStatement("CALL", p.callEnd)
}

// callEnd returns the index after CALL name [(args)] [INTO :var] starting
// at token index start, with the arguments taken as written.
func (p *Parser) callEnd(start int) (int, error) {
	i := p.nameEnd(start + 1)
	if i == start+1 {
		p.seek(i)
		return 0, p.expectedError("procedure name")
	}
	if i < len(p.tokens) && p.tokens[i].Token.Type == models.TokenTypeLParen {
		if i = p.groupEnd(i); i < 0 {
			p.seek(len(p.tokens))
			return 0, p.expectedError(")")
		}
	}
	if p.utilityWord(i) == "INTO" && i+1 < len(p.tokens) &&
		p.tokens[i+1].Token.Type == models.TokenTypePlaceholder {
		i += 2 // Oracle CALL f() INTO :result
	}
	return i, nil
}

func (p *Parser) parseCallStatementStructured() (*ast.CallStatement, error) {
	stmt := &ast.CallStatement{Pos: p.currentLocation()}
	p.advance() // CALL
	// Not parseQualifiedNameQuoted: CALL takes no BigQuery dashed path.
	from, noted := p.currentPos, p.hasLostDelimiter
	name, quote, err := p.parseQualifiedNameOpts(false, false, false)
	if err != nil {
		return nil, err
	}
	stmt.Name, stmt.NameQuote = name, quote
	if p.hasLostDelimiter != noted {
		stmt.SetNameDots(p.recoverNameDots(from))
	}
	if p.isType(models.TokenTypeExclamationMark) && p.IsSnowflake() {
		return p.parseCoverageCallMethod(stmt)
	}
	if !p.isType(models.TokenTypeLParen) {
		stmt.NoParens = true
	} else {
		p.advance() // (
		for !p.isType(models.TokenTypeRParen) {
			arg, err := p.parseExpression()
			if err != nil {
				return nil, err
			}
			stmt.Arguments = append(stmt.Arguments, arg)
			if !p.isType(models.TokenTypeComma) {
				break
			}
			p.advance() // ,
		}
		if !p.isType(models.TokenTypeRParen) {
			return nil, p.expectedError(")")
		}
		p.advance() // )
	}
	if p.utilityWord(p.currentPos) == "INTO" {
		// CALL f() INTO :var has no structured form.
		return nil, p.expectedError("end of CALL statement")
	}
	return stmt, nil
}

// showDialects are the dialects with a SHOW statement (SQLite, SQL Server
// and Oracle have none; SQL*Plus SHOW is a client command).
const showDialects = txnPostgres | dialectMySQLFamily | dialectSnowflake | dialectClickHouse

// parseShowOrUtility parses SHOW. The forms ShowStatement models are
// returned as such; any other SHOW (SHOW VARIABLES LIKE '...', SHOW FULL
// PROCESSLIST, SHOW TABLES IN SCHEMA s, SHOW GRANTS FOR u) is kept verbatim,
// as is one that is not a known form (see utilityChecked).
func (p *Parser) parseShowOrUtility() (ast.Statement, error) {
	if p.alterMask()&showDialects == 0 {
		return nil, p.expectedError("statement")
	}
	savedPos, savedTok := p.currentPos, p.currentToken
	boundary := p.atStatementBoundary()
	p.advance() // SHOW
	if p.showTailMissing() {
		return nil, p.expectedError("object after SHOW")
	}
	if p.IsSnowflake() && p.coverageShowTablesAhead() {
		return p.parseCoverageShowTables()
	}
	stmt, err := p.parseShowStatement()
	if err == nil && p.isType(models.TokenTypeLongArrow) {
		if !p.IsSnowflake() {
			return nil, p.expectedError("end of SHOW")
		}
		return stmt, nil
	}
	if err == nil && (p.isType(models.TokenTypeSemicolon) || p.isType(models.TokenTypeEOF)) &&
		(!boundary || p.utilityChecked("SHOW", savedPos, p.currentPos)) {
		return stmt, nil
	}
	if isQualifiedNameTooLong(err) || !boundary {
		return stmt, err
	}
	if show, ok := stmt.(*ast.ShowStatement); ok {
		ast.PutShowStatement(show)
	}
	p.currentPos, p.currentToken = savedPos, savedTok
	s, _, err := p.parseVerbatimStatement("SHOW")
	return s, err
}

// tokensAdjacent reports whether b starts exactly where a ends in the source,
// i.e. no whitespace or comment separated them. Tokens without position
// information are never adjacent.
func tokensAdjacent(a, b *models.TokenWithSpan) bool {
	return a.End.Line != 0 && a.End == b.Start
}

// renderTokenRange rebuilds the source text of tokens [start, end): each
// token is written in source form (quotes and escapes restored for the
// current dialect) and tokens that were separated in the source are
// separated by one space.
//
// Inside an outermost T-SQL block the text is a substring of the block's
// rendering (see tsqlNestState), which renders every token the same way.
func (p *Parser) renderTokenRange(start, end int) string {
	if text, ok := p.tsqlViewText(start, end); ok {
		return text
	}
	var sb strings.Builder
	sb.Grow(p.tokenSourceLenHint(start, end))
	for i := start; i < end && i < len(p.tokens); i++ {
		tok := &p.tokens[i]
		if tok.Token.Type == models.TokenTypeEOF {
			break
		}
		if i > start && p.needsSpaceBefore(&p.tokens[i-1], tok) {
			sb.WriteByte(' ')
		}
		p.writeTokenSource(&sb, tok)
	}
	return sb.String()
}

// tokenSourceLenHint returns an upper bound of the length
// renderTokenRange(start, end) has when no token needs its quotes or
// escapes restored: the token values plus one byte per token for the
// separating spaces. It sizes the builders that render token ranges, so
// that they usually allocate once.
func (p *Parser) tokenSourceLenHint(start, end int) int {
	n := 0
	for i := start; i < end && i < len(p.tokens); i++ {
		n += len(p.tokens[i].Token.Value) + 1
	}
	return n
}

// needsSpaceBefore decides whether to separate b from the preceding token a.
// With source positions the source layout is followed; without them, a space
// is written except around punctuation that never needs one.
func (p *Parser) needsSpaceBefore(a, b *models.TokenWithSpan) bool {
	if a.End.Line != 0 && b.Start.Line != 0 {
		return a.End != b.Start
	}
	switch b.Token.Type {
	case models.TokenTypeComma, models.TokenTypeRParen, models.TokenTypePeriod,
		models.TokenTypeSemicolon, models.TokenTypeRBracket:
		return false
	}
	switch a.Token.Type {
	case models.TokenTypeLParen, models.TokenTypePeriod, models.TokenTypeLBracket:
		return false
	}
	return true
}

// writeTokenSource writes a token in source form.
func (p *Parser) writeTokenSource(sb *strings.Builder, tok *models.TokenWithSpan) {
	t := &tok.Token
	switch t.Type {
	case models.TokenTypeSingleQuotedString:
		if intro := bigQuerySourceIntroducer(t.Quote); intro != "" {
			writeBigQueryStringToken(sb, t.Value, intro)
			return
		}
		if p.IsBigQuery() {
			// GoogleSQL has no doubled-quote escape: write \' instead.
			writeBigQueryStringToken(sb, t.Value, "")
			return
		}
		p.writeQuotedLiteral(sb, tok, "")
		return
	case models.TokenTypeString:
		if p.IsBigQuery() {
			writeBigQueryStringToken(sb, t.Value, "")
			return
		}
		p.writeQuotedLiteral(sb, tok, "")
		return
	case models.TokenTypeNationalStringLiteral:
		p.writeQuotedLiteral(sb, tok, "N")
		return
	case models.TokenTypeEscapedStringLiteral:
		p.writeQuotedLiteral(sb, tok, "E")
		return
	case models.TokenTypeUnicodeStringLiteral:
		p.writeQuotedLiteral(sb, tok, "U&")
		return
	case models.TokenTypeHexStringLiteral:
		p.writeQuotedLiteral(sb, tok, "X")
		return
	case models.TokenTypeByteStringLiteral:
		p.writeQuotedLiteral(sb, tok, "B")
		return
	case models.TokenTypeTripleSingleQuotedString, models.TokenTypeTripleDoubleQuotedString:
		// The tokenizer decoded the escapes of a BigQuery triple-quoted
		// string; write it as an ordinary string with the same value.
		writeBigQueryStringToken(sb, t.Value, "")
		return
	case models.TokenTypeDollarQuotedString:
		tag := "$$"
		for n := 0; strings.Contains(t.Value, tag); n++ {
			tag = "$q" + strings.Repeat("q", n) + "$"
		}
		sb.WriteString(tag)
		sb.WriteString(t.Value)
		sb.WriteString(tag)
		return
	case models.TokenTypeDoubleQuotedString:
		writeDelimited(sb, '"', '"', t.Value)
		return
	}
	switch t.Quote {
	case 0:
	case '[':
		writeDelimited(sb, '[', ']', t.Value)
		return
	case models.QuoteBigQueryBacktick:
		sb.WriteString(ast.QuoteNameWith(t.Value, ast.QuotedName(t.Quote)))
		return
	case '`':
		writeDelimited(sb, '`', '`', t.Value)
		return
	case '"':
		writeDelimited(sb, '"', '"', t.Value)
		return
	case '\'':
		p.writeQuotedLiteral(sb, tok, "")
		return
	}
	if t.Type == models.TokenTypeIdentifier && isQuotedSpan(tok) {
		writeDelimited(sb, '`', '`', t.Value)
		return
	}
	sb.WriteString(t.Value)
}

// writeBigQueryStringToken writes the BigQuery string token with the decoded
// value v and literal prefix prefix ("", "r", "b" or "rb") the way a string
// literal expression is written.
func writeBigQueryStringToken(sb *strings.Builder, v, prefix string) {
	lit := &ast.LiteralValue{Value: v, Type: "string"}
	lit.SetBackslashQuote(true)
	if prefix == "br" {
		lit.EnsureExtras().Prefix, lit.EnsureExtras().BytesFirst = "rb", true
	} else if prefix != "" {
		lit.EnsureExtras().Prefix = prefix
	}
	sb.WriteString(lit.SQL())
}

// writeDelimited writes v between open and close, doubling close inside.
func writeDelimited(sb *strings.Builder, open, close byte, v string) {
	sb.WriteByte(open)
	for i := 0; i < len(v); i++ {
		if v[i] == close {
			sb.WriteByte(close)
		}
		sb.WriteByte(v[i])
	}
	sb.WriteByte(close)
}

// writeQuotedLiteral writes a single-quoted string literal with an optional
// prefix (N, E, X, ...), doubling quotes and escaping backslashes when the
// tokenizer decoded backslash escapes in it (see literalHadBackslashEscapes).
func (p *Parser) writeQuotedLiteral(sb *strings.Builder, tok *models.TokenWithSpan, prefix string) {
	v := tok.Token.Value
	backslash := strings.ContainsAny(v, "\\\n\r\t\x00\x1a") && p.literalHadBackslashEscapes(tok, len(prefix))
	sb.WriteString(prefix)
	sb.WriteByte('\'')
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c == '\'' {
			sb.WriteString("''")
			continue
		}
		if backslash {
			switch c {
			case '\\':
				sb.WriteString(`\\`)
				continue
			case '\n':
				sb.WriteString(`\n`)
				continue
			case '\r':
				sb.WriteString(`\r`)
				continue
			case '\t':
				sb.WriteString(`\t`)
				continue
			case 0:
				sb.WriteString(`\0`)
				continue
			case 0x1a:
				sb.WriteString(`\Z`)
				continue
			}
		}
		sb.WriteByte(c)
	}
	sb.WriteByte('\'')
}

// literalHadBackslashEscapes reports whether the tokenizer decodes backslash
// escapes in a string literal token. When the token sits on one line its
// source width tells directly: a literal read without escapes is exactly as
// wide as its quoted value (a decoded \n makes it narrower and keeps it on
// one line). Otherwise the dialect decides, as in the tokenizer.
func (p *Parser) literalHadBackslashEscapes(tok *models.TokenWithSpan, prefixLen int) bool {
	v := tok.Token.Value
	if tok.Start.Line != 0 && tok.Start.Line == tok.End.Line {
		width := tok.End.Column - tok.Start.Column - prefixLen - 2
		quotes := strings.Count(v, "'")
		return width != len(v)+quotes && width != utf8.RuneCountInString(v)+quotes
	}
	return p.backslashEscapes()
}

// backslashEscapes mirrors the tokenizer: MySQL, MariaDB, PostgreSQL and the
// default dialect decode backslash escapes inside string literals.
func (p *Parser) backslashEscapes() bool {
	switch p.dialect {
	case string(keywords.DialectMySQL), string(keywords.DialectMariaDB),
		string(keywords.DialectPostgreSQL), "":
		return true
	}
	return false
}

// isStringAt reports whether the token at index i is a string literal.
func (p *Parser) isStringAt(i int) bool {
	if i < 0 || i >= len(p.tokens) {
		return false
	}
	switch p.tokens[i].Token.Type {
	case models.TokenTypeString, models.TokenTypeSingleQuotedString,
		models.TokenTypeDollarQuotedString:
		return true
	}
	return false
}

// isIdentifierAt reports whether the token at index i is an identifier
// (bare, quoted or delimited).
func (p *Parser) isIdentifierAt(i int) bool {
	if i < 0 || i >= len(p.tokens) {
		return false
	}
	switch p.tokens[i].Token.Type {
	case models.TokenTypeIdentifier, models.TokenTypeDoubleQuotedString:
		return true
	}
	return false
}

// currentIdentQuote returns the opening delimiter of the current token when
// it is a delimited identifier ('"', '`' or '['), and 0 for a bare word. A
// bare digit-leading MySQL name (1col) reports '`' (see digitLeadingQuote).
func (p *Parser) currentIdentQuote() rune {
	t := &p.currentToken.Token
	if t.Type != models.TokenTypeIdentifier {
		if t.Type == models.TokenTypeDoubleQuotedString {
			return '"'
		}
		return 0
	}
	if t.Quote != 0 {
		switch t.Quote {
		case '`', '[', '"', models.QuoteBigQueryBacktick:
			return t.Quote
		}
	}
	if t.Value == "" || t.Value[0] > '9' {
		return 0
	}
	return p.digitLeadingQuote(t.Value, 0)
}

// isAliasAfterAS reports whether the current token can name a select-list
// alias right after AS. Besides identifiers and the non-reserved keywords,
// any keyword spelled as a plain word is accepted (SELECT a AS share,
// AS filter, AS key, AS first, AS final): after AS nothing but a name can
// follow. Words that start a clause or a set operation are still rejected,
// so SELECT a AS FROM t keeps its error.
func (p *Parser) isAliasAfterAS() bool {
	if p.isReservedTopName() {
		return false
	}
	if p.isIdentifier() || p.isNonReservedKeyword() {
		return true
	}
	t := p.currentToken.Token.Type
	if !t.IsKeyword() {
		return false
	}
	switch t {
	case models.TokenTypeFrom, models.TokenTypeWhere, models.TokenTypeGroup,
		models.TokenTypeHaving, models.TokenTypeOrder, models.TokenTypeLimit,
		models.TokenTypeOffset, models.TokenTypeFetch, models.TokenTypeUnion,
		models.TokenTypeExcept, models.TokenTypeIntersect, models.TokenTypeSelect,
		models.TokenTypeInto, models.TokenTypeOn, models.TokenTypeJoin,
		models.TokenTypeInner, models.TokenTypeLeft, models.TokenTypeRight,
		models.TokenTypeFull, models.TokenTypeCross, models.TokenTypeNatural,
		models.TokenTypeWith, models.TokenTypeAs, models.TokenTypeAnd,
		models.TokenTypeOr, models.TokenTypeNot, models.TokenTypeUsing:
		return false
	}
	v := p.currentToken.Token.Value
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c != '_' && (c|0x20 < 'a' || c|0x20 > 'z') && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// isKeywordColumnName reports whether the current token is a keyword that
// may be written unquoted as a column name in the current dialect
// (SELECT owner, first, key FROM t). The parser reaches it only where an
// operand starts, where none of these words has a keyword meaning: role
// options (OWNER, URL, VALID, ...), RESET and AUTO_INCREMENT are keyword
// tokens only so the role, table and ALTER statements can match them, and FIRST / LAST / NEXT / FILTER /
// SHARE / SOURCE / TARGET / MATCHED / FINAL are keywords only inside their
// clauses. KEY, INDEX and VIEW are reserved in MySQL, MariaDB, SQL Server
// and Oracle, so there they must stay quoted. A word followed by '(' is not
// taken as a name, so these keywords do not become function names.
func (p *Parser) isKeywordColumnName() bool {
	if p.duckDB() {
		return p.isDuckDBName()
	}
	switch p.currentToken.Token.Type {
	case models.TokenTypeOwner, models.TokenTypeUrl, models.TokenTypeMember,
		models.TokenTypeConnector, models.TokenTypePolicy, models.TokenTypeUntil,
		models.TokenTypeValid, models.TokenTypeDcproperties, models.TokenTypeNologin,
		models.TokenTypeNocreatedb, models.TokenTypeNocreaterole, models.TokenTypeNosuperuser,
		models.TokenTypeFirst, models.TokenTypeLast, models.TokenTypeFilter,
		models.TokenTypeShare, models.TokenTypeSource, models.TokenTypeTarget,
		models.TokenTypeMatched, models.TokenTypeReset:
		return !p.nextIsLParen()
	case models.TokenTypeAutoIncrement:
		return p.isMySQLAutoIncrementWord() && !p.nextIsLParen()
	case models.TokenTypeNext:
		// NEXT VALUE FOR seq is a sequence expression.
		return !p.nextIsLParen() && !strings.EqualFold(p.peekToken().Token.Value, "VALUE")
	case models.TokenTypeKey, models.TokenTypeIndex, models.TokenTypeView:
		switch p.dialect {
		case string(keywords.DialectMySQL), string(keywords.DialectMariaDB),
			string(keywords.DialectSQLServer), string(keywords.DialectOracle):
			return false
		}
		return !p.nextIsLParen()
	case models.TokenTypeRow, models.TokenTypeCurrent, models.TokenTypeEnd:
		// Not reserved in MySQL and MariaDB (ROW in MariaDB only: MySQL 8
		// reserves it). ROW(...) is the row constructor.
		return p.isDialectUnreservedWord() && !p.nextIsLParen()
	case models.TokenTypeKeyword:
		v := p.currentToken.Token.Value
		if strings.EqualFold(v, "TABLES") {
			// An ordinary column name in PostgreSQL and SQLite; the other
			// dialects keep their earlier reading of the keyword.
			return (p.dialect == string(keywords.DialectPostgreSQL) || p.IsSQLite()) && !p.nextIsLParen()
		}
		return (strings.EqualFold(v, "FINAL") || strings.EqualFold(v, "TEMPORARY")) && !p.nextIsLParen()
	}
	return false
}

// nextIsLParen reports whether the token after the current one is '('.
func (p *Parser) nextIsLParen() bool {
	next := p.currentPos + 1
	return next < len(p.tokens) && p.tokens[next].Token.Type == models.TokenTypeLParen
}
