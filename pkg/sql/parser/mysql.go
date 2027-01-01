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
	"fmt"
	"strings"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// parseMatchAgainst parses MySQL MATCH(...) AGAINST('text' [IN NATURAL LANGUAGE MODE | IN BOOLEAN MODE | WITH QUERY EXPANSION])
// into an *ast.MatchAgainstExpression. matchFunc holds the already parsed
// MATCH(col, ...) column list; the current token is AGAINST.
func (p *Parser) parseMatchAgainst(matchFunc *ast.FunctionCall) (ast.Expression, error) {
	p.advance() // Consume AGAINST
	if !p.isType(models.TokenTypeLParen) {
		return nil, p.expectedError("(")
	}
	p.advance() // Consume (

	// Parse the search expression below the comparison level so that the
	// IN of IN BOOLEAN MODE is not read as an IN predicate.
	searchExpr, err := p.parseStringConcatExpression()
	if err != nil {
		return nil, goerrors.InvalidSyntaxError(
			fmt.Sprintf("failed to parse AGAINST expression: %v", err),
			p.currentLocation(),
			"",
		).WithCause(err)
	}

	// Optional search modifier words up to the closing parenthesis.
	var words []string
	for !p.isType(models.TokenTypeRParen) && !p.isType(models.TokenTypeEOF) {
		if p.currentToken.Token.Quote != 0 || !isBareWord(p.currentToken.Token.Value) {
			return nil, p.expectedError("search modifier or )")
		}
		words = append(words, strings.ToUpper(p.currentToken.Token.Value))
		p.advance()
	}
	modifier := strings.Join(words, " ")
	if modifier != "" && ast.MatchModifierText(modifier) == "" {
		return nil, goerrors.InvalidSyntaxError(
			fmt.Sprintf("unknown MATCH ... AGAINST search modifier %q", modifier),
			p.currentLocation(),
			"",
		).WithHint("Use IN NATURAL LANGUAGE MODE, IN BOOLEAN MODE or WITH QUERY EXPANSION")
	}

	if !p.isType(models.TokenTypeRParen) {
		return nil, p.expectedError(")")
	}
	p.advance() // Consume )

	return &ast.MatchAgainstExpression{
		Columns:  matchFunc.Arguments,
		Query:    searchExpr,
		Modifier: modifier,
		Pos:      matchFunc.Pos,
	}, nil
}

// parseShowStatement parses MySQL SHOW commands:
//   - SHOW TABLES
//   - SHOW DATABASES
//   - SHOW CREATE TABLE name
//   - SHOW COLUMNS FROM name
//   - SHOW INDEX FROM name
func (p *Parser) parseShowStatement() (ast.Statement, error) {
	show := ast.GetShowStatement()
	p.notePooledDraw()

	upper := strings.ToUpper(p.currentToken.Token.Value)

	switch upper {
	case "TABLES":
		show.ShowType = "TABLES"
		p.advance()
		// Optional FROM database
		if p.isType(models.TokenTypeFrom) {
			p.advance()
			show.From, show.FromQuote = p.currentToken.Token.Value, p.currentNameQuote()
			p.advance()
		}
	case "DATABASES":
		show.ShowType = "DATABASES"
		p.advance()
	case "CREATE":
		p.advance() // Consume CREATE
		if p.isType(models.TokenTypeTable) {
			show.ShowType = "CREATE TABLE"
			p.advance() // Consume TABLE
			name, err := p.parseMarkedName(&show.ObjectQuote, &show.ObjectDots)
			if err != nil {
				return nil, p.qualifiedNameError(err, "table name")
			}
			show.ObjectName = name
		} else {
			show.ShowType = "CREATE " + strings.ToUpper(p.currentToken.Token.Value)
			p.advance()
			name, err := p.parseMarkedName(&show.ObjectQuote, &show.ObjectDots)
			if err != nil {
				return nil, p.qualifiedNameError(err, "object name")
			}
			show.ObjectName = name
		}
	case "COLUMNS":
		show.ShowType = "COLUMNS"
		p.advance()
		if p.isType(models.TokenTypeFrom) {
			p.advance()
			name, err := p.parseMarkedName(&show.ObjectQuote, &show.ObjectDots)
			if err != nil {
				return nil, p.qualifiedNameError(err, "table name")
			}
			show.ObjectName = name
		}
	case "INDEX", "INDEXES", "KEYS":
		show.ShowType = upper
		p.advance()
		if p.isType(models.TokenTypeFrom) {
			p.advance()
			name, err := p.parseMarkedName(&show.ObjectQuote, &show.ObjectDots)
			if err != nil {
				return nil, p.qualifiedNameError(err, "table name")
			}
			show.ObjectName = name
		}
	case "STATUS", "VARIABLES":
		show.ShowType = upper
		p.advance()
	default:
		// Generic: SHOW <whatever>
		show.ShowType = upper
		p.advance()
	}

	return show, nil
}

// parseDescribeStatement parses DESCRIBE/DESC/EXPLAIN. When a statement
// follows (optionally after options such as ANALYZE, "(FORMAT JSON)",
// "QUERY PLAN" or "PLAN FOR") it returns an ExplainStatement wrapping it;
// otherwise it parses DESCRIBE [object kind] table_name.
func (p *Parser) parseDescribeStatement(keyword string) (ast.Statement, error) {
	if p.IsRedshift() && keyword == "DESC" {
		if stmt, err := p.parseRedshiftAdministrativeDescription(); stmt != nil || err != nil {
			return stmt, err
		}
	}
	if keyword == "EXPLAIN" && p.IsPostgreSQL() && p.postgresExtendedExplainAhead() {
		return p.parsePostgresExtendedExplain()
	}
	if p.IsSnowflake() && (keyword == "DESC" || keyword == "DESCRIBE") && p.isUnquotedWord("RESULT") {
		return p.snowflakeResult(keyword)
	}
	if p.IsSnowflake() && keyword != "EXPLAIN" && p.isUnquotedWord("TRANSACTION") && p.peekTypeAt(1) != models.TokenTypeEOF && p.peekTypeAt(1) != models.TokenTypeSemicolon {
		return p.parseSnowflakeDescribeTransaction(keyword)
	}
	if p.isMySQLFamily() && keyword != "ANALYZE" && p.formattedExplainConnectionAhead() {
		return p.parseFormattedExplainForConnection(keyword)
	}
	if n := p.explainOptionTokens(); n >= 0 {
		explain := &ast.ExplainStatement{Keyword: keyword}
		parts := make([]string, 0, n)
		for range n {
			parts = append(parts, explainTokenText(p.currentToken.Token))
			p.advance()
		}
		explain.Options = joinExplainOptions(parts)
		stmt, err := p.parseStatement()
		if err != nil {
			return nil, err
		}
		explain.Statement = stmt
		return explain, nil
	}

	if keyword != "ANALYZE" && p.utilityWord(p.currentPos) == "FOR" && p.utilityWord(p.currentPos+1) == "CONNECTION" &&
		p.alterDialect(dialectMySQLFamily) {
		// MySQL: EXPLAIN [FORMAT = fmt] FOR CONNECTION connection_id.
		return p.parseExplainForConnection()
	}

	kind := p.describeObjectKind()
	if p.IsSnowflake() && keyword != "EXPLAIN" {
		if stmt, err := p.parseSnowflakeDescribeDetails(keyword, kind); stmt != nil || err != nil {
			return stmt, err
		}
	}
	if p.IsClickHouse() && (keyword == "DESCRIBE" || keyword == "DESC") && (kind == "" || kind == "TABLE") && (p.isType(models.TokenTypeLParen) || p.peekTypeAt(1) == models.TokenTypeLParen) {
		return p.parseClickHouseDescribe(keyword, kind)
	}

	var quote ast.NameQuote
	var dots ast.NameDots
	name, err := p.parseMarkedName(&quote, &dots)
	if err != nil {
		return nil, p.qualifiedNameError(err, "table name")
	}
	desc := ast.GetDescribeStatement()
	p.notePooledDraw()
	desc.TableName, desc.TableQuote, desc.TableDots = name, quote, dots
	desc.Keyword = keyword
	desc.ObjectKind = kind
	if kind == "" && p.alterMask()&dialectMySQLFamily != 0 {
		// MySQL: DESCRIBE tbl [col_name | 'wild'].
		if i := p.currentPos; i < len(p.tokens) && (p.isStringAt(i) || p.isIdentifierAt(i)) {
			desc.Filter = p.renderTokenRange(i, i+1)
			p.advance()
		}
	}
	if p.hasClickHouseSettingsOrFormat() {
		return p.finishClickHouseDescribe(desc)
	}
	return desc, nil
}

// isDescribeObjectKind reports whether w names the kind of object a
// DESCRIBE statement describes, as DESCRIBE kind name. The kind tables of
// this file are switches rather than maps so that they add no heap the
// garbage collector must mark.
func isDescribeObjectKind(w string) bool {
	switch w {
	case "TABLE", "VIEW", "DATABASE", "SCHEMA", "STAGE", "STREAM", "TASK", "PIPE", "FUNCTION",
		"PROCEDURE", "WAREHOUSE":
		return true
	}
	return false
}

// describeSnowflakeKind reports whether w is a further object kind of
// Snowflake DESCRIBE (or the first word of a two-word one), accepted in
// Snowflake and without a dialect. MySQL, MariaDB and the others describe
// tables, so there DESC user is a table name. For a two-word kind, follow
// lists the words that may come next, separated by '|'; a follow-up may
// itself be several words (ROW ACCESS POLICY).
func describeSnowflakeKind(w string) (follow string, ok bool) {
	switch w {
	case "USER", "ROLE", "SHARE", "SEQUENCE", "ALERT", "SECRET", "STREAMLIT", "NOTEBOOK",
		"SERVICE", "TAG", "CONNECTION", "DATASET", "INTEGRATION", "ACCOUNT", "RESULT":
		return "", true
	case "FILE":
		return "FORMAT", true
	case "STORAGE", "API", "NOTIFICATION", "SECURITY", "CATALOG":
		return "INTEGRATION", true
	case "EXTERNAL":
		return "TABLE|VOLUME|FUNCTION", true
	case "DYNAMIC", "EVENT", "HYBRID", "ICEBERG":
		return "TABLE", true
	case "MATERIALIZED", "SEMANTIC":
		return "VIEW", true
	case "NETWORK":
		return "POLICY|RULE", true
	case "PASSWORD", "SESSION", "MASKING", "AGGREGATION", "PROJECTION":
		return "POLICY", true
	case "ROW":
		return "ACCESS POLICY", true
	case "COMPUTE":
		return "POOL", true
	case "IMAGE", "GIT":
		return "REPOSITORY", true
	case "REPLICATION", "FAILOVER":
		return "GROUP", true
	case "CORTEX":
		return "SEARCH SERVICE", true
	}
	return "", false
}

// describeObjectKind consumes the object-kind words before the name of a
// DESCRIBE statement (DESCRIBE TABLE t, DESCRIBE FILE FORMAT f, DESC USER u)
// and returns them upper-cased, or "" when the statement has none: a name
// must follow, so DESCRIBE table (a table named "table") has no kind.
func (p *Parser) describeObjectKind() string {
	first := p.utilityWord(p.currentPos)
	if first == "" {
		return ""
	}
	words := 1
	if !isDescribeObjectKind(first) {
		if p.alterMask()&dialectSnowflake == 0 {
			return ""
		}
		follow, ok := describeSnowflakeKind(first)
		if !ok {
			return ""
		}
		// A two-word kind: the word after it must be one of the follow-up
		// words; a bare first word is itself the kind (DESC USER u).
		if follow != "" {
			matched := false
			for f := range strings.SplitSeq(follow, "|") {
				if p.describeWordsAt(p.currentPos+1, f) {
					words += 1 + strings.Count(f, " ")
					matched = true
					break
				}
			}
			if !matched {
				return ""
			}
		}
	}
	// A name follows the kind.
	if next := p.tokenAt(words).Token.Type; next == models.TokenTypeEOF || next == models.TokenTypeSemicolon {
		return ""
	}
	parts := make([]string, 0, words)
	for range words {
		parts = append(parts, strings.ToUpper(p.currentToken.Token.Value))
		p.advance()
	}
	return strings.Join(parts, " ")
}

// describeWordsAt reports whether the space-separated words match the bare
// words starting at token index i.
func (p *Parser) describeWordsAt(i int, words string) bool {
	for _, w := range strings.Fields(words) {
		if p.utilityWord(i) != w {
			return false
		}
		i++
	}
	return true
}

// parseExplainForConnection parses FOR CONNECTION connection_id after
// EXPLAIN (MySQL). The keyword token before the current one is included in
// the statement text.
func (p *Parser) parseExplainForConnection() (ast.Statement, error) {
	start := p.currentPos - 1
	pos := p.tokens[start].Start
	if p.tokenAt(2).Token.Type != models.TokenTypeNumber {
		p.seek(p.currentPos + 2)
		return nil, p.expectedError("connection id")
	}
	end := p.currentPos + 3
	text := p.renderTokenRange(start, end)
	p.seek(end)
	return &ast.UtilityStatement{Kind: "EXPLAIN", Text: text, Pos: pos}, nil
}

// maxExplainOptionTokens bounds the lookahead for an explained statement.
const maxExplainOptionTokens = 64

// explainOptionTokens reports how many option tokens sit between EXPLAIN /
// DESCRIBE and the statement being explained, or -1 if no statement follows
// (DESCRIBE table_name). Parenthesised option lists are skipped as a unit.
func (p *Parser) explainOptionTokens() int {
	depth := 0
	for i := 0; i < maxExplainOptionTokens && p.currentPos+i < len(p.tokens); i++ {
		switch p.tokens[p.currentPos+i].Token.Type {
		case models.TokenTypeLParen:
			depth++
		case models.TokenTypeRParen:
			depth--
		case models.TokenTypeSemicolon, models.TokenTypeEOF:
			return -1
		case models.TokenTypeSelect, models.TokenTypeWith, models.TokenTypeInsert,
			models.TokenTypeUpdate, models.TokenTypeDelete, models.TokenTypeMerge,
			models.TokenTypeReplace:
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// explainTokenText renders an EXPLAIN option token back to SQL text; option
// words are keywords, so they are upper-cased.
func explainTokenText(tok models.Token) string {
	switch tok.Type {
	case models.TokenTypeSingleQuotedString, models.TokenTypeString:
		return "'" + strings.ReplaceAll(tok.Value, "'", "''") + "'"
	}
	return strings.ToUpper(tok.Value)
}

// joinExplainOptions joins option tokens with single spaces, except inside
// parentheses and before commas: "(FORMAT JSON, ANALYZE)".
func joinExplainOptions(parts []string) string {
	var sb strings.Builder
	for i, part := range parts {
		if i > 0 && part != ")" && part != "," && parts[i-1] != "(" {
			sb.WriteByte(' ')
		}
		sb.WriteString(part)
	}
	return sb.String()
}
