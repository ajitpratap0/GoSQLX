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

// Bind parameters and engine variables (#1043).
//
// The same spelling means different things across engines: ? is the next
// parameter in MySQL, SQLite, BigQuery and Snowflake; $1 is parameter 1 in PostgreSQL
// and Redshift but a named parameter in SQLite and a staged-file column in
// Snowflake; @v is a session variable in MySQL, a declared variable in SQL
// Server, a named parameter in SQLite and BigQuery and an operator applied to
// v in PostgreSQL. The parameter stage therefore classifies every placeholder
// token of the source by what it means in the source dialect, numbers the
// parameters of each statement in source token order, and writes each one in
// the form the target binds the same way, or refuses the statement:
//
//   - PostgreSQL, Redshift: $n. A ? becomes $1..$n in source order and a
//     SQLite ?NNN becomes $NNN; every number from 1 to n must be used.
//     SQLite $1..$n (named parameters, numbered by first use) are kept only
//     when first used in the order 1..n. Named parameters are refused.
//   - MySQL, MariaDB, BigQuery: ? (BigQuery also @name). ? binds by position,
//     so the parameters must be used once each, in order, both in the source
//     and in the output (LIMIT offset, count is the usual trap).
//   - SQLite: ? when the output keeps the order, else ?NNN (exact); named
//     parameters keep their name.
//   - Snowflake: ? when the output keeps the order, else :N (numeric
//     binding, which binds parameter N and may repeat it); SQLite $1..$n are
//     taken when first used in the order 1..n. Named parameters are refused.
//   - Oracle: :n for positional parameters (Oracle binds a SQL statement by
//     name or by occurrence, so the order rule of ? applies; SQLite $1..$n,
//     :1..:n and @1..@n become :n under the same rule) and :name for named
//     ones, if Oracle accepts the name (oracleBindName).
//   - Oracle :1..:n as a source: Oracle binds them by name or by position
//     depending on the driver, so the targets that bind only by position
//     (PostgreSQL, Redshift, MySQL, MariaDB, BigQuery, Snowflake) take them
//     as positional parameters 1..n only when the k-th is :k, each used once
//     (planOracleNumbers). SQLite keeps them as names.
//   - SQL Server, ClickHouse: refused. SQL Server binds only @parameters its
//     caller declares, ClickHouse only typed {name:Type}.
//   - Engine variables (MySQL/MariaDB @v and @@v, SQL Server @v and @@v,
//     BigQuery @@v, Snowflake $v, $1 and @stage, ClickHouse {v:T}) are kept
//     only within the engine family (MySQL and MariaDB) and refused elsewhere.
//
// Parameter number 0 ($0, ?0, Snowflake :0), which no engine binds, is refused
// for every other target. Same-dialect runs, a generic source and a generic
// target otherwise keep the parameters as written; a positional ? that the
// output would bind in a different order is still refused (LIMIT ?, ? is
// written back as it was). A procedural unit kept as written (a routine,
// trigger or block: Oracle :NEW.col, T-SQL @p) never reaches this stage with
// a target of another procedural family: the procedural-body rule refuses it
// first (proceduralUnitError), so its placeholders are not examined here.

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

const (
	dRedshift = keywords.DialectRedshift
	dGeneric  = keywords.DialectGeneric
)

// paramClass is what a placeholder token means in its source dialect.
type paramClass uint8

const (
	pcNone       paramClass = iota
	pcPositional            // ?: the next parameter
	pcIndexed               // $n (PostgreSQL, Redshift), ?NNN (SQLite), :N (Snowflake): parameter n
	pcNamed                 // :name $name @name (SQLite), :name (Oracle), @name (BigQuery)
	pcVariable              // an engine variable or reference, never a bind parameter
)

// paramTok is one classified placeholder token of the source.
type paramTok struct {
	text  string
	pos   models.Location
	class paramClass
	lits  []*ast.LiteralValue // tree nodes of the token; nil when the tree keeps it as a name or text
	stmt  int
	index int // parameter number of a positional or indexed parameter
}

// paramStage translates the parameters of one Transpile call.
type paramStage struct {
	from, to keywords.SQLDialect
	toks     []paramTok
	// markBase is above every $n number of the source, so a marker $m in
	// the rendered output is never a $n the source already had.
	markBase int
	marks    []paramMark // marker m is $(markBase+m)
}

// paramMark is a literal whose final text is decided after rendering.
type paramMark struct {
	tok int // index into toks
	lit *ast.LiteralValue
}

// paramPrefilter returns the bytes that start a parameter or variable of the
// dialect; a source without any of them has nothing for the stage to do.
func paramPrefilter(from keywords.SQLDialect) string {
	switch from {
	case dSQLite:
		return "?:$@"
	case dMySQL, dMariaDB, dBigQuery:
		return "?@"
	case dPostgres, dRedshift:
		return "$"
	case dSQLServer:
		return "@"
	case dOracle:
		return ":"
	case dSnowflake:
		return "?:$@"
	case dClickHouse:
		return "{@"
	}
	return ""
}

// mayHaveParam reports whether sql holds a byte of set that can start a
// parameter or variable. A ':' that is part of "::" (a cast) or ":=" never
// does, so SQL whose only colons are casts skips the second tokenization.
// Bytes inside literals and comments still count; the tokenizer settles
// those.
func mayHaveParam(sql, set string) bool {
	for i := 0; i < len(sql); i++ {
		c := sql[i]
		if strings.IndexByte(set, c) < 0 {
			continue
		}
		if c == ':' && i+1 < len(sql) && (sql[i+1] == ':' || sql[i+1] == '=') {
			i++
			continue
		}
		return true
	}
	return false
}

// newParamStage tokenizes the source and classifies its placeholders. It
// returns nil when there is nothing to translate: same dialect, a generic
// source, or no parameter or variable in the source.
func newParamStage(sql string, from, to keywords.SQLDialect, prefilter bool) *paramStage {
	if from == to || from == dGeneric {
		return nil
	}
	bytes := paramPrefilter(from)
	if bytes == "" || (prefilter && !mayHaveParam(sql, bytes)) {
		return nil
	}
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.SetDialect(from)
	tkz.KeepExecutableComments(true)
	tokens, err := tkz.Tokenize([]byte(sql))
	if err != nil {
		// The parser accepted the same text; nothing to translate.
		return nil
	}
	ps := &paramStage{from: from, to: to, markBase: 1}
	for i := range tokens {
		tok := &tokens[i].Token
		if tok.Type == models.TokenTypePlaceholder {
			if n, ok := dollarNumber(tok.Value); ok && n >= ps.markBase {
				ps.markBase = n + 1
			}
		}
		class := classifyParam(from, tok.Type, tok.Value)
		if class == pcNone {
			continue
		}
		text := tok.Value
		if tok.Type == models.TokenTypeAtAt {
			text = systemVariableText(tokens, i)
		}
		ps.toks = append(ps.toks, paramTok{text: text, pos: tokens[i].Start, class: class, stmt: -1})
	}
	if len(ps.toks) == 0 {
		return nil
	}
	return ps
}

// classifyParam returns what a token means in the source dialect.
func classifyParam(from keywords.SQLDialect, typ models.TokenType, text string) paramClass {
	// System variables: MySQL, MariaDB, ClickHouse and BigQuery tokenize @@ on its own,
	// SQL Server reads @@NAME as one identifier.
	if typ == models.TokenTypeAtAt || (typ == models.TokenTypeIdentifier && strings.HasPrefix(text, "@@")) {
		switch from {
		case dMySQL, dMariaDB, dSQLServer, dBigQuery, dClickHouse:
			return pcVariable
		}
		return pcNone
	}
	if typ != models.TokenTypePlaceholder || text == "" {
		return pcNone
	}
	switch from {
	case dSQLite:
		switch {
		case text == "?":
			return pcPositional
		case text[0] == '?':
			return pcIndexed
		case len(text) > 1 && (text[0] == ':' || text[0] == '$' || text[0] == '@'):
			return pcNamed
		}
	case dMySQL, dMariaDB:
		switch text[0] {
		case '?':
			return pcPositional
		case '@':
			return pcVariable
		}
	case dPostgres, dRedshift:
		if _, ok := dollarNumber(text); ok {
			return pcIndexed
		}
	case dSQLServer:
		if text[0] == '@' {
			return pcVariable
		}
	case dOracle:
		if len(text) > 1 && text[0] == ':' {
			return pcNamed
		}
	case dBigQuery:
		switch {
		case text == "?":
			return pcPositional
		case len(text) > 1 && text[0] == '@':
			return pcNamed
		}
	case dSnowflake:
		switch {
		case text == "?":
			return pcPositional
		case text[0] == ':':
			return pcIndexed
		case text[0] == '$' || text[0] == '@':
			return pcVariable
		}
	case dClickHouse:
		if text[0] == '{' {
			return pcVariable
		}
	}
	return pcNone
}

// dollarNumber parses $n.
func dollarNumber(s string) (int, bool) {
	if len(s) < 2 || s[0] != '$' {
		return 0, false
	}
	return digitsValue(s[1:])
}

// digitsValue parses a run of ASCII digits.
func digitsValue(s string) (int, bool) {
	if s == "" || len(s) > 9 {
		return 0, false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + int(s[i]-'0')
	}
	return n, true
}

// systemVariableText spells @@name or @@scope.name from the tokens that
// follow @@ without a gap.
func systemVariableText(tokens []models.TokenWithSpan, i int) string {
	var b strings.Builder
	b.WriteString("@@")
	end := tokens[i].End
	for j := i + 1; j < len(tokens) && tokens[j].Start == end; j++ {
		t := tokens[j].Token
		if t.Type == models.TokenTypeEOF || (t.Type != models.TokenTypePeriod && !isBareWordValue(t.Value)) {
			break
		}
		b.WriteString(t.Value)
		end = tokens[j].End
	}
	return b.String()
}

func isBareWordValue(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

// dialectName is the display name of a dialect in refusals.
func dialectName(d keywords.SQLDialect) string {
	switch d {
	case dPostgres:
		return "PostgreSQL"
	case dRedshift:
		return "Redshift"
	case dMySQL:
		return "MySQL"
	case dMariaDB:
		return "MariaDB"
	case dSQLite:
		return "SQLite"
	case dSQLServer:
		return "SQL Server"
	case dOracle:
		return "Oracle"
	case dSnowflake:
		return "Snowflake"
	case dClickHouse:
		return "ClickHouse"
	case dBigQuery:
		return "BigQuery"
	}
	return string(d)
}

// describe names a token for a refusal: "MySQL user variable @v",
// "PostgreSQL parameter $1", "Oracle bind variable :a".
func (ps *paramStage) describe(t *paramTok) string {
	src := dialectName(ps.from)
	if t.class != pcVariable {
		if ps.from == dOracle {
			return src + " bind variable " + t.text
		}
		return src + " parameter " + t.text
	}
	switch {
	case strings.HasPrefix(t.text, "@@"):
		return src + " system variable " + t.text
	case mysqlFamily(ps.from):
		return src + " user variable " + t.text
	case ps.from == dSnowflake && strings.HasPrefix(t.text, "@"):
		return "Snowflake stage " + t.text
	case ps.from == dSnowflake:
		if _, ok := dollarNumber(t.text); ok {
			return "Snowflake staged-file column " + t.text
		}
	case ps.from == dClickHouse:
		return "ClickHouse parameter " + t.text
	}
	return src + " variable " + t.text
}

// sameFamily reports whether the two dialects share parameters and
// variables: MySQL and MariaDB, PostgreSQL and Redshift.
func sameFamily(a, b keywords.SQLDialect) bool {
	return a == b || (mysqlFamily(a) && mysqlFamily(b)) ||
		((a == dPostgres || a == dRedshift) && (b == dPostgres || b == dRedshift))
}

// noBindReason explains why a target binds none of the source forms.
func noBindReason(to keywords.SQLDialect) string {
	switch to {
	case dSQLServer:
		return "SQL Server binds only named @parameters that the caller declares"
	case dClickHouse:
		return "ClickHouse binds only typed {name:Type} parameters"
	}
	return ""
}

func (ps *paramStage) refuse(t *paramTok, reason, hint string) *UnsupportedConstructError {
	return &UnsupportedConstructError{Construct: ps.describe(t), Pos: t.pos, Target: ps.to, Reason: reason, Hint: hint}
}

// bind matches the classified tokens with the tree's placeholder literals,
// decides each statement's translation, and writes it into the tree. A
// refusal, here or before, leaves the tree as it was. Of a statement refused
// before, whose rewrites did not all run, only the engine variables are
// checked: they have no equivalent wherever they stand.
func (ps *paramStage) bind(tree *ast.AST, refused *refusals) {
	stmts := tree.Statements
	byPos := make(map[models.Location]int, len(ps.toks))
	for i := range ps.toks {
		byPos[ps.toks[i].pos] = i
	}
	seen := getSeen()
	defer putSeen(seen)
	for si, stmt := range stmts {
		if stmt == nil {
			continue
		}
		forEachLiteral(reflect.ValueOf(stmt), seen, func(l *ast.LiteralValue) {
			if l.Type != "placeholder" {
				return
			}
			i, ok := byPos[l.SourcePos()]
			if !ok {
				return
			}
			ps.toks[i].lits = append(ps.toks[i].lits, l)
			ps.toks[i].stmt = si
		})
	}
	earlier := refused.statements()
	add := func(e *UnsupportedConstructError, stmt int) {
		if stmt < 0 {
			stmt = statementAt(tree, e.Pos)
		}
		refused.add(stmt, e)
	}
	// skip reports whether token i sits in a statement refused before.
	skip := func(i int) bool { return len(earlier) > 0 && earlier[statementAt(tree, ps.toks[i].pos)] }
	groups := make(map[int][]int)
	var order []int
	for i := range ps.toks {
		t := &ps.toks[i]
		switch {
		case t.class == pcVariable:
			if !ps.keeps() {
				add(ps.refuse(t, fmt.Sprintf("%s has no equivalent in %s", ps.describe(t), ps.to),
					"engine variables do not carry across engines; pass the value as a parameter"), -1)
			}
		case len(t.lits) == 0:
			if !ps.keeps() && !skip(i) {
				add(ps.refuse(t, fmt.Sprintf("%s is in a position that is not rewritten for %s", ps.describe(t), ps.to), ""), -1)
			}
		default:
			if _, ok := groups[t.stmt]; !ok {
				order = append(order, t.stmt)
			}
			groups[t.stmt] = append(groups[t.stmt], i)
		}
	}
	for _, si := range order {
		if earlier[si] {
			continue
		}
		for _, e := range ps.planStatement(groups[si]) {
			add(e, si)
		}
	}
	if !refused.any() {
		ps.apply()
	}
}
