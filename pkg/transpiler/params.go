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
	"strconv"
	"strings"
	"unicode"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

const (
	dBigQuery = keywords.DialectBigQuery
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
		return "{"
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
	// System variables: MySQL, MariaDB and BigQuery tokenize @@ on its own,
	// SQL Server reads @@NAME as one identifier.
	if typ == models.TokenTypeAtAt || (typ == models.TokenTypeIdentifier && strings.HasPrefix(text, "@@")) {
		switch from {
		case dMySQL, dMariaDB, dSQLServer, dBigQuery:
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
// refusal leaves the tree as it was.
func (ps *paramStage) bind(stmts []ast.Statement) error {
	byPos := make(map[models.Location]int, len(ps.toks))
	for i := range ps.toks {
		byPos[ps.toks[i].pos] = i
	}
	seen := make(map[seenPtr]bool)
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
	var found []*UnsupportedConstructError
	groups := make(map[int][]int)
	var order []int
	for i := range ps.toks {
		t := &ps.toks[i]
		switch {
		case t.class == pcVariable:
			if !ps.keeps() {
				found = append(found, ps.refuse(t, fmt.Sprintf("%s has no equivalent in %s", ps.describe(t), ps.to),
					"engine variables do not carry across engines; pass the value as a parameter"))
			}
		case len(t.lits) == 0:
			if !ps.keeps() {
				found = append(found, ps.refuse(t, fmt.Sprintf("%s is in a position that is not rewritten for %s", ps.describe(t), ps.to), ""))
			}
		default:
			if _, ok := groups[t.stmt]; !ok {
				order = append(order, t.stmt)
			}
			groups[t.stmt] = append(groups[t.stmt], i)
		}
	}
	for _, si := range order {
		found = append(found, ps.planStatement(groups[si])...)
	}
	if len(found) > 0 {
		return firstError(found)
	}
	ps.apply()
	return nil
}

// planStatement decides the translation of one statement's bind parameters
// (token indexes in source order). It records the result in the tokens and
// returns the refusals.
func (ps *paramStage) planStatement(idx []int) []*UnsupportedConstructError {
	var pos, named []int
	for _, i := range idx {
		if ps.toks[i].class == pcNamed {
			named = append(named, i)
		} else {
			pos = append(pos, i)
		}
	}
	for _, i := range pos {
		if e := ps.zeroParam(&ps.toks[i]); e != nil {
			return []*UnsupportedConstructError{e}
		}
	}
	if ps.keeps() {
		// Kept as written. Plain ? parameters bind by occurrence, so the
		// output must still list them in the source order.
		if len(pos) > 0 && allPlainQuestionMarks(ps.toks, pos) {
			ps.numberPositional(pos)
			ps.markAll(pos)
		}
		return nil
	}
	if r := noBindReason(ps.to); r != "" {
		t := &ps.toks[idx[0]]
		return []*UnsupportedConstructError{ps.refuse(t, fmt.Sprintf("%s is not supported in %s: %s", ps.describe(t), ps.to, r),
			"rewrite the parameters for the target's driver")}
	}
	if e := ps.mixedSnowflakeForms(pos); e != nil {
		return []*UnsupportedConstructError{e}
	}
	for _, i := range pos {
		if e := ps.paddedSnowflakeNumber(&ps.toks[i]); e != nil {
			return []*UnsupportedConstructError{e}
		}
	}
	if len(pos) > 0 && len(named) > 0 {
		t := &ps.toks[named[0]]
		if ps.toks[pos[0]].pos.Line < t.pos.Line || (ps.toks[pos[0]].pos.Line == t.pos.Line && ps.toks[pos[0]].pos.Column < t.pos.Column) {
			t = &ps.toks[pos[0]]
		}
		return []*UnsupportedConstructError{ps.refuse(t, fmt.Sprintf("the statement mixes positional and named parameters (%s and %s), which %s cannot bind the same way",
			ps.toks[pos[0]].text, ps.toks[named[0]].text, ps.to), "use one kind of parameter")}
	}
	if len(pos) > 0 {
		return ps.planPositional(pos)
	}
	return ps.planNamed(named)
}

// zeroParam refuses parameter number 0 ($0, ?0, Snowflake :0): PostgreSQL
// reports "there is no parameter $0", SQLite "variable number must be
// between ?1 and ...", and no engine binds it.
func (ps *paramStage) zeroParam(t *paramTok) *UnsupportedConstructError {
	if t.class != pcIndexed {
		return nil
	}
	if n, ok := digitsValue(t.text[1:]); !ok || n != 0 {
		return nil
	}
	return ps.refuse(t, fmt.Sprintf("%s is not valid: %s parameters start at %s1", ps.describe(t), dialectName(ps.from), t.text[:1]),
		"number the parameters from 1")
}

// paddedSnowflakeNumber refuses a Snowflake :N written with a leading zero
// (:01). Snowflake documents numeric binding as :1..:n and does not say
// whether :01 is parameter 1, so it is not translated by guess.
func (ps *paramStage) paddedSnowflakeNumber(t *paramTok) *UnsupportedConstructError {
	if ps.from != dSnowflake || t.class != pcIndexed || len(t.text) < 3 || t.text[1] != '0' {
		return nil
	}
	return ps.refuse(t, fmt.Sprintf("%s has a leading zero, which Snowflake numeric binding does not define", ps.describe(t)),
		"write the parameters as :1..:n without leading zeros")
}

// mixedSnowflakeForms refuses a Snowflake statement that uses both ? (the
// next parameter) and :N (parameter N): the connectors take one binding
// style per statement, so the numbering of the mix is not defined.
func (ps *paramStage) mixedSnowflakeForms(pos []int) *UnsupportedConstructError {
	if ps.from != dSnowflake {
		return nil
	}
	var q, n *paramTok
	for _, i := range pos {
		t := &ps.toks[i]
		if t.class == pcPositional && q == nil {
			q = t
		} else if t.class == pcIndexed && n == nil {
			n = t
		}
	}
	if q == nil || n == nil {
		return nil
	}
	t := n
	if before(q.pos, n.pos) {
		t = q
	}
	return ps.refuse(t, fmt.Sprintf("the statement mixes ? and :n parameters (%s and %s), which Snowflake numbers differently", q.text, n.text),
		"use one kind of parameter")
}

// keeps reports whether the target keeps the source's parameters and
// variables as written: the same family (MySQL and MariaDB, PostgreSQL and
// Redshift) or the generic dialect, which binds nothing of its own.
func (ps *paramStage) keeps() bool {
	return sameFamily(ps.from, ps.to) || ps.to == dGeneric
}

// allPlainQuestionMarks reports whether every parameter in pos is a plain ?.
func allPlainQuestionMarks(toks []paramTok, pos []int) bool {
	for _, i := range pos {
		if toks[i].text != "?" {
			return false
		}
	}
	return true
}

// numberPositional sets each positional or indexed parameter's number: SQLite
// gives ? the largest number so far plus one and ?NNN the number NNN; the
// other sources number ? by occurrence, and $n and Snowflake :N are n.
func (ps *paramStage) numberPositional(pos []int) {
	maxN, next := 0, 0
	for _, i := range pos {
		t := &ps.toks[i]
		switch {
		case t.class == pcIndexed && (t.text[0] == '?' || t.text[0] == ':'):
			t.index, _ = digitsValue(t.text[1:])
		case t.class == pcIndexed:
			t.index, _ = dollarNumber(t.text)
		case ps.from == dSQLite:
			t.index = maxN + 1
		default:
			next++
			t.index = next
		}
		maxN = max(maxN, t.index)
	}
}

func (ps *paramStage) planPositional(pos []int) []*UnsupportedConstructError {
	ps.numberPositional(pos)
	// Every number from 1 to the largest must be used: PostgreSQL cannot
	// infer the type of an unused parameter, and ? has no way to skip one.
	used := map[int]int{}
	maxN := 0
	for _, i := range pos {
		t := &ps.toks[i]
		if _, ok := used[t.index]; !ok {
			used[t.index] = i
		}
		maxN = max(maxN, t.index)
	}
	for n := 1; n <= maxN; n++ {
		if _, ok := used[n]; !ok {
			t := &ps.toks[pos[0]]
			for _, i := range pos {
				if ps.toks[i].index > n {
					t = &ps.toks[i]
					break
				}
			}
			return []*UnsupportedConstructError{ps.refuse(t, fmt.Sprintf("%s cannot be carried to %s: parameter %d is never used", ps.describe(t), ps.to, n),
				"number the parameters from 1 without gaps")}
		}
	}
	switch ps.to {
	case dPostgres, dRedshift:
		for _, i := range pos {
			ps.toks[i].setText("$" + strconv.Itoa(ps.toks[i].index))
		}
		return nil
	}
	// SQLite ?NNN and Snowflake :N bind by number, so the order and repeats
	// of the source need no check; the others bind by occurrence.
	if !bindsByNumber(ps.to) {
		if e := ps.checkOccurrenceOrder(pos, used); e != nil {
			return []*UnsupportedConstructError{e}
		}
	}
	ps.markAll(pos)
	return nil
}

// bindsByNumber reports whether the target has a numbered form of ? that
// finish falls back to when the output order differs from 1..n: SQLite ?NNN
// and Snowflake :N.
func bindsByNumber(to keywords.SQLDialect) bool {
	return to == dSQLite || to == dSnowflake
}

// checkOccurrenceOrder refuses parameters that a target binding by
// occurrence (? and Oracle :n) would bind differently: each parameter must
// be used once, in order 1..n. used maps a number to its first token.
func (ps *paramStage) checkOccurrenceOrder(pos []int, used map[int]int) *UnsupportedConstructError {
	for j, i := range pos {
		t := &ps.toks[i]
		if t.index == j+1 {
			continue
		}
		first := &ps.toks[used[t.index]]
		why := fmt.Sprintf("%s is used more than once", t.text)
		if first == t {
			if k, ok := used[j+1]; ok {
				why = fmt.Sprintf("%s is used before %s", t.text, ps.toks[k].text)
			} else {
				why = fmt.Sprintf("%s is not parameter %d", t.text, j+1)
			}
		}
		return ps.refuse(t, fmt.Sprintf("%s cannot be written for %s, which binds parameters by position: %s", ps.describe(t), ps.to, why),
			"use each parameter once, in order")
	}
	return nil
}

// planNamed translates named parameters: SQLite $1..$n to PostgreSQL and
// Redshift, SQLite names spelled as numbers to Oracle and Snowflake, and the
// named forms of SQLite, Oracle and BigQuery to each other's spelling.
func (ps *paramStage) planNamed(named []int) []*UnsupportedConstructError {
	if ps.from == dOracle && bindsPositionally(ps.to) {
		if allNumberNames(ps.toks, named) {
			return ps.planOracleNumbers(named)
		}
		if hasNumberName(ps.toks, named) {
			var num, other *paramTok
			for _, i := range named {
				t := &ps.toks[i]
				if _, ok := digitsValue(t.text[1:]); ok {
					if num == nil {
						num = t
					}
				} else if other == nil {
					other = t
				}
			}
			return []*UnsupportedConstructError{ps.refuse(other, fmt.Sprintf("the statement mixes numbered and named bind variables (%s and %s), and %s binds only positional parameters",
				num.text, other.text, ps.to), "use :1..:n only")}
		}
	}
	switch ps.to {
	case dPostgres, dRedshift:
		return ps.planSQLiteDollarNumbers(named)
	case dMySQL, dMariaDB:
		t := &ps.toks[named[0]]
		return []*UnsupportedConstructError{ps.refuse(t, fmt.Sprintf("%s is not supported in %s: %s binds only positional ? parameters", ps.describe(t), ps.to, ps.to),
			"rename the parameters for the target's driver")}
	case dSnowflake:
		// Only SQLite names spelled as numbers carry: Oracle :n binds by
		// name or by position depending on the driver.
		if ps.from != dSQLite || !hasNumberName(ps.toks, named) {
			t := &ps.toks[named[0]]
			return []*UnsupportedConstructError{ps.refuse(t, fmt.Sprintf("%s is not supported in %s: %s binds only positional ? and :n parameters", ps.describe(t), ps.to, ps.to),
				"rename the parameters for the target's driver")}
		}
	}
	if (ps.to == dOracle || ps.to == dSnowflake) && ps.from == dSQLite && hasNumberName(ps.toks, named) {
		return ps.planNumberedNames(named)
	}
	var prefix byte
	switch ps.to {
	case dOracle:
		prefix = ':'
	case dBigQuery:
		prefix = '@'
	}
	var found []*UnsupportedConstructError
	canon := map[string]string{}        // source identity -> first spelling
	targetKey := map[string]*paramTok{} // target identity -> first token
	srcKey := map[string]string{}       // target identity -> source identity
	for _, i := range named {
		t := &ps.toks[i]
		name := t.text[1:]
		sk := ps.sourceIdentity(t.text)
		if c, ok := canon[sk]; ok {
			name = c
		} else {
			canon[sk] = name
		}
		p := prefix
		if ps.to == dSQLite {
			p = t.text[0]
		}
		out := string(p) + name
		if why := bindNameProblem(ps.to, name); why != "" {
			msg := fmt.Sprintf("%s would become %s, which %s does not accept as %s", ps.describe(t), out, ps.to, why)
			if out == t.text {
				msg = fmt.Sprintf("%s is not valid in %s, which does not accept it as %s", ps.describe(t), ps.to, why)
			}
			found = append(found, ps.refuse(t, msg,
				"rename the parameter (a letter first, not a reserved word)"))
			continue
		}
		tk := out
		if ps.to != dSQLite {
			tk = string(p) + strings.ToUpper(name)
		}
		if prev, ok := targetKey[tk]; ok && srcKey[tk] != sk {
			found = append(found, ps.refuse(t, fmt.Sprintf("%s parameters %s and %s are different parameters, but both would become %s in %s",
				dialectName(ps.from), prev.text, t.text, out, ps.to), "give each parameter its own name"))
			continue
		}
		if _, ok := targetKey[tk]; !ok {
			targetKey[tk], srcKey[tk] = &paramTok{text: t.text}, sk
		}
		t.setText(out)
	}
	return found
}

// bindsPositionally reports whether the target binds parameters by number
// or position only ($n, ?, Snowflake :N), with no named form.
func bindsPositionally(to keywords.SQLDialect) bool {
	switch to {
	case dPostgres, dRedshift, dMySQL, dMariaDB, dBigQuery, dSnowflake:
		return true
	}
	return false
}

// allNumberNames reports whether every parameter in named is spelled as a
// number (:1, and :01 too).
func allNumberNames(toks []paramTok, named []int) bool {
	for _, i := range named {
		if _, ok := digitsValue(toks[i].text[1:]); !ok {
			return false
		}
	}
	return true
}

// planOracleNumbers carries Oracle :1..:n to a target that binds by number
// or position. Oracle binds :n by name or by position depending on the
// driver (EXECUTE IMMEDIATE ... USING binds by position: :1 OR :1 takes two
// values), and the two agree only when the k-th bind variable is :k, each
// used once. Then they are positional parameters 1..n; anything else is
// refused rather than guessed.
func (ps *paramStage) planOracleNumbers(named []int) []*UnsupportedConstructError {
	seen := map[string]bool{}
	for j, i := range named {
		t := &ps.toks[i]
		n, canonical := numberName(t.text)
		var why string
		switch {
		case !canonical:
			why = t.text + " has a leading zero"
		case seen[t.text]:
			why = t.text + " is used more than once"
		case n != j+1:
			why = fmt.Sprintf("%s is not bind variable %d", t.text, j+1)
		}
		if why != "" {
			return []*UnsupportedConstructError{ps.refuse(t, fmt.Sprintf("%s cannot be carried to %s: Oracle binds :n by name or by position depending on the driver, which agree only when :1..:n are each used once, in order, and %s",
				ps.describe(t), ps.to, why), "use :1..:n once each, in order")}
		}
		seen[t.text] = true
	}
	return ps.planPositional(named)
}

// sourceIdentity is the key under which the source engine binds a named
// parameter: SQLite compares the whole text (:a, $a and @a differ, and so do
// :a and :A); Oracle and BigQuery compare names without case.
func (ps *paramStage) sourceIdentity(text string) string {
	if ps.from == dSQLite {
		return text
	}
	return strings.ToUpper(text[1:])
}

// planSQLiteDollarNumbers carries SQLite $1..$n to PostgreSQL and Redshift
// unchanged when SQLite's number for each (its order of first use) is the
// number PostgreSQL reads in the name.
func (ps *paramStage) planSQLiteDollarNumbers(named []int) []*UnsupportedConstructError {
	for _, i := range named {
		t := &ps.toks[i]
		n, ok := dollarNumber(t.text)
		if ps.from != dSQLite || !ok || strconv.Itoa(n) != t.text[1:] {
			return []*UnsupportedConstructError{ps.refuse(t, fmt.Sprintf("%s is not supported in %s: %s binds only positional $n parameters", ps.describe(t), ps.to, ps.to),
				"rename the parameters for the target's driver")}
		}
	}
	if e := ps.checkFirstUseNumbers(named, "$"); e != nil {
		return []*UnsupportedConstructError{e}
	}
	return nil
}

// numberName returns the number a named parameter spells (SQLite $1, :1,
// @1), when its name is a canonical decimal number.
func numberName(text string) (int, bool) {
	n, ok := digitsValue(text[1:])
	return n, ok && strconv.Itoa(n) == text[1:]
}

// hasNumberName reports whether a named parameter in named is spelled as a
// number (any digits, so :01 counts too).
func hasNumberName(toks []paramTok, named []int) bool {
	for _, i := range named {
		if _, ok := digitsValue(toks[i].text[1:]); ok {
			return true
		}
	}
	return false
}

// checkFirstUseNumbers checks SQLite named parameters spelled as numbers for
// a target that reads the number as the parameter's position: SQLite numbers
// named parameters by first use, so the k-th distinct name must be k. It
// sets each token's index.
func (ps *paramStage) checkFirstUseNumbers(named []int, prefix string) *UnsupportedConstructError {
	first := map[string]int{}
	for _, i := range named {
		t := &ps.toks[i]
		n, _ := numberName(t.text)
		if n < 1 {
			return ps.refuse(t, fmt.Sprintf("%s cannot be carried to %s, which numbers parameters from 1", ps.describe(t), ps.to),
				"number the parameters from 1")
		}
		if k, seen := first[t.text]; seen {
			t.index = k
			continue
		}
		k := len(first) + 1
		first[t.text] = k
		t.index = n
		if k != n {
			return ps.refuse(t, fmt.Sprintf("SQLite numbers %s as parameter %d (by first use), but %s reads it as parameter %d", t.text, k, ps.to, n),
				"use "+prefix+"1.."+prefix+"n in order of first use, or ? parameters")
		}
	}
	return nil
}

// planNumberedNames carries SQLite parameters named by a number ($1, :1,
// @1) to Oracle :n and Snowflake ? or :N. The names must be 1..n in order of
// first use (SQLite's numbering). Oracle binds :n by position like ?, so
// each must also be used once, in order, in the output as well; Snowflake :N
// binds by number.
func (ps *paramStage) planNumberedNames(named []int) []*UnsupportedConstructError {
	var num, other *paramTok
	for _, i := range named {
		t := &ps.toks[i]
		_, canonical := numberName(t.text)
		_, digits := digitsValue(t.text[1:])
		switch {
		case canonical:
			if num == nil {
				num = t
			}
		case digits:
			return []*UnsupportedConstructError{ps.refuse(t, fmt.Sprintf("%s has a leading zero, so it is not a parameter number %s can bind", ps.describe(t), ps.to),
				"number the parameters 1..n without leading zeros")}
		case other == nil:
			other = t
		}
	}
	if num != nil && other != nil {
		t := other
		if before(num.pos, other.pos) {
			t = num
		}
		return []*UnsupportedConstructError{ps.refuse(t, fmt.Sprintf("the statement mixes numbered and named parameters (%s and %s), which %s cannot bind the same way",
			num.text, other.text, ps.to), "use one kind of parameter")}
	}
	if e := ps.checkFirstUseNumbers(named, ps.toks[named[0]].text[:1]); e != nil {
		return []*UnsupportedConstructError{e}
	}
	if !bindsByNumber(ps.to) {
		used := map[int]int{}
		for _, i := range named {
			if _, ok := used[ps.toks[i].index]; !ok {
				used[ps.toks[i].index] = i
			}
		}
		if e := ps.checkOccurrenceOrder(named, used); e != nil {
			return []*UnsupportedConstructError{e}
		}
	}
	ps.markAll(named)
	return nil
}

// bindNameProblem returns why the target does not accept name as a bind
// parameter name, or "".
func bindNameProblem(to keywords.SQLDialect, name string) string {
	switch to {
	case dOracle:
		if len(name) > oracleMaxBindName {
			return fmt.Sprintf("a bind variable name longer than %d bytes", oracleMaxBindName)
		}
		if !oracleBindName(name) {
			return "a bind variable name"
		}
	case dBigQuery:
		if !bigQueryParamName(name) {
			return "a parameter name"
		}
	case dSQLite:
		if !sqliteParamName(name) {
			return "a parameter name"
		}
	}
	return ""
}

// bigQueryParamName reports whether BigQuery accepts @name: an unquoted
// identifier (a letter or _ first, then letters, digits and _); reserved
// keywords are allowed.
func bigQueryParamName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == '_', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// sqliteParamName reports whether SQLite reads :name, $name or @name as one
// parameter: letters, digits, _ and $ (Oracle names may also hold #).
func sqliteParamName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

func (t *paramTok) setText(s string) {
	for _, l := range t.lits {
		l.Value = s
	}
	t.text = s
}

// markAll gives each parameter a marker ($m) in place of its text: the
// output order is known only after rendering (finish).
// Each literal of a token gets its own marker, so a parameter the tree holds
// twice is noticed.
func (ps *paramStage) markAll(pos []int) {
	for _, i := range pos {
		for _, l := range ps.toks[i].lits {
			ps.marks = append(ps.marks, paramMark{tok: i, lit: l})
		}
	}
}

// apply writes the markers into the tree.
func (ps *paramStage) apply() {
	for m, mk := range ps.marks {
		mk.lit.Value = "$" + strconv.Itoa(ps.markBase+m)
	}
}

// finish checks that the rendered output binds the marked parameters in
// order and writes their final spelling: ? (MySQL, MariaDB, BigQuery,
// SQLite, Snowflake), :n (Oracle), or, when the order changed, ?NNN for
// SQLite and :N for Snowflake.
func (ps *paramStage) finish(out string) (string, error) {
	if len(ps.marks) == 0 {
		return out, nil
	}
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.SetDialect(ps.to)
	tokens, err := tkz.Tokenize([]byte(out))
	if err != nil {
		t := &ps.toks[ps.marks[0].tok]
		return "", ps.refuse(t, fmt.Sprintf("the %s output could not be read back to place its parameters", ps.to), "")
	}
	type hit struct {
		tok        int // index into ps.toks
		start, end models.Location
	}
	var hits []hit
	count := make([]int, len(ps.marks))
	for i := range tokens {
		tok := &tokens[i]
		if tok.Token.Type != models.TokenTypePlaceholder {
			continue
		}
		n, ok := dollarNumber(tok.Token.Value)
		if !ok || n < ps.markBase || n >= ps.markBase+len(ps.marks) {
			continue
		}
		count[n-ps.markBase]++
		hits = append(hits, hit{tok: ps.marks[n-ps.markBase].tok, start: tok.Start, end: tok.End})
	}
	reorder := func(t *paramTok) error {
		qm := ""
		if ps.to != dOracle {
			qm = "? "
		}
		return ps.refuse(t, fmt.Sprintf("the %s output would bind the %sparameters in a different order than the source (for example LIMIT offset, count)", ps.to, qm),
			"bind the values in the output's order, or write the clause so the parameters appear in that order")
	}
	for k, c := range count {
		if c != 1 {
			return "", reorder(&ps.toks[ps.marks[k].tok])
		}
	}
	// Per statement, the output must list parameters 1..n once each.
	next := map[int]int{}
	inOrder := map[int]bool{}
	var firstBad *paramTok
	for _, h := range hits {
		t := &ps.toks[h.tok]
		if _, ok := inOrder[t.stmt]; !ok {
			inOrder[t.stmt] = true
		}
		next[t.stmt]++
		if t.index != next[t.stmt] && inOrder[t.stmt] {
			inOrder[t.stmt] = false
			if firstBad == nil || before(t.pos, firstBad.pos) {
				firstBad = t
			}
		}
	}
	if firstBad != nil && !bindsByNumber(ps.to) {
		return "", reorder(firstBad)
	}
	lineStart := []int{0}
	for i := 0; i < len(out); i++ {
		if out[i] == '\n' {
			lineStart = append(lineStart, i+1)
		}
	}
	offset := func(l models.Location) int {
		if l.Line < 1 || l.Line > len(lineStart) {
			return -1
		}
		return lineStart[l.Line-1] + l.Column - 1
	}
	var b strings.Builder
	b.Grow(len(out))
	last := 0
	for _, h := range hits {
		s, e := offset(h.start), offset(h.end)
		if s < last || e < s || e > len(out) {
			return "", reorder(&ps.toks[h.tok])
		}
		t := &ps.toks[h.tok]
		b.WriteString(out[last:s])
		switch {
		case ps.to == dOracle:
			b.WriteString(":" + strconv.Itoa(t.index))
		case ps.to == dSQLite && !inOrder[t.stmt]:
			b.WriteString("?" + strconv.Itoa(t.index))
		case ps.to == dSnowflake && !inOrder[t.stmt]:
			b.WriteString(":" + strconv.Itoa(t.index))
		default:
			b.WriteString("?")
		}
		last = e
	}
	b.WriteString(out[last:])
	return b.String(), nil
}

// oracleMaxBindName is the longest bind variable name Oracle accepts, in
// bytes of the database character set (ORA-00972 beyond it).
const oracleMaxBindName = 128

// oracleBindName reports whether Oracle accepts :name as a bind variable:
// ASCII digits only (:1), or a letter followed by letters, digits, combining
// marks, _, $ and #, at most 128 bytes long and not a reserved word. Letters
// and digits are Unicode ones: Oracle 23ai (AL32UTF8) parses :ÄB, :größe,
// :aⅫ and :a١ but refuses :a€, :a² and :١a with ORA-00911.
func oracleBindName(name string) bool {
	if name == "" || len(name) > oracleMaxBindName {
		return false
	}
	digits := true
	for i, r := range name {
		switch {
		case r >= '0' && r <= '9':
		case unicode.IsLetter(r), unicode.Is(unicode.Nl, r):
			digits = false
		case i > 0 && (r == '_' || r == '$' || r == '#' || unicode.IsDigit(r) || unicode.IsMark(r)):
			digits = false
		default:
			return false
		}
	}
	if digits {
		return true
	}
	if c := name[0]; c >= '0' && c <= '9' {
		return false
	}
	_, reserved := oracleReservedBindWords[strings.ToUpper(name)]
	return !reserved
}

// oracleReservedBindWords are the words Oracle refuses as a bare bind
// variable name (ORA-01745). Checked against Oracle 23ai with DBMS_SQL.PARSE
// over every keyword in V$RESERVED_WORDS: these 109 fail, all others parse.
var oracleReservedBindWords = func() map[string]struct{} {
	words := strings.Fields(`ACCESS ADD ALL ALTER AND ANY AS ASC AUDIT
		BETWEEN BY CHAR CHECK CLUSTER COLUMN COMMENT COMPRESS CONNECT CREATE
		CURRENT DATE DECIMAL DEFAULT DELETE DESC DISTINCT DROP ELSE EXCEPT
		EXCLUSIVE EXISTS FILE FLOAT FOR FROM GRANT GROUP HAVING IDENTIFIED
		IMMEDIATE IN INCREMENT INDEX INITIAL INSERT INTEGER INTERSECT INTO IS
		LEVEL LIKE LOCK LONG MAXEXTENTS MINUS MLSLABEL MODE MODIFY NOAUDIT
		NOCOMPRESS NOT NOWAIT NULL NUMBER OF OFFLINE ON ONLINE OPTION OR ORDER
		PCTFREE PRIOR PUBLIC RAW RENAME RESOURCE REVOKE ROW ROWID ROWNUM ROWS
		SELECT SESSION SET SHARE SIZE SMALLINT START SUCCESSFUL SYNONYM SYSDATE
		TABLE THEN TO TRIGGER UID UNION UNIQUE UPDATE USER VALIDATE VALUES
		VARCHAR VARCHAR2 VIEW WHENEVER WHERE WITH`)
	m := make(map[string]struct{}, len(words))
	for _, w := range words {
		m[w] = struct{}{}
	}
	return m
}()
