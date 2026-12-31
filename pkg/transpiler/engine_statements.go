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

import (
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Statements whose whole form belongs to one engine family (#1149). The
// parsers keep most of them as written, so before these checks they were
// copied and the target rejected them as a syntax error.
//
// The forms kept here were run on the engines listed in engine_syntax.go.
// Snowflake output is unchanged (#1044).

// objectSupport lists where a CREATE or DROP of an object kind that the
// parser keeps as text is portable. Only the plain form
//
//	CREATE kind [IF NOT EXISTS] name
//	DROP kind [IF EXISTS] name
//
// crosses dialects; every further clause is engine-specific. Oracle reads the
// IF guards since 23ai.
type objectSupport struct {
	create, createIfNotExists, drop, dropIfExists []keywords.SQLDialect
}

var objectKinds = map[string]*objectSupport{
	"DATABASE": {
		create:            []keywords.SQLDialect{dMySQL, dMariaDB, dPostgres, dSQLServer, dClickHouse},
		createIfNotExists: []keywords.SQLDialect{dMySQL, dMariaDB, dClickHouse},
		drop:              []keywords.SQLDialect{dMySQL, dMariaDB, dPostgres, dSQLServer, dClickHouse},
		dropIfExists:      []keywords.SQLDialect{dMySQL, dMariaDB, dPostgres, dSQLServer, dClickHouse},
	},
	"SCHEMA": {
		create:            []keywords.SQLDialect{dMySQL, dMariaDB, dPostgres, dSQLServer},
		createIfNotExists: []keywords.SQLDialect{dMySQL, dMariaDB, dPostgres},
		drop:              []keywords.SQLDialect{dMySQL, dMariaDB, dPostgres, dSQLServer},
		dropIfExists:      []keywords.SQLDialect{dMySQL, dMariaDB, dPostgres, dSQLServer},
	},
	"ROLE": {
		create:            []keywords.SQLDialect{dMySQL, dMariaDB, dPostgres, dSQLServer, dOracle, dClickHouse},
		createIfNotExists: []keywords.SQLDialect{dMySQL, dMariaDB, dClickHouse, dOracle},
		drop:              []keywords.SQLDialect{dMySQL, dMariaDB, dPostgres, dSQLServer, dOracle, dClickHouse},
		dropIfExists:      []keywords.SQLDialect{dMySQL, dMariaDB, dPostgres, dSQLServer, dClickHouse, dOracle},
	},
	"USER": {
		create:            []keywords.SQLDialect{dMySQL, dMariaDB, dPostgres, dSQLServer, dClickHouse},
		createIfNotExists: []keywords.SQLDialect{dMySQL, dMariaDB, dClickHouse, dOracle},
		drop:              []keywords.SQLDialect{dMySQL, dMariaDB, dPostgres, dSQLServer, dOracle, dClickHouse},
		dropIfExists:      []keywords.SQLDialect{dMySQL, dMariaDB, dPostgres, dSQLServer, dClickHouse, dOracle},
	},
	// CREATE FUNCTION, PROCEDURE and TRIGGER are procedural units
	// (proceduralUnitError); only their DROP is listed.
	"FUNCTION": {
		drop:         []keywords.SQLDialect{dMySQL, dMariaDB, dPostgres, dSQLServer, dOracle, dClickHouse},
		dropIfExists: []keywords.SQLDialect{dMySQL, dMariaDB, dPostgres, dSQLServer, dClickHouse, dOracle},
	},
	"PROCEDURE": {
		drop:         []keywords.SQLDialect{dMySQL, dMariaDB, dPostgres, dSQLServer, dOracle},
		dropIfExists: []keywords.SQLDialect{dMySQL, dMariaDB, dPostgres, dSQLServer, dOracle},
	},
	// PostgreSQL needs DROP TRIGGER name ON table; ClickHouse has none.
	"TRIGGER": {
		drop:         []keywords.SQLDialect{dMySQL, dMariaDB, dSQLServer, dOracle, dSQLite},
		dropIfExists: []keywords.SQLDialect{dMySQL, dMariaDB, dSQLServer, dSQLite, dOracle},
	},
}

// engineOnlyObjects are object kinds one engine family has, or whose clauses
// no two families share: CREATE, ALTER and DROP never cross families.
var engineOnlyObjects = []string{
	"DATABASE LINK", "DICTIONARY", "DOMAIN", "DYNAMIC TABLE", "EVENT", "EXTENSION", "FILE FORMAT",
	"MASKING POLICY", "POLICY", "PROFILE", "QUOTA", "ROW POLICY", "SETTINGS PROFILE", "STAGE", "STREAM",
	"TABLESPACE", "TAG", "VIRTUAL TABLE", "WAREHOUSE",
}

// checkEngineStatement returns the refusal of a top-level statement the
// target has no form for, or nil. checkTarget calls it for from != to.
func checkEngineStatement(stmt ast.Statement, from, to keywords.SQLDialect) *UnsupportedConstructError {
	if !hazardKnown(to) || to == dSnowflake || sameFamily(from, to) {
		return nil
	}
	refuse := func(construct, hint string, pos models.Location) *UnsupportedConstructError {
		return &UnsupportedConstructError{Construct: construct, Pos: pos, Target: to, Hint: hint}
	}
	switch s := stmt.(type) {
	case *ast.SetStatement:
		// A variable (SET @x = 1) is refused with the other parameters.
		if s == nil || strings.HasPrefix(s.Name, "@") && !strings.HasPrefix(s.Name, "@@") || portableSet(s, from, to) {
			return nil
		}
		return refuse(dialectName(from)+" SET "+strings.ToUpper(s.Name),
			"session settings are engine-specific; use the target's own setting", s.Pos)
	case *ast.ShowStatement:
		if s == nil || portableShow(s, from, to) {
			return nil
		}
		return refuse(dialectName(from)+" SHOW "+s.ShowType, "query the target's catalog instead", models.Location{})
	case *ast.DescribeStatement:
		// MySQL, MariaDB and ClickHouse read DESCRIBE [TABLE] name; only
		// ClickHouse reads the word TABLE. Oracle's DESCRIBE is a SQL*Plus
		// command, not SQL.
		if s == nil {
			return nil
		}
		if s.Filter == "" && (to == dClickHouse && (s.ObjectKind == "" || s.ObjectKind == "TABLE") ||
			mysqlFamily(to) && s.ObjectKind == "") {
			return nil
		}
		return refuse("DESCRIBE", "query the target's catalog instead", models.Location{})
	case *ast.ExplainStatement:
		return checkExplain(s, from, to)
	case *ast.CreateSequenceStatement:
		if s != nil && s.OrReplace && to != dMariaDB {
			return refuse("CREATE OR REPLACE SEQUENCE", "drop the sequence first", s.Pos)
		}
	case *ast.UtilityStatement:
		if s == nil {
			return nil
		}
		return checkEngineUtility(s, from, to)
	}
	return nil
}

// portableSet reports whether a SET statement has the same form and meaning
// in the target: SET ROLE name, SET TRANSACTION READ ONLY | READ WRITE and
// the standard SET TRANSACTION ISOLATION LEVEL. (SQL
// Server's lasts for the session, the others' for one transaction, but the
// statement is accepted and requests the same level.)
func portableSet(s *ast.SetStatement, from, to keywords.SQLDialect) bool {
	w := sqlWords(s.Text)
	switch {
	case len(w) == 3 && w[1] == "ROLE" && w[2] != "DEFAULT" && w[2] != "ALL":
		return plainText(s.Text) && slices.Contains([]keywords.SQLDialect{dPostgres, dMySQL, dMariaDB, dOracle, dClickHouse}, to)
	case len(w) == 4 && w[1] == "TRANSACTION" && w[2] == "READ" && (w[3] == "ONLY" || w[3] == "WRITE"):
		return to == dPostgres || to == dOracle || mysqlFamily(to)
	}
	return len(w) > 4 && w[1] == "TRANSACTION" && w[2] == "ISOLATION" && w[3] == "LEVEL" &&
		to != dClickHouse && to != dSQLite && (to != dOracle ||
		w[4] == "SERIALIZABLE" || w[4] == "READ" && len(w) > 5 && w[5] == "COMMITTED")
}

// portableShow reports whether a SHOW statement is shared: MySQL, MariaDB
// and ClickHouse have SHOW TABLES, SHOW DATABASES and SHOW CREATE TABLE, and
// ClickHouse reads some more of MySQL's. In PostgreSQL SHOW reads a run-time
// parameter.
func portableShow(s *ast.ShowStatement, from, to keywords.SQLDialect) bool {
	if from == dPostgres || !mysqlFamily(to) && to != dClickHouse {
		return false
	}
	typ := strings.ToUpper(s.ShowType)
	if s.From != "" {
		return typ == "TABLES" && from != dSnowflake && !reservedDatabase(s.From, to)
	}
	switch typ {
	case "TABLES", "DATABASES", "CREATE TABLE":
		return true
	case "INDEX":
		return mysqlFamily(from)
	case "USERS":
		return to == dClickHouse
	case "CREATE VIEW", "CREATE DATABASE", "COLUMNS", "PROCESSLIST", "ENGINES", "GRANTS":
		return from != dSnowflake
	}
	return false
}

// portableShowText is portableShow for the forms the parser keeps as written,
// which MySQL, MariaDB and ClickHouse share:
//
//	SHOW [FULL] TABLES [FROM database] [LIKE 'pattern']
//	SHOW FULL COLUMNS FROM table
func portableShowText(text string, from, to keywords.SQLDialect) bool {
	shares := func(d keywords.SQLDialect) bool { return mysqlFamily(d) || d == dClickHouse }
	if !shares(from) || !shares(to) || strings.ContainsAny(text, "\"`") {
		return false
	}
	w := sqlWords(text)
	if len(w) == 5 && w[1] == "FULL" && w[2] == "COLUMNS" && w[3] == "FROM" {
		return w[4] != ""
	}
	i := 1
	if len(w) > i && w[i] == "FULL" {
		i++
	}
	if len(w) <= i || w[i] != "TABLES" {
		return false
	}
	i++
	if len(w) > i+1 && w[i] == "FROM" {
		if w[i+1] == "" || reservedDatabase(w[i+1], to) {
			return false
		}
		i += 2
	}
	if len(w) == i+2 && w[i] == "LIKE" && w[i+1] == "" {
		i += 2
	}
	return len(w) == i
}

// reservedDatabase reports whether name is ClickHouse's system database for
// MySQL, where SYSTEM is a reserved word. MariaDB reads it.
func reservedDatabase(name string, to keywords.SQLDialect) bool {
	return to == dMySQL && strings.EqualFold(name, "SYSTEM")
}

// checkExplain refuses EXPLAIN options, which every engine spells its own
// way, and EXPLAIN itself for SQL Server (SET SHOWPLAN) and Oracle (EXPLAIN
// PLAN FOR).
func checkExplain(s *ast.ExplainStatement, from, to keywords.SQLDialect) *UnsupportedConstructError {
	if s == nil {
		return nil
	}
	opts := strings.ToUpper(strings.TrimSpace(s.Options))
	switch {
	case to == dSQLServer || to == dOracle:
		return &UnsupportedConstructError{Construct: "EXPLAIN", Target: to,
			Hint: "SQL Server has SET SHOWPLAN_ALL ON and Oracle EXPLAIN PLAN FOR"}
	case opts == "ANALYZE" && (from == dMySQL || from == dPostgres) && (to == dMySQL || to == dPostgres || to == dClickHouse):
		// All three run the query and report the actual plan; MySQL and
		// ClickHouse read it for queries only.
		if _, ok := s.Statement.(*ast.SelectStatement); ok {
			return nil
		}
		fallthrough
	case opts != "":
		return &UnsupportedConstructError{Construct: dialectName(from) + " EXPLAIN " + opts, Target: to,
			Hint: "EXPLAIN options are engine-specific; use plain EXPLAIN or the target's own options"}
	case !strings.EqualFold(s.Keyword, "EXPLAIN") && !mysqlFamily(to):
		return &UnsupportedConstructError{Construct: s.Keyword + " <statement>", Target: to, Hint: "use EXPLAIN"}
	}
	return nil
}

// checkEngineUtility checks a statement kept as written.
func checkEngineUtility(u *ast.UtilityStatement, from, to keywords.SQLDialect) *UnsupportedConstructError {
	kind := strings.ToUpper(u.Kind)
	refuse := func(construct, hint string) *UnsupportedConstructError {
		return &UnsupportedConstructError{Construct: construct, Pos: u.Pos, Target: to, Hint: hint}
	}
	switch kind {
	case "SHOW":
		if portableShowText(u.Text, from, to) {
			return nil
		}
		return refuse(dialectName(from)+" SHOW", "query the target's catalog instead")
	case "LOCK", "UNLOCK":
		if (from == dOracle && to == dPostgres || from == dPostgres && to == dOracle) && portableLock(u.Text) {
			return nil
		}
		return refuse(dialectName(from)+" "+kind, "table locks are engine-specific")
	case "GRANT", "REVOKE":
		if !portableGrant(u.Text, from, to) {
			return refuse(dialectName(from)+" "+kind,
				"only table privileges ON a named table, or one role, to plain grantees are shared between engines")
		}
		return nil
	case "CREATE SEQUENCE":
		// The options themselves have rows in sequenceOptionHazards.
		w := sqlWords(u.Text)
		if len(w) > 1 && w[1] == "OR" && to != dMariaDB {
			return refuse("CREATE OR REPLACE SEQUENCE", "drop the sequence first")
		}
		if strings.Contains(u.Text, "=") && to != dMariaDB {
			return refuse("CREATE SEQUENCE option = value", "write the option without =")
		}
		return nil
	case "ALTER DATABASE", "ALTER USER", "ALTER ROLE", "ALTER SESSION", "ALTER INDEX", "REINDEX":
		if kind == "ALTER INDEX" && (to == dPostgres || to == dOracle) && renamesIndex(u.Text) ||
			kind == "ALTER USER" && from == dOracle && mysqlFamily(to) && portableAlterUser(u.Text) {
			return nil
		}
		return refuse(dialectName(from)+" "+kind, "its clauses are engine-specific")
	case "EXECUTE":
		if w := sqlWords(u.Text); len(w) > 1 && w[1] == "IMMEDIATE" {
			if to == dMariaDB && translateImmediate(u, from, to) {
				return nil
			}
			return refuse("EXECUTE IMMEDIATE", "run the statement directly")
		}
		return nil
	case "CREATE SYNONYM", "DROP SYNONYM":
		if w := sqlWords(u.Text); to == dSQLServer && len(w) > 1 && w[1] == "SYNONYM" {
			return nil
		}
		if to == dOracle && from == dSQLServer {
			return nil
		}
		return refuse(dialectName(from)+" "+kind, "use a view, or qualify the name")
	}
	verb, object, ok := strings.Cut(kind, " ")
	if !ok {
		return nil
	}
	// CREATE EVENT is refused as a procedural unit (proceduralUnitError).
	if slices.Contains(engineOnlyObjects, object) && kind != "CREATE EVENT" {
		return refuse(dialectName(from)+" "+kind, "")
	}
	k := objectKinds[object]
	if k == nil || verb != "CREATE" && verb != "DROP" || verb == "CREATE" && k.create == nil {
		return nil
	}
	plain, guarded := plainObject(u.Text)
	accepts, form := k.create, kind
	switch {
	case verb == "CREATE" && guarded:
		accepts, form = k.createIfNotExists, kind+" IF NOT EXISTS"
	case verb == "DROP" && guarded:
		accepts, form = k.dropIfExists, kind+" IF EXISTS"
	case verb == "DROP":
		accepts = k.drop
	}
	switch {
	case !slices.Contains(accepts, to):
		return refuse(form, "")
	case !plain && !portableObjectClause(kind, u.Text, from, to):
		return refuse(dialectName(from)+" "+kind+" with engine-specific clauses", "write the clauses for the target")
	}
	return nil
}

// plainObject reports whether text is VERB KIND [IF [NOT] EXISTS] name and
// nothing more, with a name written without delimiters, and whether it has
// the IF guard. A string or delimited name ('app'@'%') is not plain: its
// delimiters belong to the source dialect.
func plainObject(text string) (plain, guarded bool) {
	w := sqlWords(text)
	i := 2
	if len(w) > i && w[i] == "IF" {
		guarded = true
		i++
		if len(w) > i && w[i] == "NOT" {
			i++
		}
		i++
	}
	return len(w) == i+1 && w[i] != "" && !strings.ContainsAny(text, "'\"`[@(=*"), guarded
}

// portableObjectClause reports whether a CREATE or DROP that plainObject does
// not accept still has one form in both engines.
func portableObjectClause(kind, text string, from, to keywords.SQLDialect) bool {
	w := sqlWords(text)
	i := 2
	if len(w) > i && w[i] == "IF" {
		if i++; len(w) > i && w[i] == "NOT" {
			i++
		}
		i++
	}
	switch kind {
	case "DROP ROLE", "DROP USER":
		// Oracle and SQL Server drop one at a time.
		return (to == dPostgres || mysqlFamily(to)) && plainText(text) && nameList(w[min(i, len(w)):], text)
	case "CREATE ROLE":
		// MySQL's 'reporting' without a host is the role's name in ClickHouse.
		return mysqlFamily(from) && to == dClickHouse && len(w) == i+1 && w[i] == "" &&
			strings.Count(text, "'") == 2 && !strings.ContainsAny(text, "\"`[@(=*\\")
	case "CREATE USER":
		// MySQL has ClickHouse's sha256_password under the same name.
		return from == dClickHouse && to == dMySQL && len(w) == i+6 && w[i] != "" && w[i+5] == "" &&
			strings.Join(w[i+1:i+5], " ") == "IDENTIFIED WITH SHA256_PASSWORD BY" && !strings.ContainsAny(text, "\"`[@(=*")
	}
	return false
}

// portableAlterUser reports whether an Oracle ALTER USER has the form MySQL
// and MariaDB read:
//
//	ALTER USER name [IDENTIFIED BY "password"] [ACCOUNT LOCK | UNLOCK]
//
// They read "password" as a string, in which a backslash is an escape, so a
// password with one is refused.
func portableAlterUser(text string) bool {
	w := sqlWords(text)
	if len(w) < 5 || w[2] == "" || strings.ContainsAny(text, "'`\\") {
		return false
	}
	rest := w[3:]
	if len(rest) >= 3 && rest[0] == "IDENTIFIED" && rest[1] == "BY" && rest[2] == "" {
		rest = rest[3:]
	}
	return len(rest) == 0 || len(rest) == 2 && rest[0] == "ACCOUNT" && (rest[1] == "LOCK" || rest[1] == "UNLOCK")
}

// immediateText matches EXECUTE IMMEDIATE with one string and nothing else. It
// is compiled on first use, as programs that never translate have no use for it.
var immediateText = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?is)^\s*EXECUTE\s+IMMEDIATE\s+'((?:[^'\\]|'')*)'\s*;?\s*$`)
})

// translateImmediate rewrites EXECUTE IMMEDIATE 'statement' for MariaDB, which
// has the command too: the statement in the string is translated like any
// other. It reports false, and changes nothing, for a string with a backslash,
// a variable, a USING or INTO clause, several statements, or a statement that
// is refused itself.
func translateImmediate(u *ast.UtilityStatement, from, to keywords.SQLDialect) bool {
	m := immediateText().FindStringSubmatch(u.Text)
	if m == nil {
		return false
	}
	out, err := transpile(strings.ReplaceAll(m[1], "''", "'"), from, to, true)
	if err != nil || out == "" || strings.ContainsAny(out, ";\\") {
		return false
	}
	u.Text = "EXECUTE IMMEDIATE '" + strings.ReplaceAll(out, "'", "''") + "'"
	return true
}

// nameList reports whether names, the last words of text, are a list written
// with one comma between each two and no other comma in text.
func nameList(names []string, text string) bool {
	return len(names) > 0 && !slices.Contains(names, "") && strings.Count(text, ",") == len(names)-1
}

// plainText reports whether text has no string, delimited name, variable or
// argument list, whose spelling belongs to the source dialect.
func plainText(text string) bool { return !strings.ContainsAny(text, "'\"`[@(*:=") }

// portableGrant reports whether a GRANT or REVOKE has a form both engines
// read:
//
//	GRANT  {SELECT | INSERT | UPDATE | DELETE} [, ...] ON name TO name [, ...]
//	REVOKE ... ON name FROM name [, ...]
//	GRANT ALL PRIVILEGES ON name TO name
//	GRANT EXECUTE ON name TO name (Oracle and SQL Server)
//	GRANT ... ON TABLE name TO name (PostgreSQL, MySQL and MariaDB)
//	GRANT ... ON database.* TO name (MySQL, MariaDB and ClickHouse)
//	GRANT role TO name, REVOKE role FROM name (not SQL Server)
//
// each GRANT with an optional WITH GRANT OPTION on a table privilege.
// user@host accounts and system privileges differ between engines. SQLite has
// no GRANT.
func portableGrant(text string, from, to keywords.SQLDialect) bool {
	named := strings.Replace(text, ".*", ".x", 1)
	if to == dSQLite || !plainText(named) {
		return false
	}
	wild := named != text
	w := sqlWords(named)
	for _, s := range w {
		// ClickHouse's database default is a keyword elsewhere. MySQL, MariaDB
		// and SQL Server read default.name, but not default.*.
		if s == "DEFAULT" || strings.HasPrefix(s, "DEFAULT.") && (wild || !mysqlFamily(to) && to != dSQLServer) {
			return false
		}
	}
	grantee := func(i int) bool {
		return len(w) > i+1 && (w[0] == "GRANT" && w[i] == "TO" || w[0] == "REVOKE" && w[i] == "FROM")
	}
	if len(w) == 4 && grantee(2) {
		return from != dSQLServer && to != dSQLServer && !wild &&
			!slices.Contains([]string{"ALL", "CONNECT", "DBA", "RESOURCE", "USAGE", "PUBLIC"}, w[1])
	}
	if n := len(w); n > 3 && w[0] == "GRANT" && w[n-3] == "WITH" && w[n-2] == "GRANT" && w[n-1] == "OPTION" {
		w = w[:n-3]
	}
	i := 1
	switch {
	case len(w) > 2 && w[1] == "ALL" && w[2] == "PRIVILEGES":
		i = 3
	case len(w) > 1 && w[1] == "EXECUTE" && (from == dOracle || from == dSQLServer) && (to == dOracle || to == dSQLServer):
		// The others need the word FUNCTION or PROCEDURE before the name.
		i = 2
	default:
		for i < len(w) && slices.Contains([]string{"SELECT", "INSERT", "UPDATE", "DELETE"}, w[i]) {
			i++
		}
	}
	if i == 1 || len(w) <= i || w[i] != "ON" {
		return false
	}
	name := i + 1
	if len(w) > name+1 && w[name] == "TABLE" && !grantee(name+1) {
		// Oracle, SQL Server and ClickHouse do not read the word TABLE.
		if to != dPostgres && !mysqlFamily(to) {
			return false
		}
		name++
	}
	if !grantee(name + 1) {
		return false
	}
	if wild && !portableWildcard(w[name], from, to) {
		return false
	}
	_, list, _ := cutWord(named, w[name+1])
	return nameList(w[name+2:], list)
}

// portableWildcard reports whether name, written database.*, covers the same
// tables in both engines. In MySQL and MariaDB _ in the database name stands
// for any character, which would widen a ClickHouse grant.
func portableWildcard(name string, from, to keywords.SQLDialect) bool {
	shares := func(d keywords.SQLDialect) bool { return mysqlFamily(d) || d == dClickHouse }
	db, table, ok := strings.Cut(name, ".")
	return ok && table == "X" && db != "" && shares(from) && shares(to) &&
		(from != dClickHouse || !strings.Contains(db, "_"))
}

// cutWord splits text around the last occurrence of the word w (any case)
// that stands between spaces.
func cutWord(text, w string) (before, after string, ok bool) {
	i := strings.LastIndex(strings.ToUpper(text), w)
	for i >= 0 && (i > 0 && isWordByte(text[i-1]) || i+len(w) < len(text) && isWordByte(text[i+len(w)])) {
		i = strings.LastIndex(strings.ToUpper(text[:i]), w)
	}
	if i < 0 {
		return text, "", false
	}
	return text[:i], text[i+len(w):], true
}

// portableLock reports whether text is LOCK TABLE name IN mode MODE [NOWAIT]
// with a mode Oracle and PostgreSQL share. Oracle's SHARE UPDATE is not one:
// it is ROW SHARE under another name.
func portableLock(text string) bool {
	w := sqlWords(text)
	if n := len(w); n > 0 && w[n-1] == "NOWAIT" {
		w = w[:n-1]
	}
	n := len(w)
	return plainText(text) && n > 5 && w[1] == "TABLE" && w[3] == "IN" && w[n-1] == "MODE" &&
		slices.Contains([]string{"ROW SHARE", "ROW EXCLUSIVE", "SHARE", "SHARE ROW EXCLUSIVE", "EXCLUSIVE"},
			strings.Join(w[4:n-1], " "))
}

// renamesIndex reports whether text is ALTER INDEX name RENAME TO name.
func renamesIndex(text string) bool {
	w := sqlWords(text)
	return len(w) == 6 && w[3] == "RENAME" && w[4] == "TO"
}
