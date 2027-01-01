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
	"fmt"
	"strings"
	"sync"
	"unicode"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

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
	_, reserved := oracleReservedBindWords()[strings.ToUpper(name)]
	return !reserved
}

// oracleReservedBindWords are the words Oracle refuses as a bare bind
// variable name (ORA-01745). Checked against Oracle 23ai with DBMS_SQL.PARSE
// over every keyword in V$RESERVED_WORDS: these 109 fail, all others parse.
var oracleReservedBindWords = sync.OnceValue(func() map[string]struct{} {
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
})
