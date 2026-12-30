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
	"slices"
	"strings"
	"sync"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Names the source writes bare that are reserved words of the target (#1149):
// AS rank in MySQL, AS size in Oracle, a column named database in SQL Server.
// Words that can be a value or a function when bare (CURRENT_DATE, USER,
// NULL) are left out.

// MySQL 8.4: https://dev.mysql.com/doc/refman/8.4/en/keywords.html
const mysqlWords = `CUBE CUME_DIST DENSE_RANK FIRST_VALUE FUNCTION GROUPS KEY LAG LAST_VALUE LEAD
NTH_VALUE NTILE OF OVER PERCENT_RANK RANK ROW ROWS ROW_NUMBER SYSTEM WINDOW INDEX RANGE READ TABLE
CONDITION USAGE CHECK CHANGE DATABASE SCHEMA ORDER GROUP LATERAL`

// MariaDB: https://mariadb.com/docs/server/reference/sql-structure/sql-language-structure/reserved-words
const mariadbWords = `KEY ROWS OVER INDEX RANGE READ TABLE CONDITION USAGE CHECK CHANGE ORDER
GROUP`

// SQL Server:
// https://learn.microsoft.com/en-us/sql/t-sql/language-elements/reserved-keywords-transact-sql
const sqlServerWords = `BACKUP BROWSE BULK CHECK CLOSE COLUMN COMPUTE CONTAINS CURSOR DATABASE DISK
DUMP EXIT EXTERNAL FILE FUNCTION GROUP IDENTITY INDEX KEY KILL LOAD NATIONAL OFF OPEN OPTION ORDER
PERCENT PIVOT PLAN PRINT PROC PROCEDURE PUBLIC READ RULE SAVE SCHEMA STATISTICS TABLE TOP TRAN
TRANSACTION TRIGGER USE VIEW`

// Oracle 19c:
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/Oracle-SQL-Reserved-Words.html
const oracleWords = `ACCESS AUDIT CLUSTER COMMENT COMPRESS DATE FILE IDENTIFIED INCREMENT INDEX
INITIAL LEVEL LOCK LONG MODE NUMBER OPTION PRIOR RAW RESOURCE ROW ROWID ROWNUM ROWS SESSION SHARE
SIZE START SYNONYM TABLE TRIGGER UID VALIDATE VIEW`

var targetWords = sync.OnceValue(func() map[keywords.SQLDialect]map[string]bool {
	out := map[keywords.SQLDialect]map[string]bool{}
	for d, list := range map[keywords.SQLDialect]string{dMySQL: mysqlWords, dMariaDB: mariadbWords,
		dSQLServer: sqlServerWords, dOracle: oracleWords} {
		m := map[string]bool{}
		for _, w := range strings.Fields(list) {
			m[w] = true
		}
		out[d] = m
	}
	return out
})

// reservedIn reports whether name cannot be written bare in the target.
func reservedIn(name string, to keywords.SQLDialect) bool {
	if to == dOracle && strings.HasPrefix(name, "_") {
		// Oracle names start with a letter.
		return true
	}
	return targetWords()[to][strings.ToUpper(name)]
}

// quoteTargetWords delimits the reserved names of stmt for the target. An
// alias only names a result, so it is quoted for every target. A column or
// table name is quoted where quoted names ignore case as bare ones do; in
// Oracle quoting would pick the case, so the name is refused there.
func (w *hazardWalk) quoteTargetWords(stmt ast.Statement) {
	if targetWords()[w.to] == nil || w.groupingOnly {
		return
	}
	style := identifierDelimiter(w.to)
	q := ast.QuotedName(style)
	quote := func(name string, have ast.NameQuote) ast.NameQuote {
		parts := strings.Split(name, ".")
		if writtenBare(have) && slices.ContainsFunc(parts, func(p string) bool { return reservedIn(p, w.to) }) {
			return partQuote(parts, style, w.to)
		}
		return have
	}
	ast.Inspect(stmt, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AliasedExpression:
			if writtenBare(x.AliasQuote) && reservedIn(x.Alias, w.to) {
				x.AliasQuote = q
			}
		case *ast.TableReference:
			if writtenBare(x.AliasQuote) && reservedIn(x.Alias, w.to) {
				x.AliasQuote = q
			}
			if x.TableFunc != nil || x.Subquery != nil {
				break
			}
			have := x.NameQuote
			if x.NameQuote = quote(x.Name, have); w.to == dOracle && x.NameQuote != have {
				x.NameQuote = have
				w.refuseGap("unquoted table name "+x.Name+" (reserved in Oracle)", "quote the name in the source, in the case the table has it", models.Location{})
			}
		case *ast.Identifier:
			if x.QuoteStyle != 0 || x.Quoted || !writtenBare(x.Quotes) || x.Pseudo != 0 {
				break
			}
			bare := []string{x.Name}
			if x.Table != "" {
				bare = append(strings.Split(x.Table, "."), x.Name)
			}
			// A bare user is a column in MySQL and MariaDB, and the
			// current user in SQL Server and Oracle.
			userColumn := mysqlFamily(w.from) && (w.to == dSQLServer || w.to == dOracle) && strings.EqualFold(x.Name, "USER")
			if !userColumn && !slices.ContainsFunc(bare, func(p string) bool { return reservedIn(p, w.to) }) {
				break
			}
			if w.to == dOracle {
				w.refuseGap("unquoted name "+x.Name+" (reserved in Oracle)", "quote the name in the source, in the case the table has it", x.Pos)
				break
			}
			x.Quotes = partQuote(bare, style, w.to)
		}
		return true
	})
}

// writtenBare reports a name without delimiters. The parser marks one that is
// a reserved word (NameQuote.BareHash), so the mark alone is not a quote.
func writtenBare(q ast.NameQuote) bool { return q == 0 || q.BareHash() }

// partQuote keeps the delimiters of the reserved parts of a dotted name.
func partQuote(parts []string, style rune, to keywords.SQLDialect) ast.NameQuote {
	q := ast.NameQuoteOf(style)
	for _, p := range parts {
		q = q.AppendPart(reservedIn(p, to))
	}
	return q
}
