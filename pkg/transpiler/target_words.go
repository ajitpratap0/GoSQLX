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
CONDITION USAGE CHECK CHANGE DATABASE SCHEMA ORDER GROUP LATERAL SQL ADD ALTER CASCADE DATABASES
DELETE DESCRIBE DROP EXPLAIN GROUPING IF INSERT MAXVALUE PARTITION RECURSIVE RENAME REPLACE RESTRICT
SHOW UPDATE`

// MariaDB: https://mariadb.com/docs/server/reference/sql-structure/sql-language-structure/reserved-words
const mariadbWords = `KEY ROWS OVER INDEX RANGE READ TABLE CONDITION USAGE CHECK CHANGE ORDER
GROUP SQL ADD ALTER CASCADE DATABASES DELETE DESCRIBE DROP EXPLAIN GROUPING IF INSERT MAXVALUE
PARTITION RECURSIVE RENAME REPLACE RESTRICT SHOW UPDATE`

// SQL Server:
// https://learn.microsoft.com/en-us/sql/t-sql/language-elements/reserved-keywords-transact-sql
const sqlServerWords = `BACKUP BROWSE BULK CHECK CLOSE COLUMN COMPUTE CONTAINS CURSOR DATABASE DISK
DUMP EXIT EXTERNAL FILE FUNCTION GROUP IDENTITY INDEX KEY KILL LOAD NATIONAL OFF OPEN OPTION ORDER
PERCENT PIVOT PLAN PRINT PROC PROCEDURE PUBLIC READ RULE SAVE SCHEMA STATISTICS TABLE TOP TRAN
TRANSACTION TRIGGER USE VIEW ADD ALTER CASCADE CURRENT DELETE DROP IF INSERT MERGE OF RESTRICT
TRUNCATE UPDATE WITHIN`

// Oracle 19c:
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/Oracle-SQL-Reserved-Words.html
const oracleWords = `ACCESS AUDIT CLUSTER COMMENT COMPRESS DATE FILE IDENTIFIED INCREMENT INDEX
INITIAL LEVEL LOCK LONG MODE NUMBER OPTION PRIOR RAW RESOURCE ROW ROWID ROWNUM ROWS SESSION SHARE
SIZE START SYNONYM TABLE TRIGGER UID VALIDATE VIEW ADD ALTER CURRENT DELETE DROP
INSERT NOWAIT OF RENAME UPDATE`

// maxTargetWord is the length of the longest word above.
const maxTargetWord = 12

// targetWords is built on first use, so that programs that never translate do
// not hold it.
var targetWords = sync.OnceValue(func() map[keywords.SQLDialect]map[string]bool {
	out := map[keywords.SQLDialect]map[string]bool{}
	for d, list := range map[keywords.SQLDialect]string{dMySQL: mysqlWords, dMariaDB: mariadbWords,
		dSQLServer: sqlServerWords, dOracle: oracleWords} {
		m := map[string]bool{}
		for _, w := range strings.Fields(list) {
			if len(w) > maxTargetWord {
				panic("target word longer than maxTargetWord: " + w)
			}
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
	return isTargetWord(targetWords()[to], name)
}

// isTargetWord reports whether words holds name in any letter case. It does
// not allocate.
func isTargetWord(words map[string]bool, name string) bool {
	if len(name) < 2 || len(name) > maxTargetWord {
		return false
	}
	var up [maxTargetWord]byte
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		up[i] = c
	}
	return words[string(up[:len(name)])]
}

// holdsTargetWord reports whether an ASCII source holds a word that
// quoteTargetWords may act on. The ORDER and GROUP of ORDER BY and GROUP BY,
// which are in most queries, do not count.
func holdsTargetWord(sql string, from, to keywords.SQLDialect) bool {
	words := targetWords()[to]
	if words == nil {
		return false
	}
	user := mysqlFamily(from) && (to == dSQLServer || to == dOracle)
	first := true
	dotted := false // the last byte that is not a space is a dot
	for i := 0; i < len(sql); {
		if !isNameByte(sql[i]) {
			dotted = sql[i] == '.' || dotted && isSpaceByte(sql[i])
			i++
			continue
		}
		start := i
		for i < len(sql) && isNameByte(sql[i]) {
			i++
		}
		w := sql[start:i]
		if to == dOracle && w[0] == '_' || user && strings.EqualFold(w, "USER") {
			return true
		}
		if first {
			first = false // INSERT, UPDATE, ALTER start the statement
			continue
		}
		if isTargetWord(words, w) && (dotted || !startsByClause(w, sql[i:])) {
			return true
		}
		dotted = false
	}
	return false
}

// startsByClause reports whether w followed by rest is ORDER BY or GROUP BY.
func startsByClause(w, rest string) bool {
	if !strings.EqualFold(w, "ORDER") && !strings.EqualFold(w, "GROUP") {
		return false
	}
	i := 0
	for i < len(rest) && isSpaceByte(rest[i]) {
		i++
	}
	return i > 0 && hasPrefixFold(rest[i:], "by") && (i+2 == len(rest) || !isNameByte(rest[i+2]))
}

func isNameByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c|0x20 >= 'a' && c|0x20 <= 'z'
}

func isSpaceByte(c byte) bool { return c == ' ' || c >= '\t' && c <= '\r' }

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
		case *ast.CommonTableExpr:
			// Oracle: quoting would pick the case, as below.
			if w.to != dOracle && writtenBare(x.NameQuote) && reservedIn(x.Name, w.to) {
				x.NameQuote = q
			}
		case *ast.UpdateStatement:
			w.quoteTargetTable(x.TableName, &x.TableNameQuote, quote)
		case *ast.InsertStatement:
			var have ast.NameQuote
			if x.Extras != nil {
				have = x.Extras.TableNameQuote
			}
			q := have
			if w.quoteTargetTable(x.TableName, &q, quote); q != have {
				if x.Extras == nil {
					x.Extras = &ast.InsertDialectFields{}
				}
				x.Extras.TableNameQuote = q
			}
		case *ast.DeleteStatement:
			w.quoteTargetTable(x.TableName, &x.TableNameQuote, quote)
		case *ast.SetClause:
			w.quoteTargetColumn(x.Column, &x.ColumnQuote, quote)
		case *ast.MergeAction:
			for i, c := range x.Columns {
				have := ast.NameQuote(0)
				if i < len(x.ColumnQuotes) {
					have = x.ColumnQuotes[i]
				}
				if q := have; w.quoteTargetColumn(c, &q, quote) {
					for len(x.ColumnQuotes) <= i {
						x.ColumnQuotes = append(x.ColumnQuotes, 0)
					}
					x.ColumnQuotes[i] = q
				}
			}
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

// quoteTargetColumn delimits the reserved parts of a column name that is not an
// expression (MERGE) and reports whether it did.
func (w *hazardWalk) quoteTargetColumn(name string, have *ast.NameQuote, quote func(string, ast.NameQuote) ast.NameQuote) bool {
	q := quote(name, *have)
	if name == "" || q == *have {
		return false
	}
	if w.to == dOracle {
		w.refuseGap("unquoted name "+name+" (reserved in Oracle)", "quote the name in the source, in the case the table has it", models.Location{})
		return false
	}
	*have = q
	return true
}

// quoteTargetTable delimits the reserved parts of the table a statement
// changes.
func (w *hazardWalk) quoteTargetTable(name string, have *ast.NameQuote, quote func(string, ast.NameQuote) ast.NameQuote) {
	if w.to != dOracle {
		*have = quote(name, *have)
		return
	}
	w.gapPublic(name, *have, models.Location{})
}
