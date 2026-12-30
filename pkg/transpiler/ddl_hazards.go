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
	"strings"
	"sync"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Forms that the parsers accept under every dialect for parity with v1.18
// (issue #1041), so the target re-parse in verifyTarget lets them through,
// although the target engine rejects them. Each accepts list was checked
// against the live engines (PostgreSQL 17, MySQL 8.4, MariaDB 11, SQL
// Server, Oracle 23ai, ClickHouse, SQLite 3.54). Snowflake has separate
// checks based on its documented grammar (#1044).
var (
	hzSetUnused   = &hazard{name: "Oracle ALTER TABLE ... SET UNUSED", accepts: []keywords.SQLDialect{dOracle}, hint: "use DROP COLUMN"}
	hzCTASColumns = &hazard{name: "column list of CREATE TABLE ... AS query", accepts: []keywords.SQLDialect{dPostgres, dOracle},
		hint: "name the columns with aliases in the query", manual: true}
	hzCheckOption = &hazard{name: "view WITH CHECK OPTION",
		accepts: []keywords.SQLDialect{dPostgres, dMySQL, dMariaDB, dSQLServer, dOracle}}
	hzCheckLevel = &hazard{name: "view WITH LOCAL | CASCADED CHECK OPTION", accepts: []keywords.SQLDialect{dPostgres, dMySQL, dMariaDB},
		hint: "Oracle and SQL Server have WITH CHECK OPTION only"}
	// IN (VALUES ...) is ORA-63813 on Oracle 23ai and a syntax error in SQL
	// Server; both accept the derived-table form of the hint. MariaDB 11.8
	// runs it as written and MySQL 8.4 with ROW(...) rows, which the rules
	// write for a MySQL target.
	// DROP TEMPORARY TABLE runs on MySQL 8.4, MariaDB 11.8 and ClickHouse;
	// PostgreSQL, SQLite, SQL Server and Oracle reject the word. DROP INDEX
	// CONCURRENTLY is PostgreSQL's; the other engines read CONCURRENTLY as
	// the index name.
	hzDropTemporary    = &hazard{name: "DROP TEMPORARY TABLE", accepts: []keywords.SQLDialect{dMySQL, dMariaDB, dClickHouse}}
	hzDropConcurrently = &hazard{name: "DROP INDEX CONCURRENTLY", accepts: []keywords.SQLDialect{dPostgres}}
	hzInValues         = &hazard{name: "VALUES list inside IN (...)",
		accepts: []keywords.SQLDialect{dPostgres, dSQLite, dClickHouse, dMySQL, dMariaDB},
		hint:    "use IN (SELECT v FROM (VALUES ...) AS x (v))", manual: true}
)

// oneOf builds the table rows below: a construct kind, its spelling and the
// dialects that accept it.
func oneOf(kind, spelling, hint string, accepts ...keywords.SQLDialect) *hazard {
	return &hazard{name: kind + " " + spelling, accepts: accepts, hint: hint}
}

// spelling is a sequence option row whose target spelling, named in hint,
// is not written automatically.
func spelling(name, hint string, accepts ...keywords.SQLDialect) *hazard {
	h := oneOf("sequence option", name, hint, accepts...)
	h.manual = true
	return h
}

// indexKindHazards are the CREATE <kind> INDEX kinds of one engine family.
// The COLUMNSTORE kinds are gated by the parsers and need no row.
var indexKindHazards = map[string]*hazard{
	"BITMAP":       oneOf("CREATE", "BITMAP INDEX", "", dOracle),
	"FULLTEXT":     oneOf("CREATE", "FULLTEXT INDEX", "", dMySQL, dMariaDB),
	"SPATIAL":      oneOf("CREATE", "SPATIAL INDEX", "", dMySQL, dMariaDB),
	"CLUSTERED":    oneOf("CREATE", "CLUSTERED INDEX", "", dSQLServer),
	"NONCLUSTERED": oneOf("CREATE", "NONCLUSTERED INDEX", "", dSQLServer),
}

// sequenceOptionHazards are the sequence options whose spelling differs
// between engines (NO MINVALUE or NOMINVALUE, ...), by their spelling in
// the output. The other spelling is not written automatically. Oracle's KEEP
// and SCALE have no row.
var sequenceOptionHazards = map[string]*hazard{
	"NO MINVALUE": spelling("NO MINVALUE", "Oracle writes NOMINVALUE", dPostgres, dMariaDB, dSQLServer),
	"NO MAXVALUE": spelling("NO MAXVALUE", "Oracle writes NOMAXVALUE", dPostgres, dMariaDB, dSQLServer),
	"NOMINVALUE":  spelling("NOMINVALUE", "PostgreSQL and SQL Server write NO MINVALUE", dOracle, dMariaDB),
	"NOMAXVALUE":  spelling("NOMAXVALUE", "PostgreSQL and SQL Server write NO MAXVALUE", dOracle, dMariaDB),
	"NO CYCLE":    spelling("NO CYCLE", "Oracle and MariaDB write NOCYCLE", dPostgres, dSQLServer),
	"NOCYCLE":     spelling("NOCYCLE", "PostgreSQL and SQL Server write NO CYCLE", dOracle, dMariaDB),
	"NO CACHE": spelling("NO CACHE",
		"Oracle and MariaDB write NOCACHE; PostgreSQL has no such option (CACHE 1 is the least)", dSQLServer),
	"NOCACHE": spelling("NOCACHE",
		"SQL Server writes NO CACHE; PostgreSQL has no such option (CACHE 1 is the least)", dOracle, dMariaDB),
	"ORDER":   oneOf("sequence option", "ORDER", "leave the option out", dOracle, dSnowflake),
	"NOORDER": oneOf("sequence option", "NOORDER", "leave the option out: it is the default", dOracle, dSnowflake),
	"AS":      oneOf("sequence option", "AS type", "leave the type out", dPostgres, dSQLServer),
}

// sequenceAsBigint matches the option AS BIGINT with the space before it.
var sequenceAsBigint = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)\s+AS\s+BIGINT\b`)
})

// requireChecked is require for the rows above, which were checked against
// live engines. Snowflake has no live engine here (#1044).
func (w *hazardWalk) requireChecked(h *hazard, pos models.Location) {
	if !w.checksTarget() {
		return
	}
	w.require(h, pos)
}

func (w *hazardWalk) checkAlterTableOp(op *ast.AlterTableOperation, pos models.Location) {
	if op.Period != nil {
		w.require(hzVersioning, pos)
	}
	if op.Type == ast.AlterTableOther && strings.EqualFold(op.Keyword, "SET") && firstWordIs(op.Text, "OPTIONS") {
		w.require(hzBQOptions, pos)
	}
	if op.Type == ast.AlterTableOther && strings.EqualFold(op.Keyword, "SET") && firstWordIs(op.Text, "UNUSED") {
		if w.to == dSnowflake {
			// Snowflake has no SET UNUSED column action. Dropping a column
			// is not a safe substitute for Oracle's deferred removal.
			h := *hzSetUnused
			h.hint = "review column access and data retention before changing the table"
			w.require(&h, pos)
		} else {
			w.requireChecked(hzSetUnused, pos)
		}
	}
	w.checkAlterTableOption(op, pos)
}

func (w *hazardWalk) checkCreateIndex(s *ast.CreateIndexStatement, pos models.Location) {
	w.requireChecked(indexKindHazards[strings.ToUpper(s.Kind)], pos)
	for i := range s.Options {
		translateIndexOption(&s.Options[i], w.to)
	}
	w.checkOptions("index option", s.Options, indexOptionRules, true, pos)
	w.checkCreateIndexClauses(s, pos)
}

// The BigQuery DDL clauses no other engine has: OPTIONS (name = value, ...)
// on tables, columns, views and ALTER ... SET OPTIONS; PARTITION BY an
// expression and CLUSTER BY without parentheses; ARRAY<T> and STRUCT<...>
// column types.
var (
	hzBQOptions   = oneOf("BigQuery", "OPTIONS (...)", "set the object's properties with the target's own DDL", dBigQuery)
	hzBQPartition = oneOf("BigQuery", "PARTITION BY expression", "declare the target's own partitioning", dBigQuery)
	hzBQCluster   = oneOf("BigQuery", "CLUSTER BY", "declare the target's own clustering or sort key", dBigQuery)
	hzBQColType   = oneOf("BigQuery", "ARRAY<...> / STRUCT<...> column type", "", dBigQuery)
)

// checkBigQueryOptions refuses a BigQuery OPTIONS clause among opts.
func (w *hazardWalk) checkBigQueryOptions(opts []ast.TableOption, pos models.Location) {
	for i := range opts {
		if strings.EqualFold(opts[i].Name, "OPTIONS") {
			w.require(hzBQOptions, pos)
		}
	}
}

// checkBigQueryTable refuses the BigQuery-only clauses of CREATE TABLE.
func (w *hazardWalk) checkBigQueryTable(s *ast.CreateTableStatement, pos models.Location) {
	if s.PartitionExpr != nil {
		w.require(hzBQPartition, pos)
	}
	if len(s.ClusterBy) > 0 {
		w.require(hzBQCluster, pos)
	}
	w.checkBigQueryOptions(s.Options, pos)
}

// checkBigQueryColumn refuses BigQuery column OPTIONS and ARRAY<> /
// STRUCT<> column types.
func (w *hazardWalk) checkBigQueryColumn(c *ast.ColumnDef, pos models.Location) {
	for i := range c.Constraints {
		if strings.EqualFold(c.Constraints[i].Type, "OPTIONS") {
			w.require(hzBQOptions, pos)
		}
	}
	if w.from == dBigQuery && strings.Contains(c.Type, "<") {
		w.require(hzBQColType, pos)
	}
}

func (w *hazardWalk) checkView(s *ast.CreateViewStatement, pos models.Location) {
	switch strings.ToUpper(s.WithOption) {
	case "":
	case "CHECK OPTION":
		w.requireChecked(hzCheckOption, pos)
	default:
		w.requireChecked(hzCheckLevel, pos)
	}
}

// checkSequenceOptions refuses the sequence options the target spells
// differently. words are the options as the output writes them.
func (w *hazardWalk) checkSequenceOptions(words []string, pos models.Location) {
	for _, s := range words {
		if w.to == dSnowflake && s == "NO MINVALUE" {
			// Neither CREATE nor ALTER SEQUENCE has a minimum bound option
			// in Snowflake. The usual hint to use NOMINVALUE is Oracle-only.
			h := *sequenceOptionHazards[s]
			h.hint = "review the sequence bounds before omitting NO MINVALUE"
			w.require(&h, pos)
			continue
		}
		w.requireChecked(sequenceOptionHazards[s], pos)
	}
}

// modelledSequenceOptions returns the spelling-dependent options of a
// sequence the parser models (MariaDB), as ast.writeSequenceOptions writes
// them, whatever the source spelling was.
func modelledSequenceOptions(o *ast.SequenceOptions) []string {
	var out []string
	if o.MinValue == nil && o.NoMinValue {
		out = append(out, "NO MINVALUE")
	}
	if o.MaxValue == nil && o.NoMaxValue {
		out = append(out, "NO MAXVALUE")
	}
	if o.Cache == nil && o.NoCache {
		out = append(out, "NOCACHE")
	}
	if o.CycleMode == ast.NoCycleBehavior {
		out = append(out, "NOCYCLE")
	}
	return out
}

// sequenceTextOptions returns the option words of a sequence statement kept
// as written (UtilityStatement text), upper-cased, with NO joined to the
// word after it ("NO MINVALUE"). The words before the sequence name and the
// name itself are skipped.
func sequenceTextOptions(text string) []string {
	toks := sqlWords(text)
	// Only CREATE and ALTER SEQUENCE carry options. DROP SEQUENCE lists
	// names, and a sequence may be named nocycle or nocache.
	if len(toks) == 0 || (toks[0] != "CREATE" && toks[0] != "ALTER") {
		return nil
	}
	i := 0
	for i < len(toks) && toks[i] != "SEQUENCE" {
		i++
	}
	i++
	if i < len(toks) && toks[i] == "IF" {
		i++
		if i < len(toks) && toks[i] == "NOT" {
			i++
		}
		i++ // EXISTS
	}
	i++ // the name
	// PostgreSQL ALTER SEQUENCE ... RENAME TO / OWNER TO / SET SCHEMA name
	// changes no option; the word that follows is a name.
	if i < len(toks) && (toks[i] == "RENAME" || toks[i] == "OWNER" || toks[i] == "SET") {
		return nil
	}
	var out []string
	for ; i < len(toks); i++ {
		if toks[i] == "NO" && i+1 < len(toks) {
			out = append(out, "NO "+toks[i+1])
			i++
			continue
		}
		out = append(out, toks[i])
	}
	return out
}

// sqlWords splits SQL text into upper-cased words. A quoted string or
// identifier is one empty word, a dotted name is one word, and comments
// and other punctuation are skipped.
func sqlWords(s string) []string {
	var out []string
	join := false
	add := func(w string) {
		if join && len(out) > 0 {
			out[len(out)-1] += "." + w
		} else {
			out = append(out, w)
		}
		join = false
	}
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '-' && i+1 < len(s) && s[i+1] == '-':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(s) && s[i+1] == '*':
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				return out
			}
			i += end + 4
		case c == '\'' || c == '"' || c == '`' || c == '[':
			closer := c
			if c == '[' {
				closer = ']'
			}
			i++
			for i < len(s) {
				if s[i] == closer {
					if i+1 < len(s) && s[i+1] == closer && closer != ']' {
						i += 2
						continue
					}
					break
				}
				i++
			}
			i++
			add("")
		case c == '.':
			join = true
			i++
		case c == '_' || c == '$' || c == '#' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80:
			j := i
			for j < len(s) {
				d := s[j]
				if d == '_' || d == '$' || d == '#' || d >= '0' && d <= '9' || d >= 'a' && d <= 'z' || d >= 'A' && d <= 'Z' || d >= 0x80 {
					j++
					continue
				}
				break
			}
			add(strings.ToUpper(s[i:j]))
			i = j
		default:
			join = false
			i++
		}
	}
	return out
}

// firstWordIs reports whether the first word of s is w (any case).
func firstWordIs(s, w string) bool {
	s = strings.TrimSpace(s)
	return len(s) >= len(w) && strings.EqualFold(s[:len(w)], w) &&
		(len(s) == len(w) || !isWordByte(s[len(w)]))
}

func isWordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// isValuesQuery reports whether q is a VALUES query, alone or as the first
// operand of a set operation.
func isValuesQuery(q ast.Statement) bool {
	for {
		switch x := q.(type) {
		case *ast.Values:
			return x != nil
		case *ast.SetOperation:
			if x == nil {
				return false
			}
			q = x.Left
		default:
			return false
		}
	}
}
