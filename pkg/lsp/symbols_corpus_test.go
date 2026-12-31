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

package lsp

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/benchcorpus"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The AST stores CTE uses as table references. Count each relation
// position, including same-named base tables, plus each declaration.
func corpusNames(root *ast.AST, d keywords.SQLDialect) map[string]int {
	names := map[string]int{}
	add := func(kind symbolKind, raw string, quote ...ast.NameQuote) {
		// The parser builds synthetic names for intermediate join nodes.
		if strings.HasPrefix(raw, "(") && strings.HasSuffix(raw, "_joins)") {
			return
		}
		if raw == "" {
			return
		}
		name := raw[strings.LastIndexByte(raw, '.')+1:]
		var q byte
		if len(quote) > 0 && quote[0].Part(strings.Count(raw, ".")) {
			q = '"'
		}
		names[string(kind)+" "+foldName(strings.Trim(name, "`[]\""), q, d)]++
	}
	var joinLeft *ast.TableReference
	deleteAliases := map[*ast.TableReference]bool{}
	ast.Inspect(root, func(n ast.Node) bool {
		switch t := n.(type) {
		case *ast.TableConstraint:
			add(tableKind, t.LikeTable)
			if t.References != nil {
				add(tableKind, t.References.Table)
			}
		case *ast.AlterTableOperation:
			add(tableKind, t.NewTableName.Name)
			add(tableKind, t.ExchangeTable.Name)
			if t.Keyword == "SWAP WITH" || d == "postgresql" && (t.Keyword == "ATTACH PARTITION" || t.Keyword == "DETACH PARTITION") {
				if fields := strings.Fields(t.Text); len(fields) > 0 {
					add(tableKind, fields[0])
				}
			}
		case *ast.AlterStatement:
			if t.Type == ast.AlterTypeTable {
				add(tableKind, t.Name)
			}
		case *ast.CreateTriggerStatement:
			add(tableKind, t.Table.Name)
		case *ast.SelectStatement:
			if t.Extras != nil && t.Extras.Into != nil {
				add(tableKind, t.Extras.Into.Table)
			}
		case *ast.MultiTableInsert:
			for _, b := range t.Branches {
				for _, v := range b.Into {
					add(tableKind, v.Table)
				}
			}
		case *ast.OutputInto:
			add(tableKind, t.Target)
		case *ast.JoinClause:
			// Inspect visits Left first, a non-owning copy of From[0].
			joinLeft = &t.Left
		case *ast.TableReference:
			if deleteAliases[t] {
				return false
			}
			if t == joinLeft {
				joinLeft = nil
				return false
			}
			if t.TableFunc == nil {
				add(tableKind, t.Name, t.NameQuote)
			}
			add(aliasKind, t.Alias, t.AliasQuote)
		case *ast.CommonTableExpr:
			if t.ScalarExpr == nil {
				add(cteKind, t.Name, t.NameQuote)
			}
		case *ast.InsertStatement:
			if t.Extras != nil {
				add(aliasKind, t.Extras.RowAlias)
				add(aliasKind, t.Extras.TableAlias)
			}
			add(tableKind, t.TableName)
		case *ast.ReplaceStatement:
			add(tableKind, t.TableName)
		case *ast.UpdateStatement:
			target := t.TableName
			for _, v := range t.From {
				if strings.EqualFold(v.Alias, target) {
					target = ""
				}
			}
			add(tableKind, target)
			add(aliasKind, t.Alias)
		case *ast.DeleteStatement:
			if t.Extras != nil {
				aliases := map[string]bool{}
				for _, v := range t.From {
					aliases[strings.ToUpper(v.Alias)] = true
				}
				for _, j := range t.Extras.Joins {
					aliases[strings.ToUpper(j.Right.Alias)] = true
				}
				for i := range t.Extras.Tables {
					v := &t.Extras.Tables[i]
					if aliases[strings.ToUpper(v.Name)] {
						deleteAliases[v] = true
					}
				}
			}
			target := t.TableName
			for _, v := range t.From {
				if strings.EqualFold(v.Alias, target) {
					target = ""
				}
			}
			add(tableKind, target)
			add(aliasKind, t.Alias)
		case *ast.CreateTableStatement:
			add(tableKind, t.AsTable)
			add(tableKind, t.PartitionOf)
			for _, name := range t.Inherits {
				add(tableKind, name)
			}
			add(tableKind, t.Like)
			if t.Clone != nil {
				add(tableKind, t.Clone.Source)
			}
			for _, col := range t.Columns {
				for _, c := range col.Constraints {
					if c.References != nil {
						add(tableKind, c.References.Table)
					}
				}
			}
			add(tableKind, t.Name)
		case *ast.CreateViewStatement:
			add(tableKind, t.Name)
		case *ast.CreateMaterializedViewStatement:
			add(tableKind, t.To)
			add(tableKind, t.Name)
		case *ast.AlterTableStatement:
			add(tableKind, t.Table)
		case *ast.CreateIndexStatement:
			add(tableKind, t.Table)
		case *ast.DropStatement:
			add(tableKind, t.OnTable)
			if strings.HasSuffix(t.ObjectType, "TABLE") || strings.HasSuffix(t.ObjectType, "VIEW") {
				for _, v := range t.Names {
					add(tableKind, v)
				}
			}
		case *ast.TruncateStatement:
			for _, v := range t.Tables {
				add(tableKind, v)
			}
		case *ast.MergeStatement:
			add(aliasKind, t.SourceAlias)
			add(aliasKind, t.TargetAlias)
		}
		return true
	})
	return names
}

// Exact differences are pinned so a new mismatch in an exceptional
// statement (or a resolved exception) still fails the corpus check.
var corpusDifferences = map[string]struct{ extra, missing, reason string }{
	"realworld/mariadb/09_mysql_compat_misc.sql#54":       {"[]", "[table t1]", "Standalone ANALYZE is opaque even when MariaDB parses it as EXPLAIN"},
	"realworld/mariadb/09_mysql_compat_misc.sql#55":       {"[]", "[table t1]", "Standalone ANALYZE is opaque even when MariaDB parses it as EXPLAIN"},
	"realworld/oracle/03_ddl_migrations.sql#54":           {"[table customers]", "[]", "COMMENT ON COLUMN is stored as utility text"},
	"realworld/postgresql/03_ddl_migrations.sql#65":       {"[table users]", "[]", "COMMENT ON COLUMN is stored as utility text"},
	"realworld/clickhouse/08_etl_pipelines.sql#34":        {"[table events_staging]", "[]", "Partition operation stores a second relation outside the table nodes"},
	"realworld/clickhouse/08_etl_pipelines.sql#35":        {"[table events_archive]", "[]", "Partition operation stores a second relation outside the table nodes"},
	"realworld/oracle/03_ddl_migrations.sql#53":           {"[table customers]", "[]", "AST retains utility or procedure text without table nodes"},
	"realworld/oracle/03_ddl_migrations.sql#55":           {"[table customers]", "[]", "AST retains utility or procedure text without table nodes"},
	"realworld/oracle/03_ddl_migrations.sql#56":           {"[table orders]", "[]", "AST retains utility or procedure text without table nodes"},
	"realworld/mariadb/07_stored_programs.sql#0":          {"[]", "[table users]", "Routine body is outside statement navigation"},
	"realworld/mariadb/07_stored_programs.sql#6":          {"[]", "[table sessions]", "Routine body is outside statement navigation"},
	"realworld/mariadb/07_stored_programs.sql#18":         {"[]", "[table sessions]", "Routine body is outside statement navigation"},
	"realworld/mysql/08_etl_admin.sql#35":                 {"[]", "[table sessions]", "Routine body is outside statement navigation"},
	"realworld/oracle/09_plsql_blocks.sql#2":              {"[]", "[table orders table orders table orders]", "Routine body is outside statement navigation"},
	"realworld/oracle/09_plsql_blocks.sql#3":              {"[]", "[table order_lines table orders]", "Routine body is outside statement navigation"},
	"realworld/oracle/09_plsql_blocks.sql#4":              {"[]", "[table customers table mail_queue]", "Routine body is outside statement navigation"},
	"realworld/oracle/09_plsql_blocks.sql#5":              {"[]", "[table orders table orders_archive]", "Routine body is outside statement navigation"},
	"realworld/oracle/09_plsql_blocks.sql#6":              {"[]", "[table order_lines]", "Routine body is outside statement navigation"},
	"realworld/oracle/09_plsql_blocks.sql#8":              {"[]", "[table order_audit]", "Routine body is outside statement navigation"},
	"realworld/oracle/09_plsql_blocks.sql#10":             {"[]", "[table orders table orders]", "Routine body is outside statement navigation"},
	"realworld/postgresql/03_ddl_migrations.sql#64":       {"[table users]", "[]", "AST retains utility or procedure text without table nodes"},
	"realworld/postgresql/07_admin_ops.sql#17":            {"[table users]", "[]", "AST retains utility or procedure text without table nodes"},
	"realworld/snowflake/03_ddl_migrations.sql#36":        {"[table users]", "[]", "AST retains utility or procedure text without table nodes"},
	"realworld/snowflake/05_dialect_specific.sql#27":      {"[]", "[table @my_stage]", "Stage paths are not table identifiers"},
	"realworld/snowflake/06_etl_merge.sql#5":              {"[]", "[table csv]", "COPY is opaque to navigation"},
	"realworld/snowflake/06_etl_merge.sql#6":              {"[]", "[table orders]", "COPY is opaque to navigation"},
	"realworld/snowflake/06_etl_merge.sql#16":             {"[]", "[table sales table summary]", "Task body is outside statement navigation"},
	"realworld/snowflake/07_admin.sql#30":                 {"[table orders]", "[]", "AST retains utility or procedure text without table nodes"},
	"realworld/snowflake/09_dbt_models.sql#17":            {"[table fct_orders]", "[]", "AST retains utility or procedure text without table nodes"},
	"realworld/sqlserver/02_reporting.sql#21":             {"[alias src]", "[]", "AST keeps the pivot result alias but drops the input alias"},
	"realworld/sqlserver/06_merge_etl.sql#11":             {"[]", "[table @ids]", "OUTPUT target is a table variable"},
	"realworld/sqlserver/08_procs_batches.sql#30":         {"[table customers]", "[]", "AST retains utility or procedure text without table nodes"},
	"realworld/sqlserver/09_admin_dmv.sql#16":             {"[table orders]", "[]", "AST retains utility or procedure text without table nodes"},
	"realworld/sqlserver/09_admin_dmv.sql#17":             {"[table orders]", "[]", "AST retains utility or procedure text without table nodes"},
	"realworld/sqlserver/11_batches_no_semicolons.sql#5":  {"[]", "[alias p table @pending table @pending table @pending table @pending]", "Table variables are outside table navigation"},
	"realworld/sqlserver/11_batches_no_semicolons.sql#17": {"[table orderaudit]", "[]", "AST retains utility or procedure text without table nodes"},
	"realworld/duckdb/04_files_and_ddl.sql#0":             {"[]", "[table parquet]", "A file name in quotes is not a table identifier"},
	"mssql/11_pivot.sql#0":                                {"[alias sourcetable]", "[]", "AST keeps the pivot result alias but drops the input alias"},
	"mssql/12_unpivot.sql#0":                              {"[alias sourcetable]", "[]", "AST keeps the pivot result alias but drops the input alias"},
}

func describeCounts(counts map[string]int) string {
	var all []string
	for name, n := range counts {
		for range n {
			all = append(all, strings.ToLower(name))
		}
	}
	slices.Sort(all)
	return fmt.Sprint(all)
}

func relationCounts(r *symbolTable, only *symbol) map[string]int {
	got := map[string]int{}
	for _, tok := range r.tokens {
		if only != nil && tok.sym != only {
			continue
		}
		if tok.sym == nil || !tok.skip && !tok.def {
			continue
		}
		kind := tok.sym.kind
		if kind == aliasKind && !tok.def {
			continue
		}
		if kind == cteKind && !tok.def {
			kind = tableKind
		}
		got[string(kind)+" "+tok.sym.name]++
	}
	return got
}

func TestSymbolCorpus(t *testing.T) {
	set, err := benchcorpus.Default()
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	remaining := maps.Clone(corpusDifferences)
	for _, st := range set.All() {
		d := keywords.SQLDialect(st.Dialect)
		root, e := parseForDialect(st.SQL, d)
		if e != nil {
			continue
		}
		count++
		want := corpusNames(root, d)
		r := resolveSymbols(st.SQL, d)
		got := relationCounts(r, nil)
		if !maps.Equal(got, want) {
			for k, n := range got {
				common := min(n, want[k])
				got[k] -= common
				want[k] -= common
				if got[k] == 0 {
					delete(got, k)
				}
				if want[k] == 0 {
					delete(want, k)
				}
			}
			if diff, ok := remaining[st.Key()]; ok && describeCounts(got) == diff.extra && describeCounts(want) == diff.missing {
				delete(remaining, st.Key())
				continue
			}
			t.Errorf("%T %s extra %v missing %v %.120s", root.Statements[0], st.Key(), got, want, st.SQL)
		}
	}
	if len(remaining) != 0 {
		t.Errorf("stale exceptions: %v", remaining)
	}
	t.Log(count)
}

func BenchmarkResolveSymbols(b *testing.B) {
	for _, n := range benchcorpus.ScaleSizes {
		sql := benchcorpus.ScaleSQL(benchcorpus.ScaleWide, n)
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			b.SetBytes(int64(len(sql)))
			for b.Loop() {
				resolveSymbols(sql, "generic")
			}
		})
	}
}

// Each entry pins the renamed symbol kind and spelling, then every
// zero-based token ordinal where that spelling is allowed to survive.
// Include distinct symbols with the same spelling: even those occurrences
// must not grow or disappear without an explanation.
var remainingWords = map[string]struct{ positions, reason string }{
	"realworld/clickhouse/02_reporting.sql#0":           {"table orders [19]", "Count output alias"},
	"realworld/clickhouse/07_observability.sql#2":       {"table parts [26]", "Count output alias"},
	"realworld/clickhouse/07_observability.sql#15":      {"table stack_trace [3]", "Column passed to arrayJoin"},
	"realworld/clickhouse/09_deep_nesting.sql#9":        {"table refunds [15 81]", "Aggregate alias and its projected column"},
	"realworld/mariadb/02_reporting.sql#7":              {"cte C [30 51]", "Count alias and b.c column"},
	"realworld/mariadb/06_etl_admin.sql#1":              {"table ORDERS [8]", "INSERT column list"},
	"realworld/mariadb/08_complex_queries.sql#2":        {"alias W [60]", "Column q.w"},
	"realworld/mariadb/08_complex_queries.sql#8":        {"table ROLES [39]", "GROUP_CONCAT output alias"},
	"realworld/mysql/02_reporting.sql#0":                {"table ORDERS [13]", "Count output alias"},
	"realworld/mysql/08_etl_admin.sql#1":                {"table ORDERS [6 46 50]", "INSERT and duplicate-key column references"},
	"realworld/mysql/08_etl_admin.sql#14":               {"table USER [1]", "Column in mysql.user"},
	"realworld/mysql/10_misc_functions.sql#6":           {"table T [38 43 48]", "Time column in HOUR, MINUTE and SECOND"},
	"realworld/oracle/01_app_crud.sql#10":               {"alias P [30 32]; alias P [8 13 15]", "Independent aliases in sibling subqueries"},
	"realworld/oracle/02_reporting.sql#4":               {"table ORDERS [15]", "Count output alias"},
	"realworld/oracle/02_reporting.sql#26":              {"alias E [18 20]; alias E [5 36]", "Separate APPLY input and result aliases"},
	"realworld/oracle/02_reporting.sql#27":              {"alias E [18 20]; alias E [5 28]", "Separate lateral input and result aliases"},
	"realworld/oracle/02_reporting.sql#28":              {"alias E [18 20]; alias E [5 33]", "Separate APPLY input and result aliases"},
	"realworld/postgresql/02_reporting.sql#0":           {"table orders [15]", "Count output alias"},
	"realworld/postgresql/02_reporting.sql#11":          {"alias o [30 36 38]; alias o [13 15]", "Independent aliases in sibling subqueries"},
	"realworld/postgresql/08_supabase_rls_misc.sql#7":   {"table members [31]", "JSON aggregate output alias"},
	"realworld/snowflake/05_dialect_specific.sql#38":    {"table T [11]", "Time expression output alias"},
	"realworld/snowflake/06_etl_merge.sql#8":            {"alias D [28]", "Column d.d"},
	"realworld/snowflake/10_complex_nested.sql#17":      {"table EVENTS [123]; cte SESSIONS [139]", "Aggregate output aliases"},
	"realworld/snowflake/10_complex_nested.sql#19":      {"table PRODUCTS [21]", "Array aggregate output alias"},
	"realworld/snowflake/10_complex_nested.sql#28":      {"alias T [13]; table T [1 5 15]", "Quoted table T and its separate alias t"},
	"realworld/sqlite/08_reporting.sql#0":               {"table ORDERS [24]", "Count output alias"},
	"realworld/sqlite/08_reporting.sql#5":               {"alias O [38 40]; alias O [17 19]", "Independent aliases in sibling subqueries"},
	"realworld/sqlite/09_etl_admin.sql#20":              {"table ORDERS [10]; table ORDERS [4]", "Distinct archive and main tables"},
	"realworld/sqlite/09_etl_admin.sql#21":              {"table ORDERS [13]; table ORDERS [5]", "Distinct archive and main tables"},
	"realworld/sqlserver/02_reporting.sql#1":            {"table ORDERS [13]", "Count output alias"},
	"realworld/sqlserver/02_reporting.sql#9":            {"table EMPLOYEES [22]", "String aggregate output alias"},
	"realworld/sqlserver/05_dialect_specific.sql#6":     {"table ORDERS [36]", "JSON subquery output alias"},
	"realworld/sqlserver/05_dialect_specific.sql#34":    {"alias A [7]; table A [1 8 15]; table B [13 19]; alias B [12]", "Each table shares its spelling with its alias"},
	"realworld/sqlserver/06_merge_etl.sql#2":            {"table TARGET [46]; table SOURCE [68]", "MERGE BY TARGET and BY SOURCE keywords"},
	"realworld/sqlserver/07_ctes_deep.sql#3":            {"cte C [32 55 80]", "Count alias and projected column C"},
	"realworld/sqlserver/07_ctes_deep.sql#12":           {"alias A [11]; alias B [16]; table A [1 12 19]; table B [5 17 23]", "Each table shares its spelling with its alias"},
	"realworld/sqlserver/07_ctes_deep.sql#13":           {"alias A [7]; table A [1 8 16]; table B [14 20 34]; alias B [13]; table C [28 30 47]; alias C [27]; table D [41 43]; alias D [40]", "Each table shares its spelling with its alias"},
	"realworld/sqlserver/07_ctes_deep.sql#20":           {"alias A [16]; alias B [21]; table A [1 17 28 32 55]; table B [7 22 24 45]", "Each table shares its spelling with its alias"},
	"mssql/16_string_functions.sql#0":                   {"table PRODUCTS [16]", "String aggregate output alias"},
	"mysql/08_group_concat.sql#0":                       {"table PRODUCTS [12]", "GROUP_CONCAT output alias"},
	"oracle/13_listagg.sql#0":                           {"table PRODUCTS [16]", "LISTAGG output alias"},
	"postgresql/27_string_agg.sql#0":                    {"table products [12]", "String aggregate output alias"},
	"real_world/04_user_cohort_analysis.sql#0":          {"alias UC [177 183]; alias UC [28 63 72 77 85]", "Independent aliases in separate SELECT scopes"},
	"real_world/08_subscription_churn_prediction.sql#0": {"cte SUPPORT_TICKETS [116 175]; table SUPPORT_TICKETS [87 175 356]", "Separate nonrecursive CTE, base table and column alias"},
	"real_world/10_marketing_campaign_roi.sql#0":        {"table ORDERS [134]", "COALESCE output alias"},
	"real_world/18_network_graph_analysis.sql#0":        {"alias F [139 161 167 171]; alias F [34 48 56 62 73]", "Independent aliases in separate SELECT scopes"},
	"real_world/20_data_quality_audit.sql#0":            {"alias O [247 252]; alias O [213 219 223]", "Independent aliases in separate SELECT scopes"},
	"corpus/tpch/q08_national_market_share.sql#0":       {"table NATION [7 49]", "Column alias and CASE input"},
	"corpus/tpch/q09_product_type_profit.sql#0":         {"table NATION [1 16 84 88]", "Output alias and column references in SELECT, GROUP and ORDER"},
}

func TestCorpusRename(t *testing.T) {
	set, err := benchcorpus.Default()
	if err != nil {
		t.Fatal(err)
	}
	const fresh = "gosqlx_fresh_symbol_923"
	renamed, refused := 0, 0
	pins := maps.Clone(remainingWords)
	for _, st := range set.All() {
		d := keywords.SQLDialect(st.Dialect)
		root, e := parseForDialect(st.SQL, d)
		if e != nil {
			continue
		}
		r := resolveSymbols(st.SQL, d)
		before := corpusNames(root, d)
		var survivors []string
		for _, s := range r.symbols {
			edits, e := r.rename(s, fresh, true)
			if e != nil {
				if _, ok := e.(*renameRefusal); !ok {
					t.Fatal(e)
				}
				refused++
				continue
			}
			renamed++
			if len(edits) != len(s.occurrences) {
				t.Errorf("%s: missed occurrences of %s", st.Key(), s.name)
			}
			sql := applyNavigationEdits(t, st.SQL, edits, true)
			words := symbolTable{d: d, opaque: map[string]int{}}
			if !words.lex(sql) {
				t.Fatal(st.Key())
			}
			var old []int
			for i, word := range words.tokens {
				if word.key == s.name {
					old = append(old, i)
				}
			}
			if len(old) > 0 {
				survivors = append(survivors, fmt.Sprintf("%s %s %v", s.kind, s.name, old))
			}
			after, err := parseForDialect(sql, d)
			if err != nil {
				t.Errorf("%s: %s %s: %.150v", st.Key(), s.kind, s.name, err)
				continue
			}
			// Independently check the edited AST. Every affected name must
			// move to the fresh spelling without losing or adding positions.
			actual := corpusNames(after, d)
			changed := map[string]int{}
			for key, n := range actual {
				kind, name, _ := strings.Cut(key, " ")
				if !strings.EqualFold(name, fresh) {
					continue
				}
				old := kind + " " + s.name
				changed[old] += n
				actual[old] += n
				delete(actual, key)
			}
			expected := relationCounts(r, s)
			// Pinned resolver-only names such as a PIVOT input alias
			// have no AST position to change. Still check all other names.
			if diff, ok := corpusDifferences[st.Key()]; ok && diff.extra != "[]" {
				for name := range expected {
					if before[name] == 0 {
						delete(expected, name)
					}
				}
			}
			if !maps.Equal(changed, expected) {
				t.Errorf("%s: %s %s changed %v expected %v", st.Key(), s.kind, s.name, changed, expected)
			}
			if !maps.Equal(actual, before) {
				t.Errorf("%s: renaming %s changed unrelated AST names: %v -> %v", st.Key(), s.name, before, actual)
			}
		}
		pin := pins[st.Key()]
		if got := strings.Join(survivors, "; "); got != pin.positions {
			t.Errorf("%s: old names left after rename: %q, want %q (%s)", st.Key(), got, pin.positions, pin.reason)
		}
		delete(pins, st.Key())
	}
	if len(pins) > 0 {
		t.Errorf("stale remaining-word pins: %v", pins)
	}
	t.Logf("%d renamed, %d refused", renamed, refused)
	if renamed == 0 {
		t.Fatal("no successful renames")
	}
}

func applyNavigationEdits(t *testing.T, sql string, edits []TextEdit, enc bool) string {
	t.Helper()
	lines := strings.Split(sql, "\n")
	var b strings.Builder
	prev := 0
	for _, e := range edits {
		a, z := positionToOffset(lines, e.Range.Start, enc), positionToOffset(lines, e.Range.End, enc)
		if a < prev || z < a {
			t.Fatal("overlapping edits")
		}
		b.WriteString(sql[prev:a])
		b.WriteString(e.NewText)
		prev = z
	}
	b.WriteString(sql[prev:])
	return b.String()
}

// The nesting depth stays at one while the number of malformed WITH
// fragments grows. A scope chain per fragment makes this quadratic.
func BenchmarkFlatWithRecovery(b *testing.B) {
	for _, n := range []int{500, 1000, 2000, 4000, 8000} {
		sql := "SELECT 1" + strings.Repeat(" AS WITH c AS (SELECT * FROM missing)", n)
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			b.SetBytes(int64(len(sql)))
			for b.Loop() {
				resolveSymbols(sql, "generic")
			}
		})
	}
}
