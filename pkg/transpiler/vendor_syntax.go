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
	"reflect"
	"strings"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// checkVendorSyntax runs on the source tree. Some of these forms would look
// like ordinary identifiers or calls after rewriting. Check them even for a
// target without a hazard table (notably BigQuery and Redshift).
func checkVendorSyntax(stmt ast.Statement, from, to keywords.SQLDialect) error {
	// The pooled hazard walk also covers nodes inside DDL without allocating
	// the child slices returned by their Children methods.
	w := hazardWalk{from: from, to: to, vendorOnly: true}
	w.run(reflect.ValueOf(stmt))
	return allFound(w.found)
}

// vendorSyntaxNeeded reports whether checkVendorSyntax can find something in a
// statement of sql: it holds a word or a number that one of the forms in
// bigQuerySyntax or clickHouseSyntax is written with. A false positive only
// costs a walk. A new form there needs its word here.
func vendorSyntaxNeeded(sql string, from, to keywords.SQLDialect) bool {
	if from == to || from != dBigQuery && from != dClickHouse {
		return false
	}
	start := -1
	for i := 0; i <= len(sql); i++ {
		var c byte
		if i < len(sql) {
			c = sql[i]
		}
		if c >= utf8.RuneSelf {
			return true // may fold to a letter
		}
		if c == '_' || c >= '0' && c <= '9' || c|0x20 >= 'a' && c|0x20 <= 'z' {
			if start < 0 {
				start = i
			}
			continue
		}
		if from == dClickHouse && (c == ':' || c == '^') {
			return true // JSON .:Type and .^ access
		}
		if start >= 0 {
			if vendorWord(sql[start:i], from) {
				return true
			}
			start = -1
		}
	}
	return false
}

// vendorWord reports whether word belongs to a form of vendorSyntaxNeeded.
func vendorWord(word string, from keywords.SQLDialect) bool {
	if from == dClickHouse {
		if word[0] <= '9' {
			return strings.IndexByte(word, '_') > 0 // 1_000
		}
		switch len(word) {
		case 3:
			return strings.EqualFold(word, "nan") || strings.EqualFold(word, "inf")
		case 4:
			// DESC is mostly a sort order: the caller looks at the statement.
			return strings.EqualFold(word, "view")
		case 5:
			return strings.EqualFold(word, "paste") || strings.EqualFold(word, "clone")
		case 6:
			return strings.EqualFold(word, "insert") || strings.EqualFold(word, "infile")
		case 8:
			return strings.EqualFold(word, "describe")
		}
		return false
	}
	switch len(word) {
	case 4:
		return strings.EqualFold(word, "week") || strings.EqualFold(word, "with") ||
			strings.EqualFold(word, "view") || strings.EqualFold(word, "copy")
	case 5:
		return strings.EqualFold(word, "range") || strings.EqualFold(word, "clone") ||
			strings.EqualFold(word, "index") || strings.EqualFold(word, "model")
	case 6:
		return strings.EqualFold(word, "unnest") || strings.EqualFold(word, "undrop")
	case 7:
		return strings.EqualFold(word, "collate")
	case 8:
		return strings.EqualFold(word, "interval") || strings.EqualFold(word, "enforced") ||
			strings.EqualFold(word, "function") || strings.EqualFold(word, "policies")
	}
	return false
}

func (w *hazardWalk) checkVendorNode(v reflect.Value, pos models.Location) {
	if !v.CanAddr() {
		return
	}
	n, ok := v.Addr().Interface().(ast.Node)
	if !ok {
		return
	}
	var name string
	if w.from == dBigQuery {
		name = bigQuerySyntax(n, w.to)
	} else {
		name = clickHouseSyntax(n, w.to)
	}
	if name != "" {
		w.found = append(w.found, &UnsupportedConstructError{Construct: name, Target: w.to, Pos: pos})
	}
}

func bigQuerySyntax(n ast.Node, to keywords.SQLDialect) string {
	switch s := n.(type) {
	case *ast.ExtractExpression:
		if s.Weekday != "" {
			return "EXTRACT(WEEK(" + s.Weekday + "))"
		}
	case *ast.IntervalExpression:
		if s.Qualifier == "YEAR TO DAY" || s.Qualifier == "MONTH TO DAY" {
			return "INTERVAL " + s.Qualifier
		}
	case *ast.JoinClause:
		if s.Type == "LEFT" && s.Condition == nil && len(s.Using) == 0 && s.Right.TableFunc != nil && strings.EqualFold(s.Right.TableFunc.Name, "UNNEST") {
			return "LEFT JOIN UNNEST without ON"
		}
	case *ast.BinaryExpression:
		if f, ok := s.Right.(*ast.FunctionCall); ok && strings.EqualFold(f.Name, "UNNEST") && (s.Operator == "LIKE ANY" || s.Operator == "LIKE ALL") {
			return s.Operator + " UNNEST"
		}
	case *ast.TypedLiteral:
		if strings.HasPrefix(s.TypeName, "RANGE<") {
			return s.TypeName + " literal"
		}
	case *ast.WithExpression:
		return "BigQuery WITH expression"
	case *ast.SelectStatement:
		if s.Privacy != ast.NoPrivacyMode {
			return "SELECT WITH " + s.Privacy.String()
		}
	case *ast.FunctionCall:
		if strings.EqualFold(s.Name, "COLLATE") && s.NameQuote == 0 {
			return "BigQuery COLLATE()"
		}
	case *ast.TableConstraint:
		if s.Tail != nil && s.Tail.State == "NOT ENFORCED" {
			return s.Type + " NOT ENFORCED"
		}
	case *ast.ColumnConstraint:
		if s.Tail != nil && s.Tail.State == "NOT ENFORCED" {
			return s.Type + " NOT ENFORCED"
		}
	case *ast.CreateTableStatement:
		if s.Clone != nil {
			if s.Clone.SystemTime {
				return "CREATE TABLE CLONE FOR SYSTEM_TIME AS OF"
			}
			if s.Clone.Copy {
				return "CREATE TABLE COPY"
			}
			if to != dSnowflake {
				return "CREATE TABLE CLONE"
			}
		}
	case *ast.CreateViewStatement:
		if len(s.ColumnOptions) > 0 {
			return "view column OPTIONS"
		}
	case *ast.CreateMaterializedViewStatement:
		if s.PartitionExpr != nil || len(s.ClusterBy) > 0 {
			return "BigQuery materialized view PARTITION BY / CLUSTER BY"
		}
		if len(s.Options) > 0 {
			return "BigQuery materialized view OPTIONS"
		}
	case *ast.CreateTableFunctionStatement:
		return s.TokenLiteral()
	case *ast.CreateIndexStatement:
		if s.Kind == "VECTOR" || s.Kind == "SEARCH" {
			return "CREATE " + s.Kind + " INDEX"
		}
	case *ast.DropStatement:
		switch s.ObjectType {
		case "SEARCH INDEX", "VECTOR INDEX", "ALL ROW ACCESS POLICIES", "TABLE FUNCTION":
			return s.TokenLiteral()
		}
	case *ast.AlterTableOperation:
		if s.Type == ast.SetDefaultCollate {
			return "ALTER TABLE SET DEFAULT COLLATE"
		}
	case *ast.ModelOptionsStatement:
		return s.TokenLiteral()
	case *ast.UndropSchemaStatement:
		if to != dSnowflake || s.IfNotExists {
			return s.TokenLiteral()
		}
	}
	return ""
}

func clickHouseSyntax(n ast.Node, to keywords.SQLDialect) string {
	switch s := n.(type) {
	case *ast.JoinClause:
		if s.Type == "PASTE" {
			return "ClickHouse PASTE JOIN"
		}
	case *ast.FieldAccessExpression:
		if s.DynamicType {
			return "ClickHouse JSON .:Type access"
		}
		if s.Subobject {
			return "ClickHouse JSON .^ subobject access"
		}
	case *ast.DescribeStatement:
		if s.Source != nil {
			if _, ok := s.Source.(*ast.FunctionCall); ok {
				return "DESCRIBE table function"
			}
			return "DESCRIBE (SELECT)"
		}
	case *ast.FunctionCall:
		if strings.EqualFold(s.Name, "view") && len(s.Arguments) == 1 {
			if q, ok := s.Arguments[0].(*ast.SubqueryExpression); ok && q.Bare {
				return "ClickHouse view(SELECT)"
			}
		}
	case *ast.InsertStatement:
		if s.Extras != nil && s.Extras.Infile != nil {
			return "INSERT FROM INFILE"
		}
		for _, col := range s.Columns {
			if _, ok := col.(*ast.StarExpression); ok {
				return "INSERT (* EXCEPT)"
			}
			if id, ok := col.(*ast.Identifier); ok && id.Name == "*" && id.Quotes == 0 {
				return "INSERT (*)"
			}
		}
	case *ast.CreateTableStatement:
		if s.Clone != nil && s.Clone.As {
			return "CREATE TABLE CLONE AS"
		}
	case *ast.CreateMaterializedViewStatement:
		if s.RefreshEvery != nil {
			return "materialized view REFRESH EVERY"
		}
	case *ast.LiteralValue:
		if v, ok := s.Value.(string); ok && (s.Type == "float" || s.Type == "int") {
			if strings.EqualFold(v, "nan") || strings.EqualFold(v, "inf") {
				return "ClickHouse " + v + " literal"
			}
			if strings.Contains(v, "_") && to != dPostgres && to != dSQLite {
				return "numeric literal with underscore separators"
			}
		}
	}
	return ""
}

// vendorConstruct runs on the source tree. In particular the target-side
// check would be too late for FETCH APPROX, which row-limit rewrites can
// already have turned into a plain LIMIT.
func (w *hazardWalk) vendorConstruct(node any) string {
	switch s := node.(type) {
	case *ast.MergeStatement:
		if s.Top != nil {
			return "MERGE TOP"
		}
	case *ast.InsertDialectFields:
		if len(s.TableHints) > 0 {
			return "INSERT WITH (table hints)"
		}
	case *ast.WithClause:
		if s.Prefix != nil && s.Prefix.ChangeTrackingContext != nil {
			return "WITH CHANGE_TRACKING_CONTEXT"
		}
		if s.Prefix != nil {
			return "WITH XMLNAMESPACES"
		}
	case *ast.NextValueForExpression:
		if s.Over != nil {
			return "NEXT VALUE FOR ... OVER"
		}
	case *ast.WriteExpression:
		return "UPDATE .WRITE"
	case *ast.TruncateStatement:
		if len(s.Partitions) > 0 {
			return "TRUNCATE WITH (PARTITIONS)"
		}
	case *ast.CreateTableStatement:
		if s.OfType != "" {
			return "CREATE TABLE OF"
		}
		if s.ClusterName != nil {
			return "CREATE TABLE CLUSTER"
		}
		if w.from == dSQLServer {
			for _, o := range s.Options {
				if o.Name == "TEXTIMAGE_ON" {
					return "CREATE TABLE TEXTIMAGE_ON"
				}
			}
		}
	case *ast.CreateIndexStatement:
		if s.Kind == "VECTOR" {
			return "CREATE VECTOR INDEX"
		}
		if s.Fulltext != nil {
			return "CREATE FULLTEXT INDEX ... KEY INDEX"
		}
		if s.IndexType != nil {
			return "INDEXTYPE IS"
		}
	case *ast.CreateViewStatement:
		if s.Duality {
			return "JSON RELATIONAL DUALITY VIEW"
		}
	case *ast.AlterTableOperation:
		if s.DropContinuation {
			return "ALTER TABLE DROP CONSTRAINT, COLUMN"
		}
		if s.Type == ast.DropColumn && s.Parenthesized {
			return "ALTER TABLE DROP (columns)"
		}
	case *ast.SymmetricKeyStatement:
		return s.Action + " SYMMETRIC KEY"
	case *ast.SendStatement:
		return "SEND ON CONVERSATION"
	case *ast.ReceiveStatement:
		return "RECEIVE"
	case *ast.CastExpression:
		if s.ConversionDefault != nil {
			return "CAST DEFAULT ON CONVERSION ERROR"
		}
	case *ast.FetchClause:
		if s.Approx {
			return "FETCH APPROX"
		}
	case *ast.LiteralValue:
		if w.from == dOracle && s.Type == "float" {
			if v, ok := s.Value.(string); ok && len(v) > 0 {
				switch v[len(v)-1] {
				case 'd', 'D':
					return "Oracle BINARY_DOUBLE literal"
				case 'f', 'F':
					return "Oracle BINARY_FLOAT literal"
				}
			}
		}
	case *ast.IntervalExpression:
		if s.YearPrecision != nil {
			return "INTERVAL YEAR(p)"
		}
	case *ast.BinaryExpression:
		if w.from == dOracle && (s.Operator == "MEMBER" || s.Operator == "NOT MEMBER" || s.Operator == "MEMBER OF" || s.Operator == "NOT MEMBER OF" || strings.Contains(s.Operator, "MULTISET")) {
			return s.Operator
		}
	case *ast.IsPredicateExpression:
		if s.Predicate == "OF" || s.Predicate == "EMPTY" || s.Predicate == "A SET" {
			return "IS " + s.Predicate
		}
	case *ast.ObjectLiteral:
		if s.JSON {
			return "Oracle JSON {...}"
		}
	case *ast.FieldAccessExpression:
		if w.from == dOracle && s.IsCall && strings.EqualFold(s.Field, "getClobVal") {
			return "XMLType.getClobVal()"
		}
	case *ast.JSONObjectEntry:
		if s.FormatJSON {
			return "JSON_OBJECT FORMAT JSON"
		}
	case *ast.FunctionCall:
		return w.vendorCall(s)
	}
	return ""
}

func (w *hazardWalk) vendorCall(f *ast.FunctionCall) string {
	if f.NameQuote != 0 {
		return ""
	}
	switch {
	case w.from == dSQLServer && (strings.EqualFold(f.Name, "OPENXML") || strings.EqualFold(f.Name, "VECTOR_SEARCH") || strings.EqualFold(f.Name, "CHANGETABLE")):
		return f.Name
	case w.from == dOracle && strings.EqualFold(f.Name, "CURSOR") && len(f.Arguments) == 1:
		if q, ok := f.Arguments[0].(*ast.SubqueryExpression); ok && q.Bare {
			return "CURSOR(SELECT ...)"
		}
	case w.from == dOracle && strings.EqualFold(f.Name, "XMLQUERY"):
		return "XMLQUERY RETURNING CONTENT"
	case strings.EqualFold(f.Name, "JSON_OBJECT") || strings.EqualFold(f.Name, "JSON_ARRAY"):
		if len(f.Arguments) == 1 {
			if id, ok := f.Arguments[0].(*ast.Identifier); ok && id.Name == "*" && w.from == dOracle {
				return "JSON_OBJECT(*)"
			}
		}
		if f.Extras != nil && len(f.Extras.Tail) > 0 {
			if w.to == dOracle && w.from == dSQLServer {
				return ""
			}
			return f.Name + " options"
		}
	}
	return ""
}
