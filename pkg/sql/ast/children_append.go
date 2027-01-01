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

package ast

// appendChildren appends n's children to dst and returns the extended slice.
// It yields exactly the nodes childrenOf(n) returns, in the same order and
// with the same identities, but writes them into a caller-owned buffer so
// Walk, Inspect and UncheckedStatements do not allocate a fresh []Node per
// visited node.
//
// The node types that dominate parsed trees are handled by a concrete type
// switch whose cases mirror the corresponding Children() or childrenInPlace()
// method field for field: same fields, same order, same nil checks. Cases
// read the node through its pointer, so value-typed children (TableReference
// in From and Joins, OrderByExpression, WhenClause, ...) are addressed in the
// node's own storage exactly as the slice-backed pointers in Children() are,
// and the large structs are not copied to call a value-receiver method.
// Every other type falls back to childrenOf, which costs one allocation, as
// before.
//
// When a Children() or childrenInPlace() method below changes, its case here
// must change with it. TestAppendChildren_MatchesChildrenOf checks every Node
// type with deep reflective fixtures, and the corpus parity tests check every
// node of every parsed testdata statement.
func appendChildren(dst []Node, n Node) []Node {
	switch t := n.(type) {
	// Leaves: Children() returns nil. A typed nil pointer takes the fallback,
	// where the value-receiver Children() panics as it always has.
	case *Identifier:
		if t != nil {
			return dst
		}
	case *LiteralValue:
		if t != nil {
			return dst
		}

	case *UtilityStatement:
		if t != nil {
			if t.Body != nil {
				dst = append(dst, t.Body)
			}
			return dst
		}

	case *AST:
		for _, stmt := range t.Statements {
			dst = append(dst, stmt)
		}
		return dst

	case *SelectStatement:
		return t.appendChildren(dst)

	case *ExplainStatement:
		if t != nil {
			return t.appendChildren(dst)
		}

	case *CopyIntoStatement:
		if t != nil {
			return t.appendChildren(dst)
		}

	case *SnowflakeShowTablesStatement:
		return t.appendChildren(dst)

	case *JSONTable:
		return t.appendChildren(dst)

	case *JSONTableColumn:
		return t.appendChildren(dst)

	case *JSONBehavior:
		return appendExprChild(dst, t.Default)

	case *FunctionCall:
		for _, e := range t.Arguments {
			dst = append(dst, e)
		}
		for _, e := range t.Parameters {
			dst = append(dst, e)
		}
		if t.Over != nil {
			dst = append(dst, t.Over)
		}
		if t.Filter != nil {
			dst = append(dst, t.Filter)
		}
		for i := range t.OrderBy {
			dst = append(dst, &t.OrderBy[i])
		}
		for i := range t.WithinGroup {
			dst = append(dst, &t.WithinGroup[i])
		}
		return t.appendClauseChildren(dst)

	case *BinaryExpression:
		if t.Left != nil {
			dst = append(dst, t.Left)
		}
		if t.Right != nil {
			dst = append(dst, t.Right)
		}
		if t.extrasRO().Escape != nil {
			dst = append(dst, t.extrasRO().Escape)
		}
		return dst

	case *TableReference:
		return t.appendChildren(dst)

	case *AliasedExpression:
		if t.Expr == nil {
			return dst
		}
		return append(dst, t.Expr)

	case *OrderByExpression:
		if t.Expression != nil {
			dst = append(dst, t.Expression)
		}
		if t.WithFill != nil {
			dst = append(dst, t.WithFill)
		}
		return dst

	case *JoinClause:
		// childrenInPlace: Left and Right are addressed inside *t.
		dst = append(dst, &t.Left, &t.Right)
		if t.MatchCondition != nil {
			dst = append(dst, t.MatchCondition)
		}
		if t.Condition != nil {
			dst = append(dst, t.Condition)
		}
		for _, u := range t.Using {
			if u != nil {
				dst = append(dst, u)
			}
		}
		return dst

	case *WindowSpec:
		for _, e := range t.PartitionBy {
			dst = append(dst, e)
		}
		for i := range t.OrderBy {
			dst = append(dst, &t.OrderBy[i])
		}
		if t.FrameClause != nil {
			dst = append(dst, t.FrameClause)
		}
		return dst

	case *WindowFrame:
		// childrenInPlace: Start is addressed inside *t.
		dst = append(dst, &t.Start)
		if t.End != nil {
			dst = append(dst, t.End)
		}
		return dst

	case *WindowFrameBound:
		if t.Value != nil {
			dst = append(dst, t.Value)
		}
		return dst

	case *WithClause:
		return t.appendChildren(dst)
	case *CommonTableExpr:
		if t.Statement != nil {
			dst = append(dst, t.Statement)
		}
		if t.ScalarExpr != nil {
			dst = append(dst, t.ScalarExpr)
		}
		if t.Cycle != nil {
			dst = append(dst, t.Cycle)
		}
		if t.UsingKey != nil {
			for _, k := range t.UsingKey.Keys {
				dst = append(dst, k)
			}
		}
		return dst

	case *SetOperation:
		if t.Left != nil {
			dst = append(dst, t.Left)
		}
		if t.Right != nil {
			dst = append(dst, t.Right)
		}
		if t.ColumnMatch != nil {
			dst = append(dst, t.ColumnMatch)
		}
		if t.Tail != nil {
			dst = append(dst, t.Tail)
		}
		return dst

	case *ParenthesizedExpression:
		if t.Expr == nil {
			return dst
		}
		return append(dst, t.Expr)

	case *CaseExpression:
		if t.Value != nil {
			dst = append(dst, t.Value)
		}
		for i := range t.WhenClauses {
			dst = append(dst, &t.WhenClauses[i])
		}
		if t.ElseClause != nil {
			dst = append(dst, t.ElseClause)
		}
		return dst

	case *WhenClause:
		if t.Condition != nil {
			dst = append(dst, t.Condition)
		}
		if t.Result != nil {
			dst = append(dst, t.Result)
		}
		return dst

	case *InExpression:
		if t.Expr != nil {
			dst = append(dst, t.Expr)
		}
		if t.Subquery != nil {
			dst = append(dst, t.Subquery)
		}
		for _, e := range t.List {
			dst = append(dst, e)
		}
		return dst

	case *BetweenExpression:
		if t.Expr != nil {
			dst = append(dst, t.Expr)
		}
		if t.Lower != nil {
			dst = append(dst, t.Lower)
		}
		if t.Upper != nil {
			dst = append(dst, t.Upper)
		}
		return dst

	case *UnaryExpression:
		if t.Expr == nil {
			return dst
		}
		return append(dst, t.Expr)

	case *CastExpression:
		if t.Expr == nil {
			return dst
		}
		dst = append(dst, t.Expr)
		if t.Charset != nil {
			dst = append(dst, t.Charset)
		}
		if t.ConversionDefault != nil {
			dst = append(dst, t.ConversionDefault)
		}
		if t.Format != nil {
			dst = append(dst, t.Format)
		}
		if t.Interval != nil {
			dst = append(dst, t.Interval)
		}
		return dst

	case *IntervalExpression:
		if t.ValueExpr == nil {
			return dst
		}
		return append(dst, t.ValueExpr)

	case *FunctionSettingsArgument:
		return appendSettingValues(dst, t.Settings)

	case *JSONArrayPathExpression:
		return appendExprChild(dst, t.Expr)

	case *KeywordArgument:
		if t.Value == nil {
			return dst
		}
		return append(dst, t.Value)

	case *SubqueryExpression:
		if t.Subquery == nil {
			return dst
		}
		return append(dst, t.Subquery)

	case *ExistsExpression:
		if t.Subquery == nil {
			return dst
		}
		return append(dst, t.Subquery)

	case *TupleExpression:
		for _, e := range t.Expressions {
			dst = append(dst, e)
		}
		return dst

	case *ListExpression:
		for _, e := range t.Values {
			dst = append(dst, e)
		}
		return dst

	case *UpdateExpression:
		if t.Column != nil {
			dst = append(dst, t.Column)
		}
		if t.Value != nil {
			dst = append(dst, t.Value)
		}
		return dst

	case *ColumnDef:
		for i := range t.Constraints {
			dst = append(dst, &t.Constraints[i])
		}
		return dst

	case *InsertStatement:
		return t.appendChildren(dst)

	case *UpdateStatement:
		if t.With != nil {
			dst = append(dst, t.With)
		}
		for i := range t.Assignments {
			dst = append(dst, &t.Assignments[i])
		}
		for i := range t.From {
			dst = append(dst, &t.From[i])
		}
		if t.Where != nil {
			dst = append(dst, t.Where)
		}
		for _, e := range t.Returning {
			dst = append(dst, e)
		}
		if t.Extras == nil {
			return dst
		}
		return t.Extras.dmlTargetChildren(dst)

	case *DeleteStatement:
		if t.With != nil {
			dst = append(dst, t.With)
		}
		for i := range t.Using {
			dst = append(dst, &t.Using[i])
		}
		for i := range t.From {
			dst = append(dst, &t.From[i])
		}
		if t.Extras != nil && t.Extras.History != nil {
			for _, partition := range t.Extras.History.Partitions {
				dst = append(dst, partition)
			}
		}
		if t.BeforeSystemTime != nil {
			dst = append(dst, t.BeforeSystemTime)
		}
		if t.Where != nil {
			dst = append(dst, t.Where)
		}
		for _, e := range t.Returning {
			dst = append(dst, e)
		}
		if t.Extras == nil {
			return dst
		}
		return t.Extras.dmlTargetChildren(dst)

	case *BlockStatement:
		for _, child := range t.Body {
			dst = appendTSQLChild(dst, child)
		}
		return dst

	case *TryCatchStatement:
		for _, child := range t.Try {
			dst = appendTSQLChild(dst, child)
		}
		for _, child := range t.Catch {
			dst = appendTSQLChild(dst, child)
		}
		return dst

	case *IfStatement:
		for _, branch := range t.Branches {
			dst = appendTSQLChild(dst, branch)
		}
		return appendTSQLChild(dst, t.Else)

	case *IfBranch:
		dst = appendTSQLChild(dst, t.Condition)
		return appendTSQLChild(dst, t.Then)

	case *WhileStatement:
		dst = appendTSQLChild(dst, t.Condition)
		return appendTSQLChild(dst, t.Body)

	case *DeclareStatement:
		for _, decl := range t.Vars {
			dst = appendTSQLChild(dst, decl)
		}
		return appendTSQLChild(dst, t.Cursor)

	case *VariableDecl:
		return appendTSQLChild(dst, t.Default)

	case *SetVariableStatement:
		dst = appendTSQLChild(dst, t.Value)
		return appendTSQLChild(dst, t.Cursor)

	case *PrintStatement:
		return appendTSQLChild(dst, t.Message)

	case *ThrowStatement:
		dst = appendTSQLChild(dst, t.Number)
		dst = appendTSQLChild(dst, t.Message)
		return appendTSQLChild(dst, t.State)

	case *RaiserrorStatement:
		dst = appendTSQLChild(dst, t.Message)
		dst = appendTSQLChild(dst, t.Severity)
		dst = appendTSQLChild(dst, t.State)
		for _, arg := range t.Args {
			dst = appendTSQLChild(dst, arg)
		}
		return dst

	case *WaitForStatement:
		return appendTSQLChild(dst, t.Value)

	case *ExecStatement:
		// childrenInPlace: visit the module stored in the statement.
		if t.Module.Name != "" {
			dst = append(dst, &t.Module)
		}
		for _, arg := range t.Args {
			dst = appendTSQLChild(dst, arg)
		}
		for _, expr := range t.Dynamic {
			dst = appendTSQLChild(dst, expr)
		}
		for _, arg := range t.DynamicArgs {
			dst = appendTSQLChild(dst, arg)
		}
		return dst

	case *ExecArg:
		return appendTSQLChild(dst, t.Value)

	case *Insert:
		// childrenInPlace: Table is addressed inside *t.
		dst = append(dst, &t.Table)
		for _, e := range t.Columns {
			dst = append(dst, e)
		}
		for _, row := range t.Values {
			for _, e := range row {
				dst = append(dst, e)
			}
		}
		for _, e := range t.ReturningClause {
			dst = append(dst, e)
		}
		return dst

	case *Update:
		// childrenInPlace: Table and Updates are addressed inside *t.
		dst = append(dst, &t.Table)
		for i := range t.Updates {
			dst = append(dst, &t.Updates[i])
		}
		if t.Where != nil {
			dst = append(dst, t.Where)
		}
		for _, e := range t.ReturningClause {
			dst = append(dst, e)
		}
		return dst

	case *Delete:
		// childrenInPlace: Table is addressed inside *t.
		dst = append(dst, &t.Table)
		if t.Where != nil {
			dst = append(dst, t.Where)
		}
		for _, e := range t.ReturningClause {
			dst = append(dst, e)
		}
		return dst
	}
	return append(dst, childrenOf(n)...)
}

// appendChildren mirrors SelectStatement.Children.
func (s *SelectStatement) appendChildren(dst []Node) []Node {
	if s.With != nil {
		dst = append(dst, s.With)
	}
	if s.Privacy != NoPrivacyMode {
		dst = appendSettingValues(dst, s.Settings)
	}
	if s.Top != nil {
		dst = append(dst, s.Top)
	}
	for _, e := range s.DistinctOnColumns {
		dst = append(dst, e)
	}
	for _, e := range s.Columns {
		dst = append(dst, e)
	}
	for i := range s.From {
		dst = append(dst, &s.From[i])
	}
	if arrays := s.extrasRO().InterleavedArrayJoins(); len(arrays) > 0 {
		dst = s.appendInterleavedJoinChildren(dst, arrays)
	} else {
		for i := range s.Joins {
			dst = append(dst, &s.Joins[i])
		}
	}
	dst = appendArrayJoinChildren(dst, s.ArrayJoin)
	if s.Sample != nil {
		dst = append(dst, s.Sample)
	}
	if s.PrewhereClause != nil {
		dst = append(dst, s.PrewhereClause)
	}
	if s.Where != nil {
		dst = append(dst, s.Where)
	}
	if s.StartWith != nil {
		dst = append(dst, s.StartWith)
	}
	if s.ConnectBy != nil {
		dst = append(dst, s.ConnectBy)
	}
	for _, e := range s.GroupBy {
		dst = append(dst, e)
	}
	if s.Having != nil {
		dst = append(dst, s.Having)
	}
	if s.Qualify != nil {
		dst = append(dst, s.Qualify)
	}
	for i := range s.Windows {
		dst = append(dst, &s.Windows[i])
	}
	for i := range s.OrderBy {
		dst = append(dst, &s.OrderBy[i])
	}
	if s.Fetch != nil {
		dst = append(dst, s.Fetch)
	}
	if s.For != nil {
		dst = append(dst, s.For)
	}
	if s.Privacy == NoPrivacyMode {
		dst = appendSettingValues(dst, s.Settings)
	}
	return s.appendSelectExtChildren(dst)
}

// appendChildren mirrors TableReference.Children.
func (t *TableReference) appendChildren(dst []Node) []Node {
	if t.Subquery != nil {
		dst = append(dst, t.Subquery)
	}
	if t.SetSubquery != nil {
		dst = append(dst, t.SetSubquery)
	}
	if t.TableFunc != nil {
		dst = append(dst, t.TableFunc)
	}
	if t.TimeTravel != nil {
		dst = append(dst, t.TimeTravel)
	}
	if t.Pivot != nil {
		dst = append(dst, t.Pivot)
	}
	if t.Unpivot != nil {
		dst = append(dst, t.Unpivot)
	}
	if t.MatchRecognize != nil {
		dst = append(dst, t.MatchRecognize)
	}
	if t.ForSystemTime != nil {
		dst = append(dst, t.ForSystemTime)
	}
	if m := t.Modifiers; m != nil {
		for i := range m.RowsFrom {
			if m.RowsFrom[i].Function != nil {
				dst = append(dst, m.RowsFrom[i].Function)
			}
		}
		if m.TableSample != nil {
			dst = append(dst, m.TableSample)
		}
		if m.Sample != nil {
			dst = append(dst, m.Sample)
		}
		if m.Flashback != nil {
			dst = append(dst, m.Flashback)
		}
		if m.PartitionFor != nil {
			dst = append(dst, m.PartitionFor)
		}
		for _, e := range m.QueryPartition {
			dst = append(dst, e)
		}
	}
	if t.modifiersRO().Values != nil {
		dst = append(dst, t.modifiersRO().Values)
	}
	if d := t.modifiersRO().dialectTable(); d.Pipe != nil {
		dst = append(dst, d.Pipe)
	} else if d.Query != nil {
		dst = append(dst, d.Query)
	} else if d.StageLocation != nil {
		dst = append(dst, d.StageLocation)
	} else if d.SQLServer != nil {
		dst = d.SQLServer.children(dst)
	}
	if g := t.Modifiers; g != nil && g.Group != nil {
		dst = append(dst, g.Group)
	}
	if t.Modifiers != nil {
		for _, item := range t.Modifiers.RowsFrom {
			dst = appendRecordCollationChildren(dst, item.Columns)
		}
	}
	if t.ColumnAliases != nil {
		dst = appendRecordCollationChildren(dst, t.ColumnAliases)
	}
	return dst
}

// appendChildren mirrors InsertStatement.Children.
func (i *InsertStatement) appendChildren(dst []Node) []Node {
	if i.With != nil {
		dst = append(dst, i.With)
	}
	for _, e := range i.Columns {
		dst = append(dst, e)
	}
	for _, e := range i.Output {
		dst = append(dst, e)
	}
	for _, row := range i.Values {
		for _, e := range row {
			dst = append(dst, e)
		}
	}
	if i.Query != nil {
		dst = append(dst, i.Query)
	}
	for _, e := range i.Returning {
		dst = append(dst, e)
	}
	if i.OnConflict != nil {
		dst = append(dst, i.OnConflict)
	}
	if i.OnDuplicateKey != nil {
		dst = append(dst, i.OnDuplicateKey)
	}
	return i.extrasRO().insertDialectChildren(dst)
}
