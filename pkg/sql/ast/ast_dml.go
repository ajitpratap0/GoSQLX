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

// DMLTargetFields holds the dialect-specific parts of UPDATE and DELETE that
// surround the target table. UpdateStatement.Extras and DeleteStatement.Extras
// point to it; they are nil for a statement that uses none of these parts, so
// a plain UPDATE t SET ... WHERE ... does not carry them.
//
// The first target stays in the statement's TableName and Alias when it is a
// plain table name, so code that only looks at TableName keeps working; Tables
// holds every further target (MySQL UPDATE t1, t2 / DELETE t1, t2 FROM ...),
// or all of them when TableName is empty (a derived-table target such as
// Oracle UPDATE (SELECT ...) SET ...).
type DMLTargetFields struct {
	IndexedBy  string // SQLite DELETE FROM ... INDEXED BY
	IndexQuote NameQuote
	// Only is the PostgreSQL ONLY modifier (UPDATE ONLY t, DELETE FROM ONLY t).
	Only bool `astjson:"after=Top"`
	// Modifiers are the keywords written between the verb and the target,
	// upper-cased and in source order: MySQL LOW_PRIORITY, QUICK, IGNORE;
	// SQLite OR ROLLBACK / OR ABORT / OR REPLACE / OR FAIL / OR IGNORE.
	// Renderers write only known modifiers (see DMLModifierText).
	Modifiers []string
	// Top is the SQL Server TOP (n) [PERCENT] row limit.
	Top *TopClause
	// Tables are the targets after TableName/Alias (see the type comment).
	Tables []TableReference
	// Joins are the JOIN clauses of a multi-table statement: MySQL
	// UPDATE t JOIN u ON ... SET, and the joins after DELETE ... FROM or
	// DELETE ... USING.
	Joins []JoinClause
	// Output is the SQL Server OUTPUT list (items may be AliasedExpression).
	Output []Expression
	// OutputInto is the SQL Server OUTPUT ... INTO target.
	OutputInto *OutputInto
	// OrderBy and Limit are the MySQL/MariaDB/SQLite ORDER BY ... LIMIT n
	// row limit of a single-table UPDATE or DELETE.
	OrderBy []OrderByExpression
	Limit   Expression
	// ReturningInto holds the Oracle RETURNING ... INTO :bind targets.
	ReturningInto    []Expression
	ReturningAliases []ReturningAlias
	// History holds the MariaDB DELETE HISTORY partition list and BEFORE
	// SYSTEM_TIME unit; nil for every other statement.
	History *DeleteHistoryOptions
	// PortionOf is the MariaDB FOR PORTION OF period FROM x TO y clause of
	// an UPDATE or DELETE; nil for every other statement.
	PortionOf *ForPortionOf
	// OraclePartition selects an Oracle UPDATE or DELETE partition.
	OraclePartition *PartitionExtension
	// ClickHouseDelete holds the cluster and settings clauses of DELETE.
	ClickHouseDelete *ClickHouseDeleteOptions
	// MySQL holds the extra target modifiers of MySQL and MariaDB.
	MySQL *MySQLDMLTargets
	// SQLServerHints is WITH (table_hint_limited, ...) on the target.
	SQLServerHints *SQLServerTargetHints
}

// ClickHouseDeleteOptions holds the optional clauses of a lightweight DELETE.
type ClickHouseDeleteOptions struct {
	OnCluster     Expression // cluster identifier or string literal
	PartitionExpr Expression
	PartitionMode ClickHousePartitionMode
	Settings      []QuerySetting
}

func (d *DMLTargetFields) EnsureClickHouseDelete() *ClickHouseDeleteOptions {
	if d.ClickHouseDelete == nil {
		d.ClickHouseDelete = &ClickHouseDeleteOptions{}
	}
	return d.ClickHouseDelete
}

// MySQLDMLTargets extends the ordinary named targets of UPDATE and DELETE.
type MySQLDMLTargets struct {
	// Stars records which DELETE targets end in .* (including the first).
	Stars []bool
	// IndexHints belongs to the first UPDATE target. Later hints are carried
	// by the corresponding TableReference.
	IndexHints []IndexHint
}

func (d *DMLTargetFields) HasTargetStar(i int) bool {
	return d.MySQL != nil && i < len(d.MySQL.Stars) && d.MySQL.Stars[i]
}

func (d *DMLTargetFields) FirstIndexHints() []IndexHint {
	if d.MySQL != nil {
		return d.MySQL.IndexHints
	}
	return nil
	// SQLServerHints is WITH (table_hint_limited, ...) on the target.
}

// SQLServerTargetHints is the limited table-hint list on an UPDATE or DELETE.
type SQLServerTargetHints struct {
	Items []string
}

// ReturningAlias names the OLD or NEW row in PostgreSQL RETURNING WITH.
type ReturningAlias struct {
	Old   bool
	Name  string
	Quote NameQuote
}

// ForPortionOf is the MariaDB (10.4+) application-time period clause
// FOR PORTION OF period FROM from TO to of UPDATE and DELETE. It follows
// the target table name and precedes its alias.
type ForPortionOf struct {
	// Period is the application-time period name; PeriodQuote records its
	// delimiters when they must be kept (see NameQuote).
	Period      string
	PeriodQuote NameQuote
	// From and To are the bounds of the portion.
	From, To Expression
}

// DeleteHistoryOptions holds the optional parts of MariaDB's
// DELETE HISTORY FROM t [PARTITION (p, ...)] [BEFORE SYSTEM_TIME [unit] point]
// other than the point itself (DeleteStatement.BeforeSystemTime). It lives in
// DMLTargetFields so the rarely used fields do not grow DeleteStatement.
type DeleteHistoryOptions struct {
	// Partitions are the PARTITION (...) names, in source order.
	Partitions []*Identifier
	// BeforeSystemTimeUnit is "TIMESTAMP" or "TRANSACTION" when written
	// before the point, and "" otherwise.
	BeforeSystemTimeUnit string
}

// dmlExtras returns a copy of x, or a zero value when it is nil, so renderers
// and walkers can read the fields without nil checks.
func dmlExtras(x *DMLTargetFields) DMLTargetFields {
	if x != nil {
		return *x
	}
	return DMLTargetFields{}
}

// DialectExtras returns a copy of the optional dialect fields, or a zero
// value when absent. Use EnsureExtras to modify fields on this node.
func (u *UpdateStatement) DialectExtras() DMLTargetFields { return dmlExtras(u.Extras) }

// DialectExtras returns a copy of the optional dialect fields, or a zero
// value when absent. Use EnsureExtras to modify fields on this node.
func (d *DeleteStatement) DialectExtras() DMLTargetFields { return dmlExtras(d.Extras) }

// EnsureExtras returns u.Extras, allocating it first when it is nil. Use it
// to set one of the DMLTargetFields.
func (u *UpdateStatement) EnsureExtras() *DMLTargetFields {
	if u.Extras == nil {
		u.Extras = &DMLTargetFields{}
	}
	return u.Extras
}

// EnsureExtras returns d.Extras, allocating it first when it is nil. Use it
// to set one of the DMLTargetFields.
func (d *DeleteStatement) EnsureExtras() *DMLTargetFields {
	if d.Extras == nil {
		d.Extras = &DMLTargetFields{}
	}
	return d.Extras
}

// IsZero reports whether no field of d is set.
func (d *DMLTargetFields) IsZero() bool {
	return len(d.Modifiers) == 0 && d.Top == nil && !d.Only && len(d.Tables) == 0 &&
		len(d.Joins) == 0 && d.SQLServerHints == nil && len(d.Output) == 0 && d.OutputInto == nil &&
		len(d.OrderBy) == 0 && d.Limit == nil && len(d.ReturningInto) == 0 && len(d.ReturningAliases) == 0 && d.IndexedBy == "" && d.History == nil && d.PortionOf == nil && d.OraclePartition == nil && d.ClickHouseDelete == nil && d.MySQL == nil
}

// dmlTargetChildren appends the nodes of d to children.
func (d *DMLTargetFields) dmlTargetChildren(children []Node) []Node {
	if d.Top != nil {
		children = append(children, d.Top)
	}
	for i := range d.Tables {
		children = append(children, &d.Tables[i])
	}
	for i := range d.Joins {
		children = append(children, &d.Joins[i])
	}
	children = append(children, nodifyExpressions(d.Output)...)
	if d.OutputInto != nil {
		children = append(children, d.OutputInto)
	}
	for i := range d.OrderBy {
		children = append(children, &d.OrderBy[i])
	}
	if d.Limit != nil {
		children = append(children, d.Limit)
	}
	children = append(children, nodifyExpressions(d.ReturningInto)...)
	if d.OraclePartition != nil {
		children = append(children, d.OraclePartition)
	}
	if d.PortionOf != nil {
		children = append(children, nodifyExpressions([]Expression{d.PortionOf.From, d.PortionOf.To})...)
	}
	if opts := d.ClickHouseDelete; opts != nil {
		children = appendExprChild(children, opts.OnCluster)
		children = appendExprChild(children, opts.PartitionExpr)
		children = appendSettingValues(children, opts.Settings)
	}
	return children
}

// OutputInto is the INTO part of a SQL Server OUTPUT clause:
// OUTPUT inserted.id INTO @ids (id) or INTO dbo.archive (id, total).
type OutputInto struct {
	// Target is the table name or table variable (@ids).
	Target string
	// Columns is the optional column list.
	Columns []Expression
	// Following holds a second OUTPUT clause returning rows to the caller.
	Following *OutputAfterInto
}

// OutputAfterInto describes OUTPUT ... INTO target OUTPUT items.
type OutputAfterInto struct {
	Items       []Expression
	TargetQuote NameQuote
	TargetDots  NameDots
}

func (o *OutputInto) expressionNode()     {}
func (o OutputInto) TokenLiteral() string { return "INTO" }
func (o OutputInto) Children() []Node {
	nodes := nodifyExpressions(o.Columns)
	if o.Following != nil {
		nodes = append(nodes, nodifyExpressions(o.Following.Items)...)
	}
	return nodes
}

// InsertDialectFields holds the dialect-specific parts of INSERT. It is
// held behind InsertStatement.Extras, allocated only for dialect clauses.
type InsertDialectFields struct {
	MoreConflicts []*OnConflict // subsequent SQLite UPSERT clauses
	TableHints    []string      // SQL Server target hints
	// Exec is the SQL Server INSERT ... EXEC source.
	Exec *ExecStatement
	// Top is the SQL Server TOP (expression) [PERCENT] row limit.
	Top *TopClause
	// Modifiers are the keywords between INSERT and INTO, upper-cased and in
	// source order: MySQL IGNORE / LOW_PRIORITY / HIGH_PRIORITY / DELAYED,
	// SQLite OR REPLACE / OR IGNORE / OR ABORT / OR FAIL / OR ROLLBACK,
	// Snowflake OVERWRITE. Renderers write only known modifiers.
	Modifiers []string
	// Overriding is the PostgreSQL OVERRIDING {SYSTEM | USER} VALUE kind:
	// "SYSTEM" or "USER".
	Overriding string
	// RowAlias is the MySQL 8.0.19+ row alias: VALUES (...) AS RowAlias
	// [(RowAliasColumns)] ON DUPLICATE KEY UPDATE ...
	RowAlias        string
	RowAliasColumns []string
	// OutputInto is the SQL Server OUTPUT ... INTO target.
	OutputInto *OutputInto
	// ReturningInto holds the Oracle RETURNING ... INTO :bind targets.
	ReturningInto    []Expression
	ReturningAliases []ReturningAlias
	// TableFunction is the ClickHouse INSERT INTO FUNCTION f(...) target;
	// TableName is empty when it is set.
	TableFunction       *FunctionCall
	FunctionPartitionBy Expression // PARTITION BY for a ClickHouse table-function target
	// Settings is the ClickHouse INSERT ... SETTINGS name = value list.
	Settings []QuerySetting
	// DataFormat is the ClickHouse FORMAT name of the inserted data
	// (INSERT INTO t FORMAT CSV).
	DataFormat  string
	Infile      Expression // ClickHouse FROM INFILE path
	Compression Expression // Optional ClickHouse INFILE compression method
	// MultiTable is the Oracle INSERT ALL / INSERT FIRST body; Query holds the
	// source subquery and TableName is empty.
	MultiTable *MultiTableInsert
	// TableNameQuote records the delimiters of TableName when they must be
	// kept (see NameQuote).
	TableNameQuote NameQuote
	tableNameDots  NameDots
	// TableAlias is the PostgreSQL target-table alias: INSERT INTO t AS u.
	// The AS form is the only valid one; a bare alias without AS is not
	// accepted by the parser.
	TableAlias string
	// TableAliasQuote records the delimiters of TableAlias when they must
	// be kept (see NameQuote).
	TableAliasQuote NameQuote
	// LogErrors is the Oracle error logging clause LOG ERRORS [INTO table]
	// [(tag)] [REJECT LIMIT n | UNLIMITED].
	LogErrors *LogErrorsClause
	// TableKeyword is the ClickHouse INSERT INTO TABLE t spelling.
	TableKeyword bool
	// TableAliasBare marks TableAlias as written without AS (Oracle
	// INSERT INTO t x (...)); the other dialects accept only the AS form.
	TableAliasBare bool
	// By is DuckDB's INSERT INTO t BY {NAME | POSITION}.
	By ColumnMatchBy `astjson:"after=Overriding"`
	// ValuesRow marks the MySQL VALUES ROW(...), ROW(...) row spelling.
	ValuesRow bool `astjson:"after=Partitions"`
	// SingularValue keeps the MySQL/MariaDB spelling VALUE.
	SingularValue bool
	// SetColons marks the assignments written with := within INSERT ... SET.
	SetColons []bool
	// ValuesParam marks VALUES followed by one application parameter that
	// the driver replaces by all the rows (psycopg2 execute_values: VALUES
	// %s). Values then holds that parameter as its single row.
	ValuesParam bool `astjson:"after=ValuesRow"`
	// Partitions is the MySQL / MariaDB PARTITION (p0, p1) list that
	// follows the table name.
	Partitions []*Identifier
	// OraclePartition selects the target partition before the alias.
	OraclePartition *PartitionExtension
	// InlineData is the data that follows a ClickHouse FORMAT name in the
	// statement text, as written. Its first byte is the separator between
	// the format name and the data: a space, or a line feed when the data
	// started on a later line.
	InlineData string
}

// InsertSetOperator returns the operator written for one INSERT or REPLACE SET assignment.
func InsertSetOperator(colons []bool, index int) string {
	if index < len(colons) && colons[index] {
		return ":="
	}
	return "="
}

// LogErrorsClause is the Oracle DML error logging clause:
//
//	LOG ERRORS INTO err$_dest ('nightly load') REJECT LIMIT UNLIMITED
type LogErrorsClause struct {
	// Into is the error table, possibly schema-qualified; empty when the
	// default error table is meant. IntoQuote records its delimiters.
	Into      string
	IntoQuote NameQuote
	intoDots  NameDots
	// Tag is the optional simple expression identifying the statement in the
	// error table.
	Tag Expression
	// RejectLimit is the REJECT LIMIT value: an integer's digits or UNLIMITED;
	// empty when the clause is absent.
	RejectLimit string
}

func (l *LogErrorsClause) expressionNode()     {}
func (l LogErrorsClause) TokenLiteral() string { return "LOG ERRORS" }

// Children returns the tag expression.
func (l LogErrorsClause) Children() []Node {
	if l.Tag == nil {
		return nil
	}
	return []Node{l.Tag}
}

// insertDialectChildren appends the nodes of d to children.
func (d InsertDialectFields) insertDialectChildren(children []Node) []Node {
	if d.Exec != nil {
		children = append(children, d.Exec)
	}
	if d.Top != nil {
		children = append(children, d.Top)
	}
	if d.TableFunction != nil {
		children = append(children, d.TableFunction)
		children = appendExprChild(children, d.FunctionPartitionBy)
	}
	if d.OutputInto != nil {
		children = append(children, d.OutputInto)
	}
	children = append(children, nodifyExpressions(d.ReturningInto)...)
	for _, c := range d.MoreConflicts {
		if c != nil {
			children = append(children, c)
		}
	}
	for i := range d.Settings {
		if v := d.Settings[i].Value; v != nil {
			children = append(children, v)
		}
	}
	children = appendExprChild(children, d.Infile)
	children = appendExprChild(children, d.Compression)
	if d.MultiTable != nil {
		children = append(children, d.MultiTable)
	}
	if d.LogErrors != nil {
		children = append(children, d.LogErrors)
	}
	if d.OraclePartition != nil {
		children = append(children, d.OraclePartition)
	}
	for _, partition := range d.Partitions {
		if partition != nil {
			children = append(children, partition)
		}
	}
	return children
}

// MultiTableInsert is the Oracle multi-table insert body:
//
//	INSERT ALL INTO a VALUES (...) INTO b VALUES (...) SELECT ...
//	INSERT {ALL | FIRST} WHEN c THEN INTO a ... [ELSE INTO b ...] SELECT ...
type MultiTableInsert struct {
	// First marks INSERT FIRST (otherwise INSERT ALL).
	First bool
	// Branches are the INTO groups in source order. An unconditional
	// INSERT ALL has one branch with a nil When.
	Branches []MultiInsertBranch
}

func (m *MultiTableInsert) expressionNode() {}

// TokenLiteral returns "INSERT ALL" or "INSERT FIRST".
func (m MultiTableInsert) TokenLiteral() string {
	if m.First {
		return "INSERT FIRST"
	}
	return "INSERT ALL"
}

// Children returns each branch's condition and INTO clauses in order.
func (m MultiTableInsert) Children() []Node {
	var children []Node
	for i := range m.Branches {
		b := &m.Branches[i]
		if b.When != nil {
			children = append(children, b.When)
		}
		for j := range b.Into {
			if p := b.Into[j].Partition; p != nil {
				children = append(children, p)
			}
			children = append(children, nodifyExpressions(b.Into[j].Columns)...)
			children = append(children, nodifyExpressions(b.Into[j].Values)...)
		}
	}
	return children
}

// MultiInsertBranch is one WHEN ... THEN group (or the ELSE group, or the
// unconditional group of INSERT ALL) of a multi-table insert.
type MultiInsertBranch struct {
	When Expression // nil for ELSE and for the unconditional form
	Else bool
	Into []MultiInsertInto
}

// MultiInsertInto is one INTO table [(cols)] [VALUES (...)] clause of a
// multi-table insert.
type MultiInsertInto struct {
	Table      string
	TableQuote NameQuote // Delimited parts of Table to keep
	tableDots  NameDots
	Columns    []Expression
	Values     []Expression // nil when the clause has no VALUES list
	Partition  *PartitionExtension
}

// DefaultExpr is the DEFAULT keyword used as a value: INSERT ... VALUES
// (DEFAULT) and UPDATE ... SET c = DEFAULT.
type DefaultExpr struct{}

func (d *DefaultExpr) expressionNode()     {}
func (d DefaultExpr) TokenLiteral() string { return "DEFAULT" }
func (d DefaultExpr) Children() []Node     { return nil }

// SQL returns "DEFAULT".
func (d *DefaultExpr) SQL() string { return "DEFAULT" }
