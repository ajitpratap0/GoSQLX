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

// ddl_objects.go - AST fields for the CREATE TABLE, CREATE INDEX and
// CREATE VIEW forms beyond their column-list core: CREATE TABLE AS query,
// LIKE / CLONE / PARTITION OF, table-kind modifiers, generic table options,
// ClickHouse ENGINE trailing clauses, index kinds and options, and view
// modifiers. The structs are embedded in the statement nodes so the fields
// read as the statement's own.

package ast

// TableOptionForm says how a TableOption is written.
type TableOptionForm uint8

const (
	// TableOptionEquals is NAME=value (the zero value; ENGINE=InnoDB).
	TableOptionEquals TableOptionForm = iota
	// TableOptionSpaced is NAME value, without '=' (TABLESPACE users,
	// DEFAULT CHARACTER SET utf8mb4, PCTFREE 10).
	TableOptionSpaced
	// TableOptionFlag is a bare option without a value (STRICT,
	// WITHOUT ROWID, COPY GRANTS, ON COMMIT DROP, LOCAL).
	TableOptionFlag
	// TableOptionArgs is NAME (expr, ...) (CLUSTER BY (a, b),
	// INHERITS-like lists).
	TableOptionArgs
	// TableOptionList is NAME (option, ...) where each entry is itself a
	// TableOption (WITH (fillfactor = 70), WITH (FILLFACTOR = 90, ONLINE = ON)).
	TableOptionList
	// TableOptionText is NAME followed by the clause text kept as written in
	// Value (STORAGE (INITIAL 64K), COMPRESS FOR OLTP, DISTKEY (a), the
	// SQL Server ON [PRIMARY]). The parser builds Value from the clause
	// tokens, string literals and delimited names keeping their
	// delimiters; renderers write it only when RawClauseIsSafe accepts it.
	TableOptionText
	// TableOptionExpression writes a single expression after the name.
	TableOptionExpression
	// TableOptionStorage writes Oracle STORAGE parameters from Sub.
	TableOptionStorage
)

// OptionParam is one entry of a parenthesized option list: name [= value]
// (fillfactor = 70, ONLINE = ON). It is plain data, not a Node.
type OptionParam struct {
	Name string
	// StringName reports a name written as a string literal (DuckDB WITH
	// ('format-version' = 2)).
	StringName bool
	// HasValue reports whether "= value" was written.
	HasValue  bool
	Value     string
	ValueKind TableOptionValueKind
	// Group is a parenthesized argument list written after the value, kept
	// as text (SYSTEM_VERSIONING = ON (HISTORY_TABLE = dbo.h)).
	Group string
}

// TableOptionValueKind says how a TableOption value is written.
type TableOptionValueKind uint8

const (
	// TableOptionWord is a bare word, quoted as an identifier when it is not
	// plainly shaped (the zero value).
	TableOptionWord TableOptionValueKind = iota
	// TableOptionString is a single-quoted string literal.
	TableOptionString
	// TableOptionNumber is an unsigned decimal number.
	TableOptionNumber
	// TableOptionCall is an engine name with a list of arguments, possibly empty.
	TableOptionCall
	// TableOptionNumeric is a PostgreSQL signed or fractional number.
	TableOptionNumeric
)

// CreateTableExtras holds the parts of CREATE TABLE beyond the column list.
// It is embedded in CreateTableStatement.
type CreateTableExtras struct {
	ClickHouse             *ClickHouseCreateTableOptions
	OrAlter, UsingTemplate bool              // Snowflake CREATE OR ALTER, USING TEMPLATE (AsQuery)
	Tags                   *ColumnConstraint // Snowflake [WITH] TAG
	RowAccess              *PolicyBinding
	Blockchain             *BlockchainTableOptions
	OfType                 string     // PostgreSQL typed table or Oracle object table, delimited like the other sources
	AsConflict             string     // MySQL/MariaDB IGNORE or REPLACE before AS SELECT
	ClusterName            Expression // Oracle CLUSTER name (columns)
	ClusterColumns         []Expression
	// OrReplace is CREATE OR REPLACE TABLE (Snowflake, MariaDB, ClickHouse).
	OrReplace   bool
	OmitQueryAS bool // MySQL and MariaDB allow SELECT without AS.
	// Kind is the table-kind modifier as written, upper-cased: TEMP,
	// TEMPORARY, GLOBAL TEMPORARY, LOCAL TEMPORARY, UNLOGGED, TRANSIENT or
	// VOLATILE. When empty, Temporary renders as TEMPORARY.
	Kind string
	// OnCluster is the ClickHouse ON CLUSTER name.
	OnCluster string
	// GraphKind is the SQL Server graph table kind: NODE for AS NODE, EDGE
	// for AS EDGE, written after the column list.
	GraphKind string
	// AsColumns are the column names of CREATE TABLE t (a, b) AS query;
	// AsColumnQuotes records their delimiters by index (nil when none keeps
	// delimiters).
	AsColumns      []string
	AsColumnQuotes []NameQuote
	// InheritsQuotes records the delimiters of each Inherits entry by index
	// (nil when none keeps delimiters); see NameQuote.
	InheritsQuotes []NameQuote
	inheritsDots   []NameDots
	// Like is the source table of CREATE TABLE t LIKE src.
	Like string
	// Clone is the Snowflake CLONE source.
	Clone *TableClone
	// PartitionOf is the parent table of PostgreSQL CREATE TABLE t
	// PARTITION OF parent; PartitionBound is its FOR VALUES / DEFAULT bound.
	PartitionOf    string
	PartitionBound *PartitionBound
	// AsTable is the ClickHouse source table of CREATE TABLE t AS other.
	AsTable string
	// AsTableKeyword marks PostgreSQL CREATE TABLE t AS TABLE source, whose
	// source is AsTable and is written after AS TABLE.
	AsTableKeyword bool
	// EmptyColumns records an explicit empty list in CREATE TABLE t ().
	EmptyColumns bool
	// SourceQuote records the delimiters of the source table name (Like,
	// Clone.Source, PartitionOf or AsTable, whichever is set) when they
	// must be kept (see NameQuote).
	SourceQuote NameQuote
	sourceDots  NameDots
	// AsQuery is the query of CREATE TABLE ... AS query.
	AsQuery Statement
	// WithData is the PostgreSQL WITH [NO] DATA of CREATE TABLE AS (nil
	// when not written).
	WithData *bool
	// Engine holds the ClickHouse clauses that follow ENGINE = ...
	Engine *TableEngineClauses
	// OptionsBeforePartition is how many Options were written before
	// PARTITION BY (MySQL and Oracle write table options first,
	// PostgreSQL writes them after).
	OptionsBeforePartition int
	// PartitionExpr is the BigQuery PARTITION BY expression and ClusterBy
	// its CLUSTER BY columns; both are written after the column list,
	// before the options.
	PartitionExpr Expression
	ClusterBy     []Expression
}

// TableClone records the source of Snowflake or BigQuery CLONE, BigQuery
// COPY, or ClickHouse CLONE AS. Only Snowflake accepts AT or BEFORE.
type TableClone struct {
	Copy       bool // BigQuery COPY instead of CLONE
	As         bool // ClickHouse CLONE AS
	SystemTime bool // BigQuery CLONE with FOR SYSTEM_TIME AS OF Point
	Source     string
	// At is AT or BEFORE, or empty.
	At string
	// PointKind is TIMESTAMP, OFFSET, STATEMENT or STREAM.
	PointKind string
	Point     Expression
}

// PartitionBound is the bound of a PostgreSQL table partition:
// FOR VALUES IN (...), FOR VALUES FROM (...) TO (...),
// FOR VALUES WITH (MODULUS n, REMAINDER m), or DEFAULT.
type PartitionBound struct {
	Default   bool
	In        []Expression
	From      []Expression
	To        []Expression
	Modulus   Expression
	Remainder Expression
}

// TableEngineClauses are the ClickHouse clauses written after
// ENGINE = ... in CREATE TABLE and CREATE MATERIALIZED VIEW.
type TableEngineClauses struct {
	StorageOrder *ClickHouseStorageOrder
	PartitionBy  Expression
	PrimaryKey   Expression
	OrderBy      Expression
	SampleBy     Expression
	TTL          []TTLRule
	Settings     []QuerySetting
	// Comment is the table COMMENT 'text' (nil when not written).
	Comment *string
}

// TTLRule is one ClickHouse table TTL rule:
// expr [DELETE | TO DISK 'd' | TO VOLUME 'v'] [WHERE cond]
// [GROUP BY keys [SET name = expr, ...]].
type TTLRule struct {
	Expr Expression
	// Action is DELETE, TO DISK or TO VOLUME, or empty.
	Action string
	// Target is the disk or volume name of TO DISK / TO VOLUME.
	Target  string
	Where   Expression
	GroupBy []Expression
	Set     []QuerySetting
}

// FulltextIndexOptions holds the SQL Server key index, optional full-text
// catalog and change tracking policy.
type FulltextIndexOptions struct {
	Key, Catalog   Expression
	ChangeTracking string
	Equals         bool
}

// VectorIndexOptions describes Oracle's graph and partition vector indexes.
type VectorIndexOptions struct {
	Organization string
	Distance     string
	Accuracy     Expression
}

// CreateIndexExtras holds the parts of CREATE INDEX beyond the core. It is
// embedded in CreateIndexStatement.
type CreateIndexExtras struct {
	SQLServer       *SQLServerIndexOptions
	AllColumns      bool                  // BigQuery SEARCH INDEX ON t(ALL COLUMNS)
	UsingBeforeOn   bool                  // MySQL/MariaDB USING method before ON
	Storing         bool                  // BigQuery VECTOR INDEX STORING (columns) uses Include
	IndexType       Expression            // Oracle domain index
	IndexParameters Expression            // optional Oracle domain index PARAMETERS literal
	Fulltext        *FulltextIndexOptions // SQL Server KEY INDEX ... ON ...
	Vector          *VectorIndexOptions   // Oracle vector organization and search settings
	// OrReplace is MariaDB CREATE OR REPLACE INDEX.
	OrReplace bool
	// Kind is the index kind written before INDEX: FULLTEXT, SPATIAL,
	// BITMAP, CLUSTERED or NONCLUSTERED.
	Kind string
	// Concurrently is PostgreSQL CREATE INDEX CONCURRENTLY.
	Concurrently bool
	// Only is PostgreSQL ON ONLY table.
	Only bool
	// Include lists the INCLUDE (cols) columns; IncludeQuotes records the
	// delimiters of each by index (nil when none keeps them).
	Include       []string
	IncludeQuotes []NameQuote
	// Options are the trailing index options (WITH (...), TABLESPACE x,
	// LOCAL, ONLINE, ...).
	Options []TableOption
	// OptionsBeforeWhere is how many Options precede the WHERE predicate
	// (PostgreSQL writes WITH (...) before WHERE, SQL Server after it).
	OptionsBeforeWhere int
	// Partitioning is the Oracle GLOBAL PARTITION BY clause of an index;
	// PartitionDefs are its partitions, or the partitions of an Oracle
	// LOCAL (PARTITION p, ...) list when Partitioning is nil. Both are
	// written after the first OptionsBeforePartitioning options, which end
	// with the LOCAL or GLOBAL flag.
	Partitioning              *PartitionBy
	PartitionDefs             []PartitionDefinition
	OptionsBeforePartitioning int
}

// ViewExtras holds the CREATE VIEW / CREATE MATERIALIZED VIEW forms beyond
// the core. It is embedded in both view statements.
type ViewExtras struct {
	Duality        bool     // Oracle JSON RELATIONAL DUALITY VIEW
	DualityActions []string // root table annotations, in source order
	// OrAlter is SQL Server CREATE OR ALTER VIEW.
	OrAlter bool
	// Modifiers are the words written between CREATE [OR REPLACE] and VIEW,
	// upper-cased: TEMP, SECURE, FORCE, NO FORCE, RECURSIVE.
	Modifiers string
	// OnCluster is the ClickHouse ON CLUSTER name.
	OnCluster string
	// To is the ClickHouse materialized-view target table (TO name);
	// ToQuote records its delimiters when they must be kept.
	To      string
	ToQuote NameQuote
	toDots  NameDots
	// ColumnDefs are typed columns of a ClickHouse materialized view
	// (TO dst (a UInt8) or (a UInt8) ENGINE = ...).
	ColumnDefs []ColumnDef
	// EngineOptions are ENGINE = ... and other storage options of a
	// ClickHouse materialized view; Engine holds the clauses after them.
	EngineOptions []TableOption
	Engine        *TableEngineClauses
	// Populate is ClickHouse POPULATE.
	Populate bool
	// Refresh holds the Oracle materialized-view BUILD / REFRESH words as
	// written, upper-cased (BUILD IMMEDIATE REFRESH FAST ON COMMIT).
	Refresh string
	// ReadOnly is Oracle WITH READ ONLY.
	ReadOnly bool
	// ConstraintName is the CONSTRAINT name of Oracle WITH READ ONLY
	// CONSTRAINT c and WITH CHECK OPTION CONSTRAINT c; ConstraintQuote
	// records its delimiters when they must be kept.
	ConstraintName  string
	ConstraintQuote NameQuote
	// Attributes are the SQL Server view attributes written between the
	// column list and AS (WITH SCHEMABINDING, ENCRYPTION, VIEW_METADATA),
	// upper-cased.
	Attributes []string
	// NoSchemaBinding is Redshift WITH NO SCHEMA BINDING.
	NoSchemaBinding bool
	// Options are the view properties written before AS: Snowflake
	// COMMENT = '...', COPY GRANTS, CHANGE_TRACKING = TRUE and CLUSTER BY.
	Options []TableOption
	// RefreshStart and RefreshNext are the expressions of the Oracle
	// materialized-view clauses REFRESH ... START WITH expr NEXT expr; the
	// other REFRESH words stay in Refresh.
	RefreshStart Expression
	RefreshNext  Expression
	// QuerySettings is the ClickHouse SETTINGS tail after AS query.
	QuerySettings     []QuerySetting
	QueryOutputFormat *ClickHouseStatementFormat
}

// DropExtras holds the DROP forms beyond the core. It is embedded in
// DropStatement.
type DropExtras struct {
	// Temporary is MySQL DROP TEMPORARY TABLE.
	Temporary bool
	// Concurrently is PostgreSQL DROP INDEX CONCURRENTLY.
	Concurrently bool
	// OnTable is the table of MySQL / SQL Server DROP INDEX name ON table;
	// OnTableQuote records its delimiters when they must be kept.
	OnTable      string
	OnTableQuote NameQuote
	onTableDots  NameDots
	// SQLServerIndexes supplies per-index options for DROP INDEX.
	SQLServerIndexes *SQLServerDropIndexes
	// OnCluster is the ClickHouse ON CLUSTER name.
	OnCluster string
	// Purge is Oracle PURGE.
	Purge bool
	// Sync is ClickHouse SYNC.
	Sync    bool
	NoDelay bool // ClickHouse spelling of SYNC
	// PluralTables preserves the MySQL/MariaDB spelling DROP TABLES.
	PluralTables bool
	OutputFormat *ClickHouseStatementFormat
}

// truncateStorageKeywords are the TRUNCATE storage clauses the renderers write.
var truncateStorageKeywords = []string{"DROP STORAGE", "REUSE STORAGE", "DROP ALL STORAGE"}

// TruncateStorageText returns s when it is DROP STORAGE, REUSE STORAGE or
// DROP ALL STORAGE (any case) and "" otherwise.
func TruncateStorageText(s string) string { return keywordOneOf(s, truncateStorageKeywords) }

// tableKindKeywords are the CREATE TABLE kind modifiers the renderers write.
var tableKindKeywords = []string{
	"TEMP", "TEMPORARY", "GLOBAL TEMPORARY", "LOCAL TEMPORARY", "GLOBAL TEMP",
	"LOCAL TEMP", "UNLOGGED", "TRANSIENT", "VOLATILE", "PRIVATE TEMPORARY", "BLOCKCHAIN",
}

// TableKindText returns s when it is a CREATE TABLE kind modifier (TEMP,
// TEMPORARY, GLOBAL TEMPORARY, UNLOGGED, TRANSIENT, ...; any case) and ""
// otherwise.
func TableKindText(s string) string { return keywordOneOf(s, tableKindKeywords) }

// indexKindKeywords are the CREATE INDEX kinds the renderers write.
var indexKindKeywords = []string{
	"SEARCH", "VECTOR",
	"FULLTEXT", "SPATIAL", "BITMAP", "CLUSTERED", "NONCLUSTERED",
	"COLUMNSTORE", "CLUSTERED COLUMNSTORE", "NONCLUSTERED COLUMNSTORE",
	"PRIMARY XML", "XML",
}

// IndexKindText returns s when it is a CREATE INDEX kind (FULLTEXT,
// SPATIAL, BITMAP, CLUSTERED, NONCLUSTERED, [NON]CLUSTERED COLUMNSTORE; any
// case) and "" otherwise.
func IndexKindText(s string) string { return keywordOneOf(s, indexKindKeywords) }

// KeywordWordsText returns s when it is one or more upper-case words
// (letters, digits and '_') separated by single spaces, the shape the
// parser records for view modifiers and Oracle materialized-view BUILD /
// REFRESH clauses, and "" otherwise.
func KeywordWordsText(s string) string {
	if isKeywordWords(s) {
		return s
	}
	return ""
}

// ttlActionKeywords are the TTL rule actions the renderers write.
var ttlActionKeywords = []string{"DELETE", "TO DISK", "TO VOLUME"}

// TTLActionText returns s when it is a TTL rule action (DELETE, TO DISK,
// TO VOLUME; any case) and "" otherwise.
func TTLActionText(s string) string { return keywordOneOf(s, ttlActionKeywords) }

// clonePointKeywords are the Snowflake CLONE time-travel point kinds.
var clonePointKeywords = []string{"TIMESTAMP", "OFFSET", "STATEMENT", "STREAM"}

// isKeywordWords reports whether s is a sequence of upper-case words
// (letters, digits and '_') separated by single spaces.
func isKeywordWords(s string) bool {
	if s == "" || s[0] == ' ' || s[len(s)-1] == ' ' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_':
		case c == ' ' && s[i-1] != ' ':
		default:
			return false
		}
	}
	return true
}

// HasColumnList reports whether the statement is written with a
// parenthesized column list: always, unless it is one of the forms that
// take their columns from elsewhere (OF, LIKE, CLONE, PARTITION OF, AS table,
// AS query) and declares none.
func (c *CreateTableStatement) HasColumnList() bool {
	if c.EmptyColumns || len(c.Columns) > 0 || len(c.Constraints) > 0 || len(c.PeriodDefinitions) > 0 {
		return true
	}
	if c.ClickHouse != nil && (c.ClickHouse.ImplicitSchema || c.ClickHouse.AsFunction != nil) {
		return false
	}
	return c.OfType == "" && c.Like == "" && c.Clone == nil && c.PartitionOf == "" && c.AsTable == "" && c.AsQuery == nil
}

// resetTableOptions releases the expressions held by opts and clears every
// entry, keeping the backing array.
func resetTableOptions(opts []TableOption, mode releaseMode) []TableOption {
	for i := range opts {
		o := &opts[i]
		for j, a := range o.Args {
			releaseExpression(a, mode)
			o.Args[j] = nil
		}
		for j, a := range o.ValueArgs {
			releaseExpression(a, mode)
			o.ValueArgs[j] = nil
		}
		*o = TableOption{Args: o.Args[:0], Sub: o.Sub[:0], ValueArgs: o.ValueArgs[:0]}
	}
	return opts[:0]
}

// releaseEngineClauses releases the expressions of e.
func releaseEngineClauses(e *TableEngineClauses, mode releaseMode) {
	if e == nil {
		return
	}
	releaseExpression(e.PartitionBy, mode)
	releaseExpression(e.PrimaryKey, mode)
	releaseExpression(e.OrderBy, mode)
	releaseExpression(e.SampleBy, mode)
	for i := range e.TTL {
		r := &e.TTL[i]
		releaseExpression(r.Expr, mode)
		releaseExpression(r.Where, mode)
		for _, g := range r.GroupBy {
			releaseExpression(g, mode)
		}
		for _, s := range r.Set {
			releaseExpression(s.Value, mode)
		}
	}
	for _, s := range e.Settings {
		releaseExpression(s.Value, mode)
	}
	if e.StorageOrder != nil {
		for _, key := range e.StorageOrder.Keys {
			releaseExpression(key.Expr, mode)
		}
	}
	*e = TableEngineClauses{}
}

// putExpressions releases every expression of list.
func putExpressions(list []Expression, mode releaseMode) {
	for _, e := range list {
		releaseExpression(e, mode)
	}
}

// resetCreateTableExtras releases the nodes held by x and clears it.
func resetCreateTableExtras(x *CreateTableExtras, mode releaseMode) {
	if x.Tags != nil {
		releaseColumnConstraint(x.Tags, mode)
	}
	releaseExpression(x.ClusterName, mode)
	putExpressions(x.ClusterColumns, mode)
	releaseStatement(x.AsQuery, mode)
	if x.Clone != nil {
		releaseExpression(x.Clone.Point, mode)
	}
	if b := x.PartitionBound; b != nil {
		putExpressions(b.In, mode)
		putExpressions(b.From, mode)
		putExpressions(b.To, mode)
		releaseExpression(b.Modulus, mode)
		releaseExpression(b.Remainder, mode)
	}
	releaseEngineClauses(x.Engine, mode)
	releaseExpression(x.PartitionExpr, mode)
	putExpressions(x.ClusterBy, mode)
	if x.ClickHouse != nil && x.ClickHouse.AsFunction != nil {
		releaseExpression(x.ClickHouse.AsFunction, mode)
	}
	*x = CreateTableExtras{}
}

// resetCreateIndexExtras releases the nodes held by x and clears it,
// keeping the slices' backing arrays.
func resetCreateIndexExtras(x *CreateIndexExtras, mode releaseMode) {
	if x.SQLServer != nil {
		x.SQLServer.release(mode)
	}
	releaseExpression(x.IndexType, mode)
	releaseExpression(x.IndexParameters, mode)
	if x.Fulltext != nil {
		releaseExpression(x.Fulltext.Key, mode)
		releaseExpression(x.Fulltext.Catalog, mode)
	}
	if x.Vector != nil {
		releaseExpression(x.Vector.Accuracy, mode)
	}
	if x.Partitioning != nil || len(x.PartitionDefs) != 0 {
		releaseIndexPartitions(x, mode)
	}
	*x = CreateIndexExtras{
		Include: x.Include[:0],
		Options: resetTableOptions(x.Options, mode),
	}
}

// RefreshInterval is the period between ClickHouse materialized view refreshes.
type RefreshInterval struct {
	Count Expression
	Unit  string
}

// resetViewExtras releases the nodes held by x and clears it.
func resetViewExtras(x *ViewExtras, mode releaseMode) {
	for i := range x.ColumnDefs {
		for j := range x.ColumnDefs[i].Constraints {
			releaseExpression(x.ColumnDefs[i].Constraints[j].Default, mode)
			releaseExpression(x.ColumnDefs[i].Constraints[j].Check, mode)
		}
	}
	resetTableOptions(x.EngineOptions, mode)
	resetTableOptions(x.Options, mode)
	releaseEngineClauses(x.Engine, mode)
	releaseExpression(x.RefreshStart, mode)
	releaseExpression(x.RefreshNext, mode)
	releaseStatementSettings(&x.QuerySettings, mode)
	*x = ViewExtras{}
}

// releasePartitionByExtras releases the expressions added to PartitionBy
// beyond its column list.
func releaseNestedPartitionOptions(def *PartitionDefinition, mode releaseMode) {
	for i := range def.SubPartitions {
		sub := &def.SubPartitions[i]
		if opts, ok := sub.From.(*PartitionOptions); ok {
			releaseExpression(opts, mode)
			sub.From = nil
		}
		releaseNestedPartitionOptions(sub, mode)
	}
}

func releasePartitionByExtras(pb *PartitionBy, mode releaseMode) {
	putExpressions(pb.Expressions, mode)
	releaseExpression(pb.Partitions, mode)
	releaseExpression(pb.Interval, mode)
	if pb.Sub != nil {
		putExpressions(pb.Sub.Expressions, mode)
		releaseExpression(pb.Sub.Partitions, mode)
		pb.Sub = nil
	}
	pb.Expressions = nil
	pb.Partitions = nil
	pb.Interval = nil
	pb.Linear = false
	pb.Automatic = false
}

// appendExprChild appends e to children unless it is nil.
func appendExprChild(children []Node, e Expression) []Node {
	if e != nil {
		children = append(children, e)
	}
	return children
}

// appendExprChildren appends every non-nil expression of list to children.
func appendExprChildren(children []Node, list []Expression) []Node {
	for _, e := range list {
		children = appendExprChild(children, e)
	}
	return children
}

// appendTableOptionChildren appends the options that carry expression
// arguments (ENGINE = Distributed(a, b), CLUSTER BY (a, b)).
func appendTableOptionChildren(children []Node, opts []TableOption) []Node {
	for i := range opts {
		if len(opts[i].Args) > 0 || len(opts[i].ValueArgs) > 0 || opts[i].ValueKind == TableOptionCall || opts[i].Form == TableOptionStorage {
			children = append(children, &opts[i])
		}
	}
	return children
}

// appendEngineChildren appends the expressions of the ClickHouse clauses
// that follow ENGINE = ... in source order.
func appendEngineChildren(children []Node, e *TableEngineClauses) []Node {
	if e == nil {
		return children
	}
	children = appendExprChild(children, e.PartitionBy)
	children = appendExprChild(children, e.PrimaryKey)
	children = appendExprChild(children, e.OrderBy)
	children = appendExprChild(children, e.SampleBy)
	for i := range e.TTL {
		r := &e.TTL[i]
		children = appendExprChild(children, r.Expr)
		children = appendExprChild(children, r.Where)
		children = appendExprChildren(children, r.GroupBy)
		for _, s := range r.Set {
			children = appendExprChild(children, s.Value)
		}
	}
	for _, s := range e.Settings {
		children = appendExprChild(children, s.Value)
	}
	if e.StorageOrder != nil {
		children = append(children, e.StorageOrder)
	}
	return children
}

// appendChildren appends the expressions held by the extras: the CLONE
// time-travel point, the partition bound, the BigQuery PARTITION BY and
// CLUSTER BY expressions and the ENGINE clauses.
func (x *CreateTableExtras) appendChildren(children []Node) []Node {
	if x.Blockchain != nil {
		children = append(children, x.Blockchain)
	}
	if x.ClusterName != nil {
		children = append(children, x.ClusterName)
		children = appendExprChildren(children, x.ClusterColumns)
	}
	children = appendExprChild(children, x.PartitionExpr)
	children = appendExprChildren(children, x.ClusterBy)
	if x.Clone != nil {
		children = appendExprChild(children, x.Clone.Point)
	}
	if b := x.PartitionBound; b != nil {
		children = appendExprChildren(children, b.In)
		children = appendExprChildren(children, b.From)
		children = appendExprChildren(children, b.To)
		children = appendExprChild(children, b.Modulus)
		children = appendExprChild(children, b.Remainder)
	}
	if ch := x.ClickHouse; ch != nil {
		if ch.Name != nil {
			children = append(children, ch.Name)
		}
		if ch.AsFunction != nil {
			children = append(children, ch.AsFunction)
		}
	}
	return appendEngineChildren(children, x.Engine)
}
