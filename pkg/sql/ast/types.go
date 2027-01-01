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

// ColumnPosition represents the position of a column in a table
type ColumnPosition struct {
	First     bool
	After     *Ident
	AfterPath *ObjectName // ClickHouse AFTER Nested.column
	Position  int
}

// Partition represents table partitioning information
type Partition struct {
	Name    string
	Columns []*Ident
}

// DropBehavior specifies the behavior when dropping objects
type DropBehavior int

const (
	DropCascade DropBehavior = iota
	DropRestrict
)

// AlterColumnOperation represents operations that can be performed on columns
type AlterColumnOperation int

const (
	AlterColumnSetDefault AlterColumnOperation = iota
	AlterColumnDropDefault
	AlterColumnSetNotNull
	AlterColumnDropNotNull
)

// Children implements Node and returns nil - AlterColumnOperation has no child nodes.
func (a *AlterColumnOperation) Children() []Node { return nil }

// TokenLiteral implements Node and returns the SQL keyword phrase for this
// ALTER COLUMN operation (e.g. "SET DEFAULT", "DROP NOT NULL").
func (a *AlterColumnOperation) TokenLiteral() string {
	switch *a {
	case AlterColumnSetDefault:
		return "SET DEFAULT"
	case AlterColumnDropDefault:
		return "DROP DEFAULT"
	case AlterColumnSetNotNull:
		return "SET NOT NULL"
	case AlterColumnDropNotNull:
		return "DROP NOT NULL"
	case AlterColumnSetDataType:
		return "SET DATA TYPE"
	case AlterColumnSetVisible:
		return "SET VISIBLE"
	case AlterColumnSetInvisible:
		return "SET INVISIBLE"
	case AlterColumnOther, AlterColumnSQLServerProperty:
		return "ALTER COLUMN"
	default:
		return "UNKNOWN"
	}
}

// HiveDistributionStyle represents Hive-specific distribution styles
type HiveDistributionStyle int

const (
	HiveDistributionNone HiveDistributionStyle = iota
	HiveDistributionHash
	HiveDistributionRandom
)

// HiveFormat represents Hive-specific storage formats
type HiveFormat int

const (
	HiveFormatNone HiveFormat = iota
	HiveFormatORC
	HiveFormatParquet
	HiveFormatAvro
)

// SqlOption represents SQL-specific options
type SqlOption struct {
	Name  string
	Value string
}

// FileFormat represents file format specifications
type FileFormat int

const (
	FileFormatNone FileFormat = iota
	FileFormatCSV
	FileFormatJSON
	FileFormatParquet
)

// Query represents a SQL query
type Query struct {
	Text string
}

// TokenLiteral implements Node and returns "QUERY".
func (q *Query) TokenLiteral() string { return "QUERY" }

// Children implements Node and returns nil - Query has no child nodes.
func (q *Query) Children() []Node { return nil }

// Setting represents a SET clause in an UPDATE statement
type Setting struct {
	Column *Ident
	Value  Expression
}

// Ident represents an identifier in SQL (table name, column name, etc.)
type Ident struct {
	Name string
	// Quote records the delimiters of Name when they must be kept (see
	// NameQuote).
	Quote NameQuote
}

func (i *Ident) String() string { return i.Name }

// Make Ident implement Expression interface
func (*Ident) expressionNode() {}

// TokenLiteral implements Node and returns the identifier name.
func (i *Ident) TokenLiteral() string { return i.Name }

// Children implements Node and returns nil - Ident has no child nodes.
func (i *Ident) Children() []Node { return nil }

// InputFormatClause represents the format specification for input data
type InputFormatClause struct {
	Format  string
	Options map[string]string
}

// TableEngine represents the storage engine for a table
type TableEngine string

// CommentDef represents a comment on a database object
type CommentDef struct {
	Text string
}

// TokenLiteral implements Node and returns "COMMENT".
func (c *CommentDef) TokenLiteral() string { return "COMMENT" }

// Children implements Node and returns nil - CommentDef has no child nodes.
func (c *CommentDef) Children() []Node { return nil }

// OnCommit represents the ON COMMIT behavior for temporary tables
type OnCommit int

const (
	OnCommitNone OnCommit = iota
	OnCommitDelete
	OnCommitPreserve
)

// Expr represents a SQL expression
type Expr interface {
	Node
	exprNode()
}

// OneOrManyWithParens represents a list of items enclosed in parentheses
type OneOrManyWithParens[T any] struct {
	Items []T
}

// TokenLiteral implements Node and returns "(" to represent the opening
// parenthesis of the parenthesized list.
func (o *OneOrManyWithParens[T]) TokenLiteral() string { return "(" }

// Children implements Node and returns all items as Node values (items that
// do not implement Node are represented as nil slots).
func (o *OneOrManyWithParens[T]) Children() []Node {
	nodes := make([]Node, len(o.Items))
	for i, item := range o.Items {
		if node, ok := any(item).(Node); ok {
			nodes[i] = node
		}
	}
	return nodes
}

// WrappedCollection represents a collection of items with optional wrapper
type WrappedCollection[T any] struct {
	Items   []T
	Wrapper string
}

// TokenLiteral implements Node and returns the wrapper keyword (e.g. the SQL
// keyword that introduces the collection).
func (w *WrappedCollection[T]) TokenLiteral() string { return w.Wrapper }

// Children implements Node and returns all items as Node values (items that
// do not implement Node are represented as nil slots).
func (w *WrappedCollection[T]) Children() []Node {
	nodes := make([]Node, len(w.Items))
	for i, item := range w.Items {
		if node, ok := any(item).(Node); ok {
			nodes[i] = node
		}
	}
	return nodes
}

// ClusteredBy represents CLUSTERED BY clause
type ClusteredBy struct {
	Columns []Node
	Buckets int
}

// TokenLiteral implements Node and returns "CLUSTERED BY".
func (c *ClusteredBy) TokenLiteral() string { return "CLUSTERED BY" }

// Children implements Node and returns the columns used in the CLUSTERED BY clause.
func (c *ClusteredBy) Children() []Node { return c.Columns }

// RowAccessPolicy represents row-level access policy
type RowAccessPolicy struct {
	Name    string
	Filter  Expr
	Enabled bool
}

// TokenLiteral implements Node and returns "ROW ACCESS POLICY".
func (r *RowAccessPolicy) TokenLiteral() string { return "ROW ACCESS POLICY" }

// Children implements Node and returns the filter expression if present, or nil.
func (r *RowAccessPolicy) Children() []Node {
	if r.Filter != nil {
		return []Node{r.Filter}
	}
	return nil
}

// Tag represents a key-value metadata tag
type Tag struct {
	Key   string
	Value string
}

// StorageSerializationPolicy represents storage serialization policy
type StorageSerializationPolicy int

const (
	StorageSerializationNone StorageSerializationPolicy = iota
	StorageSerializationJSON
	StorageSerializationAvro
)

// StatementVariant represents a specific type of SQL statement
type StatementVariant interface {
	Node
	statementNode()
}

// StatementImpl represents a concrete implementation of a SQL statement
type StatementImpl struct {
	Variant StatementVariant
}

// TokenLiteral implements Node by delegating to the wrapped StatementVariant.
func (s *StatementImpl) TokenLiteral() string { return s.Variant.TokenLiteral() }

// Children implements Node and returns the wrapped StatementVariant as a single child.
// Returns nil if the Variant field has not been set.
func (s *StatementImpl) Children() []Node {
	if s.Variant == nil {
		return nil
	}
	return []Node{s.Variant}
}

func (s *StatementImpl) statementNode() {}

// CreateTable represents a CREATE TABLE statement
type CreateTable struct {
	Name                  ObjectName
	Columns               []ColumnDef
	Constraints           []TableConstraint
	Options               *[]SqlOption
	IfNotExists           bool
	Temporary             bool
	External              bool
	Stored                bool
	Transient             bool
	OrReplace             bool
	Global                *bool
	Volatile              bool
	Iceberg               bool
	HiveDistribution      HiveDistributionStyle
	HiveFormats           *HiveFormat
	TableProperties       []SqlOption
	WithOptions           []SqlOption
	FileFormat            *FileFormat
	Location              *string
	Query                 *Query
	WithoutRowID          bool
	Like                  *ObjectName
	Clone                 *ObjectName
	Engine                *TableEngine
	Comment               *CommentDef
	AutoIncrementOffset   *uint32
	DefaultCharset        *string
	Collation             *string
	OnCommit              *OnCommit
	OnCluster             *Ident
	PrimaryKey            *Expr
	OrderBy               *OneOrManyWithParens[Expr]
	PartitionBy           *Expr
	ClusterBy             *WrappedCollection[[]Ident]
	ClusteredBy           *ClusteredBy
	Strict                bool
	CopyGrants            bool
	EnableSchemaEvolution *bool
	ChangeTracking        *bool
	DataRetentionDays     *uint64
	MaxDataExtensionDays  *uint64
	DefaultDDLCollation   *string
	AggregationPolicy     *ObjectName
	RowAccessPolicy       *RowAccessPolicy
	Tags                  *[]Tag
	BaseLocation          *string
	ExternalVolume        *string
	Catalog               *string
	CatalogSync           *string
	SerializationPolicy   *StorageSerializationPolicy
}

func (*CreateTable) statementNode() {}

// Children implements Node and returns all child nodes: the table name, column
// definitions, constraints, optional subquery, LIKE/CLONE targets, comment, and
// CLUSTERED BY / ROW ACCESS POLICY clauses. Name, Columns and Constraints are
// returned as pointers into c, so edits made through Walk/Inspect reach the
// statement (#617).
func (c *CreateTable) Children() []Node {
	nodes := []Node{&c.Name}
	for i := range c.Columns {
		nodes = append(nodes, &c.Columns[i])
	}
	for i := range c.Constraints {
		nodes = append(nodes, &c.Constraints[i])
	}
	if c.Query != nil {
		nodes = append(nodes, c.Query)
	}
	if c.Like != nil {
		nodes = append(nodes, c.Like)
	}
	if c.Clone != nil {
		nodes = append(nodes, c.Clone)
	}
	if c.Comment != nil {
		nodes = append(nodes, c.Comment)
	}
	if c.ClusteredBy != nil {
		nodes = append(nodes, c.ClusteredBy)
	}
	if c.RowAccessPolicy != nil {
		nodes = append(nodes, c.RowAccessPolicy)
	}
	return nodes
}

// TokenLiteral implements Node and returns "CREATE TABLE".
func (c *CreateTable) TokenLiteral() string { return "CREATE TABLE" }
