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

import (
	"fmt"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// IndexType represents the indexing method used by an index
type IndexType int

const (
	BTree IndexType = iota
	Hash
)

// String returns the SQL keyword for this index type: "BTREE" or "HASH".
func (t IndexType) String() string {
	switch t {
	case BTree:
		return "BTREE"
	case Hash:
		return "HASH"
	default:
		return "UNKNOWN"
	}
}

// IndexOption represents MySQL index options
type IndexOption struct {
	Type    IndexOptionType
	Using   *IndexType // Used for Using
	Comment string     // Used for Comment
}

// IndexOptionType identifies which kind of index option is represented.
type IndexOptionType int

const (
	// UsingIndex specifies the index access method (e.g. USING BTREE).
	UsingIndex IndexOptionType = iota
	// CommentIndex attaches a comment string to the index.
	CommentIndex
)

// String returns the SQL representation of this index option (e.g. "USING BTREE"
// or "COMMENT 'text'").
func (opt *IndexOption) String() string {
	switch opt.Type {
	case UsingIndex:
		return fmt.Sprintf("USING %s", opt.Using)
	case CommentIndex:
		return fmt.Sprintf("COMMENT '%s'", opt.Comment)
	default:
		return ""
	}
}

// NullsDistinctOption represents Postgres unique index nulls handling
type NullsDistinctOption int

const (
	NullsDistinctNone NullsDistinctOption = iota
	NullsDistinct
	NullsNotDistinct
)

// String returns the SQL keyword phrase for this nulls-distinct option:
// "NULLS DISTINCT", "NULLS NOT DISTINCT", or an empty string for the default.
func (opt NullsDistinctOption) String() string {
	switch opt {
	case NullsDistinct:
		return "NULLS DISTINCT"
	case NullsNotDistinct:
		return "NULLS NOT DISTINCT"
	default:
		return ""
	}
}

// AlterStatement represents an ALTER statement
type AlterStatement struct {
	Type      AlterType
	Name      string // Name of the object being altered
	Operation AlterOperation

	// The fields below describe ALTER TABLE statements beyond the single
	// unqualified-name, single-action form; see alter_ext.go.

	// IfExists is true for ALTER TABLE IF EXISTS name.
	IfExists bool
	// Only is true for ALTER TABLE ONLY name (PostgreSQL).
	Only bool
	// InheritStar records the explicit descendant marker after the name.
	InheritStar bool
	// Modifiers are the words written between ALTER and TABLE, upper-cased
	// (MariaDB ONLINE / IGNORE).
	Modifiers []string
	// OnCluster is the ClickHouse ON CLUSTER target as written (identifier or
	// quoted string); empty when absent.
	OnCluster string
	// Operations lists every comma-separated action in source order.
	// Operation is the first of them (kept for compatibility); Operations is
	// nil for statements that have a single non-table operation.
	Operations []AlterOperation
	// NameQuote records the delimiters of Name when they must be kept
	// (see NameQuote).
	NameQuote NameQuote
	nameDots  NameDots
	// Wait is the MariaDB lock-wait clause written after the table name:
	// "WAIT n" (n decimal digits) or "NOWAIT"; empty when absent.
	Wait string
	// Settings holds ClickHouse ALTER TABLE trailing SETTINGS.
	Settings     []QuerySetting
	OutputFormat *ClickHouseStatementFormat
}

func (a *AlterStatement) statementNode() {}

// TokenLiteral implements Node and returns "ALTER".
func (a AlterStatement) TokenLiteral() string { return "ALTER" }

// Children implements Node and returns the alter operation as a single child,
// or nil if no operation is set.
func (a AlterStatement) Children() []Node {
	if len(a.Operations) > 0 {
		children := make([]Node, len(a.Operations))
		for i, op := range a.Operations {
			children[i] = op
		}
		return appendSettingValues(children, a.Settings)
	}
	var children []Node
	if a.Operation != nil {
		children = append(children, a.Operation)
	}
	return appendSettingValues(children, a.Settings)
}

// AlterType represents the type of object being altered
type AlterType int

const (
	AlterTypeTable AlterType = iota
	AlterTypeRole
	AlterTypePolicy
	AlterTypeConnector
)

// AlterOperation represents the operation to be performed
type AlterOperation interface {
	Node
	alterOperationNode()
}

// AlterTableOperation represents operations that can be performed on a table
type AlterTableOperation struct {
	MorePartitions []ExternalPartition
	Conjunction    string // Redshift RLS conjunction type (AND or OR)
	ForDatashares  bool
	// OfType is the composite type in the PostgreSQL OF action.
	OfType           *ObjectName
	Encoding         string // Redshift ALTER COLUMN ... ENCODE
	RedshiftLayout   *RedshiftLayoutChange
	PartitionValues  []Expression // Redshift external table partition assignments
	Location         string       // LOCATION of an external partition
	Type             AlterTableOpType
	ColumnKeyword    bool                  // Used for AddColumn
	IfNotExists      bool                  // Used for AddColumn, AddPartition
	IfExists         bool                  // Used for DropColumn, DropConstraint, DropPartition
	ColumnDef        *ColumnDef            // Used for AddColumn
	ColumnPosition   *ColumnPosition       // Used for AddColumn, ChangeColumn, ModifyColumn
	Constraint       *TableConstraint      // Used for AddConstraint
	ProjectionName   *Ident                // Used for AddProjection, DropProjection
	ProjectionSelect *Select               // Used for AddProjection
	PartitionName    *Ident                // Used for MaterializeProjection, ClearProjection
	OldColumnName    *Ident                // Used for RenameColumn
	NewColumnName    *Ident                // Used for RenameColumn
	TableName        ObjectName            // Used for RenameTable
	NewTableName     ObjectName            // Used for RenameTable
	OldPartitions    []*Expression         // Used for RenamePartitions
	NewPartitions    []*Expression         // Used for RenamePartitions
	Partitions       []*Partition          // Used for AddPartitions
	DropBehavior     DropBehavior          // Used for DropColumn, DropConstraint
	ConstraintName   *Ident                // Used for DropConstraint
	OldName          *Ident                // Used for RenameConstraint
	NewName          *Ident                // Used for RenameConstraint
	ColumnName       *Ident                // Used for AlterColumn
	AlterColumnOp    *AlterColumnOperation // Used for AlterColumn
	CascadeDrops     bool                  // Used for DropColumn, DropConstraint

	// Extended ALTER TABLE action fields (see alter_ext.go).
	SQLServer *SQLServerAlterTableOptions

	// Modifier is a phrase written before the action: WITH CHECK or
	// WITH NOCHECK (SQL Server), upper-cased.
	Modifier string
	// NoColumnKeyword is true when the action was written without the
	// optional COLUMN keyword (ADD c INT, DROP c, RENAME a TO b).
	NoColumnKeyword bool
	// ColumnDefs holds every column definition of a multi-column ADD or
	// MODIFY (SQL Server ADD a INT, b INT; Oracle ADD (a INT, b INT)); it is
	// nil for a single column. ColumnDef is its first element.
	ColumnDefs []*ColumnDef
	// AddedConstraints are the table constraints and indexes within ADD (...).
	AddedConstraints []TableConstraint
	// NoComma records an action appended without a comma (such as REMOVE
	// PARTITIONING after ADD COLUMN).
	NoComma bool
	// RenameEquals preserves ALTER TABLE ... RENAME = name.
	RenameEquals bool
	// TableOption is the typed option of a SetTableOption action.
	TableOption *TableOption
	// Period is the PERIOD FOR SYSTEM_TIME (start, end) that ends a SQL
	// Server ADD list (ADD vf ..., vt ..., PERIOD FOR SYSTEM_TIME (vf, vt));
	// nil when absent.
	Period *PeriodDefinition
	// Parenthesized is true when the column definitions are wrapped in
	// parentheses (Oracle / MySQL ADD (...), MODIFY (...)).
	Parenthesized    bool
	DropContinuation bool // SQL Server COLUMN or CONSTRAINT after a comma in DROP
	// ExtraNames are the further names of DROP COLUMN a, b (SQL Server).
	ExtraNames []*Ident
	// Restrict is true when DROP ... ended in RESTRICT.
	Restrict bool
	// BareConstraint is true when AddConstraint was written without the
	// CONSTRAINT keyword (ADD PRIMARY KEY (id)).
	BareConstraint bool
	// ConstraintKind is the kind of constraint dropped: "" (CONSTRAINT),
	// "PRIMARY KEY", "FOREIGN KEY" or "CHECK".
	ConstraintKind string
	// Clustering is CLUSTERED or NONCLUSTERED after PRIMARY KEY / UNIQUE
	// (SQL Server).
	Clustering string
	// ConstraintSuffix is text following an added constraint as written
	// (NOT VALID, DEFERRABLE, NOT ENFORCED, ...).
	ConstraintSuffix string
	// IndexKind is UNIQUE, FULLTEXT or SPATIAL for AddIndex.
	IndexKind string
	// IndexKeyword is INDEX or KEY for AddIndex and DropIndex.
	IndexKeyword string
	// IndexName names the index of AddIndex and DropIndex.
	IndexName string
	// IndexNameQuote records the delimiters of IndexName (see NameQuote).
	IndexNameQuote NameQuote
	// Keyword and Text hold an AlterTableOther action: the leading keyword
	// phrase and the remainder as written. They also carry the keyword
	// spelling of an AlterColumnSetDataType (TYPE, SET DATA TYPE) and the
	// content of an AlterColumnOther sub-action.
	Keyword string
	Text    string
	// DefaultValue is the expression of ALTER COLUMN ... SET DEFAULT or SET DEFAULT COLLATE.
	DefaultValue Expression
	// DataType and Using are the new type and USING expression of
	// ALTER COLUMN ... [SET DATA] TYPE.
	DataType string
	Using    Expression
	// Collate is the COLLATE collation of ALTER COLUMN ... [SET DATA] TYPE t
	// COLLATE c (PostgreSQL); CollateQuote records its delimiters (see
	// NameQuote), which PostgreSQL needs to keep (COLLATE "C").
	Collate      string
	CollateQuote NameQuote
	collateDots  NameDots
	// Assignments, PartitionExpr and Where describe a ClickHouse UPDATE or
	// DELETE mutation.
	Assignments   []UpdateExpression
	PartitionExpr Expression
	Where         Expression
	PartitionMode ClickHousePartitionMode
	ClickHouse    *ClickHouseAlterFields
	ActionParens  bool // ClickHouse parenthesized ALTER TABLE action

	// Structured MySQL partition actions; Keyword identifies the action.
	Partitioning         *PartitionBy
	PartitionDefinitions []PartitionDefinition
	PartitionNames       []*Ident
	// PartitionAll is true when the action names ALL partitions.
	PartitionAll bool
	// PartitionCount is n of COALESCE PARTITION n and ADD PARTITION
	// PARTITIONS n.
	PartitionCount Expression
	// ExchangeTable and Validation describe EXCHANGE PARTITION p WITH TABLE
	// t [WITH | WITHOUT VALIDATION]; Validation is "", "WITH" or "WITHOUT".
	ExchangeTable ObjectName
	Validation    string

	// Oracle holds INMEMORY or FLASHBACK ARCHIVE options.
	Oracle *OracleTableAlteration

	// Unchecked is set by the parser when the action is kept as written, in
	// whole or in part (Text, ConstraintSuffix), and matched none of the
	// action forms it knows. See AST.UncheckedStatements.
	Unchecked bool

	// Pos is the source position of the action's first word (zero when
	// built by code).
	Pos models.Location
}

func (a *AlterTableOperation) alterOperationNode() {}

// TokenLiteral implements Node and returns "ALTER TABLE".
func (a AlterTableOperation) TokenLiteral() string { return "ALTER TABLE" }

// Children implements Node and returns the child nodes involved in this
// ALTER TABLE operation: the column definition, constraint, projection select,
// and/or alter column operation, depending on the operation type.
func (a AlterTableOperation) Children() []Node {
	var children []Node
	if a.ColumnDef != nil {
		children = append(children, a.ColumnDef)
	}
	if len(a.ColumnDefs) > 1 {
		for _, c := range a.ColumnDefs[1:] {
			children = append(children, c)
		}
	}
	if a.Constraint != nil {
		children = append(children, a.Constraint)
	}
	for i := range a.AddedConstraints {
		children = append(children, &a.AddedConstraints[i])
	}
	if a.TableOption != nil {
		children = append(children, a.TableOption)
	}
	if a.Period != nil {
		children = append(children, a.Period)
	}
	if a.ProjectionSelect != nil {
		children = append(children, a.ProjectionSelect)
	}
	if a.AlterColumnOp != nil {
		children = append(children, a.AlterColumnOp)
	}
	if a.OfType != nil {
		children = append(children, a.OfType)
	}
	children = append(children, a.extChildren()...)
	return children
}

// AlterTableOpType represents the type of table alteration
type AlterTableOpType int

const (
	AddConstraint AlterTableOpType = iota
	AddColumn
	AddProjection
	AlterColumn
	ChangeColumn
	ClearProjection
	DropColumn
	DropConstraint
	DropPartition
	DropProjection
	MaterializeProjection
	ModifyColumn
	RenameColumn
	RenameConstraint
	RenamePartitions
	RenameTable
	// AddIndex is ADD [UNIQUE|FULLTEXT|SPATIAL] INDEX|KEY name ... (MySQL,
	// MariaDB, ClickHouse).
	AddIndex
	// DropIndex is DROP INDEX|KEY [IF EXISTS] name.
	DropIndex
	// AlterTableOther is an action kept as a leading keyword phrase
	// (AlterTableOperation.Keyword) and the text that follows it as written
	// (AlterTableOperation.Text): ENABLE ROW LEVEL SECURITY, OWNER TO x,
	// ENGINE=InnoDB, SWAP WITH t, ClickHouse partition operations, ...
	AlterTableOther
	// UpdateMutation is the ClickHouse UPDATE col = expr [, ...] WHERE cond.
	UpdateMutation
	// DeleteMutation is the ClickHouse DELETE [IN PARTITION p] WHERE cond.
	DeleteMutation
	// AlterPartitioning is a structured MySQL partition action.
	AlterPartitioning
	AddExternalPartition
	SetDefaultCollate // BigQuery SET DEFAULT COLLATE string
	// RenamePartition is Oracle RENAME {PARTITION | SUBPARTITION} name or
	// FOR (values), TO NewName. Keyword holds PARTITION or SUBPARTITION.
	RenamePartition
	AlterInMemory         // Oracle INMEMORY or NO INMEMORY
	AlterFlashbackArchive // Oracle FLASHBACK ARCHIVE or NO FLASHBACK ARCHIVE
	ClickHouseAlterTable  // action described by ClickHouseAlterFields
	AlterTableOf          // PostgreSQL OF composite_type
	AlterTableNotOf       // PostgreSQL NOT OF
	SetTableOption        // MySQL/MariaDB table option
	// SetConstraintChecking is SQL Server CHECK or NOCHECK CONSTRAINT.
	SetConstraintChecking
	DropExternalPartition
	RedshiftAlterDistStyle
	RedshiftAlterDistKey
	RedshiftAlterSortKey
)

// RoleOption represents an option in ROLE statement
type RoleOption struct {
	Name  string
	Type  RoleOptionType
	Value any // Can be bool or Expression depending on Type
}

// RoleOptionType identifies which role attribute is being set.
type RoleOptionType int

const (
	// BypassRLS controls whether the role bypasses row-level security policies.
	BypassRLS RoleOptionType = iota
	// ConnectionLimit sets the maximum number of concurrent connections for the role.
	ConnectionLimit
	// CreateDB allows or prevents the role from creating new databases.
	CreateDB
	// CreateRole allows or prevents the role from creating new roles.
	CreateRole
	// Inherit controls whether the role inherits privileges of roles it is a member of.
	Inherit
	// Login allows or prevents the role from logging in.
	Login
	// Password sets the password for the role.
	Password
	// Replication controls whether the role can initiate streaming replication.
	Replication
	// SuperUser grants or revokes superuser privileges.
	SuperUser
	// ValidUntil sets the date and time after which the role's password is no longer valid.
	ValidUntil
)

// String returns the SQL keyword phrase for this role option (e.g. "SUPERUSER",
// "NOSUPERUSER", "LOGIN", "CONNECTION LIMIT 10", "PASSWORD NULL", etc.).
func (opt *RoleOption) String() string {
	switch opt.Type {
	case BypassRLS:
		if b, ok := opt.Value.(bool); ok && b {
			return "BYPASSRLS"
		}
		return "NOBYPASSRLS"
	case ConnectionLimit:
		return fmt.Sprintf("CONNECTION LIMIT %v", opt.Value)
	case CreateDB:
		if b, ok := opt.Value.(bool); ok && b {
			return "CREATEDB"
		}
		return "NOCREATEDB"
	case CreateRole:
		if b, ok := opt.Value.(bool); ok && b {
			return "CREATEROLE"
		}
		return "NOCREATEROLE"
	case Inherit:
		if b, ok := opt.Value.(bool); ok && b {
			return "INHERIT"
		}
		return "NOINHERIT"
	case Login:
		if b, ok := opt.Value.(bool); ok && b {
			return "LOGIN"
		}
		return "NOLOGIN"
	case Password:
		if opt.Value == nil {
			return "PASSWORD NULL"
		}
		return fmt.Sprintf("PASSWORD %v", opt.Value)
	case Replication:
		if b, ok := opt.Value.(bool); ok && b {
			return "REPLICATION"
		}
		return "NOREPLICATION"
	case SuperUser:
		if b, ok := opt.Value.(bool); ok && b {
			return "SUPERUSER"
		}
		return "NOSUPERUSER"
	case ValidUntil:
		return fmt.Sprintf("VALID UNTIL %v", opt.Value)
	default:
		return ""
	}
}

// AlterRoleOperation represents operations that can be performed on a role
type AlterRoleOperation struct {
	Type    AlterRoleOpType
	NewName string
	// NewNameQuote records the delimiters of NewName (see NameQuote).
	NewNameQuote NameQuote
	Options      []RoleOption
	MemberName   string
	// MemberNameQuote records the delimiters of MemberName.
	MemberNameQuote NameQuote
	ConfigName      string
	ConfigValue     Expression
	InDatabase      string
	ClickHouse      *ClickHouseAlterRoleOptions
}

func (a *AlterRoleOperation) alterOperationNode() {}

// TokenLiteral implements Node and returns "ALTER ROLE".
func (a AlterRoleOperation) TokenLiteral() string { return "ALTER ROLE" }

// Children implements Node and returns the ConfigValue expression as a child,
// or nil if no config value is set.
func (a AlterRoleOperation) Children() []Node {
	var children []Node
	if a.ConfigValue != nil {
		children = append(children, a.ConfigValue)
	}
	if a.ClickHouse != nil {
		children = a.ClickHouse.appendChildren(children)
	}
	return children
}

// AlterRoleOpType represents the type of role alteration
type AlterRoleOpType int

const (
	RenameRole AlterRoleOpType = iota
	AddMember
	DropMember
	SetConfig
	ResetConfig
	WithOptions
	AlterClickHouseRole
)

// AlterPolicyOperation represents operations that can be performed on a policy
type AlterPolicyOperation struct {
	Type AlterPolicyOpType
	// Table is the table the policy is on (ALTER POLICY name ON table).
	Table string
	// TableQuote records the delimiters of Table (see NameQuote).
	TableQuote NameQuote
	tableDots  NameDots
	NewName    string
	// NewNameQuote records the delimiters of NewName.
	NewNameQuote NameQuote
	To           []string
	// ToQuotes records the delimiters of To, by index; nil when no name needs
	// them.
	ToQuotes  []NameQuote
	Using     Expression
	WithCheck Expression
}

func (a *AlterPolicyOperation) alterOperationNode() {}

// TokenLiteral implements Node and returns "ALTER POLICY".
func (a AlterPolicyOperation) TokenLiteral() string { return "ALTER POLICY" }

// Children implements Node and returns the USING and WITH CHECK expressions
// as child nodes (any nil expressions are omitted).
func (a AlterPolicyOperation) Children() []Node {
	var children []Node
	if a.Using != nil {
		children = append(children, a.Using)
	}
	if a.WithCheck != nil {
		children = append(children, a.WithCheck)
	}
	return children
}

// AlterPolicyOpType represents the type of policy alteration
type AlterPolicyOpType int

const (
	RenamePolicy AlterPolicyOpType = iota
	ModifyPolicy
)

// AlterConnectorOperation represents operations that can be performed on a connector
type AlterConnectorOperation struct {
	Properties map[string]string
	URL        string
	Owner      *AlterConnectorOwner
}

func (a *AlterConnectorOperation) alterOperationNode() {}

// TokenLiteral implements Node and returns "ALTER CONNECTOR".
func (a AlterConnectorOperation) TokenLiteral() string { return "ALTER CONNECTOR" }

// Children implements Node and returns nil - AlterConnectorOperation has no child nodes.
func (a AlterConnectorOperation) Children() []Node { return nil }

// AlterConnectorOwner represents the new owner of a connector
type AlterConnectorOwner struct {
	IsUser bool
	Name   string
	// NameQuote records the delimiters of Name (see NameQuote).
	NameQuote NameQuote
}
