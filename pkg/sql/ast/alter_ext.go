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

// Sub-actions of ALTER COLUMN beyond SET/DROP DEFAULT and SET/DROP NOT NULL.
// They continue the AlterColumnOperation sequence declared in types.go.
const (
	// AlterColumnSetDataType is [SET DATA] TYPE t [USING expr]; the spelling is
	// kept in AlterTableOperation.Keyword.
	AlterColumnSetDataType AlterColumnOperation = iota + 100
	// AlterColumnOther is any other sub-action (SET MASKING POLICY p,
	// SET STATISTICS n, DROP IDENTITY, ...), kept as AlterTableOperation.Keyword
	// and AlterTableOperation.Text.
	AlterColumnOther
	AlterColumnSetVisible
	AlterColumnSetInvisible
	// AlterColumnSQLServerProperty is ADD or DROP MASKED, SPARSE or ROWGUIDCOL.
	AlterColumnSQLServerProperty
)

// extChildren returns the expression children contributed by the extended
// ALTER TABLE fields.
func (a *AlterTableOperation) extChildren() []Node {
	var children []Node
	if a.SQLServer != nil && a.SQLServer.Mask != nil {
		children = append(children, a.SQLServer.Mask)
	}
	if a.Type == SetConstraintChecking {
		for _, name := range a.ExtraNames {
			children = append(children, name)
		}
	}
	if a.DefaultValue != nil {
		children = append(children, a.DefaultValue)
	}
	if a.Using != nil {
		children = append(children, a.Using)
	}
	for i := range a.Assignments {
		children = append(children, &a.Assignments[i])
	}
	if a.PartitionExpr != nil {
		children = append(children, a.PartitionExpr)
	}
	if a.Where != nil {
		children = append(children, a.Where)
	}
	if a.Partitioning != nil {
		children = append(children, a.Partitioning)
	}
	for i := range a.PartitionDefinitions {
		children = append(children, &a.PartitionDefinitions[i])
	}
	if a.Type == RenamePartition {
		if a.OldName != nil {
			children = append(children, a.OldName)
		}
		if a.NewName != nil {
			children = append(children, a.NewName)
		}
	}
	for _, name := range a.PartitionNames {
		children = append(children, name)
	}
	if a.PartitionCount != nil {
		children = append(children, a.PartitionCount)
	}
	for _, v := range a.PartitionValues {
		children = append(children, v)
	}
	for _, part := range a.MorePartitions {
		for _, v := range part.Values {
			children = append(children, v)
		}
	}
	if a.Oracle != nil {
		children = append(children, a.Oracle)
	}
	if a.ColumnPosition != nil && a.ColumnPosition.AfterPath != nil {
		children = append(children, a.ColumnPosition.AfterPath)
	}
	if x := a.ClickHouse; x != nil {
		children = x.appendChildren(children)
	}
	if a.RedshiftLayout != nil {
		children = append(children, a.RedshiftLayout)
	}
	return children
}
