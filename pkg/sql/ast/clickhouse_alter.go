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

// sql_alter.go - shared SQL writer for ALTER TABLE, ALTER ROLE, ALTER POLICY
// and ALTER CONNECTOR. AlterStatement.SQL() and the formatter both use it;
// DDLStyle carries the formatter's keyword casing and clause separator.

package ast

import "bytes"

// ClickHouseAlterFields carries the operands of ClickHouse-specific table actions.
type ClickHouseAlterFields struct {
	Command        ClickHouseAlterCommand
	Column         *ObjectName
	Columns        []ObjectName
	Statistics     []Expression
	Settings       []QuerySetting
	Reset          []ObjectName
	Property       string
	PluralSettings bool
	AllStatistics  bool // ALL instead of Columns
}

type ClickHouseAlterCommand uint8

const (
	CHResetTableSetting ClickHouseAlterCommand = iota
	CHRemoveColumnProperty
	CHModifyColumnSetting
	CHResetColumnSetting
	CHAddStatistics
	CHModifyStatistics
	CHDropStatistics
	CHClearStatistics
	CHMaterializeStatistics
	CHApplyPatches
	CHDropNestedColumn
	CHModifyTableSetting
)

// SQL returns the keywords identifying the action.
func (c ClickHouseAlterCommand) SQL(plural bool) string {
	switch c {
	case CHResetTableSetting:
		return "RESET SETTING"
	case CHModifyTableSetting:
		return "MODIFY SETTING"
	case CHRemoveColumnProperty:
		return "REMOVE"
	case CHModifyColumnSetting:
		if plural {
			return "MODIFY SETTINGS"
		}
		return "MODIFY SETTING"
	case CHResetColumnSetting:
		if plural {
			return "RESET SETTINGS"
		}
		return "RESET SETTING"
	case CHAddStatistics:
		return "ADD STATISTICS"
	case CHModifyStatistics:
		return "MODIFY STATISTICS"
	case CHDropStatistics:
		return "DROP STATISTICS"
	case CHClearStatistics:
		return "CLEAR STATISTICS"
	case CHMaterializeStatistics:
		return "MATERIALIZE STATISTICS"
	case CHApplyPatches:
		return "APPLY PATCHES"
	case CHDropNestedColumn:
		return "DROP COLUMN"
	}
	return ""
}

func ClickHouseRemovableColumnProperty(prop string) string {
	switch prop {
	case "DEFAULT", "MATERIALIZED", "ALIAS", "COMMENT", "CODEC", "TTL", "SETTINGS":
		return prop
	}
	return ""
}

func (x *ClickHouseAlterFields) appendChildren(children []Node) []Node {
	if x.Column != nil {
		children = append(children, x.Column)
	}
	children = appendObjectNodes(children, x.Columns)
	children = appendObjectNodes(children, x.Reset)
	for _, stat := range x.Statistics {
		children = appendExprChild(children, stat)
	}
	return appendSettingValues(children, x.Settings)
}

func (w alterWriter) objectName(name ObjectName) {
	writeQualifiedNameDots(w.buf, name.Name, w.st.nq(name.Quote), name.NameDots())
}

func (w alterWriter) writeClickHouseAlterAction(op *AlterTableOperation) {
	x := op.ClickHouse
	if x == nil {
		return
	}
	if x.Command == CHDropNestedColumn {
		w.kwStr("DROP COLUMN ")
		if op.IfExists {
			w.kwStr("IF EXISTS ")
		}
		if x.Column != nil {
			w.objectName(*x.Column)
		}
		return
	}
	if x.Column != nil {
		w.kwStr("MODIFY COLUMN ")
		if op.IfExists {
			w.kwStr("IF EXISTS ")
		}
		w.objectName(*x.Column)
		w.str(" ")
	}
	w.kwStr(x.Command.SQL(x.PluralSettings))
	if x.Column == nil {
		if op.IfExists {
			w.kwStr(" IF EXISTS")
		} else if op.IfNotExists {
			w.kwStr(" IF NOT EXISTS")
		}
	}
	if property := ClickHouseRemovableColumnProperty(x.Property); property != "" {
		w.str(" ")
		w.kwStr(property)
	}
	if x.AllStatistics {
		w.kwStr(" ALL")
	}
	w.objectNameList(x.Columns)
	w.objectNameList(x.Reset)
	if len(x.Settings) > 0 {
		w.str(" ")
		writeDDLSettings(w.buf, x.Settings, w.st)
	}
	if len(x.Statistics) > 0 {
		w.kwStr(" TYPE ")
		for i, typ := range x.Statistics {
			if i > 0 {
				w.str(", ")
			}
			w.expr(typ)
		}
	}
	w.writeClickHousePartition(op)
}

func (w alterWriter) objectNameList(names []ObjectName) {
	for i, name := range names {
		if i == 0 {
			w.str(" ")
		} else {
			w.str(", ")
		}
		w.objectName(name)
	}
}

// ClickHousePartitionMode distinguishes an expression, ID 'id', and ALL.
type ClickHousePartitionMode uint8

const (
	CHPartitionValue ClickHousePartitionMode = iota
	CHPartitionID
	CHPartitionAll
)

func (w alterWriter) writeClickHousePartition(op *AlterTableOperation) {
	writeClickHousePartitionClause(w.buf, op.PartitionExpr, op.PartitionMode, w.st)
}

// ClickHousePartitionSQL renders a ClickHouse IN PARTITION clause.
func ClickHousePartitionSQL(expr Expression, mode ClickHousePartitionMode, st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	writeClickHousePartitionClause(buf, expr, mode, st)
	return buf.String()
}

func writeClickHousePartitionClause(buf *bytes.Buffer, expr Expression, mode ClickHousePartitionMode, st DDLStyle) {
	switch {
	case mode == CHPartitionAll:
		st.writeKw(buf, " IN PARTITION ALL")
	case expr != nil:
		st.writeKw(buf, " IN PARTITION ")
		if mode == CHPartitionID {
			st.writeKw(buf, "ID ")
		}
		st.writeExpr(buf, expr)
	}
}
