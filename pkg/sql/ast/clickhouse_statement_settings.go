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

// sql_ddl_objects.go - shared SQL writers for CREATE TABLE heads and tails,
// CREATE INDEX, CREATE [MATERIALIZED] VIEW, DROP and TRUNCATE. The SQL()
// methods and the formatter both use them; DDLStyle carries the
// formatter's keyword casing and nested-node rendering.

package ast

import "bytes"

func writeStatementSettings(buf *bytes.Buffer, settings []QuerySetting, st DDLStyle) {
	if len(settings) != 0 {
		st.writeKw(buf, " SETTINGS ")
		writeDDLSettings(buf, settings, st)
	}
}

func statementSettingsSQL(settings []QuerySetting, st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	writeStatementSettings(buf, settings, st)
	return buf.String()
}

func releaseStatementSettings(settings *[]QuerySetting, mode releaseMode) {
	for _, setting := range *settings {
		releaseExpression(setting.Value, mode)
	}
	*settings = nil
}
