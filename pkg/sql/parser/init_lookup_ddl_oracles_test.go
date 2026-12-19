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

package parser

// Frozen copies of the DESCRIBE (mysql.go) and DDL (ddl_objects.go) word maps.

// oldDescribeObjectKinds is the former describeObjectKinds map of mysql.go.
func oldDescribeObjectKinds() map[string][]string {
	return map[string][]string{
		"TABLE": nil, "VIEW": nil, "DATABASE": nil, "SCHEMA": nil, "STAGE": nil,
		"STREAM": nil, "TASK": nil, "PIPE": nil, "FUNCTION": nil, "PROCEDURE": nil,
		"WAREHOUSE": nil,
	}
}

// oldDescribeSnowflakeKinds is the former describeSnowflakeKinds map of mysql.go.
func oldDescribeSnowflakeKinds() map[string][]string {
	return map[string][]string{
		"USER": nil, "ROLE": nil, "SHARE": nil, "SEQUENCE": nil, "ALERT": nil,
		"SECRET": nil, "STREAMLIT": nil, "NOTEBOOK": nil, "SERVICE": nil, "TAG": nil,
		"CONNECTION": nil, "DATASET": nil, "INTEGRATION": nil, "ACCOUNT": nil,
		"FILE":         {"FORMAT"},
		"STORAGE":      {"INTEGRATION"},
		"API":          {"INTEGRATION"},
		"NOTIFICATION": {"INTEGRATION"},
		"SECURITY":     {"INTEGRATION"},
		"CATALOG":      {"INTEGRATION"},
		"EXTERNAL":     {"TABLE", "VOLUME", "FUNCTION"},
		"DYNAMIC":      {"TABLE"},
		"EVENT":        {"TABLE"},
		"HYBRID":       {"TABLE"},
		"ICEBERG":      {"TABLE"},
		"MATERIALIZED": {"VIEW"},
		"SEMANTIC":     {"VIEW"},
		"NETWORK":      {"POLICY", "RULE"},
		"PASSWORD":     {"POLICY"},
		"SESSION":      {"POLICY"},
		"MASKING":      {"POLICY"},
		"ROW":          {"ACCESS POLICY"},
		"AGGREGATION":  {"POLICY"},
		"PROJECTION":   {"POLICY"},
		"COMPUTE":      {"POOL"},
		"IMAGE":        {"REPOSITORY"},
		"GIT":          {"REPOSITORY"},
		"REPLICATION":  {"GROUP"},
		"FAILOVER":     {"GROUP"},
		"CORTEX":       {"SEARCH SERVICE"},
		"RESULT":       nil,
	}
}

// oldPartitionMethodWords is the former partitionMethodWords map of ddl_objects.go.
func oldPartitionMethodWords() map[string]bool {
	return map[string]bool{
		"RANGE": true, "LIST": true, "HASH": true, "KEY": true, "LINEAR": true, "SYSTEM_TIME": true,
	}
}

// oldCreateModifierWords is the former createModifierWords map of
// ddl_objects.go.
func oldCreateModifierWords() map[string]bool {
	return map[string]bool{
		"REPLACE": true, "ALTER": true, "TEMP": true, "TEMPORARY": true, "GLOBAL": true,
		"LOCAL": true, "UNLOGGED": true, "TRANSIENT": true, "VOLATILE": true,
		"SECURE": true, "FORCE": true, "NO": true, "PUBLIC": true, "EDITIONABLE": true,
		"NONEDITIONABLE": true, "TRUSTED": true, "PROCEDURAL": true, "RECURSIVE": true,
		"CONSTRAINT": true, "UNIQUE": true, "OR": true, "SHARED": true, "BIGFILE": true,
		"SMALLFILE": true, "UNDO": true,
	}
}
