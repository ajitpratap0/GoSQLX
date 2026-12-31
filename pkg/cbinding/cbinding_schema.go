// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package main

// #include <stdlib.h>
import "C"
import (
	"errors"

	"github.com/ajitpratap0/GoSQLX/internal/bindcore"
)

// errCodeInvalidSchema is the "error_code" of a CREATE TABLE text that cannot
// be read.
const errCodeInvalidSchema = "INVALID_SCHEMA"

// AdviceResult is the JSON result of gosqlx_optimize.
type AdviceResult struct {
	CallStatus
	*bindcore.Advice
}

// SchemaCheckResult is the JSON result of gosqlx_check_schema.
type SchemaCheckResult struct {
	CallStatus
	*bindcore.SchemaReport
}

// LineageResult is the JSON result of gosqlx_lineage.
type LineageResult struct {
	CallStatus
	*bindcore.LineageReport
}

// CallStatus says whether a call succeeded and, if not, why.
type CallStatus struct {
	Success     bool   `json:"success"`
	Error       string `json:"error,omitempty"`
	ErrorCode   string `json:"error_code,omitempty"`
	ErrorLine   int    `json:"error_line,omitempty"`
	ErrorColumn int    `json:"error_column,omitempty"`
}

func callStatus(err error) CallStatus {
	if err == nil {
		return CallStatus{Success: true}
	}
	s := CallStatus{Error: err.Error()}
	if _, ok := errors.AsType[*bindcore.DialectError](err); ok {
		s.ErrorCode = errCodeUnsupportedDialect
		return s
	}
	if _, ok := errors.AsType[*bindcore.DDLError](err); ok {
		s.ErrorCode = errCodeInvalidSchema
	}
	s.ErrorLine, s.ErrorColumn = extractErrorPosition(s.Error)
	return s
}

// gosqlx_optimize returns the advice of the optimizer rules (OPT-001 and up).
//
// Parameters:
//   - sql: a C string containing the SQL.
//   - dialect: a name from gosqlx_dialects; NULL or "" for the default.
//
// The result is {"success": true, "score": 0-100, "complexity": "simple" |
// "moderate" | "complex", "suggestions": [...]} where each suggestion has
// rule_id, severity, message, detail, line, column and suggested_sql.
//
// This and the two functions below report a failure as {"success": false,
// "error": ..., "error_line": ..., "error_column": ...}, with "error_code"
// "E4002" for an unknown dialect. They return a C string that the caller must
// free with gosqlx_free.
//
//export gosqlx_optimize
func gosqlx_optimize(sql, dialect *C.char) (result *C.char) {
	defer recoverExport(&result, panicSuccessJSON)
	checkExportPanic("gosqlx_optimize")
	advice, err := bindcore.Optimize(C.GoString(sql), C.GoString(dialect))
	return toJSON(AdviceResult{callStatus(err), advice})
}

// gosqlx_check_schema checks the tables and columns that a SQL text uses
// against CREATE TABLE and ALTER TABLE statements in the same dialect.
//
// The result is {"success": true, "valid": bool, "issues": [...]} where each
// issue has severity ("error" or "warning"), message, suggestion, line and
// column. "valid" is false when an issue is an error. A ddl text that cannot
// be read has "error_code" "INVALID_SCHEMA"; the position is then in ddl.
//
//export gosqlx_check_schema
func gosqlx_check_schema(sql, ddl, dialect *C.char) (result *C.char) {
	defer recoverExport(&result, panicSuccessJSON)
	checkExportPanic("gosqlx_check_schema")
	report, err := bindcore.CheckSchema(C.GoString(sql), C.GoString(ddl), C.GoString(dialect))
	return toJSON(SchemaCheckResult{callStatus(err), report})
}

// gosqlx_lineage reports the table columns behind each result column of one
// query, given the CREATE TABLE statements in ddl. Columns that only choose
// rows, as in WHERE and ON, are not listed.
//
// The result is {"success": true, "complete": bool, "outputs": [...],
// "issues": [...]}. Each output has ordinal, name, resolved and inputs, a list
// of {"schema", "table", "column"}. Outputs is empty for a query that cannot
// be traced: check "complete", or "resolved" of an output, before the inputs.
//
//export gosqlx_lineage
func gosqlx_lineage(sql, ddl, dialect *C.char) (result *C.char) {
	defer recoverExport(&result, panicSuccessJSON)
	checkExportPanic("gosqlx_lineage")
	report, err := bindcore.Lineage(C.GoString(sql), C.GoString(ddl), C.GoString(dialect))
	return toJSON(LineageResult{callStatus(err), report})
}
