// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "testing"

func TestGoogleSQLRoutineRelease(t *testing.T) {
	param := &RoutineParam{Name: "x", DataType: "ANY TYPE"}
	options := []TableOption{{Name: "OPTIONS", Form: TableOptionArgs, Args: []Expression{&Identifier{Name: "flag"}}}}
	routine := &CreateRoutineStatement{
		Kind: "FUNCTION", Params: []*RoutineParam{param},
		BigQuery: &BigQueryRoutine{Options: options, Expression: &Identifier{Name: "x"}},
	}
	assign := &SetVariableStatement{Variable: "y", Value: &Identifier{Name: "x"}}
	part := ProcedurePart{Word: "BEGIN", Statements: []Statement{assign}}
	block := &ProcedureStatement{Kind: "BEGIN", BigQuery: true, Parts: []ProcedurePart{part}}
	proc := &CreateRoutineStatement{Kind: "PROCEDURE", BigQuery: &BigQueryRoutine{}, Body: []Statement{block}}
	ReleaseStatements([]Statement{routine, proc})
	if routine.BigQuery != nil || len(options[0].Args) != 0 || param.Name != "" || proc.Body != nil || block.Parts != nil || assign.Value != nil {
		t.Fatal("routine release left a parameter, option or nested statement reachable")
	}
}
