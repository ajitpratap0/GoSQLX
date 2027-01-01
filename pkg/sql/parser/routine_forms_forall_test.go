// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestRoutineForm19OracleDynamicForall(t *testing.T) {
	const sql = `DECLARE
  TYPE nums IS TABLE OF NUMBER;
  v nums := nums(1);
BEGIN
  FORALL i IN 1..v.COUNT EXECUTE IMMEDIATE 'DELETE FROM t WHERE id=:1' USING v(i);
  FORALL j IN 1..v.COUNT EXECUTE IMMEDIATE 'DELETE FROM bad WHERE id=' USING v(j);
  FORALL k IN 1..v.COUNT EXECUTE IMMEDIATE 'DELETE FROM bad WHERE id=:1' USING ABS(v(k));
  UPDATE u SET a = 1;
END;`
	tree := parseWith(t, sql, keywords.DialectOracle)
	checkRoutineForm(t, tree, 2, []string{"t", "u"}, []string{"a", "id"})
	b := plsqlBody(t, tree.Statements[0])
	block := procedural(t, b.Statements[0], "DECLARE")
	forall := procedural(t, block.Parts[1].Statements[0], "FORALL")
	immediate := procedural(t, forall.Query, "EXECUTE IMMEDIATE")
	if stmt, ok := immediate.Query.(*ast.DeleteStatement); !ok || stmt.Where == nil {
		t.Fatalf("embedded DELETE condition missing from %T", immediate.Query)
	}
}
