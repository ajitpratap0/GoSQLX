// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestRoutineForm15MariaDBParameterizedCursor(t *testing.T) {
	const valid = `CREATE PROCEDURE p()
BEGIN
  DECLARE c CURSOR(p INT) FOR SELECT id FROM t WHERE id=p;
  OPEN c(1);
END;`
	tree := parseWith(t, valid, keywords.DialectMariaDB)
	checkRoutineForm(t, tree, 0, []string{"t"}, []string{"id"})

	tree = parseWith(t, valid, keywords.DialectMySQL)
	checkRoutineForm(t, tree, 2, nil, nil)

	const broken = `CREATE PROCEDURE p()
BEGIN
  DECLARE bad CURSOR(p) FOR SELECT id FROM bad WHERE id=p;
  DECLARE c CURSOR(IN p INT, q DECIMAL(4,2)) FOR SELECT id FROM t WHERE id=p+q;
  OPEN c(1,);
  OPEN c(1, 2);
  SELECT p FROM other;
END;`
	tree = parseWith(t, broken, keywords.DialectMariaDB)
	checkRoutineForm(t, tree, 2, []string{"other", "t"}, []string{"id", "p"})
}
