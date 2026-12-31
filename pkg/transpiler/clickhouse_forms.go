// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func (r *aliasResolver) refuseForm(name string, pos models.Location, hint string) {
	r.found = append(r.found, &UnsupportedConstructError{Construct: "ClickHouse " + name, Pos: pos, Target: r.to, Hint: hint})
}

// selectForms shares the inner-first walk that resolves ClickHouse aliases.
func (r *aliasResolver) selectForms(s *ast.SelectStatement) {
	// FORMAT selects an output encoding. Null discards the entire result.
	// https://clickhouse.com/docs/sql-reference/statements/select/format
	// https://clickhouse.com/docs/interfaces/formats/Null
	if x := s.Extras; x != nil && x.OutputFormat != "" {
		if strings.EqualFold(x.OutputFormat, "Null") {
			r.refuseForm("FORMAT Null", s.Pos, "discard the result in the client")
		}
		x.OutputFormat = ""
	}
}
