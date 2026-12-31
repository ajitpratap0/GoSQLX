// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");

package transpiler_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

func TestSnowflakeCoverageRefusals(t *testing.T) {
	for _, tc := range []struct {
		sql, clause string
	}{
		{"SELECT * FROM t WHERE x ILIKE ANY ('a%', 'b%') ESCAPE '!'", "ILIKE ANY ESCAPE"},
		{"SELECT * FROM t CHANGES (INFORMATION => DEFAULT) AT (OFFSET => -100) END (OFFSET => -60)", "CHANGES ... END"},
		{"SELECT NTH_VALUE(a, 2) FROM LAST IGNORE NULLS OVER (ORDER BY b) FROM t", "NTH_VALUE FROM FIRST/LAST"},
	} {
		t.Run(tc.clause, func(t *testing.T) {
			for _, target := range keywords.AllDialects() {
				if target == keywords.DialectDuckDB || target == keywords.DialectSnowflake || target == keywords.DialectOracle && strings.HasPrefix(tc.clause, "NTH_VALUE") {
					continue
				}
				_, err := transpiler.Transpile(tc.sql, keywords.DialectSnowflake, target)
				var unsupported *transpiler.UnsupportedConstructError
				if !errors.As(err, &unsupported) || unsupported.Construct != tc.clause {
					t.Errorf("%s: got %v, want unsupported %s", target, err, tc.clause)
				}
			}
		})
	}
}
