// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"github.com/ajitpratap0/GoSQLX/internal/execmask"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// formatMaskedUnit formats a MySQL/MariaDB unit whose statements parse only
// with their executable comments run: those statements are written as in the
// source, as every statement with an executable comment is (see execmask).
func (f *Formatter) formatMaskedUnit(sql string) (string, bool) {
	d, err := keywords.ResolveDialect(f.Opts.Dialect)
	if err != nil {
		return "", false
	}
	m, ok := execmask.Mask(sql, d, f.Opts.HostSyntax)
	if !ok {
		return "", false
	}
	out, _, err := f.formatSQLUnitMasked(m.SQL, false)
	if err != nil {
		return "", false
	}
	return m.Restore(out)
}
