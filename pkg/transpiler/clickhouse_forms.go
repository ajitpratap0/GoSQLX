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
	r.settings(&s.Settings)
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

// These settings control resources, scheduling, caching or logging. Other
// settings can change the rows, including timeout_overflow_mode = 'break'.
// https://clickhouse.com/docs/operations/settings/settings
// https://clickhouse.com/docs/operations/settings/query-complexity
// https://clickhouse.com/docs/optimize/asynchronous-inserts
func (r *aliasResolver) settings(list *[]ast.QuerySetting) {
	for _, setting := range *list {
		switch setting.Name {
		case "max_threads", "max_block_size", "max_memory_usage", "max_execution_time",
			"max_bytes_before_external_group_by", "max_bytes_before_external_sort",
			"use_uncompressed_cache", "optimize_read_in_order", "async_insert", "wait_for_async_insert",
			"log_queries", "log_comment", "readonly", "priority", "queue_max_wait_ms":
		default:
			r.refuseForm("setting "+setting.Name, setting.Pos, "check the setting's effect on the result before removing it")
		}
	}
	*list = nil
}
