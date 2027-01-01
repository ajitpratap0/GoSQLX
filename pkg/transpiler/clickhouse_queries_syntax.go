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

package transpiler

import (
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Existing top-level query settings retain their translation rules. Settings
// at a newly supported query boundary have no corresponding target clause.
func clickHouseSelectQuerySyntax(s *ast.SelectStatement) string {
	if x := s.Extras; x != nil {
		if len(x.InterleavedArrayJoins()) != 0 {
			return "ClickHouse interleaved ARRAY JOIN"
		}
		if len(s.GroupBy) == 0 && !x.GroupByModifiers.All && x.GroupByModifiers.WithTotals {
			return "ClickHouse WITH TOTALS"
		}
		if x.ClickHouse != nil && x.ClickHouse.LocalSettings {
			return "ClickHouse query SETTINGS"
		}
	}
	return clickHouseMapSettingsSyntax(s.Settings)
}

func clickHouseMapSettingsSyntax(settings []ast.QuerySetting) string {
	for _, setting := range settings {
		if _, ok := setting.Value.(*ast.ObjectLiteral); ok {
			return "ClickHouse SETTINGS map literal"
		}
	}
	return ""
}

func clickHousePipeSourceSyntax(q *ast.PipeQuery, to keywords.SQLDialect) string {
	if to != dBigQuery {
		if len(q.Operators) == 0 {
			return "ClickHouse bare FROM query"
		}
		return "ClickHouse pipe syntax (|>)"
	}
	if len(q.Settings) > 0 || q.OutputFormat != "" {
		return "ClickHouse pipe query SETTINGS or FORMAT"
	}
	for i := range q.Operators {
		step := &q.Operators[i]
		switch {
		case step.ArrayJoin != nil:
			return "ClickHouse pipe ARRAY JOIN"
		case step.Interpolate != nil:
			return "ClickHouse pipe INTERPOLATE"
		case step.Kind == ast.PipeOffset:
			return "ClickHouse pipe OFFSET"
		case step.All:
			return "ClickHouse pipe SELECT ALL"
		case step.GroupByAll:
			return "ClickHouse pipe AGGREGATE GROUP BY ALL"
		case len(step.MoreJoins) > 0:
			return "multiple JOINs in one ClickHouse pipe step"
		case step.SetOperation != nil && (step.SetOperation.BareQuery || !step.SetOperation.All && !step.SetOperation.Distinct):
			return "ClickHouse pipe set operator spelling"
		}
	}
	return ""
}

func clickHousePipeTargetSyntax(q *ast.PipeQuery) string {
	if q.FromOmitted {
		return "BigQuery aliased query before |>"
	}
	for i := range q.Operators {
		step := &q.Operators[i]
		switch step.Kind {
		case ast.PipeSelect:
			if step.SelectAs != ast.SelectAsNone || len(step.Windows) > 0 {
				return "BigQuery pipe SELECT shape or WINDOW"
			}
		case ast.PipeAggregate:
			if step.GroupAndOrder || len(step.Aggregates) == 0 {
				return "BigQuery pipe AGGREGATE grouping form"
			}
		case ast.PipeSetOperation:
			if step.SetOperation != nil && step.SetOperation.ColumnMatch != nil {
				return "BigQuery pipe set operation column matching"
			}
		case ast.PipeWhere, ast.PipeLimit, ast.PipeOrderBy, ast.PipeAs, ast.PipeSet,
			ast.PipeDrop, ast.PipeExtend, ast.PipeJoin, ast.PipeDistinct:
		default:
			return "BigQuery pipe " + step.Kind.String()
		}
	}
	return ""
}
