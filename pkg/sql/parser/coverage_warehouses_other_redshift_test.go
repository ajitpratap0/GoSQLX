// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestWarehouseRedshiftUnpivotPath(t *testing.T) {
	const sql = "SELECT k, v FROM t AS c, UNPIVOT c.arr[0] AS v AT k"
	s := warehouseTree[*ast.SelectStatement](t, keywords.DialectRedshift, sql)
	ref := s.From[1]
	source := ref.Modifiers.Dialect.Query.(*ast.RedshiftUnpivotSource)
	path := source.Path.(*ast.ArraySubscriptExpression)
	array := path.Array.(*ast.Identifier)
	if !s.From[0].AliasAS || !ref.Modifiers.UnpivotObject || ref.Alias != "v" || !ref.AliasAS || ref.Modifiers.WithOffset.Alias != "k" ||
		array.Table != "c" || array.Name != "arr" || path.Indices[0].(*ast.LiteralValue).Value != "0" {
		t.Fatalf("unexpected PartiQL unpivot: %s", s.SQL())
	}
	rejectWarehouseForm(t, sql, keywords.DialectPostgreSQL, keywords.DialectDuckDB, keywords.DialectBigQuery)
}

func TestWarehouseRedshiftAlterLayout(t *testing.T) {
	const sql = `ALTER TABLE t ALTER DISTSTYLE KEY DISTKEY "Key", ALTER COMPOUND SORTKEY (a, "Sort")`
	s := warehouseTree[*ast.AlterStatement](t, keywords.DialectRedshift, sql)
	dist := s.Operations[0].(*ast.AlterTableOperation)
	sort := s.Operations[1].(*ast.AlterTableOperation)
	if dist.Type != ast.RedshiftAlterDistStyle || dist.RedshiftLayout.Mode != "KEY" ||
		dist.RedshiftLayout.DistKey.Name != "Key" || !dist.RedshiftLayout.DistKey.Quotes.Part(0) ||
		sort.Type != ast.RedshiftAlterSortKey || !sort.RedshiftLayout.Compound ||
		len(sort.RedshiftLayout.SortKeys) != 2 || sort.RedshiftLayout.SortKeys[1].Name != "Sort" {
		t.Fatalf("unexpected layout operation: %s", s.SQL())
	}
	rejectWarehouseForm(t, sql, keywords.DialectPostgreSQL, keywords.DialectSQLite, keywords.DialectBigQuery)
	rejectWarehouseForm(t, "ALTER TABLE t ALTER DISTSTYLE KEY", keywords.DialectRedshift)
	rejectWarehouseForm(t, "ALTER TABLE t ALTER COMPOUND SORTKEY NONE", keywords.DialectRedshift)
}

func TestWarehouseRedshiftDropExternalPartition(t *testing.T) {
	const sql = "ALTER TABLE s.t DROP IF EXISTS PARTITION (d = '2020', region = 'west')"
	s := warehouseTree[*ast.AlterStatement](t, keywords.DialectRedshift, sql)
	op := s.Operation.(*ast.AlterTableOperation)
	part := op.PartitionValues[0].(*ast.BinaryExpression)
	if op.Type != ast.DropExternalPartition || !op.IfExists || len(op.PartitionValues) != 2 ||
		part.Left.(*ast.Identifier).Name != "d" || part.Right.(*ast.LiteralValue).Value != "2020" {
		t.Fatalf("unexpected external partition: %s", s.SQL())
	}
	rejectWarehouseForm(t, sql, keywords.DialectPostgreSQL, keywords.DialectSQLite, keywords.DialectBigQuery)
}

func TestWarehouseRedshiftIAMRoleGrantee(t *testing.T) {
	const sql = "REVOKE GRANT OPTION FOR ALL PRIVILEGES ON SCHEMA s, s2 FROM IAM_ROLE 'arn1', IAM_ROLE 'arn2' CASCADE"
	s := warehouseTree[*ast.RedshiftIAMGrantStatement](t, keywords.DialectRedshift, sql)
	if !s.Revoke || !s.GrantOptionFor || !s.Cascade || s.ObjectKind != "SCHEMA" ||
		s.Privileges[0] != "ALL PRIVILEGES" || s.Objects[1].Name != "s2" || s.Roles[1].Value != "arn2" {
		t.Fatalf("unexpected IAM role revocation: %s", s.SQL())
	}
	rejectWarehouseForm(t, sql, keywords.DialectPostgreSQL, keywords.DialectSnowflake, keywords.DialectBigQuery)
}

func TestWarehouseRedshiftCreateModel(t *testing.T) {
	const sql = "CREATE MODEL s.m FROM (SELECT a, y FROM t) TARGET y FUNCTION s.f IAM_ROLE default AUTO OFF MODEL_TYPE XGBOOST SETTINGS (S3_BUCKET 'b', MAX_RUNTIME 60)"
	s := warehouseTree[*ast.RedshiftCreateModelStatement](t, keywords.DialectRedshift, sql)
	if s.Name.Name != "s.m" || s.TrainingQuery == nil || s.Target.Name != "y" || s.Function.Name != "s.f" ||
		!s.DefaultIAMRole || s.IAMRole != nil || s.Auto != "OFF" || s.ModelType != "XGBOOST" ||
		s.Settings[0].Value.(*ast.LiteralValue).Value != "b" || s.Settings[1].Value.(*ast.LiteralValue).Value != "60" {
		t.Fatalf("unexpected Redshift model: %s", s.SQL())
	}
	rejectWarehouseForm(t, sql, keywords.DialectBigQuery, keywords.DialectSQLite)
	// Training needs SETTINGS. A form the parser does not know keeps its text
	// and is marked as not checked.
	if u := warehouseTree[*ast.UtilityStatement](t, keywords.DialectRedshift, "CREATE MODEL m FROM t TARGET y FUNCTION f IAM_ROLE DEFAULT"); !u.Unchecked {
		t.Fatalf("unknown CREATE MODEL form counts as checked: %s", u.SQL())
	}
}
