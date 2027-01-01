// Package gosqlxotel provides OpenTelemetry instrumentation for GoSQLX.
// It wraps gosqlx.Parse() and emits a span with SQL metadata attributes.
package gosqlxotel

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	gerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

const tracerName = "github.com/ajitpratap0/GoSQLX"

// InstrumentedParse parses SQL and records a span with statement metadata.
// The returned AST is the same as gosqlx.Parse(); the span is recorded on tp.
// If parsing fails, the error is recorded on the span and returned to the caller.
//
// Spans leave the process, so they carry no literals: db.statement is the
// normalized SQL (see gosqlx.Normalize), left out when sql cannot be tokenized
// or uses a URL as a table name, and a failure is recorded by its code and
// position. The returned error is complete and may quote sql.
//
// MySQL and others read "x" as a string, PostgreSQL as a name. No dialect is
// given here, so SQL with double quotes gets no db.statement and
// db.sql.columns; use InstrumentedParseWithDialect to keep them.
func InstrumentedParse(ctx context.Context, tp trace.TracerProvider, sql string) (*ast.AST, error) {
	parse := func() (*ast.AST, error) { return gosqlx.Parse(sql) }
	return instrument(ctx, tp, sql, "", parse)
}

// InstrumentedParseWithDialect is InstrumentedParse for gosqlx.ParseWithDialect.
// For SQLite it still leaves out db.statement of SQL with double quotes, and
// for SQLite, MySQL, MariaDB and BigQuery db.sql.columns.
func InstrumentedParseWithDialect(ctx context.Context, tp trace.TracerProvider, sql string, dialect keywords.SQLDialect) (*ast.AST, error) {
	parse := func() (*ast.AST, error) { return gosqlx.ParseWithDialect(sql, dialect) }
	return instrument(ctx, tp, sql, string(dialect), parse)
}

// exportable reports whether the normalized SQL and the column names are free
// of literals. That depends on what "x" is in the dialect: a string in MySQL,
// MariaDB and BigQuery, which Normalize redacts but the syntax tree holds as a
// name; either in SQLite, or when no dialect is given.
func exportable(sql, dialect string) (statement, columns bool) {
	if !strings.Contains(sql, `"`) {
		return true, true
	}
	resolved, err := keywords.ResolveDialect(dialect)
	if err != nil {
		return false, false
	}
	switch resolved {
	case keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectBigQuery:
		return true, false
	case "", keywords.DialectUnknown, keywords.DialectGeneric, keywords.DialectSQLite:
		return false, false
	}
	return true, true
}

// instrument runs parse in a span.
func instrument(ctx context.Context, tp trace.TracerProvider, sql, dialect string, parse func() (*ast.AST, error)) (*ast.AST, error) {
	tracer := tp.Tracer(tracerName)
	ctx, span := tracer.Start(ctx, "gosqlx.parse")
	defer span.End()

	span.SetAttributes(attribute.String("db.system", "gosqlx"))
	exportStatement, exportColumns := exportable(sql, dialect)
	if exportStatement {
		if statement, err := gosqlx.Normalize(sql, gosqlx.WithDialect(dialect)); err == nil && !strings.Contains(statement, "://") {
			span.SetAttributes(attribute.String("db.statement", statement))
		}
	}

	tree, err := parse()
	if err != nil {
		recorded := withoutSQL(err)
		span.RecordError(recorded)
		span.SetStatus(codes.Error, recorded.Error())
		return nil, err
	}

	// Extract statement type from the first statement.
	if len(tree.Statements) > 0 {
		stmtType := statementType(tree.Statements[0])
		span.SetAttributes(attribute.String("db.statement.type", stmtType))
	}

	// Extract table names using the parsed AST.
	// DuckDB takes a URL as a table name, and that can hold a login or a
	// signature: spans leave it out.
	tables := slices.DeleteFunc(gosqlx.ExtractTables(tree), func(name string) bool {
		return strings.Contains(name, "://")
	})
	if len(tables) > 0 {
		span.SetAttributes(attribute.String("db.sql.tables", strings.Join(tables, ",")))
	}

	// Extract column references using the parsed AST.
	if columns := gosqlx.ExtractColumns(tree); exportColumns && len(columns) > 0 {
		span.SetAttributes(attribute.String("db.sql.columns", strings.Join(columns, ",")))
	}

	span.SetStatus(codes.Ok, "")
	return tree, nil
}

// withoutSQL describes a parse error by its code and position. The message of
// err can quote the source line, with the literals in it.
func withoutSQL(err error) error {
	var e *gerrors.Error
	if !errors.As(err, &e) {
		return errors.New("parse error")
	}
	return fmt.Errorf("parse error %s at line %d, column %d", e.Code, e.Location.Line, e.Location.Column)
}

// statementType returns the SQL statement type string (SELECT, INSERT, etc.)
func statementType(stmt ast.Statement) string {
	switch stmt.(type) {
	case *ast.SelectStatement:
		return "SELECT"
	case *ast.InsertStatement:
		return "INSERT"
	case *ast.UpdateStatement:
		return "UPDATE"
	case *ast.DeleteStatement:
		return "DELETE"
	case *ast.CreateTableStatement:
		return "CREATE TABLE"
	case *ast.DropStatement:
		return "DROP"
	case *ast.AlterTableStatement:
		return "ALTER TABLE"
	default:
		return fmt.Sprintf("%T", stmt)
	}
}
