package gosqlxotel_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	gosqlxotel "github.com/ajitpratap0/GoSQLX/integrations/opentelemetry"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestInstrumentParse_CreatesSpan(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tp := trace.NewTracerProvider(trace.WithSyncer(exporter))

	ctx := context.Background()
	_, err := gosqlxotel.InstrumentedParse(ctx, tp, "SELECT id, name FROM users WHERE id = 1")
	if err != nil {
		t.Fatalf("InstrumentedParse: %v", err)
	}

	spans := exporter.GetSpans()
	if len(spans) == 0 {
		t.Fatal("expected at least one span")
	}
	span := spans[0]
	if span.Name != "gosqlx.parse" {
		t.Errorf("span name: got %q want gosqlx.parse", span.Name)
	}
	// Check attributes
	attrs := make(map[string]string)
	for _, attr := range span.Attributes {
		attrs[string(attr.Key)] = attr.Value.AsString()
	}
	if attrs["db.system"] != "gosqlx" {
		t.Errorf("db.system: got %q want gosqlx", attrs["db.system"])
	}
	if attrs["db.statement.type"] != "SELECT" {
		t.Errorf("db.statement.type: got %q want SELECT", attrs["db.statement.type"])
	}
}

func TestInstrumentParse_SetsErrorOnBadSQL(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tp := trace.NewTracerProvider(trace.WithSyncer(exporter))

	ctx := context.Background()
	_, err := gosqlxotel.InstrumentedParse(ctx, tp, "NOT VALID SQL !!!")
	if err == nil {
		t.Fatal("expected error for invalid SQL")
	}

	spans := exporter.GetSpans()
	if len(spans) == 0 {
		t.Fatal("expected span even on error")
	}
	span := spans[0]
	// Span should have status Error
	if span.Status.Code.String() != "Error" {
		t.Errorf("span status: got %q want Error", span.Status.Code.String())
	}
}

func TestRecordQueryAttributes_ExtractsTablesAndColumns(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tp := trace.NewTracerProvider(trace.WithSyncer(exporter))

	ctx := context.Background()
	sql := "SELECT u.name, o.total FROM users u JOIN orders o ON u.id = o.user_id WHERE u.id = 42"
	_, err := gosqlxotel.InstrumentedParse(ctx, tp, sql)
	if err != nil {
		t.Fatalf("InstrumentedParse: %v", err)
	}

	span := exporter.GetSpans()[0]
	attrs := make(map[string]string)
	for _, attr := range span.Attributes {
		attrs[string(attr.Key)] = attr.Value.AsString()
	}
	if attrs["db.sql.tables"] == "" {
		t.Error("expected db.sql.tables to be set")
	}
}

// Spans go to a tracing backend, so no literal of the caller's SQL may be in
// one, whether the statement parses or not.
func TestInstrumentParse_KeepsLiteralsOutOfSpans(t *testing.T) {
	for _, sql := range []string{
		"SELECT id FROM users WHERE api_token = 'S3cretPw'",
		"CREATE USER u IDENTIFIED BY 'S3cretPw",
		`SELECT a FROM "https://h/f?sig=S3cretPw"`,
		`SELECT id FROM users WHERE password = "S3cretPw"`,
		`UPDATE users SET password = "S3cretPw" WHERE id = 1`,
		"SELECT FROM WHERE password = 'S3cretPw' (",
	} {
		exp := tracetest.NewInMemoryExporter()
		tp := trace.NewTracerProvider(trace.WithSyncer(exp))
		_, _ = gosqlxotel.InstrumentedParse(context.Background(), tp, sql)
		spans := exp.GetSpans()
		if len(spans) != 1 {
			t.Fatalf("%s: %d spans, want 1", sql, len(spans))
		}
		if dump := fmt.Sprintf("%+v", spans[0]); strings.Contains(dump, "S3cretPw") {
			t.Errorf("%s: the span holds the literal: %s", sql, dump)
		}
	}
}

func TestInstrumentedParseWithDialect(t *testing.T) {
	for _, tt := range []struct {
		dialect        keywords.SQLDialect
		sql, statement string
	}{
		{keywords.DialectMySQL, `SELECT id FROM users WHERE note = "S3cretPw"`, "SELECT id FROM users WHERE note = ?"},
		{keywords.DialectBigQuery, `SELECT id FROM users WHERE note = "S3cretPw"`, "SELECT id FROM users WHERE note = ?"},
		{keywords.DialectSQLite, `SELECT id FROM users WHERE note = "S3cretPw"`, ""},
		{keywords.DialectPostgreSQL, `SELECT "Id" FROM users WHERE note = 'S3cretPw'`, `SELECT "Id" FROM users WHERE note = ?`},
	} {
		exp := tracetest.NewInMemoryExporter()
		tp := trace.NewTracerProvider(trace.WithSyncer(exp))
		if _, err := gosqlxotel.InstrumentedParseWithDialect(context.Background(), tp, tt.sql, tt.dialect); err != nil {
			t.Fatal(err)
		}
		dump := fmt.Sprintf("%+v", exp.GetSpans()[0])
		if strings.Contains(dump, "S3cretPw") {
			t.Errorf("%s: the span holds the literal: %s", tt.sql, dump)
		}
		got := ""
		for _, a := range exp.GetSpans()[0].Attributes {
			if a.Key == "db.statement" {
				got = a.Value.AsString()
			}
		}
		if got != tt.statement {
			t.Errorf("db.statement = %q, want %q", got, tt.statement)
		}
	}
}
