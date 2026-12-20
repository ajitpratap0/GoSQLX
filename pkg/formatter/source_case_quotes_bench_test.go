// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/benchcorpus"
	"github.com/ajitpratap0/GoSQLX/internal/spellgate"
	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// BenchmarkSourceQuotesKept times the output quote check of the format entry
// points (spellgate.QuotesKept) on the formatted real-world corpus, per
// statement.
func BenchmarkSourceQuotesKept(b *testing.B) {
	set, err := benchcorpus.Default()
	if err != nil {
		b.Fatal(err)
	}
	type input struct {
		out, dialect string
		src          []models.TokenWithSpan
		cert         spellgate.Certificate
	}
	var inputs []input
	for _, d := range []string{"postgresql", "mysql", "mariadb", "sqlserver", "oracle", "sqlite", "snowflake", "clickhouse"} {
		for _, st := range set.RealWorld(d) {
			out, err := formatter.New(formatter.Options{Dialect: d}).Format(st.SQL)
			if err != nil {
				continue
			}
			tkz := tokenizer.GetTokenizer()
			tkz.KeepExecutableComments(true)
			tkz.SetDialect(keywords.SQLDialect(d))
			src, err := tkz.Tokenize([]byte(st.SQL))
			tokenizer.PutTokenizer(tkz)
			if err != nil {
				continue
			}
			c := spellgate.Certificate{OK: true}
			for _, tw := range src {
				switch t := tw.Token; {
				case t.Quote == '"' || t.Quote == '`' || t.Quote == '[':
					c.Delimited++
				case t.Type >= models.TokenRangeStringStart && t.Type < models.TokenRangeStringEnd:
					c.Literals++
				}
			}
			inputs = append(inputs, input{out, d, src, c})
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		in := &inputs[i%len(inputs)]
		spellgate.QuotesKept(in.out, in.src, in.dialect, in.cert)
	}
}
