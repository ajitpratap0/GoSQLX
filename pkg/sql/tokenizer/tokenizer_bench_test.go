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

package tokenizer

import (
	"testing"
)

var (
	simpleSQL  = []byte(`SELECT id, name FROM users WHERE age > 25`)
	complexSQL = []byte(`
        SELECT 
            u.id, 
            u.name, 
            u.email,
            COUNT(o.id) as order_count,
            SUM(o.total) as total_spent,
            CASE 
                WHEN COUNT(o.id) > 10 THEN 'VIP'
                WHEN COUNT(o.id) > 5 THEN 'Regular'
                ELSE 'New'
            END as customer_type
        FROM users u
        LEFT JOIN orders o ON u.id = o.user_id
        WHERE u.created_at >= '2024-01-01'
        GROUP BY u.id, u.name, u.email
        HAVING COUNT(o.id) > 0
        ORDER BY total_spent DESC
        LIMIT 100
    `)
)

// quotedNamesSQL delimits every name, as ORMs and PostgreSQL/MySQL dumps do.
var quotedNamesSQL = []byte(`SELECT "u"."Id", "u"."Name", "u"."Email", "o"."Total" FROM "Users" "u" JOIN "Orders" "o" ON "o"."UserId" = "u"."Id" WHERE "u"."Status" = 'active' AND "o"."Total" > 100 ORDER BY "o"."Total" DESC`)

func BenchmarkTokenizer(b *testing.B) {
	b.Run("SimpleSQL", func(b *testing.B) {
		tokenizer := GetTokenizer()
		defer PutTokenizer(tokenizer)

		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			tokens, err := tokenizer.Tokenize(simpleSQL)
			if err != nil {
				b.Fatal(err)
			}
			if len(tokens) == 0 {
				b.Fatal("no tokens produced")
			}
		}
	})

	b.Run("QuotedNames", func(b *testing.B) {
		tokenizer := GetTokenizer()
		defer PutTokenizer(tokenizer)

		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			tokens, err := tokenizer.Tokenize(quotedNamesSQL)
			if err != nil {
				b.Fatal(err)
			}
			if len(tokens) == 0 {
				b.Fatal("no tokens produced")
			}
		}
	})

	b.Run("ComplexSQL", func(b *testing.B) {
		tokenizer := GetTokenizer()
		defer PutTokenizer(tokenizer)

		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			tokens, err := tokenizer.Tokenize(complexSQL)
			if err != nil {
				b.Fatal(err)
			}
			if len(tokens) == 0 {
				b.Fatal("no tokens produced")
			}
		}
	})
}

func BenchmarkTokenizerPool(b *testing.B) {
	b.Run("GetPut", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			tokenizer := GetTokenizer()
			PutTokenizer(tokenizer)
		}
	})

	b.Run("ConcurrentTokenization", func(b *testing.B) {
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				tokenizer := GetTokenizer()
				_, err := tokenizer.Tokenize(simpleSQL)
				if err != nil {
					b.Fatal(err)
				}
				PutTokenizer(tokenizer)
			}
		})
	})
}

// Benchmark memory allocations
func BenchmarkTokenizerAllocations(b *testing.B) {
	b.Run("SimpleSQL", func(b *testing.B) {
		tokenizer := GetTokenizer()
		defer PutTokenizer(tokenizer)

		b.ResetTimer()
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_, err := tokenizer.Tokenize(simpleSQL)
			if err != nil {
				b.Fatal(err)
			}
		}
	})
}

// unicodeIdentSQL uses non-ASCII identifiers throughout, so every identifier
// byte takes the multi-byte (Unicode) path. It guards against the ASCII fast
// path for identifier classification regressing non-ASCII input.
var unicodeIdentSQL = []byte(`SELECT 用户.名前, пользователи.имя, مستخدم.اسم, café.naïve, ユーザー.メール
FROM 用户 JOIN пользователи ON 用户.id = пользователи.id
JOIN مستخدم ON مستخدم.id = 用户.id JOIN café ON café.id = 用户.id
WHERE 用户.状態 = 'active' AND пользователи.возраст > 18 AND ユーザー.名前 LIKE '%山田%'
ORDER BY 用户.名前, пользователи.имя`)

// BenchmarkTokenizerUnicodeIdentifiers measures tokenizing a query whose
// identifiers are all non-ASCII.
func BenchmarkTokenizerUnicodeIdentifiers(b *testing.B) {
	tkz := GetTokenizer()
	defer PutTokenizer(tkz)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		toks, err := tkz.Tokenize(unicodeIdentSQL)
		if err != nil {
			b.Fatal(err)
		}
		if len(toks) == 0 {
			b.Fatal("no tokens")
		}
	}
}
