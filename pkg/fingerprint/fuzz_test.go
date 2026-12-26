// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package fingerprint_test

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func FuzzNormalizeV2(f *testing.F) {
	// Regression for nested INNER/OUTER JOIN normalization in SQL Server.
	f.Add("INNER OUTER JOIN", uint8(77))
	dialects := append([]keywords.SQLDialect{""}, keywords.AllDialects()...)
	add := func(sql string) {
		for i := range dialects {
			f.Add(sql, uint8(i))
		}
	}
	for _, tc := range normalizeV2RuleCases {
		add(tc.sql)
	}
	for _, q := range portableQueries(f) {
		add(q.SQL)
	}
	// Rule examples include kept literals, quote escaping, all frame kinds,
	// placeholder forms, multi-statements, and the operator glue guard.
	for _, sql := range []string{
		"select a from t", "select t.key, key from t", `SELECT "users"."id", "Users", "select", "a""b" FROM t`,
		"SELECT `my-db`.`t`, `select` FROM t", "SELECT [p q], [users] FROM t",
		"SELECT a FROM t WHERE a = 1 AND b = 'x' LIMIT 10 OFFSET 2", "SELECT CAST(x AS varchar(10)), f(10)",
		"CREATE TABLE t (a VARCHAR(255), b DECIMAL(10,2), c INT NOT NULL DEFAULT NULL, d INT NULL)",
		"SELECT a AS 'lbl' FROM t", "SELECT * FROM t WHERE b IS NOT NULL AND c IS TRUE AND d = NULL",
		"SELECT $1, ?, :name, @p", "SELECT * FROM t WHERE a IN (1,2,3)", "SELECT * FROM t WHERE a IN ($1,$2)",
		"SELECT * FROM t WHERE a IN (SELECT 1,2 FROM u)", "INSERT t VALUES (1,'a'),(2,'b')",
		"SELECT * FROM a INNER JOIN b ON a.id=b.id LEFT OUTER JOIN c ON c.id=b.id",
		"SELECT a AS x FROM t AS tt", "WITH c AS (SELECT 1) SELECT * FROM c", "CREATE SEQUENCE s AS bigint",
		"SELECT try_cast(a AS INT), safe_cast(b AS INT)", "MERGE t AS tgt USING u ON tgt.id=u.id WHEN MATCHED THEN DELETE",
		"SELECT ALL a FROM t ORDER BY a ASC, b DESC", "SELECT 1 UNION ALL SELECT 2", "SELECT a != 1, b == 2",
		"SELECT date '2020-01-01'", "SELECT count (x) FROM t", "SELECT - -1, a = - 1 FROM t",
		";;SELECT 1; SELECT 2;;", "SELECT $$text$$, $1, x::varchar(10)", "", "SELECT FROM WHERE", "SELECT 'unterminated",
		// Fuzz regressions: a SQL Server @@N'..' name with invalid UTF-8,
		// and @@ before a word, which SQL Server reads back as one name.
		"@@N'\xb2\xe8'", "@@ IS (A00", "@ + @@ A0",
	} {
		add(sql)
	}
	f.Fuzz(func(t *testing.T, sql string, dialectIndex uint8) {
		opts := fingerprint.Options{Dialect: dialects[int(dialectIndex)%len(dialects)]}
		norm, err := fingerprint.NormalizeWithOptions(sql, opts)
		if err != nil {
			return
		}
		again, err := fingerprint.NormalizeWithOptions(norm, opts)
		if err != nil {
			t.Fatalf("normal form %q cannot tokenize: %v", norm, err)
		}
		if norm != again {
			t.Fatalf("not idempotent: %q -> %q", norm, again)
		}
		got, err := fingerprint.FingerprintWithOptions(sql, opts)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(norm))
		want := "v2:" + hex.EncodeToString(sum[:])
		if got != want {
			t.Fatalf("fingerprint = %q, want %q", got, want)
		}
	})
}

// FuzzNormalizeFolded checks ModeFolded: it fails exactly where the default
// mode fails, its normal form is a fixed point, and the fingerprint is the
// "v3:" hash of the normal form.
func FuzzNormalizeFolded(f *testing.F) {
	dialects := append([]keywords.SQLDialect{""}, keywords.AllDialects()...)
	for _, sql := range []string{
		"SELECT $1, ?, :name, @p, %s, %(name)s, ?1, :1 FROM t", "SELECT a FROM t WHERE x = -1 AND y IN (-1, +2)",
		"SELECT a - -1, -a, a-1, x::numeric(5,-2) FROM t", "SELECT arr[:n], arr[1:2], v:field, a % s, a%s FROM t",
		"SELECT * FROM t WHERE id = {id:UInt32}", `SELECT :"Bind" FROM dual`, "SET @'x' = - 1; CREATE USER 'a'@'b'",
		"SELECT $1 FROM @stage WHERE x = $var", "SELECT a FROM t ORDER BY -1 LIMIT %s OFFSET :off", "SELECT - - 1, : x",
		// Fuzz regressions: a quoted bind name after a value (Oracle and
		// SQLite read the emitted :A as a bind), a bind after a dropped empty
		// statement, a ClickHouse brace with an empty type, a bind after a
		// dropped ASC, and a ClickHouse brace split by a line break.
		`0:"A"0`, ";:A", "{A:}", "{ A : }", "AsC:A", "{A\r:0}", "{a\n:UInt8}", "{A\n:A{}",
		// Keywords used as column names, and @names that are declared or
		// assigned rather than read.
		"SELECT offset - 1, limit + 1, t.where - 1 FROM t LIMIT -1 OFFSET -2", "SELECT DISTINCT -1 UNION ALL SELECT count(ALL -2)",
		"DECLARE @a INT = @x, @b INT; EXEC @rc = p @a = 1, @b = @v; SELECT @a = 1, @b += 2", "SET @a := 1, @`b` = @`c`",
		"SELECT ASC -1; SELECT a ASC -1", "WHILE @i < 1 PRINT @i; EXEC@a",
		// Counts after TOP, FETCH FIRST, a frame unit and a cursor FETCH or
		// MOVE, the same words as columns, and assigned quoted user variables.
		"SELECT DISTINCT TOP -1 a FROM t ORDER BY a OFFSET -1 ROWS FETCH NEXT -1 ROWS ONLY",
		"SELECT sum(a) OVER (ROWS -1 PRECEDING), sum(a) OVER (ORDER BY a ASC RANGE BETWEEN -1 PRECEDING AND +1 FOLLOWING) FROM t",
		"FETCH -1 FROM c; MOVE RELATIVE -1 IN c; SELECT top - 1, first - 1, rows - 1, (move - 1) FROM t",
		"SET @'a' = 1, @`b c` = @'d', @\"e\" := 2; EXEC p @a = 1 SELECT x FROM t WHERE @b = 2", "@@N'\xb2\xe8'",
		"SET@'A'(=", "@@ IS (A00",
		// A signed function argument in DDL, output arguments and the
		// PostgreSQL key-exists operator.
		"CREATE TABLE t (a INT DEFAULT abs(-1), b NUMERIC(5,-2), c Nullable(Decimal(10,2)))",
		"EXEC p @a OUTPUT, @x = @b OUT", "SELECT * FROM t WHERE data ? %s AND ? % s",
	} {
		for i := range dialects {
			f.Add(sql, uint8(i))
		}
	}
	f.Fuzz(func(t *testing.T, sql string, dialectIndex uint8) {
		d := dialects[int(dialectIndex)%len(dialects)]
		opts := fingerprint.Options{Mode: fingerprint.ModeFolded, Dialect: d}
		norm, err := fingerprint.NormalizeWithOptions(sql, opts)
		base, baseErr := fingerprint.NormalizeWithOptions(sql, fingerprint.Options{Dialect: d})
		if (err == nil) != (baseErr == nil) {
			t.Fatalf("folded error %v, default error %v", err, baseErr)
		}
		if err != nil {
			return
		}
		// Folding is checked where the default normal form is a fixed point;
		// FuzzNormalizeV2 owns the other inputs.
		if again, err := fingerprint.NormalizeWithOptions(base, fingerprint.Options{Dialect: d}); err != nil || again != base {
			return
		}
		again, err := fingerprint.NormalizeWithOptions(norm, opts)
		if err != nil {
			t.Fatalf("normal form %q cannot tokenize: %v", norm, err)
		}
		if norm != again {
			t.Fatalf("not idempotent: %q -> %q", norm, again)
		}
		got, err := fingerprint.FingerprintWithOptions(sql, opts)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(norm))
		if want := "v3:" + hex.EncodeToString(sum[:]); got != want {
			t.Fatalf("fingerprint = %q, want %q", got, want)
		}
	})
}
