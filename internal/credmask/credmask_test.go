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

package credmask

import (
	"strings"
	"testing"
)

func TestMask(t *testing.T) {
	for _, tc := range []struct{ sql, want string }{
		{"CREATE USER u IDENTIFIED BY 'pw'", "CREATE USER u IDENTIFIED BY '**'"},
		{"CREATE USER u IDENTIFIED BY 'pw", "CREATE USER u IDENTIFIED BY '**"},
		{"create user u identified by pw account lock", "create user u identified by ** account lock"},
		{`ALTER USER u IDENTIFIED BY "pw" REPLACE old`, `ALTER USER u IDENTIFIED BY "**" REPLACE ***`},
		{"CREATE USER u IDENTIFIED BY VALUES 'S:1'", "CREATE USER u IDENTIFIED BY VALUES '***'"},
		{"CREATE USER u IDENTIFIED BY pw'", "CREATE USER u IDENTIFIED BY **'"},
		{"ALTER ROLE u PASSWORD pw", "ALTER ROLE u PASSWORD **"},
		{"ALTER LOGIN u WITH PASSWORD = 'pw' OLD_PASSWORD = 'o'", "ALTER LOGIN u WITH PASSWORD = '**' OLD_PASSWORD = '*'"},
		{"COPY t CREDENTIALS 'aws_secret_access_key=k'", "COPY t CREDENTIALS '***********************'"},
		{"SELECT dblink('host=h password=pw', 'q')", "SELECT dblink('****** ***********', '*')"},
		{"ATTACH 'host=h password=pw' AS d", "ATTACH 'host=h password***' AS d"},
		{"ATTACH 'mysql://u:pw@h/d'", "ATTACH 'mysql://u:**@h/d'"},
		{"ATTACH 'mysql://u:pw", "ATTACH 'mysql://u:**"},
		{"ATTACH 'http://h:80/d'", "ATTACH 'http://h:80/d'"},
		{"FROM 'https://h/f?se=1&sig=a%2Fb&sp=r'", "FROM 'https://h/f?se=1&sig=*****&sp=r'"},
		{`FROM "s3://b/k?X-Amz-Expires=9&X-Amz-Signature=ab" t`, `FROM "s3://b/k?X-Amz-Expires=9&X-Amz-Signature=**" t`},
		{"https://u:pw@h/f?access_token=ab", "https://u:**@h/f?access_token=**"},
		{"https://h/f?page=2&sort=name", "https://h/f?page=2&sort=name"},
		{"SELECT 'oops; PRAGMA key = 'pw'", "SELECT 'oops; PRAGMA *** * '**'"},
		{"PRAGMA add_parquet_key('n', 'pw')", "PRAGMA add_parquet_key('*', '**')"},
		{"ATTACH 'f' AS n KEY 'pw'", "ATTACH 'f' AS n KEY '**'"},
		{"ATTACH 'f' AS n", "ATTACH 'f' AS n"},
		{"CREATE USER u PASSWORD $\n$pw$$", "CREATE USER u PASSWORD *\n*****"},
		{"GRANT CONNECT TO a, b IDENTIFIED BY pw, xy", "GRANT CONNECT TO a, b IDENTIFIED BY **, **"},
		{"ALTER KEYSTORE PASSWORD IDENTIFIED BY pw SET xy", "ALTER KEYSTORE PASSWORD IDENTIFIED BY ** SET **"},
		{"CONNECT u/pw@d", "CONNECT u/**@d"},
		{`CONN u/"pw"@d`, `CONN u/"**"@d`},
		{"ENCRYPTION = (MASTER_KEY = 'pw')", "ENCRYPTION = (MASTER_KEY = '**')"},
		{"MASTER_SYMMETRIC_KEY 'pw'", "MASTER_SYMMETRIC_KEY '**'"},
		{"WHERE api_key = 'pw' OR apikey = 'pw'", "WHERE api_key = '**' OR apikey = '**'"},
		{"HEADERS (Map {'API-KEY': 'pw'})", "HEADERS (Map {'API****': '**'})"},
		{"CONNECTION_STRING 'AccountKey=pw'", "CONNECTION_STRING 'AccountKey***'"},
		{"WITH KEY_SOURCE = 'pw'", "WITH KEY_SOURCE = '**'"},
		{"pw VARCHAR2(20) := 'pw'", "pw VARCHAR2(20) := '**'"},
		{"SELECT * FROM icebergS3('pw')", "SELECT * FROM icebergS3('**')"},
		{"ENGINE = S3Queue('pw')", "ENGINE = S3Queue('**')"},
		{"SELECT * FROM paimonS3('pw')", "SELECT * FROM paimonS3('**')"},
		{"ENGINE = MaterializedPostgreSQL('h', 'pw')", "ENGINE = MaterializedPostgreSQL('*', '**')"},
		{"SET authentication_string = 'pw'", "SET authentication_string = '**'"},
		{"SELECT hex(AES_ENCRYPT(a, 'pw'))", "SELECT hex(AES_ENCRYPT(a, '**'))"},
		{"SELECT pgp_sym_decrypt(a, 'pw')", "SELECT pgp_sym_decrypt(a, '**')"},
		{"SELECT encrypted, 'x'", "SELECT encrypted, 'x'"},
		{"PRAGMA rekey = 'pw'", "PRAGMA rekey = '**'"},
		{"SET api_token = 'pw'", "SET api_token = '**'"},
		{"SELECT * FROM mysql ('h', 'pw')", "SELECT * FROM mysql ('*', '**')"},
		{"SELECT 1; -- ALTER USER u PASSWORD 'pw'\nSELECT 'a'", "SELECT 1; -- ALTER USER u PASSWORD ****\nSELECT 'a'"},
		{"SELECT 1 /* pwd: pw */ , 'a'", "SELECT 1 /* pwd* ** */ , 'a'"},
		{`SET PASSWORD = 'a\'b' c`, `SET PASSWORD = '****' *`},
		{"SET PASSWORD = 'pw'; SELECT 'a'", "SET PASSWORD = '**'; SELECT 'a'"},
		{"SELECT f('a';'b'), password, 'c'", "SELECT f('a';'b'), password, '*'"},
		{"CREATE USER é IDENTIFIED BY\n\t'p w'", "CREATE USER é IDENTIFIED BY\n\t'* *'"},
		{"CREATE USER `it's` PASSWORD 'pw'", "CREATE USER `it's` PASSWORD '**'"},

		// Nothing here says it is a credential.
		{"SELECT a FROM t WHERE b = 'x' -- it's fine", "SELECT a FROM t WHERE b = 'x' -- it's fine"},
		{"SELECT mysql, s3 FROM remote WHERE a = 'x'", "SELECT mysql, s3 FROM remote WHERE a = 'x'"},
		{"SELECT * FROM OPENROWSET(BULK 'C:\\f.csv')", "SELECT * FROM OPENROWSET(BULK 'C:\\f.csv')"},
		{"CREATE VIRTUAL TABLE t USING fts5(a, tokenize = 'porter')", "CREATE VIRTUAL TABLE t USING fts5(a, tokenize = 'porter')"},
		{"PRAGMA encoding = 'UTF-8'", "PRAGMA encoding = 'UTF-8'"},
		{"SELECT 'http://h/a@b:c'", "SELECT 'http://h/a@b:c'"},
		{"SELECT password FROM t ORDER BY a", "SELECT password FROM t ORDER BY a"},
		{"", ""},
	} {
		got := Mask(tc.sql, 0, len(tc.sql))
		if got != tc.want {
			t.Errorf("Mask(%q)\n got %q\nwant %q", tc.sql, got, tc.want)
		}
		// An excerpt from any line on must be the same part of the whole.
		for i := range len(tc.sql) {
			if i > 0 && tc.sql[i-1] != '\n' {
				continue
			}
			if part := Mask(tc.sql, i, len(tc.sql)); part != got[i:] {
				t.Fatalf("Mask(%q, %d) = %q, want %q", tc.sql, i, part, got[i:])
			}
		}
	}
}

func TestMaskDoesNotAllocateWithoutCredential(t *testing.T) {
	sql := strings.Repeat("SELECT a, 'b' FROM t WHERE c = 1;\n", 50)
	if n := testing.AllocsPerRun(20, func() { Mask(sql, 0, len(sql)) }); n != 0 {
		t.Errorf("%v allocations, want 0", n)
	}
}

// TestSuspect checks that the quick test finds every word the mask knows.
func TestSuspect(t *testing.T) {
	words := []string{
		"access_key", "accesskey", "account_key", "accountkey", "api_key", "apikey", "api-key", "authentication_string",
		"credential", "crypt(", "encryption_key", "key_source", "keyset_from", "master_key", "symmetric_key", "sp_setapprole", "identified", "passw", "passphrase", "pwd", "private_key",
		"secret", "sp_addlogin", "sp_addlinkedsrvlogin", "token", "pragma", "pw", "attach", "connect", "conn", "://",
	}
	for _, f := range append(credentialFunctions, lakeFunctions...) {
		words = append(words, f+"(")
	}
	for _, w := range words {
		for _, sql := range []string{w, strings.ToUpper(w), "SELECT x_" + w + " y"} {
			if !Suspect(sql) {
				t.Errorf("Suspect(%q) = false", sql)
			}
		}
	}
	if Suspect("SELECT a, count(*) FROM users WHERE id = 1 ORDER BY name") {
		t.Error("a plain query is suspect")
	}
}

func FuzzMask(f *testing.F) {
	f.Add("CREATE USER u IDENTIFIED BY 'pw'", 3)
	f.Add("SELECT 'a\\'://x:y@z' -- password", 0)
	f.Fuzz(func(t *testing.T, sql string, from int) {
		if from < 0 || from > len(sql) {
			return
		}
		got := Mask(sql, from, len(sql))
		if full := maskSuspect(sql, from, len(sql)); full != got {
			t.Fatalf("Suspect(%q) is false, but the mask is %q", sql, full)
		}
		if len(got) != len(sql)-from {
			t.Fatalf("Mask changed the length of %q from %d to %d", sql, len(sql)-from, len(got))
		}
		for i := range len(got) {
			if got[i] != sql[from+i] && got[i] != '*' {
				t.Fatalf("Mask(%q) wrote %q at %d", sql, got[i], i)
			}
		}
	})
}

func BenchmarkMaskNothing(b *testing.B) {
	sql := "SELECT a FROM users WHERE name = 'unterminated"
	for b.Loop() {
		Mask(sql, 0, len(sql))
	}
}

// PostgreSQL, Redshift and DuckDB end a line comment at a lone carriage
// return; other dialects read on. Both readings are masked.
func TestMaskLoneCarriageReturn(t *testing.T) {
	const secret = "Zq7XsecV9k"
	for _, sql := range []string{
		"CREATE USER a PASSWORD -- c\r'" + secret,
		"CREATE USER a PASSWORD -- it's\r'" + secret,
		"CREATE USER a -- c\rPASSWORD '" + secret,
		"CREATE USER a PASSWORD -- c\r'" + secret + "' x",
		"ALTER USER a IDENTIFIED BY -- c\r" + secret + " QUOTA 1M",
		"SELECT 1 -- c\r; SET @pw = '" + secret,
		"SELECT 1; -- c\r it's\nCREATE USER a IDENTIFIED BY '" + secret + "' )",
		"SELECT 1; -- c\r it's\nCREATE USER a IDENTIFIED BY '" + secret,
	} {
		if got := Mask(sql, 0, len(sql)); strings.Contains(got, secret) {
			t.Errorf("%q shows the secret: %q", sql, got)
		}
	}
	const clean = "SELECT password -- c\rFROM t"
	if got := Mask(clean, 0, len(clean)); got != clean {
		t.Errorf("%q became %q", clean, got)
	}
}
