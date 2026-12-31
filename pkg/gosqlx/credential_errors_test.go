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

package gosqlx_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// credentialStatements hold S3cretPw where the server takes a password or key.
var credentialStatements = map[keywords.SQLDialect][]string{
	keywords.DialectSQLServer: {
		"CREATE LOGIN u WITH PASSWORD = 'S3cretPw'",
		"ALTER LOGIN u WITH PASSWORD = 'S3cretPw' OLD_PASSWORD = 'S3cretPw'",
		"OPEN SYMMETRIC KEY k DECRYPTION BY PASSWORD = 'S3cretPw'",
		"CREATE DATABASE SCOPED CREDENTIAL c WITH IDENTITY = 'x', SECRET = 'S3cretPw'",
		"SELECT * FROM OPENROWSET('MSOLEDBSQL', 'h';'u';'S3cretPw', 'q')",
	},
	keywords.DialectMySQL: {
		"CREATE USER u IDENTIFIED BY 'S3cretPw'",
		"ALTER USER u IDENTIFIED WITH x BY 'S3cretPw'",
		"SET PASSWORD FOR u = 'S3cretPw'",
		"CHANGE REPLICATION SOURCE TO SOURCE_PASSWORD = 'S3cretPw'",
	},
	keywords.DialectMariaDB: {
		"GRANT ALL ON *.* TO u IDENTIFIED BY 'S3cretPw'",
		"CREATE TABLE t (a INT) ENGINE=CONNECT CONNECTION='mysql://u:S3cretPw@h/d'",
	},
	keywords.DialectOracle: {
		"CREATE USER u IDENTIFIED BY S3cretPw",
		`ALTER USER u IDENTIFIED BY "S3cretPw" REPLACE "S3cretPw"`,
		"CREATE DATABASE LINK l CONNECT TO u IDENTIFIED BY S3cretPw USING 'x'",
		"SET ROLE r IDENTIFIED BY S3cretPw",
	},
	keywords.DialectPostgreSQL: {
		"ALTER ROLE u WITH LOGIN PASSWORD 'S3cretPw' CREATEDB",
		"CREATE USER MAPPING FOR u SERVER s OPTIONS (user 'u', password 'S3cretPw')",
		"CREATE SUBSCRIPTION s CONNECTION 'host=h password=S3cretPw' PUBLICATION p",
	},
	keywords.DialectSnowflake: {
		"CREATE STAGE s URL='s3://b' CREDENTIALS = (AWS_KEY_ID='a' AWS_SECRET_KEY='S3cretPw')",
		"ALTER USER u SET PASSWORD = 'S3cretPw'",
	},
	keywords.DialectRedshift: {
		"COPY t FROM 's3://b' CREDENTIALS 'aws_access_key_id=a;aws_secret_access_key=S3cretPw'",
	},
	keywords.DialectClickHouse: {
		"CREATE USER u IDENTIFIED WITH plaintext_password BY 'S3cretPw'",
		"SELECT * FROM mysql('h', 'd', 't', 'u', 'S3cretPw')",
	},
	keywords.DialectDuckDB: {
		"CREATE SECRET s (TYPE S3, KEY_ID 'a', SECRET 'S3cretPw')",
	},
}

// TestErrorsKeepCredentialsOut breaks statements that hold a credential in many
// ways. Callers log errors, so no message may contain it, also when the stray
// quote is right beside it.
func TestErrorsKeepCredentialsOut(t *testing.T) {
	const secret = "S3cretPw"
	failed := 0
	for dialect, list := range credentialStatements {
		for _, stmt := range list {
			broken := []string{stmt + "'", stmt + `"`, stmt + " 1e", stmt + " /*", stmt + "\x01", stmt + " ( ,", stmt + "; SELECT 'x", "SELECT 1;\n" + stmt + "\n'"}
			for i := 0; i < len(stmt); i++ {
				broken = append(broken, stmt[:i])
				// Words stay whole: once PASSWORD is misspelt, nothing says
				// that a password follows.
				if strings.IndexByte(" '\"=(),;", stmt[i]) >= 0 {
					broken = append(broken, stmt[:i]+stmt[i+1:], stmt[:i]+"'"+stmt[i:], stmt[:i+1]+"'"+stmt[i+1:], stmt[:i]+")"+stmt[i:])
				}
			}
			for _, sql := range broken {
				_, parseErr := gosqlx.ParseWithDialect(sql, dialect)
				_, toPostgres := gosqlx.Transpile(sql, dialect, keywords.DialectPostgreSQL)
				_, toSnowflake := gosqlx.Transpile(sql, dialect, keywords.DialectSnowflake)
				_, lintErr := gosqlx.LintWithDialect(sql, dialect)
				_, formatErr := gosqlx.FormatWithDialect(sql, gosqlx.DefaultFormatOptions(), dialect)
				_, normalizeErr := gosqlx.Normalize(sql, gosqlx.WithDialect(string(dialect)))
				for _, err := range []error{gosqlx.Validate(sql), parseErr, toPostgres, toSnowflake, lintErr, formatErr, normalizeErr} {
					if err == nil {
						continue
					}
					failed++
					if strings.Contains(err.Error(), secret) {
						t.Errorf("%s: %q\nthe error shows the credential: %v", dialect, sql, err)
					}
				}
			}
		}
	}
	if failed == 0 {
		t.Fatal("no statement failed")
	}
}
