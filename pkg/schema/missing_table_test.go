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

package schema_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/schema"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// DuckDB reads "https://..." as a table name, so a message that names a
// missing table can quote a URL with a login or a signature.
func TestMissingTableMasksURLCredentials(t *testing.T) {
	for _, name := range []string{
		"https://u:S3cretPw@h/f.csv", "https://h/f.csv?se=1&sig=S3cretPw", "s3://b/k?X-Amz-Signature=S3cretPw",
	} {
		tree, err := gosqlx.ParseWithDialect(`SELECT a FROM "`+name+`"`, keywords.DialectDuckDB)
		if err != nil {
			t.Fatal(err)
		}
		cat := schema.NewCatalog()
		found := append(schema.ValidateQuery(tree, cat), schema.NewScopedCatalogValidator(cat).ValidateAST(tree)...)
		if len(found) == 0 {
			t.Fatalf("%s: the missing table is not reported", name)
		}
		for _, f := range found {
			if strings.Contains(f.Message, "S3cretPw") {
				t.Errorf("the message shows the credential: %s", f.Message)
			}
		}
	}
}
