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

package security

import (
	"encoding/json"
	"strings"
	"testing"
)

// Findings go to reports and CI logs, so the SQL they quote hides credentials.
func TestFindingsMaskCredentials(t *testing.T) {
	for _, sql := range []string{
		"SELECT 1; ATTACH 'host=h password=S3cretPw' AS p (TYPE postgres)",
		"SELECT 1; EXEC 'S3cretPw'",
		"SELECT * FROM users WHERE password = 'S3cretPw' OR 1 = 1",
	} {
		res := NewScanner().ScanSQL(sql)
		if len(res.Findings) == 0 {
			t.Errorf("%s: no finding", sql)
		}
		if dump, err := json.Marshal(res); err != nil || strings.Contains(string(dump), "S3cretPw") {
			t.Errorf("%s: %v, the findings show the credential: %s", sql, err, dump)
		}
	}
}
