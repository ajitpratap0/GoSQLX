// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package transpiler

import (
	"math/bits"
	"strings"
	"testing"
)

// Each name is listed once for each source, in upper case, and is not a
// function SQL Server has.
func TestMissingInSQLServerTable(t *testing.T) {
	native := map[string]bool{}
	for _, name := range strings.Fields(`ABS ACOS ASCII ASIN ATAN ATN2 AVG CEILING CHAR CHARINDEX CHOOSE CHECKSUM COALESCE
		CONCAT CONCAT_WS CONVERT COS COT COUNT COUNT_BIG CUME_DIST DATALENGTH DATEADD DATEDIFF DATEDIFF_BIG DATEFROMPARTS
		DATENAME DATEPART DATETRUNC DATE_BUCKET DAY DEGREES DENSE_RANK DIFFERENCE EOMONTH EXP FIRST_VALUE FLOOR FORMAT GETDATE
		GETUTCDATE GREATEST GROUPING GROUPING_ID HASHBYTES IIF ISDATE ISJSON ISNULL ISNUMERIC JSON_ARRAY JSON_ARRAYAGG
		JSON_MODIFY JSON_OBJECT JSON_OBJECTAGG JSON_PATH_EXISTS JSON_QUERY JSON_VALUE LAG LAST_VALUE LEAD LEAST LEFT LEFT_SHIFT
		LEN LOG LOG10 LOWER LTRIM MAX MIN MONTH NCHAR NEWID NTILE NULLIF PATINDEX PERCENTILE_CONT PERCENTILE_DISC PERCENT_RANK
		PI POWER QUOTENAME RADIANS RAND RANK REGEXP_COUNT REGEXP_INSTR REGEXP_LIKE REGEXP_REPLACE REGEXP_SUBSTR REPLACE
		REPLICATE REVERSE RIGHT RIGHT_SHIFT ROUND ROW_NUMBER RTRIM SIGN SIN SOUNDEX SPACE SQRT SQUARE STDEV STDEVP STR
		STRING_AGG STRING_ESCAPE STRING_SPLIT STUFF SUBSTRING SUM SYSDATETIME SYSUTCDATETIME TAN TRANSLATE TRIM UNICODE UPPER
		VAR VARP YEAR`) {
		native[name] = true
	}
	for name, calls := range missingIndex() {
		var seen sources
		for _, c := range calls {
			if c.from == 0 || c.hint == "" {
				t.Errorf("%s: no source or no hint", name)
			}
			if both := seen & c.from; both != 0 {
				t.Errorf("%s: listed twice for %d source(s)", name, bits.OnesCount8(uint8(both)))
			}
			seen |= c.from
		}
		if name != strings.ToUpper(name) || native[name] {
			t.Errorf("%s: not an upper-case name that SQL Server lacks", name)
		}
	}
}
