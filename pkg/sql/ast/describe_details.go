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

package ast

import "strings"

// DescribeObjectDetails holds a Snowflake routine's parameter types or the
// TYPE option of DESCRIBE TABLE. A non-nil empty signature writes ().
type DescribeObjectDetails struct {
	Name           ObjectName
	ParameterTypes []string
	TableType      string
}

// RenderSQL renders the object name and its DESCRIBE suffix.
func (d *DescribeObjectDetails) RenderSQL(st DDLStyle) string {
	var b strings.Builder
	writeObjectName(&b, d.Name, st)
	if d.ParameterTypes != nil {
		b.WriteByte('(')
		for i, typ := range d.ParameterTypes {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(QuoteDataType(typ))
		}
		b.WriteByte(')')
	}
	if d.TableType != "" {
		b.WriteString(st.kw(" TYPE = "))
		b.WriteString(st.kw(d.TableType))
	}
	return b.String()
}
