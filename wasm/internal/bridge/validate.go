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

package bridge

import (
	"fmt"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	sqlkeywords "github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// holdsNoStatements reports whether sql tokenizes to nothing but the
// end-of-input marker and empty statements: empty, whitespace-only,
// comment-only or lone-";" input. Such input is valid with zero statements, as
// in `gosqlx validate`. It is only consulted after parsing or validation
// failed, so valid input pays nothing.
func holdsNoStatements(sql string, dialect sqlkeywords.SQLDialect) bool {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	if dialect != "" {
		tkz.SetDialect(dialect)
	}
	tokens, err := tkz.TokenizeString(sql)
	if err != nil {
		return false
	}
	for i := range tokens {
		if t := tokens[i].Token.Type; t != models.TokenTypeEOF && t != models.TokenTypeSemicolon {
			return false
		}
	}
	return true
}

// Validate checks SQL syntax in the selected playground dialect.
func Validate(sql, dialect string) error {
	d := Dialect(dialect)
	var err error
	if d == "" {
		err = gosqlx.Validate(sql)
	} else if perr := parser.ValidateWithDialect(sql, d); perr != nil {
		err = fmt.Errorf("%w: %w", gosqlx.ErrSyntax, perr)
	}
	if err != nil && holdsNoStatements(sql, d) {
		return nil
	}
	return err
}
