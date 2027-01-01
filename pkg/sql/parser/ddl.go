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

// Package parser - ddl.go
// DDL statement parsing: CREATE dispatch, CREATE TABLE core, partitioning,
// DROP, TRUNCATE.
// Related modules:
//   - ddl_columns.go  - column definitions and table constraints
//   - ddl_index.go    - CREATE INDEX
//   - ddl_view.go     - CREATE VIEW, CREATE MATERIALIZED VIEW, REFRESH
//   - ddl_objects.go  - verbatim objects, CREATE TABLE heads/tails, options

package parser

import (
	"math"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// isTokenMatch checks if the current token matches the given keyword
// This handles both keyword tokens and identifier tokens with matching literal values
// (needed because some keywords like DATA, NO may be tokenized as identifiers)
func (p *Parser) isTokenMatch(keyword string) bool {
	// Check if token literal matches the keyword (case-insensitive)
	v := p.currentToken.Token.Value
	return len(v) == len(keyword) && strings.EqualFold(v, keyword)
}

// parseCreateStatement parses CREATE statements. TABLE, VIEW, MATERIALIZED
// VIEW and INDEX (and MariaDB SEQUENCE) get dedicated AST nodes; every other
// object (SCHEMA, FUNCTION, TRIGGER, USER, ...) is kept verbatim as a
// UtilityStatement so it round-trips unchanged.
func (p *Parser) parseCreateStatement() (ast.Statement, error) {
	createIdx := p.currentPos - 1 // the CREATE token
	if p.isUnquotedWord("MODEL") && p.isRedshiftModelForm() && !p.anyEngine() {
		return nil, p.expectedError("the Redshift dialect for CREATE MODEL with IAM_ROLE")
	}
	if p.duckDB() {
		if kind := p.duckDBObjectKind(); kind != "" {
			return p.parseVerbatimFrom(createIdx, "CREATE "+kind)
		}
	}
	if p.isUnquotedWord("MASKING") && p.peekValueIs(1, "POLICY") && p.peekValueIs(3, "WITH") {
		return nil, p.expectedError("Redshift for CREATE MASKING POLICY ... WITH")
	}
	if p.IsSQLServer() && p.isUnquotedWord("SYMMETRIC") {
		return p.parseSymmetricKey("CREATE")
	}
	if p.dialectTyped == dialect.Oracle && p.peekTypeAt(1) == models.TokenTypeTable && p.isUnquotedWord("BLOCKCHAIN") {
		return p.parseCoverageOracleBlockchainTable()
	}
	if p.administrativeObjectAhead() {
		if stmt, err := p.parseAdministrativeDDL("CREATE"); stmt != nil || err != nil {
			return stmt, err
		}
	}
	if p.dialectTyped == dialect.ClickHouse && p.isClickHouseSchedulerCreate() {
		return p.parseClickHouseSchedulerCreate()
	}
	if p.dialectTyped == dialect.SQLServer && p.sqlServerXMLIndexAhead() {
		return p.parseSQLServerXMLIndex()
	}
	if kind := p.createVerbatimKind(); kind != "" {
		if kind == "CREATE RESOURCE" && p.isClickHouseResourceOperations() {
			return nil, p.expectedError("CREATE RESOURCE clause")
		}
		return p.parseVerbatimFrom(createIdx, kind)
	}

	// Modifiers: OR REPLACE, OR ALTER, and the table / view kind words.
	orReplace, orAlter := false, false
	var mods []string
	for {
		if p.isType(models.TokenTypeOr) {
			p.advance() // Consume OR
			switch {
			case p.isType(models.TokenTypeReplace):
				orReplace = true
			case p.isTokenMatch("ALTER"):
				orAlter = true
			default:
				return nil, p.expectedError("REPLACE after OR")
			}
			p.advance() // Consume REPLACE / ALTER
			continue
		}
		switch w := p.wordAt(0); w {
		case "TEMPORARY", "TEMP", "GLOBAL", "LOCAL", "UNLOGGED", "TRANSIENT",
			"VOLATILE", "SECURE", "FORCE", "RECURSIVE":
			mods = append(mods, w)
			p.advance()
			continue
		case "EDITIONABLE", "NONEDITIONABLE", "EDITIONING":
			// Oracle edition-based redefinition: CREATE EDITIONABLE VIEW.
			if p.alterDialect(dialectOracle) {
				mods = append(mods, w)
				p.advance()
				continue
			}
		case "PRIVATE":
			// Oracle: CREATE PRIVATE TEMPORARY TABLE.
			if nw := p.wordAt(1); nw == "TEMPORARY" && p.alterDialect(dialectOracle) {
				mods = append(mods, w, nw)
				p.advance()
				p.advance()
				continue
			}
		case "NO":
			if p.wordAt(1) == "FORCE" {
				mods = append(mods, "NO", "FORCE")
				p.advance()
				p.advance()
				continue
			}
		}
		break
	}
	modText := strings.Join(mods, " ")
	temporary := false
	for _, m := range mods {
		if m == "TEMP" || m == "TEMPORARY" {
			temporary = true
		}
	}

	if p.IsOracle() && !orAlter && modText == "" && p.takeWords("JSON", "RELATIONAL", "DUALITY", "VIEW") {
		return p.parseCreateView(orReplace, false, true)
	}
	if p.IsSnowflake() && !orAlter && modText == "" && p.acceptWords("SEMANTIC", "VIEW") {
		return p.parseSnowflakeCreateSemanticView(orReplace)
	}
	// Determine object type
	switch {
	case p.isType(models.TokenTypeMaterialized):
		p.advance() // Consume MATERIALIZED
		if !p.isType(models.TokenTypeView) {
			return nil, p.expectedError("VIEW after MATERIALIZED")
		}
		p.advance() // Consume VIEW
		// Oracle: CREATE MATERIALIZED VIEW LOG ON table ... is kept as written.
		// ClickHouse names a view "log" with ON CLUSTER, so that spelling and
		// every dialect without the statement keep the structured parse.
		if p.wordAt(0) == "LOG" && p.wordAt(1) == "ON" && p.wordAt(2) != "CLUSTER" &&
			p.alterDialect(dialectOracle) && modText == "" && !orAlter && !orReplace {
			saved := p.currentPos
			p.advance() // LOG
			p.advance() // ON
			if _, err := p.parseQualifiedName(); err != nil {
				return nil, p.qualifiedNameError(err, "table name after ON")
			}
			p.seek(saved)
			return p.parseVerbatimFrom(createIdx, "CREATE MATERIALIZED VIEW LOG")
		}
		if modText != "" || orAlter {
			return nil, p.expectedError("MATERIALIZED VIEW without " + modText)
		}
		stmt, err := p.parseCreateMaterializedView()
		if err != nil {
			return nil, err
		}
		stmt.OrReplace = orReplace
		return stmt, nil
	case p.isType(models.TokenTypeView):
		p.advance() // Consume VIEW
		stmt, err := p.parseCreateView(orReplace, temporary, false)
		if err != nil {
			return nil, err
		}
		stmt.OrAlter = orAlter
		if modText != "TEMPORARY" {
			stmt.Modifiers = modText
		}
		return stmt, nil
	case p.isType(models.TokenTypeTable):
		p.advance() // Consume TABLE
		if p.IsBigQuery() && !orAlter && modText == "" && p.isUnquotedWord("FUNCTION") && p.peekTypeAt(1) != models.TokenTypeLParen {
			return p.parseBigQueryTableFunction(orReplace)
		}
		if (orAlter && (!p.IsSnowflake() || orReplace)) || (modText != "" && ast.TableKindText(modText) == "") {
			return nil, p.expectedError("TABLE kind")
		}
		stmt, err := p.parseCreateTable(temporary)
		if err != nil {
			return nil, err
		}
		stmt.OrReplace = orReplace
		stmt.OrAlter = orAlter
		if modText != "TEMPORARY" {
			stmt.Kind = modText
		}
		return stmt, nil
	}
	// MariaDB: CREATE [OR REPLACE] [TEMPORARY] SEQUENCE
	if p.isMariaDB() && p.isTokenMatch("SEQUENCE") && !orAlter && (modText == "" || modText == "TEMPORARY") {
		seqPos := p.currentLocation() // position of SEQUENCE token
		p.advance()                   // Consume SEQUENCE
		stmt, err := p.parseCreateSequenceStatement(orReplace)
		if err != nil {
			return nil, err
		}
		stmt.Temporary = temporary
		if stmt.Pos.IsZero() {
			stmt.Pos = seqPos
		}
		return stmt, nil
	}
	if modText != "" || orAlter {
		return nil, p.expectedError("TABLE or VIEW after " + modText)
	}

	// [UNIQUE] [FULLTEXT | SPATIAL | BITMAP | [NON]CLUSTERED] INDEX
	unique := false
	if p.isType(models.TokenTypeUnique) {
		p.advance() // Consume UNIQUE
		unique = true
	}
	indexKind := ""
	if k := ast.IndexKindText(p.wordAt(0)); k != "" && p.wordAt(1) == "INDEX" &&
		(k != "COLUMNSTORE" || p.alterDialect(dialectSQLServer)) &&
		k != "XML" &&
		(k != "SEARCH" || p.IsBigQuery() && !unique) &&
		(k != "VECTOR" || p.IsBigQuery() && !unique || p.IsSQLServer() || p.IsOracle()) {
		indexKind = k
		p.advance()
	} else if k != "" && p.wordAt(1) == "COLUMNSTORE" && p.wordAt(2) == "INDEX" &&
		(k == "CLUSTERED" || k == "NONCLUSTERED") && p.alterDialect(dialectSQLServer) {
		// SQL Server columnstore indexes.
		indexKind = k + " COLUMNSTORE"
		p.advance()
		p.advance()
	}
	if p.isType(models.TokenTypeIndex) {
		p.advance() // Consume INDEX
		stmt, err := p.parseCreateIndex(unique, indexKind)
		if err != nil {
			return nil, err
		}
		stmt.Kind = indexKind
		stmt.OrReplace = orReplace
		return stmt, nil
	}
	if unique {
		return nil, p.expectedError("INDEX after UNIQUE")
	}

	return nil, p.expectedError("TABLE, VIEW, MATERIALIZED VIEW, or INDEX after CREATE")
}

// parseCreateTable parses CREATE TABLE after the TABLE keyword: the column
// list, or one of the LIKE / CLONE / PARTITION OF / AS forms, followed by
// partitioning, table options, ClickHouse engine clauses and an optional
// AS query.
func (p *Parser) parseCreateTable(temporary bool) (*ast.CreateTableStatement, error) {
	stmt := &ast.CreateTableStatement{
		Temporary: temporary,
	}

	// Check for IF NOT EXISTS
	if p.isType(models.TokenTypeIf) {
		p.advance() // Consume IF
		if !p.isType(models.TokenTypeNot) {
			return nil, p.expectedError("NOT after IF")
		}
		p.advance() // Consume NOT
		if !p.isType(models.TokenTypeExists) {
			return nil, p.expectedError("EXISTS after NOT")
		}
		p.advance() // Consume EXISTS
		stmt.IfNotExists = true
	}

	if err := p.parseCreateTableName(stmt); err != nil {
		return nil, err
	}
	var err error

	if stmt.OnCluster, err = p.parseOnCluster(); err != nil {
		return nil, err
	}

	// Snowflake: COPY GRANTS may precede the column list or AS query.
	if p.wordAt(0) == "COPY" && p.wordAt(1) == "GRANTS" {
		pos := p.currentLocation()
		p.advance() // COPY
		p.advance() // GRANTS
		stmt.Options = append(stmt.Options, ast.TableOption{Name: "COPY GRANTS", Form: ast.TableOptionFlag, Pos: pos})
	}

	if p.IsSnowflake() && p.isUnquotedWord("USING") && p.peekValueIs(1, "TEMPLATE") {
		return p.parseSnowflakeTemplate(stmt)
	}
	hasSource, err := p.parseCreateTableSource(stmt)
	if err != nil {
		return nil, err
	}
	if !hasSource && p.isType(models.TokenTypeLParen) && !p.isInsertQueryParenStart() {
		// CREATE TABLE t (a, b) AS query: PostgreSQL, Oracle, Snowflake
		// and Redshift name the columns without types; MySQL, MariaDB,
		// SQL Server, BigQuery and ClickHouse reject the form. SQLite
		// rejects it too (live SQLite 3.54), but origin/main accepted it
		// under sqlite, so it stays accepted there for parity only.
		var cols []string
		var quotes []ast.NameQuote
		ok := false
		if p.alterDialect(dialectPostgres, dialectOracle, dialectSQLite, dialectSnowflake, dialectRedshift) {
			cols, quotes, ok = p.parseCTASColumnList()
		}
		if ok {
			stmt.AsColumns, stmt.AsColumnQuotes = cols, quotes
		} else if err := p.parseCreateTableElements(stmt); err != nil {
			return nil, err
		}
	} else if !hasSource && !p.mysqlCTASConflict() && !p.mysqlBareQuery() && !p.isType(models.TokenTypeAs) && p.matchOptionSpec(p.tableSpecs()) == nil &&
		!(p.dialect == string(keywords.DialectClickHouse) && (p.isEngineClauseStart() || p.isUnquotedWord("EMPTY"))) &&
		!(p.IsBigQuery() && p.wordAt(1) == "BY" && (p.isType(models.TokenTypePartition) || p.wordAt(0) == "CLUSTER")) {
		return nil, p.expectedError("(")
	}

	if err := p.parseCreateTableTail(stmt); err != nil {
		return nil, err
	}
	if p.IsSnowflake() {
		if stmt.RowAccess, err = p.snowflakeRowAccess(); err != nil {
			return nil, err
		}
		if stmt.Tags, err = p.snowflakeObjectTags(); err != nil {
			return nil, err
		}
	}
	// Without a column list, a source or a query there is nothing to
	// create: CREATE TABLE t ENGINE = x.
	if !hasSource && stmt.AsQuery == nil && stmt.AsTable == "" && !stmt.AsTableKeyword && !stmt.HasClickHouseTableFunction() && !stmt.EmptyColumns &&
		len(stmt.Columns)+len(stmt.Constraints)+len(stmt.PeriodDefinitions) == 0 {
		if p.dialectTyped == dialect.ClickHouse && inferClickHouseTableSchema(stmt) {
			return stmt, nil
		}
		return nil, p.expectedError("( or AS")
	}
	return stmt, nil
}

// parseCTASColumnList parses the column-name list of CREATE TABLE t (a, b)
// AS query when the parenthesized list holds only names and is followed by
// AS and a query; it reports false and leaves the position unchanged
// otherwise (the list then holds column definitions).
func (p *Parser) parseCTASColumnList() ([]string, []ast.NameQuote, bool) {
	start := p.currentPos
	saved := p.snapshotState()
	// First pass without allocating: is this a name list followed by AS
	// and a query? Column definitions (the common case) fail at once.
	ok := p.skipCTASColumnNames(nil, nil)
	p.restoreState(saved)
	p.seek(start)
	if !ok {
		return nil, nil, false
	}
	var cols []string
	var quotes []ast.NameQuote
	p.skipCTASColumnNames(&cols, &quotes)
	return cols, quotes, true
}

// skipCTASColumnNames consumes "(name, ...) AS" when a query follows it,
// collecting the names into cols and quotes when they are not nil. It
// reports whether the pattern matched; the position is then after the ")".
func (p *Parser) skipCTASColumnNames(cols *[]string, quotes *[]ast.NameQuote) bool {
	p.advance() // (
	n := 0
	for p.isIdentifier() || p.isNonReservedKeyword() {
		if cols != nil {
			*quotes = nameQuoteList(*quotes, n, p.currentNameQuote())
			*cols = append(*cols, p.currentToken.Token.Value)
		}
		n++
		p.advance()
		if p.isType(models.TokenTypeComma) {
			p.advance()
			continue
		}
		if !p.isType(models.TokenTypeRParen) {
			return false
		}
		p.advance()
		if !p.isType(models.TokenTypeAs) {
			return p.IsPostgreSQL() && p.postgresCTASOptionAhead()
		}
		switch p.tokenAt(1).Token.Type {
		case models.TokenTypeTable, models.TokenTypeSelect, models.TokenTypeWith,
			models.TokenTypeValues, models.TokenTypeLParen:
			return true
		}
		return p.duckDB() && p.isQueryWordAt(1) || p.IsPostgreSQL() && p.peekValueIs(1, "EXECUTE")
	}
	return false
}

// parseCreateTableElements parses the parenthesized column definitions,
// table constraints and MariaDB PERIOD FOR clauses of CREATE TABLE.
func (p *Parser) parseCreateTableElements(stmt *ast.CreateTableStatement) error {
	p.advance() // Consume (
	if p.isType(models.TokenTypeRParen) && p.IsPostgreSQL() {
		p.markPostgreSQLForm()
		stmt.EmptyColumns = true
		p.advance()
		return nil
	}
	columns := p.columnDefsCap()

	// Parse column definitions and constraints
	likeSeen := false
	for {
		// MariaDB / SQL Server: PERIOD FOR name (start_col, end_col), an
		// application-time or system-time period. Without FOR, PERIOD is a
		// column name: CREATE TABLE t (a int, period int).
		if (p.isMariaDB() || p.dialectTyped == dialect.SQLServer) && p.isTokenMatch("PERIOD") && p.peekValueIs(1, "FOR") {
			periodPos := p.currentLocation() // position of PERIOD keyword
			pd, err := p.parsePeriodDefinition()
			if err != nil {
				return err
			}
			pd.Pos = periodPos
			stmt.PeriodDefinitions = append(stmt.PeriodDefinitions, pd)
		} else if p.isTableConstraintStart() {
			// Check for table-level constraints and index elements
			var constraint ast.TableConstraint
			if err := p.parseTableConstraintInto(&constraint, true); err != nil {
				return err
			}
			likeSeen = likeSeen || constraint.Type == "LIKE"
			constraint.BeforeColumn = int32(min(len(stmt.Columns)+1, math.MaxInt32))
			stmt.Constraints = append(stmt.Constraints, constraint)
		} else {
			// PostgreSQL and Redshift accept column definitions after a
			// LIKE element; the element keeps its place (BeforeColumn) so
			// the source's columns stay first. MySQL and MariaDB allow LIKE
			// only as the sole element.
			if likeSeen && !p.dialectAllows(dialect.PostgreSQL, dialect.Redshift, dialect.Generic) {
				return p.expectedError("no column definition after LIKE source_table")
			}
			// Parse column definition into a local value (no heap
			// object per column); the list keeps a copy.
			var colDef ast.ColumnDef
			var err error
			if (stmt.OfType != "" || stmt.PartitionOf != "") && p.IsPostgreSQL() {
				err = p.postgresTypedColumn(&colDef)
			} else {
				err = p.parseColumnOrAttribute(&colDef, stmt.OfType != "")
			}
			if err != nil {
				return err
			}
			if cap(stmt.Columns) == 0 {
				stmt.Columns = make([]ast.ColumnDef, 0, columns)
			}
			stmt.Columns = append(stmt.Columns, colDef)
		}

		// Check for more definitions
		if p.isType(models.TokenTypeComma) {
			p.advance() // Consume comma
			if p.isType(models.TokenTypeRParen) && p.dialectTyped == dialect.ClickHouse {
				stmt.EnsureClickHouse().TrailingComma = true
				break
			}
			continue
		}
		break
	}

	// Expect closing parenthesis
	if !p.isType(models.TokenTypeRParen) {
		return p.expectedError(")")
	}
	p.advance() // Consume )
	return nil
}

// columnDefsCap estimates how many column definitions the CREATE TABLE list
// that starts at the current token has: its elements up to the closing
// parenthesis, without those that start with a constraint keyword. It is a
// capacity hint, so it looks at a bounded number of tokens and elements.
func (p *Parser) columnDefsCap() int {
	const window, most = 512, 64
	end := min(p.currentPos+window, len(p.tokens)-1)
	n, depth := 1, 0
	for i := p.currentPos; i < end && n < most; i++ {
		switch p.tokens[i].Token.Type {
		case models.TokenTypeLParen:
			depth++
		case models.TokenTypeRParen:
			if depth == 0 {
				return n
			}
			depth--
		case models.TokenTypeComma:
			if depth == 0 {
				switch p.tokens[i+1].Token.Type {
				case models.TokenTypeConstraint, models.TokenTypePrimary, models.TokenTypeForeign,
					models.TokenTypeUnique, models.TokenTypeCheck:
				default:
					n++
				}
			}
		}
	}
	return n
}

// parsePartitionByClause parses the partitioning method and key after
// PARTITION BY: RANGE | LIST [COLUMNS] (key), [LINEAR] HASH | KEY (key)
// [PARTITIONS n], Oracle INTERVAL (expr), and MariaDB SYSTEM_TIME
// [INTERVAL n unit].
func (p *Parser) parsePartitionByClause() (*ast.PartitionBy, error) {
	return p.parsePartitionByMethod(false)
}

// parsePartitionByMethod parses a partitioning method and key. With sub it
// parses the SUBPARTITION BY form: the count keyword is SUBPARTITIONS and a
// further SUBPARTITION BY is not allowed.
func (p *Parser) parsePartitionByMethod(sub bool) (*ast.PartitionBy, error) {
	if !sub && p.coverageOracleAutomaticListAhead() {
		return p.parseCoverageOracleAutomaticList()
	}
	partitionBy := &ast.PartitionBy{}

	if p.wordAt(0) == "LINEAR" {
		partitionBy.Linear = true
		p.advance()
	}
	switch w := p.wordAt(0); {
	case w == "RANGE" || w == "LIST":
		partitionBy.Type = w
		p.advance()
		if p.wordAt(0) == "COLUMNS" {
			partitionBy.Type += " COLUMNS"
			p.advance()
		}
	case w == "HASH" || w == "KEY":
		partitionBy.Type = w
		p.advance()
	case w == "SYSTEM_TIME" && !partitionBy.Linear:
		partitionBy.Type = w
		p.advance()
		if p.isType(models.TokenTypeInterval) {
			e, err := p.parseExpression()
			if err != nil {
				return nil, err
			}
			partitionBy.Interval = e
		}
		return partitionBy, nil
	default:
		return nil, p.expectedError("RANGE, LIST, or HASH")
	}
	if partitionBy.Linear && partitionBy.Type != "HASH" && partitionBy.Type != "KEY" {
		return nil, p.expectedError("HASH or KEY after LINEAR")
	}

	// Expect opening parenthesis
	if !p.isType(models.TokenTypeLParen) {
		return nil, p.expectedError("(")
	}
	p.advance() // Consume (

	// Parse the partition key: plain columns, or expressions such as
	// YEAR(created_at). KEY () may be empty.
	plain := true
	var exprs []ast.Expression
	for !(partitionBy.Type == "KEY" && p.isType(models.TokenTypeRParen) && len(exprs) == 0) {
		next := p.peekToken().Token.Type
		if p.isIdentifier() && (next == models.TokenTypeComma || next == models.TokenTypeRParen) {
			partitionBy.Columns = append(partitionBy.Columns, p.currentToken.Token.Value)
			exprs = append(exprs, &ast.Identifier{Name: p.currentToken.Token.Value})
			p.advance()
		} else {
			e, err := p.parseExpression()
			if err != nil {
				return nil, err
			}
			if p.isIdentifier() && p.IsPostgreSQL() {
				if e, err = p.postgresIndexKey(e); err != nil {
					return nil, err
				}
			}
			plain = false
			exprs = append(exprs, e)
		}
		if p.isType(models.TokenTypeComma) {
			p.advance() // Consume comma
			continue
		}
		break
	}
	if !plain {
		partitionBy.Columns = nil
		partitionBy.Expressions = exprs
	}

	// Expect closing parenthesis
	if !p.isType(models.TokenTypeRParen) {
		return nil, p.expectedError(")")
	}
	p.advance() // Consume )

	// Oracle interval partitioning: INTERVAL (expr)
	if partitionBy.Type == "RANGE" && p.isType(models.TokenTypeInterval) &&
		p.peekToken().Token.Type == models.TokenTypeLParen {
		p.advance() // INTERVAL
		p.advance() // (
		e, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		if !p.isType(models.TokenTypeRParen) {
			return nil, p.expectedError(")")
		}
		p.advance()
		partitionBy.Interval = e
	}
	// MySQL / Oracle partition count: PARTITIONS n (SUBPARTITIONS n)
	countWord := "PARTITIONS"
	if sub {
		countWord = "SUBPARTITIONS"
	}
	if p.wordAt(0) == countWord && p.peekToken().Token.Type == models.TokenTypeNumber {
		p.advance()
		e, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		partitionBy.Partitions = e
	}
	// MySQL / Oracle composite partitioning: SUBPARTITION BY method (key)
	// [SUBPARTITIONS n]
	if !sub && p.wordAt(0) == "SUBPARTITION" && p.wordAt(1) == "BY" &&
		p.alterDialect(dialectMySQLFamily, dialectOracle) {
		p.advance() // SUBPARTITION
		p.advance() // BY
		s, err := p.parsePartitionByMethod(true)
		if err != nil {
			return nil, err
		}
		partitionBy.Sub = s
	}

	return partitionBy, nil
}

// parsePartitionDefinition parses a single partition definition:
// PARTITION name [VALUES LESS THAN (...) | VALUES IN (...) | VALUES (...) |
// VALUES FROM (...) TO (...) | HISTORY | CURRENT] [TABLESPACE ts].
func (p *Parser) parsePartitionDefinition() (*ast.PartitionDefinition, error) {
	return p.parsePartitionDef(false)
}

// parsePartitionDef parses a partition definition, or with sub a
// SUBPARTITION definition (MySQL, Oracle), which has the same form.
func (p *Parser) parsePartitionDef(sub bool) (*ast.PartitionDefinition, error) {
	partDef := &ast.PartitionDefinition{}

	// Expect PARTITION (or SUBPARTITION) keyword
	if sub {
		if p.wordAt(0) != "SUBPARTITION" {
			return nil, p.expectedError("SUBPARTITION")
		}
	} else if !p.isType(models.TokenTypePartition) {
		return nil, p.expectedError("PARTITION")
	}
	p.advance() // Consume PARTITION

	// Parse partition name (supports double-quoted identifiers)
	if !p.isIdentifier() && !p.isNonReservedKeyword() {
		return nil, p.expectedError("partition name")
	}
	partDef.Name = p.currentToken.Token.Value
	partDef.NameQuote = p.currentNameQuote()
	p.advance()

	switch w := p.wordAt(0); {
	case w == "HISTORY" || w == "CURRENT":
		// MariaDB system-versioning partitions
		partDef.Type = w
		p.advance()
	case p.isType(models.TokenTypeValues):
		p.advance() // Consume VALUES
		if err := p.parsePartitionValues(partDef); err != nil {
			return nil, err
		}
	}

	if p.isMySQLFamily() && (p.isWord("ENGINE") || p.isWord("STORAGE") && p.peekValueIs(1, "ENGINE")) {
		if err := p.mysqlPartitionEngine(partDef); err != nil {
			return nil, err
		}
	}
	if p.dialectTyped.IsMySQLFamily() {
		if err := p.mysqlMariaDBPartitionOptions(partDef); err != nil {
			return nil, err
		}
	}
	// Parse optional TABLESPACE
	if p.isTokenMatch("TABLESPACE") {
		p.advance() // Consume TABLESPACE
		if !p.isIdentifier() && !p.isNonReservedKeyword() {
			return nil, p.expectedError("tablespace name")
		}
		partDef.Tablespace = p.currentToken.Token.Value
		if p.dialectTyped == dialect.Oracle && p.isQuotedIdentifierToken() {
			partDef.TablespaceQuote = ast.QuotedName(p.currentIdentQuote())
		}
		p.advance()
	}

	// Subpartitions: (SUBPARTITION s0, SUBPARTITION s1)
	if !sub && p.isType(models.TokenTypeLParen) && p.wordAt(1) == "SUBPARTITION" &&
		p.alterDialect(dialectMySQLFamily, dialectOracle) {
		p.advance() // (
		for {
			s, err := p.parsePartitionDef(true)
			if err != nil {
				return nil, err
			}
			partDef.SubPartitions = append(partDef.SubPartitions, *s)
			if !p.isType(models.TokenTypeComma) {
				break
			}
			p.advance()
		}
		if !p.isType(models.TokenTypeRParen) {
			return nil, p.expectedError(")")
		}
		p.advance()
	}

	return partDef, nil
}

// parsePartitionValues parses the value specification after VALUES in a
// partition definition.
func (p *Parser) parsePartitionValues(partDef *ast.PartitionDefinition) error {
	switch {
	case p.isTokenMatch("LESS"):
		p.advance() // Consume LESS
		if !p.isTokenMatch("THAN") {
			return p.expectedError("THAN after LESS")
		}
		p.advance() // Consume THAN
		partDef.Type = "LESS THAN"

		// Parse value or MAXVALUE
		if p.isType(models.TokenTypeLParen) {
			list, err := p.parseParenExprList()
			if err != nil {
				return err
			}
			if len(list) == 1 {
				partDef.LessThan = list[0]
			} else {
				partDef.Values = list
			}
		} else if p.isTokenMatch("MAXVALUE") {
			partDef.LessThan = &ast.Identifier{Name: "MAXVALUE"}
			partDef.LessThanBare = true
			p.advance()
		} else {
			return p.expectedError("( or MAXVALUE")
		}
	case p.isType(models.TokenTypeIn):
		p.advance() // Consume IN
		partDef.Type = "IN"
		list, err := p.parseParenExprList()
		if err != nil {
			return err
		}
		partDef.InValues = list
	case p.isType(models.TokenTypeFrom):
		p.advance() // Consume FROM
		partDef.Type = "FROM TO"
		from, err := p.parseParenExprList()
		if err != nil {
			return err
		}
		if len(from) != 1 {
			return p.expectedError("one FROM value")
		}
		partDef.From = from[0]
		// Expect TO
		if !p.isType(models.TokenTypeTo) {
			return p.expectedError("TO")
		}
		p.advance() // Consume TO
		to, err := p.parseParenExprList()
		if err != nil {
			return err
		}
		if len(to) != 1 {
			return p.expectedError("one TO value")
		}
		partDef.To = to[0]
	case p.isType(models.TokenTypeLParen):
		// Oracle list partition: VALUES ('a', 'b') or VALUES (DEFAULT)
		partDef.Type = "VALUES"
		list, err := p.parseParenExprList()
		if err != nil {
			return err
		}
		partDef.Values = list
	default:
		return p.expectedError("LESS THAN, IN or (")
	}
	return nil
}

// parseDropStatement parses DROP TABLE / VIEW / MATERIALIZED VIEW / INDEX.
// DROP of any other object (SCHEMA, FUNCTION, USER, ...) is kept verbatim.
func (p *Parser) parseDropStatement() (ast.Statement, error) {
	dropIdx := p.currentPos - 1 // the DROP token
	if p.duckDB() {
		if kind := p.duckDBObjectKind(); kind != "" {
			return p.parseVerbatimFrom(dropIdx, "DROP "+kind)
		}
	}
	if p.administrativeObjectAhead() {
		if stmt, err := p.parseAdministrativeDDL("DROP"); stmt != nil || err != nil {
			return stmt, err
		}
	}
	kind := p.dropVerbatimKind()
	structured, err := p.clickHouseDropKind(kind)
	if err != nil {
		return nil, err
	}
	if kind != "" && structured == "" {
		return p.parseVerbatimFrom(dropIdx, kind)
	}
	stmt := &ast.DropStatement{}

	// MySQL: DROP TEMPORARY TABLE
	if p.wordAt(0) == "TEMPORARY" && (p.peekToken().Token.Type == models.TokenTypeTable || p.mysqlMariaDBDropTablesAt(1)) {
		p.advance()
		stmt.Temporary = true
	}

	// Determine object type
	if structured != "" {
		p.advance()
		stmt.ObjectType = structured
	} else if p.IsBigQuery() && p.bigQueryDropStart() {
		return p.parseBigQueryDrop(stmt)
	} else if p.isType(models.TokenTypeMaterialized) {
		p.advance() // Consume MATERIALIZED
		if !p.isType(models.TokenTypeView) {
			return nil, p.expectedError("VIEW after MATERIALIZED")
		}
		p.advance() // Consume VIEW
		// Oracle: DROP MATERIALIZED VIEW LOG ON table. ClickHouse names a
		// view "log" with ON CLUSTER, so that spelling stays a view.
		if p.wordAt(0) == "LOG" && p.wordAt(1) == "ON" && p.wordAt(2) != "CLUSTER" && p.IsOracle() {
			return p.parseDropMViewLog(dropIdx)
		}
		stmt.ObjectType = "MATERIALIZED VIEW"
	} else if p.isType(models.TokenTypeView) {
		p.advance() // Consume VIEW
		stmt.ObjectType = "VIEW"
	} else if p.isType(models.TokenTypeTable) {
		p.advance() // Consume TABLE
		stmt.ObjectType = "TABLE"
	} else if p.mysqlMariaDBDropTablesAt(0) {
		p.advance() // TABLES
		stmt.ObjectType, stmt.PluralTables = "TABLE", true
	} else if p.isType(models.TokenTypeIndex) {
		p.advance() // Consume INDEX
		stmt.ObjectType = "INDEX"
		if p.wordAt(0) == "CONCURRENTLY" {
			p.advance()
			stmt.Concurrently = true
		}
	} else {
		return nil, p.expectedError("TABLE, VIEW, MATERIALIZED VIEW, or INDEX after DROP")
	}

	// Check for IF EXISTS
	if p.isType(models.TokenTypeIf) {
		p.advance() // Consume IF
		if !p.isType(models.TokenTypeExists) {
			return nil, p.expectedError("EXISTS after IF")
		}
		p.advance() // Consume EXISTS
		stmt.IfExists = true
	}

	// Parse object names (can be comma-separated, supports schema.name qualification)
	for {
		if err := p.parseDropName(stmt); err != nil {
			return nil, err
		}

		if p.isType(models.TokenTypeComma) {
			p.advance() // Consume comma
			continue
		}
		break
	}

	if stmt.OnCluster, err = p.parseOnCluster(); err != nil {
		return nil, err
	}
	// MySQL / SQL Server / MariaDB: DROP INDEX name ON table
	if stmt.ObjectType == "INDEX" && p.isType(models.TokenTypeOn) && len(stmt.Names) == 1 {
		p.advance() // ON
		from, noted := p.currentPos, p.hasLostDelimiter
		table, tableQuote, err := p.parseQualifiedNameQuoted()
		if err != nil {
			return nil, p.qualifiedNameError(err, "table name after ON")
		}
		stmt.OnTable = table
		stmt.OnTableQuote = tableQuote
		if p.hasLostDelimiter != noted {
			stmt.SetOnTableDots(p.recoverNameDots(from))
		}
		if p.dialectTyped == dialect.SQLServer && (p.isType(models.TokenTypeComma) || p.isType(models.TokenTypeWith) && p.peekTypeAt(1) == models.TokenTypeLParen) {
			return stmt, p.parseSQLServerDropIndexes(stmt)
		}
	}

	if stmt.OnTable != "" && p.dialectTyped == dialect.MySQL && (p.isUnquotedWord("ALGORITHM") || p.isUnquotedWord("LOCK")) {
		return stmt, p.mysqlDropIndexOptions(stmt)
	}

	// Parse optional CASCADE [CONSTRAINTS] / RESTRICT
	if p.isType(models.TokenTypeCascade) {
		stmt.CascadeType = "CASCADE"
		p.advance()
		if p.wordAt(0) == "CONSTRAINTS" {
			stmt.CascadeType = "CASCADE CONSTRAINTS"
			p.advance()
		}
	} else if p.isType(models.TokenTypeRestrict) {
		stmt.CascadeType = "RESTRICT"
		p.advance()
	}
	if p.wordAt(0) == "PURGE" {
		stmt.Purge = true
		p.advance()
	}
	if p.dialectTyped == dialect.ClickHouse && clickHouseDropWithSettings(stmt.ObjectType) {
		return p.finishClickHouseDrop(stmt)
	}
	// Preserve the established spelling for existing DROP kinds.
	if p.dialectTyped == dialect.ClickHouse && p.isUnquotedWord("SYNC") {
		stmt.Sync = true
		p.advance()
	}
	return stmt, nil
}

// nextIsTruncateName reports whether the token after the current ONLY starts
// a table name, which makes ONLY the PostgreSQL modifier rather than a table
// named only.
func (p *Parser) nextIsTruncateName() bool {
	switch p.peekToken().Token.Type {
	case models.TokenTypeComma, models.TokenTypeSemicolon, models.TokenTypeEOF, models.TokenTypePeriod:
		return false
	}
	return true
}

// parseTruncateStatement parses TRUNCATE TABLE statement
// Syntax: TRUNCATE [TABLE] table_name [, table_name ...] [RESTART IDENTITY | CONTINUE IDENTITY] [CASCADE | RESTRICT]
func (p *Parser) parseTruncateStatement() (*ast.TruncateStatement, error) {
	if p.IsSnowflake() && p.isType(models.TokenTypeMaterialized) && p.peekTypeAt(1) == models.TokenTypeView {
		return p.parseSnowflakeTruncateMaterializedView()
	}
	stmt := &ast.TruncateStatement{}

	// Optional TABLE keyword
	if p.isType(models.TokenTypeTable) {
		p.advance() // Consume TABLE
	}

	// ClickHouse, Snowflake: TRUNCATE [TABLE] IF EXISTS name
	if p.isType(models.TokenTypeIf) && p.peekValueIs(1, "EXISTS") &&
		p.alterDialect(dialectClickHouse, dialectSnowflake) {
		p.advance() // Consume IF
		p.advance() // Consume EXISTS
		stmt.IfExists = true
	}

	// Parse table names (can be comma-separated, supports schema.table qualification)
	for {
		// PostgreSQL: TRUNCATE ONLY name excludes the inheritance children.
		if p.isUnquotedWord("ONLY") && p.alterDialect(dialectPostgres) && p.nextIsTruncateName() {
			p.advance() // Consume ONLY
			for len(stmt.Only) < len(stmt.Tables) {
				stmt.Only = append(stmt.Only, false)
			}
			stmt.Only = append(stmt.Only, true)
			p.markPostgreSQLForm()
		}
		from, noted := p.currentPos, p.hasLostDelimiter
		truncTableName, truncQuote, err := p.parseQualifiedNameQuoted()
		if err != nil {
			return nil, p.qualifiedNameError(err, "table name")
		}
		stmt.TableQuotes = nameQuoteList(stmt.TableQuotes, len(stmt.Tables), truncQuote)
		if p.hasLostDelimiter != noted {
			stmt.SetTableDots(len(stmt.Tables), p.recoverNameDots(from))
		}
		stmt.Tables = append(stmt.Tables, truncTableName)

		if p.isType(models.TokenTypeComma) {
			p.advance() // Consume comma
			continue
		}
		break
	}

	if p.IsSQLServer() && len(stmt.Tables) == 1 && p.isType(models.TokenTypeWith) && p.peekTypeAt(1) == models.TokenTypeLParen {
		return stmt, p.parseSQLServerPartitions(stmt)
	}
	// Parse optional RESTART IDENTITY / CONTINUE IDENTITY
	if p.isTokenMatch("RESTART") {
		p.advance() // Consume RESTART
		if !p.isTokenMatch("IDENTITY") {
			return nil, p.expectedError("IDENTITY after RESTART")
		}
		p.advance() // Consume IDENTITY
		stmt.RestartIdentity = true
	} else if p.isTokenMatch("CONTINUE") {
		p.advance() // Consume CONTINUE
		if !p.isTokenMatch("IDENTITY") {
			return nil, p.expectedError("IDENTITY after CONTINUE")
		}
		p.advance() // Consume IDENTITY
		stmt.ContinueIdentity = true
	}

	// Parse optional CASCADE/RESTRICT
	if p.isType(models.TokenTypeCascade) {
		stmt.CascadeType = "CASCADE"
		p.advance()
	} else if p.isType(models.TokenTypeRestrict) {
		stmt.CascadeType = "RESTRICT"
		p.advance()
	}

	// Oracle: DROP [ALL] STORAGE | REUSE STORAGE
	switch {
	case p.isType(models.TokenTypeDrop) && p.wordAt(1) == "STORAGE":
		stmt.Storage = "DROP STORAGE"
	case p.isType(models.TokenTypeDrop) && p.wordAt(1) == "ALL" && p.wordAt(2) == "STORAGE":
		stmt.Storage = "DROP ALL STORAGE"
	case p.wordAt(0) == "REUSE" && p.wordAt(1) == "STORAGE":
		stmt.Storage = "REUSE STORAGE"
	}
	for i := strings.Count(stmt.Storage, " "); stmt.Storage != "" && i >= 0; i-- {
		p.advance()
	}

	return stmt, nil
}
