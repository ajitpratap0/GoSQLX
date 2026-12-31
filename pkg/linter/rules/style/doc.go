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

// Package style provides linting rules for SQL style and formatting conventions.
//
// This package includes rules that enforce consistent style patterns across SQL
// code, including column alignment, comma placement, and aliasing conventions.
// These rules focus on readability and team coding standards rather than syntax.
//
// # Rules in this Package
//
// L006: Column Alignment (auto-fix)
//   - Checks that SELECT columns are properly aligned
//   - Detects misaligned columns in multi-line SELECT statements
//   - Severity: Info
//
// L008: Comma Placement (auto-fix)
//   - Enforces consistent comma placement: trailing or leading
//   - Configurable style: CommaTrailing or CommaLeading
//   - Severity: Info
//
// L009: Aliasing Consistency (auto-fix of missing AS)
//   - Checks for consistent table and column alias usage
//   - Detects mixed use of full names and aliases
//   - Param as: explicit also requires AS before every alias
//   - Severity: Warning
//
// # Usage Examples
//
// Column Alignment (L006):
//
//	import "github.com/ajitpratap0/GoSQLX/pkg/linter/rules/style"
//
//	rule := style.NewColumnAlignmentRule()
//	violations, _ := rule.Check(ctx)
//	// Detects:
//	// SELECT
//	//     column1,
//	//   column2,      <- Not aligned with column1
//	//     column3
//	// FROM table
//
// Comma Placement - Trailing Style (L008):
//
//	rule := style.NewCommaPlacementRule(style.CommaTrailing)
//	violations, _ := rule.Check(ctx)
//	// Enforces:
//	// SELECT
//	//     column1,     <- Comma at end (trailing)
//	//     column2,
//	//     column3
//	// FROM table
//
// Comma Placement - Leading Style (L008):
//
//	rule := style.NewCommaPlacementRule(style.CommaLeading)
//	violations, _ := rule.Check(ctx)
//	// Enforces:
//	// SELECT
//	//     column1
//	//     , column2    <- Comma at start (leading)
//	//     , column3
//	// FROM table
//
// Aliasing Consistency with Explicit AS (L009):
//
//	rule, err := style.NewAliasingConsistencyRule(true).WithParams(map[string]any{"as": "explicit"})
//	// Enforces:
//	// SELECT u.name
//	// FROM users AS u              <- Explicit AS keyword
//	// JOIN orders AS o ON u.id = o.user_id
//
// Without the param, "FROM users u" is accepted too.
//
// # Style Conventions
//
// Column Alignment:
//   - Improves readability in multi-line SELECT statements
//   - Helps identify column relationships
//   - Makes diffs cleaner in version control
//
// Comma Placement:
//   - Trailing (recommended for most teams):
//   - Traditional SQL style
//   - Easier to add columns at end
//   - Matches most code formatters
//   - Leading:
//   - Makes it obvious when comma is forgotten
//   - Easier to comment out last column
//   - Preferred by some functional programming teams
//
// Aliasing Consistency:
//   - Explicit AS (recommended):
//   - Clearer intent, no ambiguity
//   - Easier for SQL beginners to understand
//   - Matches most SQL documentation
//   - Implicit (allowed in SQL standard):
//   - More concise, less verbose
//   - Common in ad-hoc queries
//   - Preferred in some codebases for brevity
//
// # Automatic Fixes
//
// L006 gives a misaligned column the most common indentation of its list. L008
// moves the comma across the line break and leaves comments where they are.
// L009 inserts AS when the param as is explicit. A finding without one safe
// correction, such as a mix of aliases and full names, has CanAutoFix false.
//
// # Configuration Recommendations
//
// Standard enterprise style:
//
//	style.NewColumnAlignmentRule()                        // Enforce alignment
//	style.NewCommaPlacementRule(style.CommaTrailing)      // Traditional style
//	style.NewAliasingConsistencyRule(true)                // Consistent aliases
//
// Modern application style:
//
//	style.NewColumnAlignmentRule()                        // Still align columns
//	style.NewCommaPlacementRule(style.CommaLeading)       // Leading commas
//	style.NewAliasingConsistencyRule(false)               // Consistent aliases
//
// Relaxed style (minimal enforcement):
//
//	// Skip L006 if alignment not important
//	style.NewCommaPlacementRule(style.CommaTrailing)      // Just be consistent
//	// Skip L009 if aliasing flexibility desired
//
// Legacy codebase (detection only):
//
//	// Enable all rules to detect inconsistencies
//	style.NewColumnAlignmentRule()
//	style.NewCommaPlacementRule(style.CommaTrailing)
//	style.NewAliasingConsistencyRule(true)
//	// Review violations, don't enforce immediately
//	// Gradually refactor hot paths first
//
// # Integration with Linter
//
// Style rules integrate with the linter framework:
//
//	linter := linter.New(
//	    style.NewColumnAlignmentRule(),
//	    style.NewCommaPlacementRule(style.CommaTrailing),
//	    style.NewAliasingConsistencyRule(true),
//	    // other rules...
//	)
//	result := linter.LintFile("query.sql")
//
// CLI usage:
//
//	# Check style
//	gosqlx lint query.sql
//
//	# Fix what has one safe correction
//	gosqlx lint --auto-fix query.sql
//
// Configuration file (.gosqlx.yml):
//
//	rules:
//	  L006:
//	    enabled: true
//	  L008:
//	    params:
//	      style: trailing  # or leading
//	  L009:
//	    params:
//	      as: explicit     # or any
//
// # AST vs Text-Based Analysis
//
// L006 and L008 use the tokens. L006 falls back to the lines of SQL that does
// not parse, and L008 does not check SQL that does not tokenize.
//
// L009 is hybrid (AST-preferred, text-fallback):
//   - Prefers AST analysis for accuracy
//   - Falls back to text analysis if parsing fails
//   - More accurate violation detection with AST
//   - Handles complex query structures
//
// # Performance Characteristics
//
// All style rules are efficient with linear complexity:
//
// L006 (Column Alignment):
//   - Speed: 80,000+ lines/sec
//   - Complexity: O(n) line scanning
//   - Memory: Minimal state tracking
//
// L008 (Comma Placement):
//   - Speed: 100,000+ lines/sec
//   - Complexity: O(n) line scanning
//   - Memory: No allocation in check phase
//
// L009 (Aliasing Consistency):
//   - With AST: 50,000+ lines/sec (AST traversal)
//   - Without AST: 80,000+ lines/sec (text analysis)
//   - Complexity: O(n) nodes or lines
//   - Memory: Maps for alias tracking
//
// # Thread Safety
//
// All rule types in this package are stateless and thread-safe.
// Rule instances can be shared across goroutines safely.
//
// # Example Violations and Fixes
//
// L006 - Column Alignment:
//
//	-- Bad (misaligned)
//	SELECT
//	    user_id,
//	  username,        <- Wrong indent
//	    email
//	FROM users
//
//	-- Good (aligned)
//	SELECT
//	    user_id,
//	    username,
//	    email
//	FROM users
//
// L008 - Comma Placement (Trailing):
//
//	-- Bad (leading commas when trailing expected)
//	SELECT
//	    user_id
//	    , username       <- Comma at start
//	FROM users
//
//	-- Good (trailing)
//	SELECT
//	    user_id,
//	    username
//	FROM users
//
// L009 - Aliasing Consistency:
//
//	-- Bad (mixing aliases and full names)
//	SELECT u.name, orders.total
//	FROM users u
//	JOIN orders ON users.id = orders.user_id
//	                ^^^^^^                      <- Using full table name instead of alias
//
//	-- Good (consistent aliases)
//	SELECT u.name, o.total
//	FROM users u
//	JOIN orders o ON u.id = o.user_id
package style
