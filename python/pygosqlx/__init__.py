"""PyGoSQLX - Python bindings for GoSQLX SQL parser.

A SQL parser powered by GoSQLX's Go engine.

A process forked after the library was first used cannot call it (the call
raises GoSQLXError); use the multiprocessing "spawn" start method.

Usage:
    import pygosqlx

    # Parse SQL
    result = pygosqlx.parse("SELECT * FROM users")
    print(result.statement_types)  # ['SELECT']

    # Validate SQL
    is_valid = pygosqlx.validate("SELECT * FROM users")
    print(is_valid)  # True

    # Validate with details
    result = pygosqlx.validate_detailed("SELECT * FROM")
    if not result.valid:
        print(result.error)

    # Format SQL
    formatted = pygosqlx.format("select * from users")
    print(formatted)

    # Extract tables
    tables = pygosqlx.extract_tables("SELECT * FROM users u JOIN orders o ON u.id = o.user_id")
    print(tables)  # ['orders', 'users']

    # Extract columns
    columns = pygosqlx.extract_columns("SELECT name, email FROM users")
    print(columns)  # ['email', 'name']

    # Extract functions
    functions = pygosqlx.extract_functions("SELECT COUNT(*), UPPER(name) FROM users")
    print(functions)  # ['COUNT', 'UPPER']

    # Extract all metadata
    metadata = pygosqlx.extract_metadata("SELECT COUNT(*) FROM users u JOIN orders o ON u.id = o.user_id")
    print(metadata.tables)     # ['orders', 'users']
    print(metadata.functions)  # ['COUNT']

    # Dialect-aware parsing (every function above accepts dialect=)
    pygosqlx.parse("SELECT TOP 5 [id] FROM [users]", dialect="sqlserver")
    print(pygosqlx.dialects())  # ['generic', 'postgresql', 'mysql', ...]

    # Lint with the `gosqlx lint` rule set (profile="full" runs all 30)
    for v in pygosqlx.lint("select id from users").violations:
        print(v.rule, v.message)

    # Scan for SQL injection patterns
    scan = pygosqlx.security_scan("SELECT * FROM users WHERE id = 1 OR 1=1 --")
    print(scan.is_clean, scan.has_critical)

    # Check names against a schema, and trace result columns to tables
    schema = "CREATE TABLE users (id INT, name TEXT)"
    print(pygosqlx.check_schema("SELECT age FROM users", schema).valid)  # False
    print(pygosqlx.lineage("SELECT name AS n FROM users", schema).outputs[0].inputs)

    # Convert between dialects
    print(pygosqlx.transpile("CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY)",
                             "mysql", "postgresql"))
"""

from pygosqlx.core import (
    LineageOutput,
    LineageResult,
    LintResult,
    LintViolation,
    Metadata,
    OptimizationResult,
    ParseResult,
    QualifiedName,
    SchemaCheckResult,
    SchemaIssue,
    SecurityFinding,
    SecurityScanResult,
    Suggestion,
    ValidationResult,
    check_schema,
    dialects,
    extract_columns,
    extract_functions,
    extract_metadata,
    extract_tables,
    format,
    lineage,
    lint,
    optimize,
    parse,
    security_scan,
    transpile,
    validate,
    validate_detailed,
    version,
)
from pygosqlx.exceptions import (
    FormatError,
    GoSQLXError,
    ParseError,
    SchemaError,
    TranspileError,
    UnsupportedDialectError,
    ValidationError,
)

__version__ = "1.21.0"
__all__ = [
    # Functions
    "parse",
    "validate",
    "validate_detailed",
    "format",
    "extract_tables",
    "extract_columns",
    "extract_functions",
    "extract_metadata",
    "lint",
    "security_scan",
    "optimize",
    "check_schema",
    "lineage",
    "transpile",
    "dialects",
    "version",
    # Data types
    "ParseResult",
    "ValidationResult",
    "Metadata",
    "QualifiedName",
    "LintResult",
    "LintViolation",
    "SecurityScanResult",
    "SecurityFinding",
    "OptimizationResult",
    "Suggestion",
    "SchemaCheckResult",
    "SchemaIssue",
    "LineageResult",
    "LineageOutput",
    # Exceptions
    "GoSQLXError",
    "ParseError",
    "FormatError",
    "ValidationError",
    "TranspileError",
    "SchemaError",
    "UnsupportedDialectError",
]
