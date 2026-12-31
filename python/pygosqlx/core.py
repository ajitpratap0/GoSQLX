"""Core module providing Python bindings to GoSQLX via ctypes.

This module loads the GoSQLX shared library (built from Go with cgo) and
provides a Pythonic API for SQL parsing, validation, formatting, and
metadata extraction, plus dialect-aware variants, linting, SQL injection
scanning, and dialect transpilation.

IMPORTANT: All C function return types are declared as c_void_p (not c_char_p)
to prevent ctypes from auto-converting the C pointer to a Python bytes object.
This preserves the original pointer so it can be correctly passed to gosqlx_free
for proper memory management.
"""

from __future__ import annotations

import ctypes
import json
import os
import platform
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from pygosqlx.exceptions import (
    FormatError,
    GoSQLXError,
    ParseError,
    SchemaError,
    TranspileError,
    UnsupportedDialectError,
)


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass
class ParseResult:
    """Result of parsing a SQL statement."""

    statement_count: int
    statement_types: List[str]


@dataclass
class ValidationResult:
    """Result of validating a SQL statement with error details."""

    valid: bool
    error: Optional[str] = None
    error_line: Optional[int] = None
    error_column: Optional[int] = None


@dataclass
class QualifiedName:
    """A qualified SQL identifier (e.g., schema.table or table.column)."""

    name: str
    schema: str = ""
    table: str = ""

    def __str__(self) -> str:
        parts = []
        if self.schema:
            parts.append(self.schema)
        if self.table:
            parts.append(self.table)
        if self.name:
            parts.append(self.name)
        return ".".join(parts)


@dataclass
class Metadata:
    """Comprehensive metadata extracted from a SQL query."""

    tables: List[str] = field(default_factory=list)
    columns: List[str] = field(default_factory=list)
    functions: List[str] = field(default_factory=list)
    tables_qualified: List[QualifiedName] = field(default_factory=list)
    columns_qualified: List[QualifiedName] = field(default_factory=list)


@dataclass
class LintViolation:
    """A single lint rule violation reported by :func:`lint`."""

    rule: str
    rule_name: str
    severity: str
    message: str
    line: int
    column: int
    suggestion: str = ""
    can_auto_fix: bool = False


@dataclass
class LintResult:
    """Result of linting SQL with :func:`lint`.

    ``parse_error`` holds the tokenizer or parser error when the SQL does not
    parse (the text and token rules still run); it is ``""`` otherwise.
    ``verdict`` is the ``passed`` value reported by the library, or ``None``
    when it reported none (an older library, or a result built by hand); see
    :attr:`passed`.
    """

    violations: List[LintViolation] = field(default_factory=list)
    parse_error: str = ""
    verdict: Optional[bool] = None

    @property
    def violation_count(self) -> int:
        """Number of violations found."""
        return len(self.violations)

    @property
    def is_clean(self) -> bool:
        """True when no rule reported a violation."""
        return not self.violations

    def _count(self, severity: str) -> int:
        return sum(1 for v in self.violations if v.severity == severity)

    @property
    def error_count(self) -> int:
        """Number of error-severity violations."""
        return self._count("error")

    @property
    def warning_count(self) -> int:
        """Number of warning-severity violations."""
        return self._count("warning")

    @property
    def info_count(self) -> int:
        """Number of info-severity violations."""
        return self._count("info")

    @property
    def passed(self) -> bool:
        """The ``gosqlx lint`` verdict: False when the SQL does not parse or
        has an error-severity violation. Warnings and info do not fail (the
        CLI fails warnings only with ``--fail-on-warn``).

        This is the library's own verdict when it reported one, so it cannot
        drift from ``gosqlx lint``; otherwise it is computed from
        ``parse_error`` and the violations with the same rule."""
        if self.verdict is not None:
            return self.verdict
        return not self.parse_error and self.error_count == 0


@dataclass
class SecurityFinding:
    """A potential SQL injection pattern reported by :func:`security_scan`."""

    severity: str
    pattern: str
    description: str
    risk: str = ""
    line: Optional[int] = None
    column: Optional[int] = None
    sql: str = ""
    suggestion: str = ""


@dataclass
class SecurityScanResult:
    """Result of scanning SQL with :func:`security_scan`."""

    findings: List[SecurityFinding] = field(default_factory=list)
    total_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0

    @property
    def is_clean(self) -> bool:
        """True when no injection pattern was found."""
        return self.total_count == 0

    @property
    def has_critical(self) -> bool:
        """True when at least one CRITICAL finding was reported."""
        return self.critical_count > 0

    @property
    def has_high(self) -> bool:
        """True when at least one HIGH or CRITICAL finding was reported."""
        return self.critical_count + self.high_count > 0


# ---------------------------------------------------------------------------
# Library loading
# ---------------------------------------------------------------------------

_lib = None
_lib_lock = threading.Lock()
# PID of the process that loaded the shared library, and so the only one its Go
# runtime works in; None until then.
_lib_pid: Optional[int] = None

_FORK_MESSAGE = (
    "pygosqlx cannot be used in a process forked after its shared library was "
    "loaded: the Go runtime does not survive fork(). Use the 'spawn' start "
    "method, e.g. multiprocessing.get_context('spawn') or "
    "ProcessPoolExecutor(mp_context=...), or make the first pygosqlx call "
    "only after forking."
)

# Original single-argument exports mapped to their dialect-aware variants.
_DIALECT_EXPORTS = {
    "gosqlx_parse": "gosqlx_parse_dialect",
    "gosqlx_validate": "gosqlx_validate_dialect",
    "gosqlx_format": "gosqlx_format_dialect",
    "gosqlx_extract_tables": "gosqlx_extract_tables_dialect",
    "gosqlx_extract_columns": "gosqlx_extract_columns_dialect",
    "gosqlx_extract_functions": "gosqlx_extract_functions_dialect",
    "gosqlx_extract_metadata": "gosqlx_extract_metadata_dialect",
}

# error_code the library reports for an unknown dialect name.
_ERR_UNSUPPORTED_DIALECT = "E4002"
_ERR_INVALID_SCHEMA = "INVALID_SCHEMA"


@dataclass
class Suggestion:
    """One piece of advice from :func:`optimize`.

    ``line`` and ``column`` start at 1 and are 0 when unknown.
    """

    rule_id: str
    severity: str
    message: str
    detail: str = ""
    line: int = 0
    column: int = 0
    suggested_sql: str = ""


@dataclass
class OptimizationResult:
    """Result of :func:`optimize`. ``score`` is 100 when there is no advice."""

    score: int
    complexity: str
    suggestions: List[Suggestion] = field(default_factory=list)


@dataclass
class SchemaIssue:
    """A problem found while matching SQL names with a schema.

    ``severity`` is ``"error"`` or ``"warning"``; a check that could not be
    completed is a warning. ``line`` and ``column`` start at 1 and are 0 when
    unknown.
    """

    severity: str
    message: str
    suggestion: str = ""
    line: int = 0
    column: int = 0


@dataclass
class SchemaCheckResult:
    """Result of :func:`check_schema`. ``valid`` allows warnings."""

    valid: bool
    issues: List[SchemaIssue] = field(default_factory=list)


@dataclass
class LineageOutput:
    """One result column of a query traced by :func:`lineage`.

    ``inputs`` is meaningful only when ``resolved`` is true; an empty list then
    means a constant or ``COUNT(*)``.
    """

    ordinal: int
    name: str
    resolved: bool
    inputs: List[QualifiedName] = field(default_factory=list)


@dataclass
class LineageResult:
    """Result of :func:`lineage`.

    ``outputs`` is empty for a query that cannot be traced, so check
    ``complete`` first; ``issues`` gives the reasons.
    """

    complete: bool
    outputs: List[LineageOutput] = field(default_factory=list)
    issues: List[SchemaIssue] = field(default_factory=list)


def _get_lib_path() -> str:
    """Find the shared library path.

    Search order:
    1. GOSQLX_LIB_PATH environment variable
    2. Bundled library in pygosqlx/lib/
    """
    system = platform.system().lower()
    if system == "linux":
        ext = "so"
    elif system == "darwin":
        ext = "dylib"
    elif system == "windows":
        ext = "dll"
    else:
        raise OSError(f"Unsupported platform: {system}")

    # Check environment variable first (explicit override)
    env_path = os.environ.get("GOSQLX_LIB_PATH")
    if env_path and os.path.exists(env_path):
        return env_path

    # Look in package lib directory
    pkg_dir = Path(__file__).parent
    lib_path = pkg_dir / "lib" / f"libgosqlx.{ext}"
    if lib_path.exists():
        return str(lib_path)

    raise FileNotFoundError(
        f"GoSQLX shared library not found. "
        f"Searched: GOSQLX_LIB_PATH env var, {lib_path}. "
        f"No prebuilt wheel bundles it for this platform; build it from "
        f"source (cd pkg/cbinding && ./build.sh) and reinstall, or set "
        f"GOSQLX_LIB_PATH. See 'Building from source' in "
        f"https://github.com/ajitpratap0/GoSQLX/blob/main/python/README.md"
    )


def _load_library() -> ctypes.CDLL:
    """Load the GoSQLX shared library and configure function signatures.

    All functions that return C strings use c_void_p as restype to prevent
    ctypes from auto-converting the pointer to bytes (which would lose the
    original pointer needed for gosqlx_free).
    """
    global _lib_pid
    lib_path = _get_lib_path()
    # Recorded before loading, which starts the Go runtime, so that a fork from
    # another thread during the load is caught too.
    _lib_pid = os.getpid()
    try:
        lib = ctypes.CDLL(lib_path)
    except OSError:
        _lib_pid = None
        raise

    # --- gosqlx_parse ---
    lib.gosqlx_parse.argtypes = [ctypes.c_char_p]
    lib.gosqlx_parse.restype = ctypes.c_void_p

    # --- gosqlx_validate ---
    lib.gosqlx_validate.argtypes = [ctypes.c_char_p]
    lib.gosqlx_validate.restype = ctypes.c_void_p

    # --- gosqlx_extract_tables ---
    lib.gosqlx_extract_tables.argtypes = [ctypes.c_char_p]
    lib.gosqlx_extract_tables.restype = ctypes.c_void_p

    # --- gosqlx_free ---
    lib.gosqlx_free.argtypes = [ctypes.c_void_p]
    lib.gosqlx_free.restype = None

    # --- gosqlx_version ---
    lib.gosqlx_version.argtypes = []
    lib.gosqlx_version.restype = ctypes.c_void_p

    # --- Optional functions (may not exist in older builds) ---
    _bind_optional(lib, "gosqlx_format", [ctypes.c_char_p], ctypes.c_void_p)
    _bind_optional(
        lib, "gosqlx_extract_columns", [ctypes.c_char_p], ctypes.c_void_p
    )
    _bind_optional(
        lib, "gosqlx_extract_functions", [ctypes.c_char_p], ctypes.c_void_p
    )
    _bind_optional(
        lib, "gosqlx_extract_metadata", [ctypes.c_char_p], ctypes.c_void_p
    )

    # --- Dialect-aware variants and analysis exports (libgosqlx 1.16.0+) ---
    for name in _DIALECT_EXPORTS.values():
        _bind_optional(
            lib, name, [ctypes.c_char_p, ctypes.c_char_p], ctypes.c_void_p
        )
    _bind_optional(
        lib, "gosqlx_lint", [ctypes.c_char_p, ctypes.c_char_p], ctypes.c_void_p
    )
    _bind_optional(lib, "gosqlx_security_scan", [ctypes.c_char_p], ctypes.c_void_p)
    _bind_optional(
        lib,
        "gosqlx_transpile",
        [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p],
        ctypes.c_void_p,
    )
    _bind_optional(lib, "gosqlx_dialects", [], ctypes.c_void_p)

    # --- Optimizer advice, schema check and lineage (libgosqlx 1.21.0+) ---
    _bind_optional(
        lib, "gosqlx_optimize", [ctypes.c_char_p] * 2, ctypes.c_void_p
    )
    for name in ("gosqlx_check_schema", "gosqlx_lineage"):
        _bind_optional(lib, name, [ctypes.c_char_p] * 3, ctypes.c_void_p)

    return lib


def _bind_optional(
    lib: ctypes.CDLL,
    name: str,
    argtypes: list,
    restype: Any,
) -> None:
    """Bind a C function if it exists in the library, silently skip otherwise."""
    try:
        func = getattr(lib, name)
        func.argtypes = argtypes
        func.restype = restype
    except AttributeError:
        pass


def _forked_after_load() -> bool:
    """True in a child forked after the parent loaded the shared library.

    Comparing PIDs also catches a fork made by C code (e.g. an application
    server) that does not run Python's fork hooks.
    """
    return _lib_pid is not None and _lib_pid != os.getpid()


def _after_fork_in_child() -> None:
    global _lib_lock, _lib_pid
    # Another thread may have held the lock at fork time.
    _lib_lock = threading.Lock()
    if _lib_pid is not None:
        _lib_pid = -1  # stays different even if a descendant reuses the PID


if hasattr(os, "register_at_fork"):  # not on Windows, which has no fork
    os.register_at_fork(after_in_child=_after_fork_in_child)


def _get_lib() -> ctypes.CDLL:
    """Get the shared library, loading it lazily with thread-safe initialization.

    Raises:
        GoSQLXError: In a child forked after the library was loaded, where a
            call into it would hang.
    """
    global _lib
    if _forked_after_load():
        raise GoSQLXError(_FORK_MESSAGE)
    if _lib is not None:
        return _lib
    with _lib_lock:
        # Double-checked locking
        if _lib is None:
            _lib = _load_library()
        return _lib


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _free(lib: ctypes.CDLL, ptr: int) -> None:
    """Free a C string returned by the library.

    In a child forked between the call and here, the string is left alone:
    gosqlx_free is a Go function and would hang.
    """
    if not _forked_after_load():
        lib.gosqlx_free(ptr)


def _call_and_decode(func: Any, *args: Any) -> Dict[str, Any]:
    """Call a C function that returns a JSON string, decode, and free memory.

    The function must return a c_void_p (not c_char_p) so we can properly
    free the pointer after decoding.

    Args:
        func: A ctypes function object whose restype is c_void_p.
        *args: Arguments to pass to the C function.

    Returns:
        Parsed JSON as a Python dict.

    Raises:
        GoSQLXError: If the C function returns NULL.
    """
    lib = _get_lib()
    result_ptr = func(*args)
    if result_ptr is None:
        raise GoSQLXError("C function returned NULL — possible out-of-memory")
    try:
        result_bytes = ctypes.string_at(result_ptr)
        return json.loads(result_bytes.decode("utf-8"))
    finally:
        _free(lib, result_ptr)


def _has_func(name: str) -> bool:
    """Check if a function exists in the loaded library."""
    try:
        getattr(_get_lib(), name)
        return True
    except AttributeError:
        return False


def _require_func(name: str) -> None:
    """Raise GoSQLXError when the loaded library predates the export ``name``."""
    if not _has_func(name):
        raise GoSQLXError(
            f"{name} not available in this library build. "
            "Rebuild the shared library with the latest cbinding."
        )


def _encode_text(value: Any, arg: str = "sql") -> bytes:
    """Encode a str argument for the C library.

    The C API takes NUL-terminated strings, so an embedded NUL would silently
    truncate the SQL; reject it. Non-str values raise TypeError and lone
    surrogates (not encodable as UTF-8) raise ValueError.
    """
    if not isinstance(value, str):
        raise TypeError(f"{arg} must be a str, not {type(value).__name__}")
    if "\x00" in value:
        raise ValueError(f"{arg} must not contain an embedded NUL character")
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(
            f"{arg} contains a character that cannot be encoded as UTF-8 "
            f"(lone surrogate at position {exc.start})"
        ) from exc


def _check_dialect_arg(dialect: Optional[str], arg: str = "dialect") -> None:
    if dialect is not None and not isinstance(dialect, str):
        raise TypeError(f"{arg} must be a str or None, not {type(dialect).__name__}")


def _check_dialect_error(data: Dict[str, Any]) -> None:
    """Raise UnsupportedDialectError when the library rejected the dialect."""
    if data.get("error_code") == _ERR_UNSUPPORTED_DIALECT:
        raise UnsupportedDialectError(
            message=data.get("error", "unsupported dialect"),
            code=_ERR_UNSUPPORTED_DIALECT,
        )


def _call_sql(name: str, sql: str, dialect: Optional[str]) -> Dict[str, Any]:
    """Call a SQL export, or its ``_dialect`` variant when a dialect is given.

    Without a dialect the original export is used, so these calls keep working
    against libraries built before the dialect-aware exports existed. With a
    dialect, an older library raises GoSQLXError, and an unknown dialect raises
    UnsupportedDialectError.
    """
    _check_dialect_arg(dialect)
    if dialect is None:
        _require_func(name)
        return _call_and_decode(getattr(_get_lib(), name), _encode_text(sql))
    dialect_name = _DIALECT_EXPORTS[name]
    _require_func(dialect_name)
    data = _call_and_decode(
        getattr(_get_lib(), dialect_name),
        _encode_text(sql),
        _encode_text(dialect, "dialect"),
    )
    _check_dialect_error(data)
    return data


def _parse_error_from_json(data: Dict[str, Any]) -> ParseError:
    """Create a ParseError from a JSON error response."""
    error_msg = data.get("error", "Unknown parse error")
    error_line = data.get("error_line")
    error_column = data.get("error_column")
    error_code = data.get("error_code")
    return ParseError(
        message=error_msg,
        code=error_code,
        line=error_line,
        column=error_column,
    )


def _check_parse_error(data: Dict[str, Any]) -> None:
    """Check a JSON response for parse errors and raise if found.

    Detects errors using both the ``success`` flag (used by gosqlx_parse)
    and the ``error`` string (used by extract_* functions).  This ensures
    every public function that should raise on invalid SQL uses the same
    detection logic.
    """
    has_error_field = bool(data.get("error"))
    has_success_false = "success" in data and not data["success"]

    if has_error_field or has_success_false:
        raise _parse_error_from_json(data)


def _parse_qualified_names(raw_list: List[Dict[str, str]]) -> List[QualifiedName]:
    """Convert a list of raw dicts to QualifiedName objects."""
    result = []
    for item in raw_list:
        if isinstance(item, dict):
            result.append(
                QualifiedName(
                    name=item.get("name", item.get("Name", "")),
                    schema=item.get("schema", item.get("Schema", "")),
                    table=item.get("table", item.get("Table", "")),
                )
            )
    return result


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def parse(sql: str, *, dialect: Optional[str] = None) -> ParseResult:
    """Parse a SQL statement and return the result.

    Args:
        sql: The SQL string to parse.
        dialect: Optional SQL dialect name (see :func:`dialects`), e.g.
            ``"postgresql"`` or ``"sqlserver"``. ``None`` uses the default
            parser.

    Returns:
        ParseResult with statement_count and statement_types.

    Raises:
        ParseError: If the SQL is syntactically invalid.
        UnsupportedDialectError: If ``dialect`` is not a supported dialect.
        GoSQLXError: If the shared library is not available, returns NULL,
            or (with ``dialect``) predates dialect support.
    """
    data = _call_sql("gosqlx_parse", sql, dialect)

    _check_parse_error(data)

    return ParseResult(
        statement_count=data.get("statement_count", 0),
        statement_types=data.get("statement_types", []),
    )


def validate(sql: str, *, dialect: Optional[str] = None) -> bool:
    """Validate SQL syntax.

    Args:
        sql: The SQL string to validate.
        dialect: Optional SQL dialect name (see :func:`dialects`).

    Returns:
        True if the SQL is syntactically valid, False otherwise.

    Raises:
        UnsupportedDialectError: If ``dialect`` is not a supported dialect.
        TypeError: If an argument is not a str.
        ValueError: If an argument has a NUL or a lone surrogate.
        GoSQLXError: In a child forked after the library was loaded, or if the
            library cannot serve the call.
    """
    data = _call_sql("gosqlx_validate", sql, dialect)
    return data.get("valid", False)


def validate_detailed(sql: str, *, dialect: Optional[str] = None) -> ValidationResult:
    """Validate SQL syntax with detailed error information.

    Args:
        sql: The SQL string to validate.
        dialect: Optional SQL dialect name (see :func:`dialects`).

    Returns:
        ValidationResult with valid flag and optional error details.

    Raises:
        UnsupportedDialectError: If ``dialect`` is not a supported dialect.
    """
    data = _call_sql("gosqlx_validate", sql, dialect)
    return ValidationResult(
        valid=data.get("valid", False),
        error=data.get("error") or None,
        error_line=data.get("error_line"),
        error_column=data.get("error_column"),
    )


def format(sql: str, *, dialect: Optional[str] = None) -> str:
    """Format a SQL statement for readability.

    Args:
        sql: The SQL string to format.
        dialect: Optional SQL dialect name (see :func:`dialects`). The SQL is
            parsed with this dialect and rendered for it.

    Returns:
        The formatted SQL string.

    Raises:
        FormatError: If the SQL cannot be formatted (e.g., invalid syntax).
        UnsupportedDialectError: If ``dialect`` is not a supported dialect.
        GoSQLXError: If the gosqlx_format function is not available.
    """
    data = _call_sql("gosqlx_format", sql, dialect)

    if data.get("error"):
        raise FormatError(message=data["error"])

    # Blank input formats to "" (as gosqlx.Format, WASM and MCP do); never
    # fall back to echoing the input.
    return data.get("formatted", data.get("result", ""))


def extract_tables(sql: str, *, dialect: Optional[str] = None) -> List[str]:
    """Extract table names from a SQL statement.

    Args:
        sql: The SQL string to analyze.
        dialect: Optional SQL dialect name (see :func:`dialects`).

    Returns:
        List of table names referenced in the SQL.

    Raises:
        ParseError: If the SQL is syntactically invalid.
        UnsupportedDialectError: If ``dialect`` is not a supported dialect.
    """
    data = _call_sql("gosqlx_extract_tables", sql, dialect)

    _check_parse_error(data)

    return data.get("tables", [])


def extract_columns(sql: str, *, dialect: Optional[str] = None) -> List[str]:
    """Extract column names from a SQL statement.

    Args:
        sql: The SQL string to analyze.
        dialect: Optional SQL dialect name (see :func:`dialects`).

    Returns:
        List of column names referenced in the SQL.

    Raises:
        ParseError: If the SQL is syntactically invalid.
        UnsupportedDialectError: If ``dialect`` is not a supported dialect.
        GoSQLXError: If the gosqlx_extract_columns function is not available.
    """
    data = _call_sql("gosqlx_extract_columns", sql, dialect)

    _check_parse_error(data)

    return data.get("columns", [])


def extract_functions(sql: str, *, dialect: Optional[str] = None) -> List[str]:
    """Extract function names from a SQL statement.

    Args:
        sql: The SQL string to analyze.
        dialect: Optional SQL dialect name (see :func:`dialects`).

    Returns:
        List of function names used in the SQL.

    Raises:
        ParseError: If the SQL is syntactically invalid.
        UnsupportedDialectError: If ``dialect`` is not a supported dialect.
        GoSQLXError: If the gosqlx_extract_functions function is not available.
    """
    data = _call_sql("gosqlx_extract_functions", sql, dialect)

    _check_parse_error(data)

    return data.get("functions", [])


def extract_metadata(sql: str, *, dialect: Optional[str] = None) -> Metadata:
    """Extract comprehensive metadata from a SQL statement.

    This returns tables, columns, functions, and their qualified variants
    in a single call.

    Args:
        sql: The SQL string to analyze.
        dialect: Optional SQL dialect name (see :func:`dialects`).

    Returns:
        Metadata object containing all extracted information.

    Raises:
        ParseError: If the SQL is syntactically invalid.
        UnsupportedDialectError: If ``dialect`` is not a supported dialect.
        GoSQLXError: If the gosqlx_extract_metadata function is not available.
    """
    data = _call_sql("gosqlx_extract_metadata", sql, dialect)

    _check_parse_error(data)

    return Metadata(
        tables=data.get("tables", []),
        columns=data.get("columns", []),
        functions=data.get("functions", []),
        tables_qualified=_parse_qualified_names(
            data.get("tables_qualified", [])
        ),
        columns_qualified=_parse_qualified_names(
            data.get("columns_qualified", [])
        ),
    )


def lint(
    sql: str,
    *,
    dialect: Optional[str] = None,
    max_line_length: Optional[int] = None,
    profile: Optional[str] = None,
) -> LintResult:
    """Lint SQL with the rules of the ``gosqlx lint`` CLI command.

    By default these are L001-L010 (whitespace, indentation, line length,
    column alignment, keyword case, comma placement, aliasing).
    ``profile="full"`` runs all 30 rules (L001-L030), adding safety,
    performance and naming checks such as DELETE without WHERE. SQL that does not
    parse is still linted by the text and token rules, and the result's
    ``parse_error`` is set. ``LintResult.passed`` follows the ``gosqlx lint``
    exit code: a parse error or an error-severity violation fails; warnings
    and info do not.

    Args:
        sql: The SQL string to lint.
        dialect: Optional SQL dialect name (see :func:`dialects`).
        max_line_length: Maximum line length for rule L005 (default 100,
            like ``gosqlx lint --max-length``). Must be a positive int.
        profile: ``"core"`` (the default) or ``"full"``, like
            ``gosqlx lint --profile``.

    Returns:
        LintResult with the list of violations.

    Raises:
        ValueError: If ``max_line_length`` is not a positive int, or
            ``profile`` is not ``"core"`` or ``"full"``.
        UnsupportedDialectError: If ``dialect`` is not a supported dialect.
        GoSQLXError: If the library predates gosqlx_lint or linting fails.
    """
    _check_dialect_arg(dialect)
    options: Dict[str, Any] = {}
    if dialect is not None:
        options["dialect"] = dialect
    if max_line_length is not None:
        if (
            isinstance(max_line_length, bool)
            or not isinstance(max_line_length, int)
            or max_line_length <= 0
        ):
            raise ValueError(
                f"max_line_length must be a positive int, got {max_line_length!r}"
            )
        options["max_line_length"] = max_line_length
    if profile is not None:
        if profile not in ("core", "full"):
            raise ValueError(f"profile must be 'core' or 'full', got {profile!r}")
        options["profile"] = profile

    _require_func("gosqlx_lint")
    lib = _get_lib()
    data = _call_and_decode(
        lib.gosqlx_lint, _encode_text(sql), json.dumps(options).encode("utf-8")
    )
    _check_dialect_error(data)
    if not data.get("success", False):
        raise GoSQLXError(
            message=data.get("error", "lint failed"),
            code=data.get("error_code") or None,
        )

    violations = [
        LintViolation(
            rule=v.get("rule", ""),
            rule_name=v.get("rule_name", ""),
            severity=v.get("severity", ""),
            message=v.get("message", ""),
            line=v.get("line", 0),
            column=v.get("column", 0),
            suggestion=v.get("suggestion", ""),
            can_auto_fix=bool(v.get("can_auto_fix", False)),
        )
        for v in data.get("violations") or []
        if isinstance(v, dict)
    ]
    passed = data.get("passed")
    parse_error = data.get("parse_error") or ""
    if not isinstance(passed, bool):
        # A library that predates the lint verdict (#1051) reports neither
        # "passed" nor "parse_error", and lints invalid SQL without an error.
        # Ask it whether the SQL parses, so invalid SQL never passes.
        passed = None
        check = validate_detailed(sql, dialect=dialect)
        if not check.valid:
            parse_error = check.error or "SQL does not parse"
    return LintResult(violations=violations, parse_error=parse_error, verdict=passed)


def security_scan(sql: str) -> SecurityScanResult:
    """Scan SQL for SQL injection patterns.

    Detects tautologies (``OR 1=1``), comment bypasses, stacked queries,
    UNION-based injection, time-based and out-of-band techniques, and
    dangerous functions. The scan works on the raw text, so payloads that are
    not valid SQL are scanned too; empty input is clean.

    Args:
        sql: The SQL string to scan.

    Returns:
        SecurityScanResult with findings and per-severity counts.

    Raises:
        GoSQLXError: If the library predates gosqlx_security_scan.
    """
    _require_func("gosqlx_security_scan")
    lib = _get_lib()
    data = _call_and_decode(lib.gosqlx_security_scan, _encode_text(sql))
    if data.get("error"):
        raise GoSQLXError(message=data["error"])

    findings = [
        SecurityFinding(
            severity=f.get("severity", ""),
            pattern=f.get("pattern", ""),
            description=f.get("description", ""),
            risk=f.get("risk", ""),
            line=f.get("line"),
            column=f.get("column"),
            sql=f.get("sql", ""),
            suggestion=f.get("suggestion", ""),
        )
        for f in data.get("findings") or []
        if isinstance(f, dict)
    ]
    return SecurityScanResult(
        findings=findings,
        total_count=data.get("total_count", len(findings)),
        critical_count=data.get("critical_count", 0),
        high_count=data.get("high_count", 0),
        medium_count=data.get("medium_count", 0),
        low_count=data.get("low_count", 0),
    )


def transpile(sql: str, from_dialect: str, to_dialect: str) -> str:
    """Convert SQL from one dialect to another.

    Most rewrites depend on the construct and the target dialect (e.g.
    ``LIMIT`` becomes ``TOP`` for SQL Server); MySQL -> PostgreSQL,
    PostgreSQL -> MySQL and PostgreSQL -> SQLite have some extra rules.
    Coverage is best-effort: a function that is not in the rewrite tables is
    copied unchanged.

    Args:
        sql: The SQL string to convert.
        from_dialect: Source dialect name (see :func:`dialects`).
        to_dialect: Target dialect name (see :func:`dialects`).

    Returns:
        The transpiled SQL; ``""`` for input with no statements (empty,
        whitespace, comments or only ``;``).

    Raises:
        UnsupportedDialectError: If either dialect is missing or unsupported.
        TranspileError: If the SQL cannot be parsed or rewritten.
        GoSQLXError: If the library predates gosqlx_transpile.
    """
    _check_dialect_arg(from_dialect, "from_dialect")
    _check_dialect_arg(to_dialect, "to_dialect")
    for value, arg in ((from_dialect, "from_dialect"), (to_dialect, "to_dialect")):
        if not value:
            raise UnsupportedDialectError(
                message=f"{arg} is required", code=_ERR_UNSUPPORTED_DIALECT
            )
    _require_func("gosqlx_transpile")
    lib = _get_lib()
    data = _call_and_decode(
        lib.gosqlx_transpile,
        _encode_text(sql),
        _encode_text(from_dialect or "", "from_dialect"),
        _encode_text(to_dialect or "", "to_dialect"),
    )
    _check_dialect_error(data)
    if not data.get("success", False):
        raise TranspileError(message=data.get("error", "transpile failed"))
    return data.get("sql", "")


def _call_analysis(name: str, *args: bytes) -> Dict[str, Any]:
    """Call an export of the optimize family and raise for a failed call."""
    _require_func(name)
    data = _call_and_decode(getattr(_get_lib(), name), *args)
    _check_dialect_error(data)
    if not data.get("success", False):
        error = _parse_error_from_json(data)
        if data.get("error_code") == _ERR_INVALID_SCHEMA:
            raise SchemaError(
                message=error.message,
                code=error.code,
                line=error.line,
                column=error.column,
            )
        raise error
    return data


def _encode_dialect(dialect: Optional[str]) -> bytes:
    _check_dialect_arg(dialect)
    return _encode_text(dialect or "", "dialect")


def _schema_issues(data: Dict[str, Any]) -> List[SchemaIssue]:
    return [
        SchemaIssue(
            severity=i["severity"],
            message=i["message"],
            suggestion=i["suggestion"],
            line=i["line"],
            column=i["column"],
        )
        for i in data["issues"]
    ]


def optimize(sql: str, *, dialect: Optional[str] = None) -> OptimizationResult:
    """Get advice for faster and safer SQL, like ``gosqlx optimize``.

    The rules look for patterns such as ``SELECT *``, a missing ``WHERE`` or a
    leading wildcard in ``LIKE``. They read the SQL only, not the database.

    Args:
        sql: The SQL string to check.
        dialect: Optional SQL dialect name (see :func:`dialects`).

    Returns:
        OptimizationResult with a score from 0 to 100 and the suggestions.

    Raises:
        ParseError: If the SQL is invalid.
        UnsupportedDialectError: If ``dialect`` is not a supported dialect.
        GoSQLXError: If the library predates gosqlx_optimize.
    """
    data = _call_analysis(
        "gosqlx_optimize", _encode_text(sql), _encode_dialect(dialect)
    )
    return OptimizationResult(
        score=data["score"],
        complexity=data["complexity"],
        suggestions=[
            Suggestion(
                rule_id=s["rule_id"],
                severity=s["severity"],
                message=s["message"],
                detail=s["detail"],
                line=s["line"],
                column=s["column"],
                suggested_sql=s["suggested_sql"],
            )
            for s in data["suggestions"]
        ],
    )


def check_schema(
    sql: str, schema: str, *, dialect: Optional[str] = None
) -> SchemaCheckResult:
    """Check that the tables and columns a SQL string uses exist.

    Args:
        sql: The SQL string to check.
        schema: ``CREATE TABLE`` and ``ALTER TABLE`` statements, in the same
            dialect. Other statements in it are ignored.
        dialect: Optional SQL dialect name (see :func:`dialects`).

    Returns:
        SchemaCheckResult; ``valid`` is false when an issue is an error.

    Raises:
        ParseError: If the SQL is invalid.
        SchemaError: If ``schema`` is invalid or holds no ``CREATE TABLE``.
        UnsupportedDialectError: If ``dialect`` is not a supported dialect.
        GoSQLXError: If the library predates gosqlx_check_schema.
    """
    data = _call_analysis(
        "gosqlx_check_schema",
        _encode_text(sql),
        _encode_text(schema, "schema"),
        _encode_dialect(dialect),
    )
    return SchemaCheckResult(valid=data["valid"], issues=_schema_issues(data))


def lineage(
    sql: str, schema: str, *, dialect: Optional[str] = None
) -> LineageResult:
    """Find the table columns behind each result column of one query.

    ``WITH`` queries, subqueries, ``UNION`` and wildcards are followed. Columns
    that only choose rows, as in ``WHERE`` and ``ON``, are not listed.

    A column without a schema name belongs to the schema ``"default"``.

    Args:
        sql: One query.
        schema: ``CREATE TABLE`` statements, as for :func:`check_schema`.
        dialect: Optional SQL dialect name (see :func:`dialects`).

    Returns:
        LineageResult. Check ``complete``, or ``resolved`` of an output, before
        using ``inputs``: not every query can be traced.

    Raises:
        ParseError: If the SQL is invalid.
        SchemaError: If ``schema`` is invalid or holds no ``CREATE TABLE``.
        UnsupportedDialectError: If ``dialect`` is not a supported dialect.
        GoSQLXError: If the library predates gosqlx_lineage.
    """
    data = _call_analysis(
        "gosqlx_lineage",
        _encode_text(sql),
        _encode_text(schema, "schema"),
        _encode_dialect(dialect),
    )
    return LineageResult(
        complete=data["complete"],
        outputs=[
            LineageOutput(
                ordinal=o["ordinal"],
                name=o["name"],
                resolved=o["resolved"],
                inputs=[
                    QualifiedName(
                        name=c["column"], schema=c["schema"], table=c["table"]
                    )
                    for c in o["inputs"]
                ],
            )
            for o in data["outputs"]
        ],
        issues=_schema_issues(data),
    )


def dialects() -> List[str]:
    """List the SQL dialect names accepted by every ``dialect`` argument.

    Returns:
        Dialect names such as ``["generic", "postgresql", "mysql", ...]``.

    Raises:
        GoSQLXError: If the library predates gosqlx_dialects.
    """
    _require_func("gosqlx_dialects")
    lib = _get_lib()
    data = _call_and_decode(lib.gosqlx_dialects)
    return list(data.get("dialects", []))


def version() -> str:
    """Get the GoSQLX library version.

    Returns:
        Version string (e.g., "1.7.0").
    """
    lib = _get_lib()
    result_ptr = lib.gosqlx_version()
    if result_ptr is None:
        raise GoSQLXError("gosqlx_version returned NULL")
    try:
        result_bytes = ctypes.string_at(result_ptr)
        return result_bytes.decode("utf-8")
    finally:
        _free(lib, result_ptr)
