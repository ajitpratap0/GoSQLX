- More data types parse in `CAST`, `::` and column definitions (accepts more valid SQL).
  - Snowflake: `SELECT x::ARRAY`, `CAST(x AS ARRAY)` and `CAST(x AS ARRAY(INT))`. ClickHouse still requires `Array(T)`; a bare `CAST(x AS ARRAY)` stays an error there.
  - ClickHouse: nested parametrised types such as `CAST(x AS Array(String))`, `y::Array(UInt8)`,
    `CAST(x AS Nullable(Decimal(18, 4)))`, `DateTime64(3, 'UTC')`, `Map(K, V)`, `Tuple(a UInt8)` and `Enum8('a' = 1)`.
    The dialect must be set explicitly; with no dialect `DECIMAL(,2)` and `DECIMAL('x')` stay errors. Snowflake takes nested parameters only on its
    structured types (`ARRAY(T)`, `OBJECT(...)`, `MAP(K, V)`, `VECTOR(T, n)`), SQL Server only in a `Type::Member(args)` call, and BigQuery
    only as `ARRAY<T>` (a bare `ARRAY` or `ARRAY(T)` is an error there).
  - PostgreSQL / Redshift: the SQL-standard postfix form `CAST(x AS int ARRAY)` and `x::int ARRAY[3]` (not in the generic dialect).
  - SQL Server: static member calls with signed or expression arguments, e.g. `SELECT geography::Point(47.6, -122.3, 4326)`.
    `Type::Member(args)` is kept as a static call (it was rewritten as `CAST(geography AS Point(...))`, which is not T-SQL;
    this also fixes the non-negative form `geography::Point(47.6, 122.3, 4326)`, so its formatted output changes).
    A built-in type keyword before the parentheses (`x::varchar(2)`) or a non-identifier left side keeps its cast meaning.
    Signed type parameters such as `CAST(x AS numeric(10, -2))` parse in PostgreSQL, Oracle, SQLite, ClickHouse and generic, and in SQL Server static member calls;
    MySQL, MariaDB and SQL Server reject them in a cast, as their engines do (column definitions are unchanged).
  - SQLite: a column type is any sequence of identifiers optionally followed by `(n[, m])`, per SQLite's type-affinity rules,
    e.g. `CREATE TABLE t (a UNSIGNED BIG INT, b INTEGER name TEXT)`. Such types are written back unquoted and unchanged
    (`b FOO BAR(10, 2)`). Words that start a column constraint (`GENERATED`, `DEFERRABLE`, `INITIALLY`, ...) never join the type,
    so `a INT DEFERRABLE INITIALLY DEFERRED` formats as before.
- Transpiling constructs that exist only in the source dialect now fails with a clear error instead of emitting them unchanged:
  SQL Server static member calls, Snowflake `ARRAY`, ClickHouse nested types (`Array(T)`, `Nullable(T)`, `DateTime64(3, 'UTC')`, ...)
  and SQLite free-form column types, whenever the target dialect differs.
- Parsing non-SQLite SQL under `--dialect sqlite` can now fail at a later position, or succeed where SQLite's grammar allows it,
  because SQLite type names are free-form (5 `[sqlite]` cells of the parse golden for foreign-dialect corpus files).
