- More data types parse in `CAST`, `::` and column definitions (accepts more valid SQL; nothing previously accepted is rejected).
  - Snowflake: `SELECT x::ARRAY`, `CAST(x AS ARRAY)` and `CAST(x AS ARRAY(INT))`.
  - ClickHouse: nested parametrised types such as `CAST(x AS Array(String))`, `y::Array(UInt8)`,
    `CAST(x AS Nullable(Decimal(18, 4)))`, `DateTime64(3, 'UTC')`, `Map(K, V)`, `Tuple(a UInt8)` and `Enum8('a' = 1)`.
  - PostgreSQL / Redshift: the SQL-standard postfix form `CAST(x AS int ARRAY)` and `x::int ARRAY[3]`.
  - SQL Server: static method calls with signed arguments, e.g. `SELECT geography::Point(47.6, -122.3, 4326)`;
    signed type parameters such as `numeric(10, -2)` parse in every dialect.
  - SQLite: a column type is any sequence of type words optionally followed by `(n[, m])`,
    per SQLite's type-affinity rules, e.g. `CREATE TABLE t (a UNSIGNED BIG INT, b INTEGER name TEXT)`.
  - Formatting: SQLite free-form type words outside the standard type vocabulary (for example `TEXT INVISIBLE`) render as one double-quoted type name, which SQLite reads as the same type and which re-parses to the same AST.
  - Parsing non-SQLite SQL under `--dialect sqlite` now fails at a later position (or succeeds where SQLite's grammar allows it) because SQLite type names are free-form.
