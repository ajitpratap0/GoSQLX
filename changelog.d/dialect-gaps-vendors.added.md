- More syntax from each vendor's guide parses, formats and has its own tree node or field.
  Translating a form that the target lacks is refused by name.
  - Snowflake: `CONNECT BY`, `->>` flows, `MERGE ... ALL BY NAME`, `SELECT {*}`, typed lambda
    parameters, `db..t`, `CREATE OR ALTER TABLE`, `USING TEMPLATE`, masking and row access
    policies and tags on tables and views, `SEMANTIC_VIEW(...)`, `WITH p AS PROCEDURE`,
    `DESC RESULT`, `COMMENT IF EXISTS`, and clustering actions of `ALTER TABLE`.
  - Redshift: `MINUS`, `#temp` tables, SUPER navigation, `UNPIVOT ... AT`, `MERGE ... REMOVE
    DUPLICATES`, `APPROXIMATE PERCENTILE_DISC`, row-level security and masking policies,
    datashares, `CREATE GROUP`, `CANCEL`, `USE`, `ALTER COLUMN ... ENCODE` and external partitions.
  - BigQuery: `WITH(...)` expressions, `SELECT WITH DIFFERENTIAL_PRIVACY` and
    `AGGREGATION_THRESHOLD`, `RANGE<T>` literals, `EXTRACT(WEEK(day) ...)`, `LEFT JOIN UNNEST`
    without `ON`, table functions, search and vector indexes, `CREATE TABLE ... COPY | CLONE`,
    `NOT ENFORCED` keys, materialized view `PARTITION BY` / `CLUSTER BY`, `ALTER | EXPORT MODEL`
    and `UNDROP SCHEMA`.
  - ClickHouse: `PASTE JOIN`, `DESCRIBE (SELECT ...)` and of a table function, `view(SELECT ...)`,
    `INSERT INTO t (* EXCEPT(a))`, `INSERT ... FROM INFILE`, `CLONE AS`, `REFRESH EVERY`,
    `1_000`, `nan`, `inf`, `j.a.:Int64` and `j.^a`.
  - PostgreSQL: `NULLS [NOT] DISTINCT`, `EXCLUDE`, `WITHOUT OVERLAPS`, `NOT VALID`, `COMPRESSION`,
    virtual generated columns, typed tables, view options, SQL/JSON constructors, `IS JSON`,
    `IS NORMALIZED`, `RETURNING WITH`, `JOIN USING (...) AS j`, `AT LOCAL`, `VARIADIC`,
    array and composite assignment targets, and `ALTER` of publications, subscriptions, foreign
    data wrappers, foreign tables, collations, conversions, text search objects, operators,
    aggregates, event triggers, large objects, statistics, languages, rules, routines and groups.
  - MySQL and MariaDB: `SIGNAL`, `GET DIAGNOSTICS`, `CREATE TABLE ... IGNORE | REPLACE ... SELECT`,
    `{ OJ ... }` joins, multi-valued indexes, engines per partition; `IMPORT TABLE`,
    `ALTER INSTANCE` and `CLONE LOCAL` for MySQL; `LIMIT` in aggregates, vector indexes and
    `COMPRESSED` columns for MariaDB.
  - SQLite: postfix `NOT NULL`, several `ON CONFLICT` clauses, `DELETE ... INDEXED BY`.
  - SQL Server: `MERGE TOP`, table hints on `INSERT`, `WITH XMLNAMESPACES`, `OPENXML`,
    `CHANGETABLE`, `NEXT VALUE FOR ... OVER`, JSON null clauses, `UPDATE ... .WRITE`,
    `TRUNCATE ... WITH (PARTITIONS ...)`, `TEXTIMAGE_ON`, full-text and vector indexes,
    `VECTOR_SEARCH`, symmetric keys, `SEND` and `RECEIVE`.
  - Oracle: `CAST ... DEFAULT ... ON CONVERSION ERROR`, `CURSOR(...)`, `1.5f` and `1.5d`,
    multiset operators and conditions, `JSON {...}`, `JSON_OBJECT` clauses, `XMLQUERY`,
    `FETCH APPROX`, object and clustered tables, domain and vector indexes, JSON duality views
    and `INTERVAL ... YEAR(p)`.
- Oracle and MariaDB `CONNECT BY` queries now translate to Snowflake and Redshift. `NOCYCLE`,
  `CONNECT_BY_ISLEAF` and `CONNECT_BY_ISCYCLE` are refused by name.
