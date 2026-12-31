-- Files, tables, DML and administration.
SELECT * FROM 'data/2026/*.parquet' WHERE country = 'IN';

FROM read_csv('events.csv', header = true, columns = {'id': 'BIGINT', 'kind': 'VARCHAR'}, nullstr = '');

SELECT filename, count(*) FROM read_parquet(['a.parquet', 'b.parquet'], filename = true) GROUP BY ALL;

CREATE OR REPLACE TABLE events (
    id BIGINT PRIMARY KEY,
    kind VARCHAR NOT NULL DEFAULT 'click',
    tags VARCHAR[],
    attributes MAP(VARCHAR, INTEGER),
    location STRUCT(lat DOUBLE, lon DOUBLE),
    amount DECIMAL(18, 2) CHECK (amount >= 0),
    day DATE GENERATED ALWAYS AS (CAST(created_at AS DATE)) VIRTUAL,
    created_at TIMESTAMP WITH TIME ZONE
);

CREATE TEMP TABLE staging AS FROM read_json('in.json');

CREATE TABLE IF NOT EXISTS copies (a, b) AS SELECT 1, 2;

CREATE TYPE mood AS ENUM ('sad', 'ok', 'happy');

CREATE TYPE money AS DECIMAL(18, 2);

CREATE SEQUENCE order_ids START WITH 1000 INCREMENT BY 1;

CREATE OR REPLACE VIEW active_customers AS FROM customers WHERE active;

CREATE UNIQUE INDEX events_kind ON events (kind, created_at);

CREATE MACRO add_tax(amount, rate := 0.2) AS amount * (1 + rate);

CREATE OR REPLACE MACRO top_orders(n) AS TABLE FROM orders ORDER BY amount DESC LIMIT n;

INSERT INTO events BY NAME SELECT 1 AS id, 'view' AS kind;

INSERT OR REPLACE INTO events (id, kind) VALUES (1, 'click'), (2, DEFAULT);

INSERT OR IGNORE INTO events FROM staging;

INSERT INTO stock VALUES (1, 5)
ON CONFLICT (id) DO UPDATE SET quantity = stock.quantity + excluded.quantity WHERE excluded.quantity > 0
RETURNING id, quantity;

UPDATE stock SET quantity = r.quantity FROM returns r WHERE r.id = stock.id RETURNING *;

DELETE FROM events USING blocked b WHERE b.id = events.id;

MERGE INTO stock AS t
USING deliveries AS d
USING (id)
WHEN MATCHED AND d.cancelled THEN DELETE
WHEN MATCHED THEN UPDATE SET quantity = t.quantity + d.quantity
WHEN NOT MATCHED THEN INSERT BY NAME
RETURNING merge_action, id;

ALTER TABLE events ADD COLUMN IF NOT EXISTS source VARCHAR DEFAULT 'web';

ALTER TABLE events ALTER COLUMN amount SET DATA TYPE DOUBLE USING amount::DOUBLE;

ALTER TABLE events RENAME kind TO event_kind;

COPY events TO 'events.parquet' (FORMAT parquet, COMPRESSION zstd, ROW_GROUP_SIZE 100000);

COPY (FROM events WHERE kind = 'click') TO 'clicks' (FORMAT parquet, PARTITION_BY (day));

COPY events FROM 'events.csv' (HEADER, DELIMITER '|');

ATTACH 'archive.duckdb' AS archive (READ_ONLY);

USE archive;

DETACH archive;

INSTALL httpfs;

LOAD httpfs;

SET memory_limit = '4GB';

SET VARIABLE cutoff = DATE '2026-01-01';

PRAGMA database_size;

SUMMARIZE events;

DESCRIBE SELECT * FROM events;

SHOW TABLES;

EXPLAIN ANALYZE FROM events SELECT count(*);

CHECKPOINT;
