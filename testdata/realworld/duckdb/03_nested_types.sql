-- Lists, structs, maps, lambdas and DuckDB operators.
SELECT [1, 2, 3] AS ids, {'name': 'Ada', 'tags': ['x', 'y']} AS person, MAP {'k1': 10, 'k2': 20} AS lookup;

SELECT person.name, person.tags[1], lookup['k1'] FROM people;

SELECT tags[1:2], tags[-1], tags[1:-1:2] FROM posts;

SELECT list_transform(prices, p -> p * 1.2) AS gross, list_filter(prices, lambda p: p > 10) AS big FROM products;

SELECT list_reduce(prices, (a, b) -> a + b), list_transform(tags, (t, i) -> t || i) FROM products;

SELECT [lower(t) FOR t IN tags IF t IS NOT NULL] AS tags FROM posts;

SELECT unnest(tags) AS tag, unnest(meta, recursive := true) FROM posts;

SELECT 'DuckDB'.upper().reverse() AS s, title.trim().length() FROM posts;

SELECT total // 3 AS whole, total % 3 AS rest, 2 ** 10 AS k, total / 3 AS exact FROM orders;

SELECT payload -> '$.user' ->> 'name' AS user_name FROM raw_events WHERE (payload ->> 'kind') = 'login';

SELECT name FROM files WHERE name GLOB '*.csv' OR name SIMILAR TO '.*\.parquet' OR name ^@ 'tmp_';

SELECT name FROM files WHERE name ILIKE '%report%' AND name NOT LIKE '%draft%' ESCAPE '!';

SELECT amount::DECIMAL(18, 2), TRY_CAST(code AS INTEGER), tags::VARCHAR[], point::STRUCT(x DOUBLE, y DOUBLE) FROM t;

SELECT id FROM posts WHERE 'sql' IN tags AND 3 = ANY (scores);

SELECT ROW(1, 'a'), struct_pack(x := 1, y := 'b'), (SELECT max(id) FROM posts);

SELECT INTERVAL 3 DAYS, INTERVAL (n) MONTHS, INTERVAL '1 year 2 months', now() AT TIME ZONE 'UTC' FROM t;

SELECT 1_000_000 AS n, 1.5e3 AS h, $$it's$$ AS q, e'tab\there' AS e;

SELECT sum(distinct_users) FROM stats WHERE day = $day AND region = $region;

SELECT id FROM users WHERE id = ?1 OR parent_id = ?1;

SELECT a.embedding <=> b.embedding AS cosine, a.embedding <-> b.embedding AS l2 FROM vectors a, vectors b;

SELECT array_agg(DISTINCT tag ORDER BY tag), string_agg(name, ', ' ORDER BY id) FROM posts;

SELECT s.id, x.tag FROM posts s, LATERAL (SELECT unnest(s.tags) AS tag) x;
