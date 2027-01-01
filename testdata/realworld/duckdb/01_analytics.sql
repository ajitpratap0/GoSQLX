-- Friendly query forms used in notebooks and dashboards.
FROM orders;

FROM orders SELECT customer_id, amount WHERE amount > 100 ORDER BY amount DESC LIMIT 20;

FROM events
SELECT user_id, count(*) AS n
WHERE created_at >= DATE '2026-01-01'
GROUP BY user_id
HAVING n > 5
ORDER BY n DESC;

SELECT * EXCLUDE (email, phone) FROM customers;

SELECT * EXCLUDE (raw_payload) REPLACE (lower(country) AS country) RENAME (id AS customer_id) FROM customers;

SELECT o.* EXCLUDE (customer_id), c.name FROM orders o JOIN customers c ON c.id = o.customer_id;

SELECT COLUMNS('^(gross|net)_') FROM invoices;

SELECT min(COLUMNS(* EXCLUDE (id))), max(COLUMNS(* EXCLUDE (id))) FROM readings;

SELECT COLUMNS(c -> c LIKE '%_at') FROM events;

SELECT region, product, sum(amount) AS total FROM sales GROUP BY ALL ORDER BY ALL;

SELECT region, sum(amount) AS total FROM sales GROUP BY ALL HAVING total > 1000 ORDER BY total DESC NULLS LAST;

SELECT total: price * quantity, day: date_trunc('day', ordered_at) FROM order_lines;

SELECT
    customer_id,
    amount,
    ordered_at
FROM orders;

SELECT customer_id, ordered_at, amount
FROM orders
QUALIFY row_number() OVER (PARTITION BY customer_id ORDER BY ordered_at DESC) = 1;

SELECT
    day,
    revenue,
    avg(revenue) OVER seven_days AS revenue_7d,
    sum(revenue) OVER (ORDER BY day ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS running_total
FROM daily_revenue
WINDOW seven_days AS (ORDER BY day RANGE BETWEEN INTERVAL 6 DAYS PRECEDING AND CURRENT ROW)
ORDER BY day;

SELECT sensor_id, last_value(reading IGNORE NULLS) OVER (PARTITION BY sensor_id ORDER BY measured_at) AS filled
FROM readings;

SELECT sensor_id, first(reading ORDER BY measured_at DESC) AS latest FROM readings GROUP BY sensor_id;

SELECT count(*) FILTER (status = 'paid') AS paid, count(*) FILTER (WHERE status = 'open') AS open FROM invoices;

SELECT t.traded_at, t.symbol, t.price, q.bid
FROM trades t
ASOF JOIN quotes q ON t.symbol = q.symbol AND t.traded_at >= q.quoted_at;

SELECT t.traded_at, q.bid FROM trades t ASOF LEFT JOIN quotes q USING (symbol, traded_at);

SELECT c.name FROM customers c SEMI JOIN orders o ON o.customer_id = c.id;

SELECT c.name FROM customers c ANTI JOIN orders o USING (customer_id);

SELECT a.*, b.* FROM predictions a POSITIONAL JOIN labels b;

SELECT id, name FROM customers UNION ALL BY NAME SELECT name, id, country FROM leads;

SELECT name FROM customers UNION BY NAME SELECT name FROM leads ORDER BY name;

SELECT * FROM events USING SAMPLE 10% (bernoulli, 42);

SELECT * FROM events TABLESAMPLE reservoir(1000 ROWS) WHERE kind = 'click';

SELECT * FROM events ORDER BY created_at LIMIT 5%;

SELECT * FROM orders AT (VERSION => 3);

WITH RECURSIVE reach(node, hops) USING KEY (node) AS (
    SELECT 1, 0
    UNION
    SELECT e.target, r.hops + 1 FROM reach r JOIN edges e ON e.source = r.node
)
FROM reach ORDER BY node;

WITH recent AS MATERIALIZED (FROM orders WHERE ordered_at > now() - INTERVAL 30 DAYS)
SELECT customer_id, sum(amount) FROM recent GROUP BY ALL;

SELECT x, y FROM (VALUES (1, 'a'), (2, 'b')) t(x, y);

SELECT * FROM (FROM orders SELECT customer_id, amount) o WHERE o.amount > 10;

SELECT region, product, sum(amount), GROUPING_ID(region, product)
FROM sales
GROUP BY GROUPING SETS ((region, product), (region), ())
ORDER BY region, product;

SELECT DISTINCT ON (customer_id) customer_id, ordered_at FROM orders ORDER BY customer_id, ordered_at DESC;
