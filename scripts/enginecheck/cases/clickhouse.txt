-- One statement on each line; see loadCases in cases.go for the format.
SELECT id FROM users ORDER BY salary DESC, id
SELECT id FROM users ORDER BY dept NULLS FIRST, id
SELECT concat(name, '-', dept) FROM users ORDER BY id
SELECT ifNull(dept, 'none'), if(salary > 90000, 'hi', 'lo') FROM users ORDER BY id
SELECT a / b, intDiv(a, b), a % b FROM nums ORDER BY k
SELECT 7 / 2, 1 / 2
SELECT count(), countIf(status = 'paid'), sumIf(amount, status = 'paid') FROM orders
SELECT uniqExact(dept), count(DISTINCT dept) FROM users
SELECT toYear(created_at), toMonth(created_at), toDayOfWeek(created_at) FROM users ORDER BY id
SELECT toStartOfMonth(created_at), toDate(created_at) FROM users ORDER BY id
SELECT toString(id), toInt32('5'), toFloat64('2.5') FROM users ORDER BY id
SELECT formatDateTime(created_at, '%Y-%m-%d') FROM users ORDER BY id
SELECT addDays(ordered_on, 7), addMonths(ordered_on, 1) FROM orders ORDER BY id
SELECT dateDiff('day', ordered_on, toDate('2026-04-01')) FROM orders ORDER BY id
SELECT id FROM orders ORDER BY id LIMIT 1 BY status
SELECT id FROM orders ORDER BY id LIMIT 1, 2
SELECT groupArray(id) FROM users
SELECT arrayJoin([1, 2, 3]) AS x ORDER BY x
SELECT argMax(name, salary), argMin(name, id) FROM users
SELECT quantileExact(0.5)(salary) FROM users
SELECT lower(name), upper(name), length(name), substring(name, 2, 2) FROM users ORDER BY id
SELECT position(name, 'a'), startsWith(name, 'A'), replaceAll(name, 'a', 'o') FROM users ORDER BY id
SELECT id FROM users WHERE name ILIKE 'a%' ORDER BY id
SELECT id FROM users WHERE match(name, '^[A-Z]') ORDER BY id
SELECT id FROM users PREWHERE id > 2 WHERE active ORDER BY id
SELECT id FROM users WHERE isNull(dept) OR isNotNull(salary) ORDER BY id
SELECT multiIf(id = 1, 'a', id = 2, 'b', 'c') FROM users ORDER BY id
SELECT id = 1 ? 'one' : 'other' FROM users ORDER BY id
SELECT stddevPop(salary), varSamp(salary) FROM users
SELECT avg(amount), sum(qty), any(1) FROM orders
SELECT a.id, o.id FROM users a LEFT JOIN orders o ON o.user_id = a.id ORDER BY a.id, o.id
SELECT dept, count() AS c FROM users GROUP BY dept HAVING c > 1 ORDER BY dept
SELECT dept, count() FROM users GROUP BY dept WITH TOTALS ORDER BY dept
SELECT id AS x, x + 1 AS y FROM users ORDER BY y
WITH 5 AS n SELECT id + n FROM users ORDER BY id
SELECT id, row_number() OVER (ORDER BY id) FROM users ORDER BY id
SELECT name || '!' FROM users ORDER BY id
SELECT number FROM numbers(3) ORDER BY number
SELECT id FROM users WHERE id IN (1, 2) AND dept != 'ops' ORDER BY id
SELECT round(amount), round(amount, 1), floor(amount) FROM orders ORDER BY id
SELECT coalesce(a, b, 0), nullIf(a, 7), greatest(a, b) FROM nums ORDER BY k
SELECT log(100), log10(100), pow(2, 3)
SELECT s, count() FROM nums GROUP BY s ORDER BY s
SELECT CONCAT(name, NULL, dept) FROM users ORDER BY id
SELECT CONCAT(CONCAT(name, dept), email) FROM users ORDER BY id
SELECT id FROM users WHERE CONCAT(name, email) = 'Cleo' ORDER BY id
SELECT CONCAT(name) FROM users ORDER BY id
SELECT CONCAT('a', 'b')
SELECT CONCAT(id, '-', dept) FROM users ORDER BY id
SELECT dept, MAX(CONCAT(dept, email)) FROM users GROUP BY dept ORDER BY dept
SELECT CONCAT_WS(NULL, name, dept) FROM users ORDER BY id
SELECT CONCAT_WS('-', 'a', 'b')
SELECT LOG(f * f + 1) FROM nums ORDER BY k
SELECT STDDEV(salary) OVER (PARTITION BY dept ORDER BY id) FROM users ORDER BY id
SELECT dept, STDDEV(salary) FROM users GROUP BY dept ORDER BY dept
SELECT SUBSTR(name, a) FROM users JOIN nums ON k = id ORDER BY id
SELECT SUBSTR(name, a, 2) FROM users JOIN nums ON k = id ORDER BY id
SELECT SUBSTR(name, 1 - 2, 3) FROM users ORDER BY id
SELECT id FROM users WHERE name LIKE '%\_1' ORDER BY id
SELECT id FROM users WHERE name LIKE '%!_1' ESCAPE '!' ORDER BY id
SELECT id FROM users WHERE name NOT LIKE '%\_1' ORDER BY id

-- Statements that write. The query after them reads the result.
INSERT INTO users (id, name, dept) VALUES (6, 'O''Hara', 'eng'), (7, 'é', NULL)
? SELECT id, name, dept, salary FROM users ORDER BY id
INSERT INTO users (id, name, salary) SELECT id + 10, name, salary * 2 FROM users WHERE salary IS NOT NULL
? SELECT id, name, dept, salary FROM users ORDER BY id
CREATE VIEW totals AS SELECT user_id AS id, SUM(amount) AS total FROM orders WHERE user_id IS NOT NULL GROUP BY user_id
? SELECT id, total FROM totals ORDER BY id
