-- One statement on each line; see loadCases in cases.go for the format.
SELECT id, name FROM users ORDER BY name, id
SELECT dept, COUNT(*), SUM(salary), AVG(salary), MIN(created_at), MAX(name) FROM users GROUP BY dept ORDER BY dept
SELECT id FROM users ORDER BY salary DESC, id
SELECT id FROM users ORDER BY salary, id DESC
SELECT id FROM users ORDER BY dept NULLS FIRST, id
SELECT id, amount FROM orders ORDER BY amount DESC NULLS LAST, id LIMIT 3 OFFSET 1
SELECT u.name, o.amount FROM users u LEFT JOIN orders o ON o.user_id = u.id AND o.status = 'paid' ORDER BY u.id, o.id
SELECT u.id, o.id FROM users u FULL OUTER JOIN orders o ON o.user_id = u.id
SELECT u.id, o.id FROM users u RIGHT JOIN orders o ON o.user_id = u.id
SELECT name || '-' || COALESCE(dept, 'none') FROM users ORDER BY id
SELECT name || email FROM users ORDER BY id
SELECT CONCAT(name, email) FROM users ORDER BY id
SELECT CONCAT_WS('|', name, email, dept) FROM users ORDER BY id
SELECT a / b, a % b, k FROM nums ORDER BY k
SELECT a::float / b, k FROM nums ORDER BY k
SELECT f::int, k FROM nums WHERE k <> 5 ORDER BY k
SELECT ROUND(amount, 1), ROUND(amount), id FROM orders ORDER BY id
SELECT FLOOR(f), CEIL(f), ABS(f), SIGN(a), k FROM nums ORDER BY k
SELECT TRUNC(f), k FROM nums ORDER BY k
SELECT POWER(b, 2), SQRT(ABS(a)), MOD(a, b), k FROM nums ORDER BY k
SELECT GREATEST(a, b), LEAST(a, b), k FROM nums ORDER BY k
SELECT NULLIF(a, 7), COALESCE(a, b, 0), k FROM nums ORDER BY k
SELECT UPPER(name), LOWER(name), LENGTH(name) FROM users ORDER BY id
SELECT SUBSTRING(name FROM 2 FOR 2), POSITION('a' IN name) FROM users ORDER BY id
SELECT SUBSTR(name, 2), LEFT(name, 2), RIGHT(name, 2) FROM users ORDER BY id
SELECT REPLACE(email, 'x.io', 'z'), TRIM(s), LTRIM(s), RTRIM(s) FROM nums JOIN users ON k = id ORDER BY k
SELECT LPAD(name, 6, '*'), RPAD(name, 6, '*') FROM users ORDER BY id
SELECT SPLIT_PART(email, '@', 2) FROM users ORDER BY id
SELECT STRPOS(email, '@') FROM users ORDER BY id
SELECT INITCAP(name) FROM users ORDER BY id
SELECT id FROM users WHERE name ILIKE '%A%' ORDER BY id
SELECT id FROM users WHERE name LIKE 'A%' ORDER BY id
SELECT id FROM users WHERE name = 'BOB' ORDER BY id
SELECT id FROM users WHERE email NOT LIKE '%x.io' ORDER BY id
SELECT id FROM users WHERE name LIKE '%\_%' ORDER BY id
SELECT id FROM users WHERE name ~ '^[A-Z]' ORDER BY id
SELECT id FROM users WHERE name ~* '^b' ORDER BY id
SELECT id FROM users WHERE dept IS DISTINCT FROM 'eng' ORDER BY id
SELECT id FROM users WHERE dept IS NOT DISTINCT FROM NULL ORDER BY id
SELECT id FROM users WHERE active ORDER BY id
SELECT id FROM users WHERE NOT active ORDER BY id
SELECT id FROM users WHERE active IS NOT TRUE ORDER BY id
SELECT id FROM users WHERE id IN (SELECT user_id FROM orders) ORDER BY id
SELECT id FROM users WHERE id NOT IN (SELECT user_id FROM orders) ORDER BY id
SELECT id FROM users u WHERE EXISTS (SELECT 1 FROM orders o WHERE o.user_id = u.id AND o.amount > 50) ORDER BY id
SELECT id FROM users WHERE salary >= ALL (SELECT salary FROM users WHERE salary IS NOT NULL) ORDER BY id
SELECT id FROM users WHERE salary BETWEEN 70000 AND 100000 ORDER BY id
SELECT id FROM users WHERE (id, dept) IN ((1, 'eng'), (3, 'ops')) ORDER BY id
SELECT id, created_at + INTERVAL '1 month' FROM users ORDER BY id
SELECT id, created_at - INTERVAL '2 days' FROM users ORDER BY id
SELECT id, ordered_on + 7 FROM orders ORDER BY id
SELECT id, ordered_on - DATE '2026-01-01' FROM orders ORDER BY id
SELECT EXTRACT(YEAR FROM created_at), EXTRACT(MONTH FROM created_at), EXTRACT(DOW FROM created_at) FROM users ORDER BY id
SELECT EXTRACT(WEEK FROM created_at), EXTRACT(QUARTER FROM created_at), EXTRACT(DOY FROM created_at) FROM users ORDER BY id
SELECT DATE_PART('hour', created_at) FROM users ORDER BY id
SELECT DATE_TRUNC('month', created_at) FROM users ORDER BY id
SELECT DATE_TRUNC('week', created_at) FROM users ORDER BY id
SELECT TO_CHAR(created_at, 'YYYY-MM-DD') FROM users ORDER BY id
SELECT TO_CHAR(created_at, 'YYYY-MM-DD HH24:MI:SS') FROM users ORDER BY id
SELECT created_at::date FROM users ORDER BY id
SELECT CAST(salary AS INTEGER) FROM users ORDER BY id
SELECT CAST(id AS VARCHAR) || 'x' FROM users ORDER BY id
SELECT CAST('42' AS INTEGER) + 1
SELECT STRING_AGG(name, ',' ORDER BY id) FROM users
SELECT dept, STRING_AGG(name, '; ' ORDER BY name DESC) FROM users GROUP BY dept ORDER BY dept NULLS LAST
SELECT COUNT(*) FILTER (WHERE status = 'paid'), SUM(amount) FILTER (WHERE qty > 1) FROM orders
SELECT COUNT(DISTINCT dept), COUNT(dept), SUM(DISTINCT salary) FROM users
SELECT BOOL_AND(active), BOOL_OR(active) FROM users
SELECT STDDEV(salary), VARIANCE(salary), STDDEV_POP(salary), VAR_SAMP(salary) FROM users
SELECT dept, COUNT(*) FROM users GROUP BY dept HAVING COUNT(*) > 1 ORDER BY dept
SELECT dept, active, COUNT(*) FROM users GROUP BY ROLLUP(dept, active)
SELECT dept, active, COUNT(*) FROM users GROUP BY GROUPING SETS ((dept), (active), ())
SELECT dept, active, COUNT(*) FROM users GROUP BY CUBE(dept, active)
SELECT id, ROW_NUMBER() OVER (PARTITION BY dept ORDER BY salary DESC, id) FROM users ORDER BY id
SELECT id, RANK() OVER (ORDER BY salary DESC), DENSE_RANK() OVER (ORDER BY salary) FROM users ORDER BY id
SELECT id, LAG(amount) OVER (ORDER BY id), LEAD(amount, 2, 0) OVER (ORDER BY id) FROM orders ORDER BY id
SELECT id, SUM(amount) OVER (ORDER BY id ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) FROM orders ORDER BY id
SELECT id, SUM(amount) OVER w, COUNT(*) OVER w FROM orders WINDOW w AS (ORDER BY id) ORDER BY id
SELECT id, FIRST_VALUE(name) OVER (PARTITION BY dept ORDER BY id), LAST_VALUE(name) OVER (PARTITION BY dept ORDER BY id) FROM users ORDER BY id
SELECT id, NTILE(2) OVER (ORDER BY id), PERCENT_RANK() OVER (ORDER BY id) FROM users ORDER BY id
WITH t AS (SELECT dept, AVG(salary) AS m FROM users GROUP BY dept) SELECT u.id, t.m FROM users u JOIN t ON t.dept = u.dept ORDER BY u.id
WITH RECURSIVE r AS (SELECT id, name, 0 AS lvl FROM users WHERE manager_id IS NULL UNION ALL SELECT u.id, u.name, r.lvl + 1 FROM users u JOIN r ON u.manager_id = r.id) SELECT id, lvl FROM r ORDER BY id
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5) SELECT SUM(i) FROM n
SELECT DISTINCT ON (dept) dept, name FROM users ORDER BY dept, salary DESC, id
SELECT id FROM users UNION SELECT user_id FROM orders ORDER BY 1
SELECT id FROM users INTERSECT SELECT user_id FROM orders ORDER BY 1
SELECT id FROM users EXCEPT SELECT user_id FROM orders ORDER BY 1
SELECT id FROM users EXCEPT ALL SELECT user_id FROM orders
SELECT CASE WHEN salary > 100000 THEN 'high' WHEN salary IS NULL THEN 'unknown' ELSE 'low' END FROM users ORDER BY id
SELECT CASE dept WHEN 'eng' THEN 1 WHEN 'ops' THEN 2 END FROM users ORDER BY id
SELECT u.name, x.total FROM users u CROSS JOIN LATERAL (SELECT SUM(amount) AS total FROM orders o WHERE o.user_id = u.id) x ORDER BY u.id
SELECT u.id, (SELECT COUNT(*) FROM orders o WHERE o.user_id = u.id) FROM users u ORDER BY u.id
SELECT i FROM generate_series(1, 4) AS g(i) ORDER BY i
SELECT v.x, v.y FROM (VALUES (1, 'a'), (2, 'b')) AS v(x, y) ORDER BY v.x
SELECT id FROM users WHERE id = ANY(ARRAY[1, 3]) ORDER BY id
SELECT MD5(name) FROM users ORDER BY id
SELECT 1 WHERE '10' < '9'
SELECT -7 / 2, 7 / 2.0, 5 % 3, 2 ^ 3
SELECT 7 & 3, 7 | 8, 1 << 4, 5 # 1
SELECT TRUE AND NULL, NULL OR TRUE, NOT NULL::boolean
SELECT REVERSE(name), REPEAT(name, 2), ASCII(name), CHR(65) FROM users ORDER BY id
SELECT TRANSLATE(name, 'abc', 'xyz') FROM users ORDER BY id
SELECT REGEXP_REPLACE(email, '[a-z]+', 'Q') FROM users ORDER BY id
SELECT id FROM orders FETCH FIRST 2 ROWS ONLY
SELECT o.status, u.dept, SUM(o.amount) FROM orders o JOIN users u ON u.id = o.user_id GROUP BY 1, 2 ORDER BY 1, 2
SELECT PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY salary) FROM users
SELECT AVG(a), AVG(qty) FROM nums, orders
SELECT id, amount * 1.1, amount / 3 FROM orders ORDER BY id
SELECT s = 'abc', k FROM nums ORDER BY k
SELECT DISTINCT LOWER(s) FROM nums ORDER BY 1
SELECT COUNT(DISTINCT s) FROM nums
SELECT s, COUNT(*) FROM nums GROUP BY s ORDER BY s
SELECT MAX(s), MIN(s) FROM nums
SELECT AGE(created_at) IS NULL FROM users ORDER BY id
SELECT EXTRACT(EPOCH FROM created_at) FROM users ORDER BY id
SELECT id FROM users WHERE created_at >= '2026-01-31' AND created_at < DATE '2026-03-01' ORDER BY id
SELECT CONCAT(name, NULL, dept) FROM users ORDER BY id
SELECT CONCAT(CONCAT(name, dept), email) FROM users ORDER BY id
SELECT id FROM users WHERE CONCAT(name, email) = 'Cleo' ORDER BY id
SELECT CONCAT(name) FROM users ORDER BY id
SELECT CONCAT('a', 'b')
SELECT CONCAT(id, '-', dept) FROM users ORDER BY id
SELECT dept, MAX(CONCAT(dept, email)) FROM users GROUP BY dept ORDER BY dept
SELECT CONCAT_WS(NULL, name, dept) FROM users ORDER BY id
SELECT CONCAT_WS(dept, name, email) FROM users ORDER BY id
SELECT CONCAT_WS('-', 'a', 'b')
SELECT LOG(2, 8), LOG(10, 100), LOG(100)
SELECT LOG(f * f + 1) FROM nums ORDER BY k
SELECT STDDEV(salary) OVER (PARTITION BY dept ORDER BY id) FROM users ORDER BY id
SELECT dept, STDDEV(salary) FROM users GROUP BY dept ORDER BY dept
SELECT VARIANCE(DISTINCT salary) FROM users
SELECT SUBSTR(name, a) FROM users JOIN nums ON k = id ORDER BY id
SELECT SUBSTR(name, a, 2) FROM users JOIN nums ON k = id ORDER BY id
SELECT SUBSTR(name, 0) FROM users ORDER BY id
SELECT SUBSTR(name, 0, 2) FROM users ORDER BY id
SELECT SUBSTR(name, 1 - 2, 3) FROM users ORDER BY id
SELECT id FROM users WHERE name LIKE '%\_1' ORDER BY id
SELECT id FROM users WHERE name LIKE '%!_1' ESCAPE '!' ORDER BY id
SELECT id FROM users WHERE name NOT LIKE '%\_1' ORDER BY id

-- Statements that write. The query after them reads the result.
UPDATE users SET salary = salary + 1, name = UPPER(name) WHERE id > 2
? SELECT id, name, dept, salary FROM users ORDER BY id
DELETE FROM users WHERE id = 3
? SELECT id, name, dept, salary FROM users ORDER BY id
INSERT INTO users (id, name, dept) VALUES (6, 'O''Hara', 'eng'), (7, 'é', NULL)
? SELECT id, name, dept, salary FROM users ORDER BY id
INSERT INTO users (id, name, salary) SELECT id + 10, name, salary * 2 FROM users WHERE salary IS NOT NULL
? SELECT id, name, dept, salary FROM users ORDER BY id
UPDATE users SET dept = 'x' WHERE id IN (SELECT user_id FROM orders WHERE status = 'paid')
? SELECT id, name, dept, salary FROM users ORDER BY id
DELETE FROM users WHERE NOT EXISTS (SELECT 1 FROM orders WHERE orders.user_id = users.id)
? SELECT id, name, dept, salary FROM users ORDER BY id
INSERT INTO users (id, name) VALUES (1, 'dup'), (6, 'new') ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name
? SELECT id, name, dept, salary FROM users ORDER BY id
INSERT INTO users (id, name) VALUES (1, 'dup'), (6, 'new') ON CONFLICT (id) DO NOTHING
? SELECT id, name, dept, salary FROM users ORDER BY id
CREATE TABLE items (id INT PRIMARY KEY, name VARCHAR(20) NOT NULL DEFAULT 'x', price NUMERIC(10,2), qty INT DEFAULT 1, ok BOOLEAN DEFAULT TRUE, CHECK (qty >= 0)); INSERT INTO items (id, price) VALUES (1, 10.5); INSERT INTO items (id, name, qty) VALUES (2, 'b', 3)
? SELECT id, name, price, qty FROM items ORDER BY id
CREATE VIEW totals AS SELECT user_id AS id, SUM(amount) AS total FROM orders WHERE user_id IS NOT NULL GROUP BY user_id
? SELECT id, total FROM totals ORDER BY id
